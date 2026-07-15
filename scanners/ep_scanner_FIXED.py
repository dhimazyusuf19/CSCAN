#!/usr/bin/env python3
"""
CSCAN - Endpoint Scanner (Unified: Linux + Windows)
Tugas Akhir: Sistem Monitoring & Inventarisasi Aset Kriptografi
Modul: EP (Endpoint)
OS Target: Linux (Ubuntu 24) + Windows 11 — auto-detect
Referensi: NIST SP 800-57, NIST SP 800-30, NIST SP 1800-38B, CycloneDX 1.6

Cara pakai:
  python3 ep_scanner.py                    --> scan default (auto root/semua drive)
  python3 ep_scanner.py --test             --> scan path terbatas (lebih cepat)
  python3 ep_scanner.py --path /etc /home  --> scan path tertentu
"""

import os
import sys
import re
import json
import hashlib
import platform
import socket
import string
import logging
import argparse
from datetime import datetime, timezone
from pathlib import Path

# =====================================================================
# DEPENDENCY CHECK
# =====================================================================
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import (
        rsa, ec, dsa, ed25519, ed448
    )
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
except ImportError:
    print("[CSCAN][ERROR] Library 'cryptography' tidak ditemukan.")
    print("[CSCAN][ERROR] Install: pip install cryptography")
    sys.exit(1)

# Pustaka opsional untuk Java KeyStore (.jks/.keystore).
# Bila tidak terpasang, file JKS tetap dicatat keberadaannya (REASON:NO_JKS_LIB),
# scanner tidak gagal. Aktifkan klasifikasi penuh dengan: pip install pyjks
try:
    import jks as _jks          # pyjks
    HAS_JKS = True
except ImportError:
    HAS_JKS = False

# =====================================================================
# DETEKSI OS
# =====================================================================
_OS = platform.system()  # 'Linux' atau 'Windows'
IS_WINDOWS = _OS == "Windows"
IS_LINUX   = _OS == "Linux"
OS_CODE    = "WIN" if IS_WINDOWS else "LNX"

# =====================================================================
# KONFIGURASI PATH (menyesuaikan OS)
# =====================================================================
if IS_WINDOWS:
    LOG_DIR  = r"C:\ProgramData\cscan\logs"
    LOG_FILE = os.path.join(LOG_DIR, "endpoint.log")
else:
    LOG_DIR  = "/var/ossec/logs/cscan"
    LOG_FILE = os.path.join(LOG_DIR, "endpoint.log")

HOST_ID     = socket.gethostname()
MODULE      = "EP"
CONFIG_FILE = os.path.join(os.path.dirname(__file__), "ep_config.json")

# =====================================================================
# CONFIG LOADER
# =====================================================================
def load_config(config_path):
    """Load konfigurasi scan dari file JSON."""
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data
    except FileNotFoundError:
        print(f"[CSCAN][EP] File konfigurasi tidak ditemukan: {config_path}")
        print(f"[CSCAN][EP] Buat file ep_config.json terlebih dahulu.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[CSCAN][EP] Format ep_config.json tidak valid: {e}")
        sys.exit(1)

# =====================================================================
# EKSTENSI TARGET (sama untuk semua OS)
# =====================================================================
TARGET_EXTENSIONS = {
    ".pem":      "PEM",
    ".key":      "KEY",
    ".crt":      "CRT",
    ".cer":      "CRT",
    ".der":      "DER",
    ".pfx":      "PFX",
    ".p12":      "PFX",
    ".csr":      "CSR",
    ".pub":      "PUB",
    ".ppk":      "PPK",
    ".asc":      "ASC",
    ".gpg":      "GPG",
    ".pgp":      "PGP",
    ".jks":      "JKS",
    ".keystore": "JKS",
    ".kdb":      "KDB",
    ".ovpn":     "OVP",
}

# =====================================================================
# DIREKTORI YANG DI-SKIP (per OS)
# =====================================================================
# Default skip dirs (bisa diperluas dari ep_config.json)
SKIP_DIRS_LINUX_DEFAULT = {
    "/proc", "/sys", "/dev", "/run", "/snap",
    "/var/ossec/logs/cscan",   # skip log kita sendiri
}

SKIP_DIRS_WINDOWS_DEFAULT = {
    r"C:\Windows\WinSxS",
    r"C:\Windows\Installer",
    r"C:\Windows\servicing",
    r"C:\Windows\assembly",
    r"C:\Windows\Microsoft.NET",
    r"C:\$Recycle.Bin",
    r"C:\System Volume Information",
    r"C:\ProgramData\cscan",        # skip log kita sendiri
}

# Set aktif — akan diperluas dari config
SKIP_DIRS_LINUX   = set(SKIP_DIRS_LINUX_DEFAULT)
SKIP_DIRS_WINDOWS = set(SKIP_DIRS_WINDOWS_DEFAULT)

# =====================================================================
# PATH DEFAULT SCAN (per OS)
# =====================================================================
def get_default_paths():
    if IS_WINDOWS:
        drives = []
        for letter in string.ascii_uppercase:
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                drives.append(drive)
        return drives
    else:
        return ["/"]

def get_test_paths():
    if IS_WINDOWS:
        return [
            r"C:\Users",
            r"C:\ProgramData",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
        ]
    else:
        return ["/etc", "/home", "/root", "/opt", "/var/www"]

# =====================================================================
# GLOSARIUM KLASIFIKASI
# Referensi: NIST SP 800-57 Rev 5, NIST SP 800-131A, NIST SP 1800-38B
# =====================================================================
DICT_FILE = os.path.join(os.path.dirname(__file__), "cscan_dictionary.json")
_REQUIRED_SECTIONS = ("alg_map", "hash_map", "ssh_alg_map", "severity_order")
_CLASS_DICT = None  # cache

# =====================================================================
# SUMBER KLASIFIKASI TUNGGAL: cscan_dictionary.json
# Seluruh nilai klasifikasi (ST/QR/SEV) dan urutan severity dibaca HANYA dari
# kamus ini. Tidak ada tabel klasifikasi ter-hardcode di modul ini, konsisten
# dengan klaim "sumber tunggal". Bila kamus tidak dapat dimuat, scanner berhenti
# dengan error (gagal-nyaring) alih-alih diam-diam memakai nilai cadangan, agar
# hasil evaluasi tidak pernah berasal dari sumber selain kamus.
# Rujukan nilai kamus: NIST SP 800-57 Rev 5, SP 800-131A, IR 8547, FIPS 203/204/205
# (penjangkaran per-entri: lihat _meta.pending_verification pada kamus).
# =====================================================================
def load_classification_dict():
    global _CLASS_DICT
    if _CLASS_DICT is not None:
        return _CLASS_DICT
    try:
        with open(DICT_FILE, "r", encoding="utf-8") as f:
            _CLASS_DICT = json.load(f)
    except Exception as e:
        print(f"[CSCAN][EP][ERROR] Kamus wajib '{os.path.basename(DICT_FILE)}' gagal dimuat: {e}")
        print("[CSCAN][EP][ERROR] Sistem digerakkan kamus tunggal; sediakan kamus valid lalu jalankan ulang.")
        sys.exit(1)
    missing = [x for x in _REQUIRED_SECTIONS if x not in _CLASS_DICT]
    if missing:
        print(f"[CSCAN][EP][ERROR] Kamus tidak lengkap; seksi wajib hilang: {missing}")
        sys.exit(1)
    print(f"[CSCAN][EP] Klasifikasi dimuat dari {os.path.basename(DICT_FILE)} (sumber tunggal).")
    return _CLASS_DICT

def classify_key(key_type, key_size):
    """Klasifikasi kunci dari kamus; entri tak ada di kamus = tak dikenal (UNK)."""
    entry = load_classification_dict()["alg_map"].get(key_type, {}).get(str(key_size))
    if entry:  # [alg_code, ST, QR, SEV]
        return (entry[0], entry[1], entry[2], entry[3])
    return (f"{key_type}{key_size}", "UNK", "QV", "M")

def classify_hash(hash_name):
    """Klasifikasi hash dari kamus; entri tak ada = tak dikenal (UNK)."""
    name = hash_name.lower().replace("-", "_")
    entry = load_classification_dict()["hash_map"].get(name)
    if entry:
        return (entry[0], entry[1], entry[2], entry[3])
    return ("UNK", "UNK", "QU", "M")

def classify_ssh_token(token):
    """Klasifikasi token algoritma SSH dari kamus; entri tak ada = tak dikenal (UNK)."""
    entry = load_classification_dict()["ssh_alg_map"].get(token)
    if entry:
        return (entry[0], entry[1], entry[2], entry[3])
    return ("UNK", "UNK", "QU", "M")

def worst_sev(sev_a, sev_b):
    """Severity terburuk; urutan dibaca dari kamus (severity_order)."""
    order = load_classification_dict()["severity_order"]
    return sev_a if order.get(sev_a, 0) >= order.get(sev_b, 0) else sev_b

def worst_st(st_a, st_b):
    """Ambil status lifecycle yang lebih buruk."""
    st_order = {"DEP": 4, "LEG": 3, "ACC": 2, "REC": 1, "UNK": 0}
    return st_a if st_order.get(st_a, 0) >= st_order.get(st_b, 0) else st_b

# =====================================================================
# SETUP LOGGING
# =====================================================================
def setup_logging():
    os.makedirs(LOG_DIR, exist_ok=True)
    logging.basicConfig(
        filename=LOG_FILE,
        level=logging.INFO,
        format="%(message)s",
        encoding="utf-8",
    )

def get_timestamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")

# =====================================================================
# HELPER: FORMAT & SANITASI
# =====================================================================
def sanitize(value, max_len=50):
    """Bersihkan nilai field dari karakter delimiter."""
    if value is None:
        return "NODATA"
    value = (
        str(value)
        .replace("|", "_")
        .replace("\n", "")
        .replace("\r", "")
        .strip()
    )
    return (value[:max_len] if len(value) > max_len else value) or "NODATA"

def normalize_path(filepath):
    """Normalisasi path separator agar konsisten di semua OS."""
    return str(filepath).replace("\\", "/")

def format_expiry(not_valid_after):
    """Format tanggal expiry ke YYYYMMDD atau EXPIRED."""
    try:
        now = datetime.now(timezone.utc)
        if not_valid_after.tzinfo is None:
            not_valid_after = not_valid_after.replace(tzinfo=timezone.utc)
        return "EXPIRED" if not_valid_after < now else not_valid_after.strftime("%Y%m%d")
    except Exception:
        return "NODATA"

def get_not_valid_after(cert):
    """Ambil not_valid_after dari cert dengan kompatibilitas versi cryptography."""
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after

def get_issuer_code(issuer_name):
    """Sederhanakan nama issuer menjadi kode singkat."""
    if not issuer_name:
        return "NODATA"
    name = issuer_name.upper()
    known = {
        "LET'S ENCRYPT": "LETSENCRYPT",
        "LETSENCRYPT":   "LETSENCRYPT",
        "DIGICERT":      "DIGICERT",
        "COMODO":        "SECTIGO",
        "SECTIGO":       "SECTIGO",
        "GLOBALSIGN":    "GLOBALSIGN",
        "MICROSOFT":     "MICROSOFT",
        "VERISIGN":      "VERISIGN",
        "GOOGLE":        "GOOGLECA",
        "AMAZON":        "AMAZONTRUST",
    }
    for keyword, code in known.items():
        if keyword in name:
            return code
    # Fallback: ambil CN= atau O= dari string issuer
    for part in issuer_name.split(","):
        part = part.strip()
        if part.startswith("CN=") or part.startswith("O="):
            return sanitize(part.split("=", 1)[1], 20)
    return sanitize(issuer_name, 20)

def get_cert_subject(cert):
    """Ambil CN dari subject sertifikat."""
    try:
        attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        return attrs[0].value if attrs else "NODATA"
    except Exception:
        return "NODATA"

def get_cert_issuer(cert):
    """Ambil dan sederhanakan issuer dari sertifikat."""
    try:
        cn_attrs = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        o_attrs  = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)
        issuer_str = ""
        if cn_attrs:
            issuer_str = cn_attrs[0].value
        elif o_attrs:
            issuer_str = o_attrs[0].value

        # Cek self-signed
        sub_attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        if issuer_str and sub_attrs and issuer_str == sub_attrs[0].value:
            return "SELFSIGNED"
        return get_issuer_code(issuer_str)
    except Exception:
        return "NODATA"

def check_cert_hash(cert, current_st, current_sev):
    """
    Cek signature hash algorithm sertifikat.
    Return (st, sev) yang sudah memperhitungkan hash algorithm.
    """
    try:
        sig_hash = cert.signature_hash_algorithm
        if sig_hash:
            _, hash_st, _, hash_sev = classify_hash(sig_hash.name)
            return worst_st(current_st, hash_st), worst_sev(current_sev, hash_sev)
    except Exception:
        pass
    return current_st, current_sev

# =====================================================================
# BUILDER: LOG LINE
# =====================================================================
def build_log(fp, ft, alg, kl, exp, iss, sub, st, qr, sev, fpr="NODATA", reason="OK"):
    # CATATAN INTEGRASI: FPR dan REASON ditambahkan di akhir baris secara sengaja.
    # STATUS (terverifikasi terhadap cscan_decoders.xml): decoder cscan-ep SUDAH
    # diperbarui untuk mengurai kedua field ini -- regex diakhiri
    # ...|SEV:([^|]+)\|FPR:([^|]+)\|REASON:([^|]+)$ dengan <order> yang mencakup
    # cscan_fpr, cscan_reason. Jangan ubah urutan/nama field di sini tanpa
    # menyesuaikan regex tersebut secara bersamaan, karena kedua sisi sekarang
    # saling bergantung persis pada urutan ini.
    return (
        f"CSCAN|MOD:{MODULE}|TS:{get_timestamp()}|HID:{HOST_ID}|"
        f"FP:{sanitize(normalize_path(fp), 100)}|FT:{ft}|"
        f"ALG:{alg}|KL:{kl}|EXP:{exp}|"
        f"ISS:{sanitize(iss, 30)}|SUB:{sanitize(sub, 50)}|"
        f"OS:{OS_CODE}|ST:{st}|QR:{qr}|SEV:{sev}|"
        f"FPR:{fpr}|REASON:{reason}"
    )

def nodata_log(fp, ft, reason="NOT_CRYPTO"):
    """
    Log fallback saat file TIDAK MENGHASILKAN aset kripto terklasifikasi.
    'reason' membedakan penyebab agar akurasi deteksi dapat dihitung:
      NOT_CRYPTO   - file berekstensi target tetapi bukan aset kripto valid
      PARSE_FAIL   - file kripto tetapi gagal diparse (kandidat false negative)
      ENCRYPTED    - artefak terenkripsi/berpassword (aset terdeteksi, atribut nihil)
      PERMISSION   - akses ditolak
      TOO_LARGE    - dilewati karena ukuran
      UNSUPPORTED  - format dikenali tetapi belum didukung parser
      NO_JKS_LIB   - JKS ditemukan tetapi pustaka pyjks tidak terpasang
    """
    return build_log(fp, ft, "NODATA", "NODATA", "NODATA", "NODATA", "NODATA",
                      "UNK", "QU", "M", fpr="NODATA", reason=reason)

# =====================================================================
# HELPER: FINGERPRINT SPKI (SubjectPublicKeyInfo SHA-256)
# =====================================================================
# Kunci identitas aset yang seragam untuk korelasi lintas-lapis.
# Rasional (dapat dipertahankan di sidang): sertifikat, private key, CSR, dan
# public key yang BERASAL DARI PASANGAN KUNCI YANG SAMA menghasilkan SPKI yang
# identik. Karena itu SPKI-SHA256 mempertautkan private key on-disk (EP) dengan
# sertifikat yang sama maupun dengan sertifikat yang disajikan pada handshake
# TLS (TR) — sesuatu yang TIDAK dijamin oleh hash DER sertifikat mentah.
# Privacy-safe: hanya menyimpan hash kunci PUBLIK, tidak pernah material privat.
def spki_fingerprint(public_key):
    try:
        der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return "NODATA"

def write_log(line):
    logging.info(line)

# =====================================================================
# PARSER: PRIVATE KEY
# =====================================================================
def parse_private_key(filepath, ft):
    results = []
    try:
        data = Path(filepath).read_bytes()
        key = None
        encrypted = False
        loaders = [
            lambda d: serialization.load_pem_private_key(d, password=None, backend=default_backend()),
            lambda d: serialization.load_der_private_key(d, password=None, backend=default_backend()),
        ]
        # Format OpenSSH (-----BEGIN OPENSSH PRIVATE KEY-----), mis. id_ed25519
        if hasattr(serialization, "load_ssh_private_key"):
            loaders.append(
                lambda d: serialization.load_ssh_private_key(d, password=None, backend=default_backend())
            )
        for loader in loaders:
            try:
                key = loader(data)
                break
            except TypeError:
                # cryptography melempar TypeError bila kunci terproteksi password
                encrypted = True
            except Exception:
                continue

        if key is None:
            # Bedakan aset terenkripsi (aset TERDETEKSI) dari gagal-parse murni.
            if encrypted or b"ENCRYPTED" in data:
                results.append(nodata_log(filepath, ft, reason="ENCRYPTED"))
            else:
                results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))
            return results

        fpr = spki_fingerprint(key.public_key())

        if isinstance(key, rsa.RSAPrivateKey):
            alg, st, qr, sev = classify_key("RSA", key.key_size)
            kl = str(key.key_size)
        elif isinstance(key, ec.EllipticCurvePrivateKey):
            alg, st, qr, sev = classify_key("EC", key.key_size)
            kl = str(key.key_size)
        elif isinstance(key, dsa.DSAPrivateKey):
            alg, st, qr, sev = classify_key("DSA", key.key_size)
            kl = str(key.key_size)
        elif isinstance(key, ed25519.Ed25519PrivateKey):
            alg, st, qr, sev = classify_key("ED25519", 256)
            kl = "256"
        elif isinstance(key, ed448.Ed448PrivateKey):
            alg, st, qr, sev = classify_key("ED448", 448)
            kl = "448"
        else:
            alg, st, qr, sev = "UNK", "UNK", "QU", "M"
            kl = "NODATA"

        results.append(build_log(filepath, ft, alg, kl, "NOEXP", "NODATA", "NODATA",
                                 st, qr, sev, fpr=fpr, reason="OK"))

    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    return results

# =====================================================================
# PARSER: CERTIFICATE
# =====================================================================
def parse_certificate(filepath, ft):
    results = []
    try:
        data = Path(filepath).read_bytes()
        certs = []

        # Coba PEM (bisa multi-cert dalam satu file / chain)
        pem_pattern = re.compile(
            b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            re.DOTALL
        )
        for block in pem_pattern.findall(data):
            try:
                certs.append(x509.load_pem_x509_certificate(block, default_backend()))
            except Exception:
                pass

        # Fallback ke DER
        if not certs:
            try:
                certs.append(x509.load_der_x509_certificate(data, default_backend()))
            except Exception:
                pass

        if not certs:
            results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))
            return results

        for cert in certs:
            try:
                pub = cert.public_key()
                fpr = spki_fingerprint(pub)
                if isinstance(pub, rsa.RSAPublicKey):
                    alg, st, qr, sev = classify_key("RSA", pub.key_size)
                    kl = str(pub.key_size)
                elif isinstance(pub, ec.EllipticCurvePublicKey):
                    alg, st, qr, sev = classify_key("EC", pub.key_size)
                    kl = str(pub.key_size)
                elif isinstance(pub, dsa.DSAPublicKey):
                    alg, st, qr, sev = classify_key("DSA", pub.key_size)
                    kl = str(pub.key_size)
                elif isinstance(pub, ed25519.Ed25519PublicKey):
                    alg, st, qr, sev = classify_key("ED25519", 256)
                    kl = "256"
                else:
                    alg, st, qr, sev = "UNK", "UNK", "QU", "M"
                    kl = "NODATA"

                st, sev = check_cert_hash(cert, st, sev)
                exp = format_expiry(get_not_valid_after(cert))
                iss = get_cert_issuer(cert)
                sub = get_cert_subject(cert)

                results.append(build_log(filepath, ft, alg, kl, exp, iss, sub,
                                         st, qr, sev, fpr=fpr, reason="OK"))

            except Exception:
                results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    return results

# =====================================================================
# PARSER: PFX / P12 (PKCS#12)
# =====================================================================
# [FN-FIX 29] Kandidat password PFX/P12: tanpa password, password kosong,
# lalu daftar dari konfigurasi (key "pfx_passwords" pada ep_config.json).
PFX_PASSWORDS = []

def _pfx_password_candidates():
    cands = [None, b""]
    for p in PFX_PASSWORDS:
        if isinstance(p, str) and p:
            cands.append(p.encode("utf-8"))
    return cands

def parse_pfx(filepath, ft):
    results = []
    try:
        data = Path(filepath).read_bytes()
        # [FN-FIX 29] Coba semua kandidat password (None, "", lalu config)
        private_key = cert = None
        loaded = False
        for pw in _pfx_password_candidates():
            try:
                private_key, cert, _ = pkcs12.load_key_and_certificates(
                    data, pw, default_backend()
                )
                loaded = True
                break
            except Exception:
                continue
        if not loaded:
            # Password-protected & password tak diketahui — aset TERDETEKSI,
            # atribut nihil
            results.append(nodata_log(filepath, ft, reason="ENCRYPTED"))
            return results

        target = cert if cert else None
        if target:
            pub = target.public_key()
            fpr = spki_fingerprint(pub)
            if isinstance(pub, rsa.RSAPublicKey):
                alg, st, qr, sev = classify_key("RSA", pub.key_size)
                kl = str(pub.key_size)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                alg, st, qr, sev = classify_key("EC", pub.key_size)
                kl = str(pub.key_size)
            else:
                alg, st, qr, sev = "UNK", "UNK", "QU", "M"
                kl = "NODATA"

            st, sev = check_cert_hash(target, st, sev)
            exp = format_expiry(get_not_valid_after(target))
            iss = get_cert_issuer(target)
            sub = get_cert_subject(target)

            results.append(build_log(filepath, ft, alg, kl, exp, iss, sub,
                                     st, qr, sev, fpr=fpr, reason="OK"))
        elif private_key:
            fpr = spki_fingerprint(private_key.public_key())
            if isinstance(private_key, rsa.RSAPrivateKey):
                alg, st, qr, sev = classify_key("RSA", private_key.key_size)
                kl = str(private_key.key_size)
            elif isinstance(private_key, ec.EllipticCurvePrivateKey):
                alg, st, qr, sev = classify_key("EC", private_key.key_size)
                kl = str(private_key.key_size)
            else:
                alg, st, qr, sev = "UNK", "UNK", "QU", "M"
                kl = "NODATA"
            results.append(build_log(filepath, ft, alg, kl, "NOEXP", "NODATA", "NODATA",
                                     st, qr, sev, fpr=fpr, reason="OK"))
        else:
            results.append(nodata_log(filepath, ft, reason="NOT_CRYPTO"))

    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    return results

# =====================================================================
# PARSER: CSR
# =====================================================================
def parse_csr(filepath, ft):
    results = []
    try:
        data = Path(filepath).read_bytes()
        csr = None
        for loader in [
            lambda d: x509.load_pem_x509_csr(d, default_backend()),
            lambda d: x509.load_der_x509_csr(d, default_backend()),
        ]:
            try:
                csr = loader(data)
                break
            except Exception:
                continue

        if csr is None:
            results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))
            return results

        pub = csr.public_key()
        fpr = spki_fingerprint(pub)
        if isinstance(pub, rsa.RSAPublicKey):
            alg, st, qr, sev = classify_key("RSA", pub.key_size)
            kl = str(pub.key_size)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            alg, st, qr, sev = classify_key("EC", pub.key_size)
            kl = str(pub.key_size)
        else:
            alg, st, qr, sev = "UNK", "UNK", "QU", "M"
            kl = "NODATA"

        try:
            attrs = csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            sub = attrs[0].value if attrs else "NODATA"
        except Exception:
            sub = "NODATA"

        results.append(build_log(filepath, ft, alg, kl, "NOEXP", "NODATA", sub,
                                 st, qr, sev, fpr=fpr, reason="OK"))

    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    return results

# =====================================================================
# PARSER: PUBLIC KEY (.pub, .ppk, .asc, .gpg, .pgp)
# =====================================================================
def parse_public_key(filepath, ft):
    results = []
    try:
        data = Path(filepath).read_bytes()

        if ft == "PUB":
            try:
                key = None
                # Coba PEM/DER SubjectPublicKeyInfo lebih dulu, baru format OpenSSH.
                for loader in [
                    lambda d: serialization.load_pem_public_key(d, backend=default_backend()),
                    lambda d: serialization.load_der_public_key(d, backend=default_backend()),
                    lambda d: load_ssh_public_key(d, default_backend()),
                ]:
                    try:
                        key = loader(data)
                        break
                    except Exception:
                        continue
                if key is None:
                    raise ValueError("public key tidak dikenali")
                fpr = spki_fingerprint(key)
                if isinstance(key, rsa.RSAPublicKey):
                    alg, st, qr, sev = classify_key("RSA", key.key_size)
                    kl = str(key.key_size)
                elif isinstance(key, ec.EllipticCurvePublicKey):
                    alg, st, qr, sev = classify_key("EC", key.key_size)
                    kl = str(key.key_size)
                elif isinstance(key, ed25519.Ed25519PublicKey):
                    alg, st, qr, sev = classify_key("ED25519", 256)
                    kl = "256"
                else:
                    alg, st, qr, sev = "UNK", "UNK", "QU", "M"
                    kl = "NODATA"
                results.append(build_log(filepath, ft, alg, kl, "NOEXP", "NODATA", "NODATA",
                                         st, qr, sev, fpr=fpr, reason="OK"))
                return results
            except Exception:
                pass

        # ASC/GPG/PGP/PPK — format dikenali tetapi belum didukung parser.
        # Ditandai UNSUPPORTED (bukan OK) agar tidak dihitung sebagai deteksi penuh
        # dan tercatat eksplisit sebagai batasan cakupan (bukan angan-angan).
        results.append(nodata_log(filepath, ft, reason="UNSUPPORTED"))

    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    return results

# =====================================================================
# PARSER: PEM GENERIC (bisa cert, key, chain, atau kombinasi)
# =====================================================================
def parse_pem_generic(filepath, ft):
    results = []
    try:
        data = Path(filepath).read_bytes()
        found = False

        # Cek CERTIFICATE block
        cert_blocks = re.findall(
            b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            data, re.DOTALL
        )
        if cert_blocks:
            found = True
            results.extend(parse_certificate(filepath, ft))

        # Cek PRIVATE KEY block
        key_headers = [
            b"-----BEGIN RSA PRIVATE KEY-----",
            b"-----BEGIN PRIVATE KEY-----",
            b"-----BEGIN EC PRIVATE KEY-----",
            b"-----BEGIN DSA PRIVATE KEY-----",
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        ]
        if any(h in data for h in key_headers):
            found = True
            if not cert_blocks:   # hindari double entry kalau ada cert + key dalam 1 file
                results.extend(parse_private_key(filepath, ft))

        # Cek PUBLIC KEY block
        if b"-----BEGIN PUBLIC KEY-----" in data or b"-----BEGIN RSA PUBLIC KEY-----" in data:
            found = True
            if not results:
                results.extend(parse_public_key(filepath, "PUB"))

        if not found:
            results.append(nodata_log(filepath, ft, reason="NOT_CRYPTO"))

    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))

    return results

# =====================================================================
# PARSER: JAVA KEYSTORE (.jks / .keystore) via pyjks (opsional)
# Memenuhi objektif "keystore" pada endpoint. Bila pyjks tidak terpasang,
# file dicatat sebagai aset terdeteksi dengan REASON:NO_JKS_LIB (bukan diam-diam
# hilang). Password default JKS umum ("changeit") dicoba; bila gagal → ENCRYPTED.
# =====================================================================
JKS_DEFAULT_PASSWORDS = ["changeit", "changeme", ""]

def parse_jks(filepath, ft):
    results = []
    if not HAS_JKS:
        return [nodata_log(filepath, ft, reason="NO_JKS_LIB")]
    try:
        store = None
        for pw in JKS_DEFAULT_PASSWORDS:
            try:
                store = _jks.KeyStore.load(filepath, pw)
                break
            except Exception:
                continue
        if store is None:
            results.append(nodata_log(filepath, ft, reason="ENCRYPTED"))
            return results

        emitted = False
        # Sertifikat (trusted certs + rantai pada private key entries)
        for alias, c in list(getattr(store, "certs", {}).items()):
            for line in _emit_der_cert(filepath, ft, c.cert):
                results.append(line); emitted = True
        for alias, pk in list(getattr(store, "private_keys", {}).items()):
            for cc in getattr(pk, "cert_chain", []) or []:
                der = cc[1] if isinstance(cc, tuple) else cc
                for line in _emit_der_cert(filepath, ft, der):
                    results.append(line); emitted = True

        if not emitted:
            results.append(nodata_log(filepath, ft, reason="NOT_CRYPTO"))
    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))
    return results

def _emit_der_cert(filepath, ft, der_bytes):
    """Klasifikasi satu sertifikat DER (dipakai oleh parser JKS)."""
    try:
        cert = x509.load_der_x509_certificate(der_bytes, default_backend())
        pub = cert.public_key()
        fpr = spki_fingerprint(pub)
        if isinstance(pub, rsa.RSAPublicKey):
            alg, st, qr, sev = classify_key("RSA", pub.key_size); kl = str(pub.key_size)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            alg, st, qr, sev = classify_key("EC", pub.key_size); kl = str(pub.key_size)
        elif isinstance(pub, dsa.DSAPublicKey):
            alg, st, qr, sev = classify_key("DSA", pub.key_size); kl = str(pub.key_size)
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            alg, st, qr, sev = classify_key("ED25519", 256); kl = "256"
        else:
            alg, st, qr, sev = "UNK", "UNK", "QU", "M"; kl = "NODATA"
        st, sev = check_cert_hash(cert, st, sev)
        exp = format_expiry(get_not_valid_after(cert))
        iss = get_cert_issuer(cert); sub = get_cert_subject(cert)
        return [build_log(filepath, ft, alg, kl, exp, iss, sub, st, qr, sev, fpr=fpr, reason="OK")]
    except Exception:
        return [nodata_log(filepath, ft, reason="PARSE_FAIL")]

# =====================================================================
# PARSER: KONFIGURASI KRIPTOGRAFI EKSPLISIT
# Memenuhi objektif I.4.1.a & pembatasan I.3.b ("konfigurasi keamanan eksplisit").
# Fokus awal: direktif algoritma pada sshd_config/ssh_config (Ciphers, MACs,
# KexAlgorithms, HostKeyAlgorithms). openssl.cnf & java.security mengikuti pola
# yang sama (extension point) dan didokumentasikan sebagai pengembangan lanjut.
# Satu file konfigurasi dapat memuat banyak algoritma; scanner mengklasifikasi
# per-algoritma sehingga tetap konsisten dengan skema ST/QR/SEV.
# =====================================================================
CONFIG_FILENAMES = {
    "sshd_config": "SSHCFG",
    "ssh_config":  "SSHCFG",
}

# Direktori drop-in modern OpenSSH (Include bawaan distro):
# /etc/ssh/sshd_config.d/*.conf dan /etc/ssh/ssh_config.d/*.conf
_SSH_DROPIN_DIRS = ("sshd_config.d", "ssh_config.d")

def resolve_config_ft(filename, dirpath):
    """[PRIORITAS #1] Resolusi tipe file konfigurasi: nama persis
    (sshd_config/ssh_config) ATAU file *.conf di dalam direktori drop-in
    sshd_config.d / ssh_config.d."""
    if filename in CONFIG_FILENAMES:
        return CONFIG_FILENAMES[filename]
    if (os.path.basename(dirpath).lower() in _SSH_DROPIN_DIRS
            and filename.lower().endswith(".conf")):
        return "SSHCFG"
    return None


_SSH_DIRECTIVES = ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms",
                   "pubkeyacceptedalgorithms", "hostbasedacceptedalgorithms")

def parse_crypto_config(filepath, ft):
    results = []
    try:
        text = Path(filepath).read_text(encoding="utf-8", errors="ignore")
        emitted = False
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            directive, value = parts[0].lower(), parts[1].strip()
            if directive not in _SSH_DIRECTIVES:
                continue
            # Buang prefiks +/-/^ (opsi penambahan/pengurangan daftar OpenSSH)
            value = value.lstrip("+-^")
            for token in re.split(r"[,\s]+", value):
                token = token.strip().lower()
                if not token:
                    continue
                alg, st, qr, sev = classify_ssh_token(token)
                sub = sanitize(directive.upper(), 20)
                results.append(build_log(filepath, ft, alg, token[:40], "NOEXP",
                                         "NODATA", sub, st, qr, sev,
                                         fpr="NODATA", reason="OK"))
                emitted = True
        if not emitted:
            results.append(nodata_log(filepath, ft, reason="NOT_CRYPTO"))
    except PermissionError:
        results.append(nodata_log(filepath, ft, reason="PERMISSION"))
    except Exception:
        results.append(nodata_log(filepath, ft, reason="PARSE_FAIL"))
    return results

# =====================================================================
# DISPATCHER
# =====================================================================
def dispatch_parser(filepath, ft):
    dispatch = {
        "PEM": parse_pem_generic,
        "KEY": parse_private_key,
        "CRT": parse_certificate,
        "DER": parse_certificate,
        "PFX": parse_pfx,
        "CSR": parse_csr,
        "PUB": parse_public_key,
        "PPK": parse_public_key,
        "ASC": parse_public_key,
        "GPG": parse_public_key,
        "PGP": parse_public_key,
        "JKS": parse_jks,
        "SSHCFG": parse_crypto_config,
    }
    parser_fn = dispatch.get(ft)
    if parser_fn:
        return parser_fn(filepath, ft)
    # KDB, OVP — format dikenali tetapi belum didukung parser
    return [nodata_log(filepath, ft, reason="UNSUPPORTED")]

# =====================================================================
# SKIP LOGIC (per OS)
# =====================================================================
# Direktori tersembunyi yang JUSTRU berisi aset kripto — jangan di-skip.
# Tanpa allow-list ini, ~/.ssh (lokasi kunci SSH paling umum) tidak akan pernah
# dipindai karena aturan "skip hidden dir" pada Linux.
CRYPTO_HIDDEN_DIRS = {".ssh", ".gnupg", ".pki", ".gpg", ".cert", ".certs", ".config"}

def should_skip(path):
    if IS_WINDOWS:
        path_upper = path.upper()
        for skip in SKIP_DIRS_WINDOWS:
            if path_upper.startswith(skip.upper()):
                return True
        # Skip folder yang diawali $ (system folder Windows)
        if os.path.basename(path).startswith("$"):
            return True
    else:
        for skip in SKIP_DIRS_LINUX:
            if path.startswith(skip):
                return True
        base = os.path.basename(path)
        # Skip hidden dirs di Linux — KECUALI direktori kripto yang diketahui
        if base.startswith(".") and base.lower() not in CRYPTO_HIDDEN_DIRS:
            return True
    return False

# =====================================================================
# DETEKSI BERBASIS ISI (untuk file TANPA ekstensi target)
# Dibatasi ke direktori berprobabilitas tinggi demi menjaga throughput —
# tidak melakukan sniff pada setiap file di filesystem. Menutup celah recall
# utama: kunci privat SSH (id_rsa, id_ed25519, dsb.) yang lazim tanpa ekstensi.
# =====================================================================
HIGH_PROB_DIR_NAMES = {".ssh", "ssh", "ssl", "tls", "pki", "certs", "private",
                       "keys", "x509", "cert"}

# Header magic (dibaca dari beberapa ratus byte pertama) → tipe file (ft)
_SNIFF_HEADERS = [
    (b"-----BEGIN CERTIFICATE-----",          "CRT"),
    (b"-----BEGIN X509 CRL-----",             "CRT"),
    (b"-----BEGIN CERTIFICATE REQUEST-----",  "CSR"),
    (b"-----BEGIN NEW CERTIFICATE REQUEST-----","CSR"),
    (b"-----BEGIN OPENSSH PRIVATE KEY-----",  "KEY"),
    (b"-----BEGIN RSA PRIVATE KEY-----",      "KEY"),
    (b"-----BEGIN EC PRIVATE KEY-----",       "KEY"),
    (b"-----BEGIN DSA PRIVATE KEY-----",      "KEY"),
    (b"-----BEGIN PRIVATE KEY-----",          "KEY"),
    (b"-----BEGIN ENCRYPTED PRIVATE KEY-----","KEY"),
    (b"-----BEGIN PUBLIC KEY-----",           "PUB"),
    (b"ssh-rsa ",                             "PUB"),
    (b"ssh-ed25519 ",                         "PUB"),
    (b"ecdsa-sha2-",                          "PUB"),
]

def in_high_prob_dir(dirpath):
    parts = {p.lower() for p in re.split(r"[\\/]+", dirpath) if p}
    return bool(parts & HIGH_PROB_DIR_NAMES)

def sniff_filetype(filepath):
    """Kembalikan ft berdasarkan header isi, atau None bila bukan kandidat kripto."""
    try:
        with open(filepath, "rb") as f:
            head = f.read(256)
    except Exception:
        return None
    for magic, ft in _SNIFF_HEADERS:
        if head.startswith(magic) or magic in head:
            return ft
    return None

# =====================================================================
# SCANNER UTAMA
# =====================================================================
def scan(root_paths):
    total_found     = 0
    total_processed = 0

    print(f"[CSCAN][EP] OS terdeteksi  : {_OS} ({OS_CODE})")
    print(f"[CSCAN][EP] Host           : {HOST_ID}")
    print(f"[CSCAN][EP] Log output     : {LOG_FILE}")
    print(f"[CSCAN][EP] Path di-scan   : {root_paths}")
    print(f"[CSCAN][EP] Scanning...\n")

    for root_path in root_paths:
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):

            if should_skip(dirpath):
                dirnames.clear()
                continue

            # Filter subdirektori yang perlu di-skip
            dirnames[:] = [
                d for d in dirnames
                if not should_skip(os.path.join(dirpath, d))
            ]

            for filename in filenames:
                filepath = os.path.join(dirpath, filename)
                ext      = Path(filename).suffix.lower()

                # --- Resolusi tipe file (ft) berlapis ---
                ft = None
                if ext in TARGET_EXTENSIONS:
                    ft = TARGET_EXTENSIONS[ext]                       # (a) ekstensi
                elif resolve_config_ft(filename, dirpath) is not None:
                    ft = resolve_config_ft(filename, dirpath)         # (b) nama config / drop-in .d
                elif not ext and in_high_prob_dir(dirpath):
                    # (c) file tanpa ekstensi di direktori berprobabilitas tinggi
                    try:
                        if os.path.getsize(filepath) <= 1 * 1024 * 1024:
                            ft = sniff_filetype(filepath)
                    except Exception:
                        ft = None

                if ft is None:
                    continue

                total_found += 1

                # Skip symlink rusak
                if os.path.islink(filepath) and not os.path.exists(filepath):
                    continue

                # Skip file terlalu besar (>10MB, hampir pasti bukan file crypto)
                try:
                    if os.path.getsize(filepath) > 10 * 1024 * 1024:
                        write_log(nodata_log(filepath, ft, reason="TOO_LARGE"))
                        total_processed += 1
                        continue
                except Exception:
                    continue

                for line in dispatch_parser(filepath, ft):
                    write_log(line)
                    total_processed += 1

    print(f"[CSCAN][EP] Scan selesai.")
    print(f"[CSCAN][EP] File ditemukan : {total_found}")
    print(f"[CSCAN][EP] Log entries    : {total_processed}")
    print(f"[CSCAN][EP] Log tersimpan  : {LOG_FILE}")

# =====================================================================
# MAIN
# =====================================================================
def main():
    parser = argparse.ArgumentParser(
        description="CSCAN Endpoint Scanner (Unified Linux+Windows) — Crypto Asset Inventory"
    )
    parser.add_argument(
        "--config",
        default=CONFIG_FILE,
        help=f"Path ke file konfigurasi JSON (default: {CONFIG_FILE})"
    )
    parser.add_argument(
        "--path",
        nargs="+",
        default=None,
        help="Override scan path (opsional, menggantikan scan_paths di config)"
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Mode test — scan path terbatas agar lebih cepat"
    )
    args = parser.parse_args()

    # =========================================================
    # LOAD KONFIGURASI
    # =========================================================
    global SKIP_DIRS_LINUX, SKIP_DIRS_WINDOWS
    cfg = load_config(args.config)
    # [FN-FIX 29] Password kandidat untuk aset PFX/P12 terenkripsi
    globals()["PFX_PASSWORDS"] = cfg.get("pfx_passwords", [])

    # Gabungkan exclude_dirs dari config ke set aktif (per OS)
    os_key = "windows" if IS_WINDOWS else "linux"
    extra_skip = set(cfg.get("exclude_dirs", {}).get(os_key, []))
    if IS_WINDOWS:
        SKIP_DIRS_WINDOWS = SKIP_DIRS_WINDOWS_DEFAULT | extra_skip
    else:
        SKIP_DIRS_LINUX = SKIP_DIRS_LINUX_DEFAULT | extra_skip

    setup_logging()

    if args.test:
        scan_paths = get_test_paths()
        print("[CSCAN][EP] Mode TEST aktif — path terbatas\n")
    elif args.path:
        scan_paths = args.path
    else:
        # Ambil dari config, fallback ke default OS
        cfg_paths = cfg.get("scan_paths", {}).get(os_key, [])
        scan_paths = cfg_paths if cfg_paths else get_default_paths()

    print(f"[CSCAN][EP] Config         : {args.config}")
    print(f"[CSCAN][EP] Exclude dirs   : {len(SKIP_DIRS_LINUX if IS_LINUX else SKIP_DIRS_WINDOWS)} direktori")

    scan(scan_paths)

if __name__ == "__main__":
    main()
