#!/usr/bin/env python3
"""
CSCAN - Traffic Scanner: Python Active Scanner
Tugas Akhir: Sistem Monitoring & Inventarisasi Aset Kriptografi
Modul: TR (Traffic) — SRC: TR-PY
Referensi: NIST SP 800-57, NIST SP 800-52 Rev 2, RFC 8446, RFC 5246, CycloneDX 1.6

Cara pakai:
  python3 tr_scanner_active.py                    --> scan semua domain di domains.json
  python3 tr_scanner_active.py --domains path/to/domains.json
  python3 tr_scanner_active.py --test             --> scan 3 domain pertama saja
"""

import os
import sys
import ssl
import json
import socket
import logging
import argparse
import hashlib
from datetime import datetime, timezone
from pathlib import Path

# =====================================================================
# DEPENDENCY CHECK
# =====================================================================
try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import NameOID
except ImportError:
    print("[CSCAN][ERROR] Library 'cryptography' tidak ditemukan.")
    print("[CSCAN][ERROR] Install: pip install cryptography")
    sys.exit(1)

# =====================================================================
# KONFIGURASI
# =====================================================================
LOG_DIR       = "/var/log/cscan"
LOG_FILE      = os.path.join(LOG_DIR, "traffic.log")
CONFIG_FILE   = os.path.join(os.path.dirname(__file__), "tr_config.json")
HOST_ID       = socket.gethostname()
MODULE        = "TR"
SRC           = "TR-PY"
TIMEOUT       = 10   # detik per koneksi
DEFAULT_PORT  = 443

# =====================================================================
# SUMBER KLASIFIKASI TUNGGAL: cscan_dictionary.json
# Seluruh nilai ST/QR/SEV dibaca HANYA dari kamus ini (tidak ada tabel
# ter-hardcode di modul ini), konsisten dengan ep_scanner.py dan klaim
# "sumber tunggal". Bila kamus gagal dimuat, scanner berhenti (fail-fast).
# =====================================================================
DICT_FILE = os.path.join(os.path.dirname(__file__), "cscan_dictionary.json")
_REQUIRED_SECTIONS = ("alg_map", "hash_map", "tls_version_map", "cipher_map",
                      "severity_order", "status_order")
_CLASS_DICT = None


def load_classification_dict():
    global _CLASS_DICT
    if _CLASS_DICT is not None:
        return _CLASS_DICT
    try:
        with open(DICT_FILE, "r", encoding="utf-8") as f:
            _CLASS_DICT = json.load(f)
    except Exception as e:
        print(f"[CSCAN][TR][ERROR] Kamus wajib '{os.path.basename(DICT_FILE)}' gagal dimuat: {e}")
        print("[CSCAN][TR][ERROR] Sistem digerakkan kamus tunggal; sediakan kamus valid lalu jalankan ulang.")
        sys.exit(1)
    missing = [x for x in _REQUIRED_SECTIONS if x not in _CLASS_DICT]
    if missing:
        print(f"[CSCAN][TR][ERROR] Kamus tidak lengkap; seksi wajib hilang: {missing}")
        sys.exit(1)
    print(f"[CSCAN][TR] Klasifikasi dimuat dari {os.path.basename(DICT_FILE)} (sumber tunggal).")
    return _CLASS_DICT


def worst_sev(a, b):
    order = load_classification_dict()["severity_order"]
    return a if order.get(a, 0) >= order.get(b, 0) else b


def worst_st(a, b):
    order = load_classification_dict()["status_order"]
    return a if order.get(a, 0) >= order.get(b, 0) else b


def classify_key(key_type, key_size):
    """Klasifikasi kunci dari kamus (alg_map). Return (code, ST, QR, SEV)."""
    entry = load_classification_dict()["alg_map"].get(key_type, {}).get(str(key_size))
    if entry:
        return (entry[0], entry[1], entry[2], entry[3])
    return (f"{key_type}{key_size}", "UNK", "QV", "M")


def classify_hash(hash_name):
    """Klasifikasi hash dari kamus (hash_map). Return (code, ST, QR, SEV)."""
    name = hash_name.lower().replace("-", "_")
    entry = load_classification_dict()["hash_map"].get(name)
    if entry:
        return (entry[0], entry[1], entry[2], entry[3])
    return ("UNK", "UNK", "QU", "M")


def _normalize_tls(ver_str):
    return (ver_str or "").upper().replace(" ", "").replace("_", "").replace(".", "")


def classify_tls_version(ver_str):
    """Klasifikasi versi TLS dari kamus (tls_version_map), pencocokan EKSAK
    ternormalisasi (memperbaiki bug substring 'TLSv1' cocok 'TLSv1.2').
    Return (code, ST, SEV)."""
    vmap = load_classification_dict()["tls_version_map"]
    norm = _normalize_tls(ver_str)
    for key, val in vmap.items():
        if key.startswith("_"):
            continue
        if _normalize_tls(key) == norm:
            return (val[0], val[1], val[2])
    return ("UNK", "UNK", "M")


def classify_cipher(cipher_name):
    """Klasifikasi cipher suite dari kamus (cipher_map, substring match).
    Return (code, ST, SEV)."""
    cmap = load_classification_dict()["cipher_map"]
    up = (cipher_name or "").upper()
    for key, val in cmap.items():
        if key.startswith("_"):
            continue
        if key in up:
            return (val[0], val[1], val[2])
    return ("UNK", "UNK", "M")


# =====================================================================
# HELPER: FINGERPRINT SPKI (SubjectPublicKeyInfo SHA-256)
# IDENTIK dengan ep_scanner.spki_fingerprint() -> kunci korelasi TR<->EP.
# SPKI dipilih karena identik untuk pasangan kunci yang sama, baik dari
# sertifikat pada handshake TLS (TR) maupun private key on-disk (EP).
# =====================================================================
def spki_fingerprint(public_key):
    try:
        der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return "NODATA"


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
# HELPER
# =====================================================================
def sanitize(value, max_len=50):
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

def format_expiry(not_valid_after):
    try:
        now = datetime.now(timezone.utc)
        if not_valid_after.tzinfo is None:
            not_valid_after = not_valid_after.replace(tzinfo=timezone.utc)
        return "EXPIRED" if not_valid_after < now else not_valid_after.strftime("%Y%m%d")
    except Exception:
        return "NODATA"

def days_remaining(not_valid_after):
    """Hitung sisa hari validitas sertifikat."""
    try:
        now = datetime.now(timezone.utc)
        if not_valid_after.tzinfo is None:
            not_valid_after = not_valid_after.replace(tzinfo=timezone.utc)
        delta = (not_valid_after - now).days
        return str(delta)
    except Exception:
        return "NODATA"

def get_not_valid_after(cert):
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after

def get_cert_subject(cert):
    try:
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else "NODATA"
    except Exception:
        return "NODATA"

def get_cert_issuer_code(cert):
    try:
        cn  = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        org = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        issuer_str = cn[0].value if cn else (org[0].value if org else "")

        # Cek self-signed
        sub_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if issuer_str and sub_cn and issuer_str == sub_cn[0].value:
            return "SELFSIGNED"

        name = issuer_str.upper()
        known = {
            "LET'S ENCRYPT": "LETSENCRYPT", "LETSENCRYPT": "LETSENCRYPT",
            "DIGICERT":      "DIGICERT",    "COMODO":      "SECTIGO",
            "SECTIGO":       "SECTIGO",     "GLOBALSIGN":  "GLOBALSIGN",
            "MICROSOFT":     "MICROSOFT",   "VERISIGN":    "VERISIGN",
            "GOOGLE":        "GOOGLECA",    "AMAZON":      "AMAZONTRUST",
            "CLOUDFLARE":    "CLOUDFLARE",  "ZEROSSL":     "ZEROSSL",
        }
        for keyword, code in known.items():
            if keyword in name:
                return code
        return sanitize(issuer_str, 20)
    except Exception:
        return "NODATA"

def resolve_ip(domain):
    """Resolve domain ke IP address."""
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return "NODATA"

# =====================================================================
# BUILDER: LOG LINE
# =====================================================================
def build_log(dom, ip, prt, ver, cs, alg, kl, exp, iss, sub, days, st, qr, sev, fpr="NODATA"):
    return (
        f"CSCAN|MOD:{MODULE}|TS:{get_timestamp()}|HID:{HOST_ID}|SRC:{SRC}|"
        f"DOM:{sanitize(dom, 60)}|IP:{sanitize(ip, 40)}|"
        f"PRT:{prt}|VER:{ver}|CS:{cs}|"
        f"ALG:{alg}|KL:{kl}|EXP:{exp}|"
        f"ISS:{sanitize(iss, 30)}|SUB:{sanitize(sub, 50)}|"
        f"DAYS:{days}|ST:{st}|QR:{qr}|SEV:{sev}|"
        f"FPR:{fpr}"
    )

def error_log(dom, ip, reason="NODATA"):
    return (
        f"CSCAN|MOD:{MODULE}|TS:{get_timestamp()}|HID:{HOST_ID}|SRC:{SRC}|"
        f"DOM:{sanitize(dom, 60)}|IP:{sanitize(ip, 40)}|"
        f"PRT:TLS|VER:NODATA|CS:NODATA|"
        f"ALG:NODATA|KL:NODATA|EXP:NODATA|"
        f"ISS:NODATA|SUB:NODATA|"
        f"DAYS:NODATA|ST:UNK|QR:QU|SEV:M|"
        f"FPR:NODATA"
    )

def write_log(line):
    logging.info(line)

# =====================================================================
# CORE: TLS SCAN
# =====================================================================
def scan_tls(domain, port=443):
    """
    Lakukan koneksi TLS ke domain:port dan ekstrak informasi kriptografi.
    Return list of log lines.
    """
    results = []
    ip = resolve_ip(domain)

    try:
        # Buat SSL context — izinkan semua versi agar bisa detect TLS lama
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE

        # Izinkan observasi endpoint legacy hanya pada context scanner ini.
        try:
            ctx.set_ciphers("AES128-SHA:AES256-SHA:@SECLEVEL=0")
        except ssl.SSLError:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")

        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
        except AttributeError:
            pass

        with socket.create_connection((domain, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:

                # ── Info koneksi TLS ──────────────────────────────────
                tls_ver_raw = ssock.version() or "UNKNOWN"
                cipher_raw  = ssock.cipher()
                cipher_name = cipher_raw[0] if cipher_raw else "UNKNOWN"

                ver_code, ver_st, ver_sev = classify_tls_version(tls_ver_raw)
                cs_code,  cs_st,  cs_sev  = classify_cipher(cipher_name)

                # ── Ambil sertifikat dalam binary (DER) ───────────────
                der_cert = ssock.getpeercert(binary_form=True)

        if not der_cert:
            write_log(error_log(domain, ip))
            return results

        # ── Parse sertifikat dengan cryptography library ──────────────
        cert = x509.load_der_x509_certificate(der_cert, default_backend())

        # Public key
        pub = cert.public_key()
        fpr = spki_fingerprint(pub)
        if isinstance(pub, rsa.RSAPublicKey):
            alg, key_st, qr, key_sev = classify_key("RSA", pub.key_size)
            kl = str(pub.key_size)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            alg, key_st, qr, key_sev = classify_key("EC", pub.key_size)
            kl = str(pub.key_size)
        elif isinstance(pub, dsa.DSAPublicKey):
            alg, key_st, qr, key_sev = classify_key("DSA", pub.key_size)
            kl = str(pub.key_size)
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            alg, key_st, qr, key_sev = classify_key("ED25519", 256)
            kl = "256"
        else:
            alg, key_st, qr, key_sev = "UNK", "UNK", "QU", "M"
            kl = "NODATA"

        # Signature hash algorithm
        try:
            sig_hash = cert.signature_hash_algorithm
            if sig_hash:
                _, hash_st, _, hash_sev = classify_hash(sig_hash.name)
            else:
                hash_st, hash_sev = "UNK", "M"
        except Exception:
            hash_st, hash_sev = "UNK", "M"

        # ── Agregasi ST dan SEV dari semua faktor ─────────────────────
        # Faktor: TLS version + Cipher suite + Key algorithm + Hash algorithm
        final_st  = worst_st(worst_st(worst_st(ver_st, cs_st), key_st), hash_st)
        final_sev = worst_sev(worst_sev(worst_sev(ver_sev, cs_sev), key_sev), hash_sev)

        # Expiry dan DAYS
        nva = get_not_valid_after(cert)
        exp  = format_expiry(nva)
        days = days_remaining(nva)

        # Issuer & Subject
        iss = get_cert_issuer_code(cert)
        sub = get_cert_subject(cert)

        log_line = build_log(
            domain, ip, "TLS", ver_code, cs_code,
            alg, kl, exp, iss, sub, days,
            final_st, qr, final_sev, fpr
        )
        results.append(log_line)

    except ssl.SSLError as e:
        # SSL error — tetap log sebagai temuan
        log_line = error_log(domain, ip)
        results.append(log_line)
    except socket.timeout:
        log_line = error_log(domain, ip)
        results.append(log_line)
    except ConnectionRefusedError:
        log_line = error_log(domain, ip)
        results.append(log_line)
    except Exception:
        log_line = error_log(domain, ip)
        results.append(log_line)

    return results

# =====================================================================
# DOMAINS.JSON LOADER
# =====================================================================
def load_config(config_file):
    """Load konfigurasi scan dari tr_config.json.
    Return (domains, exclude_set) — exclude_set berisi domain yang harus dilewati.
    """
    try:
        with open(config_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        domains  = data.get("domains", [])
        excludes = set(data.get("exclude_domains", []))
        return domains, excludes
    except FileNotFoundError:
        print(f"[CSCAN][TR-PY] File tidak ditemukan: {config_file}")
        print(f"[CSCAN][TR-PY] Buat file tr_config.json terlebih dahulu.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[CSCAN][TR-PY] Format tr_config.json tidak valid: {e}")
        sys.exit(1)

# =====================================================================
# MAIN SCANNER
# =====================================================================
def scan_domains(domains, test_mode=False, exclude_domains=None):
    if test_mode:
        domains = domains[:3]
        print(f"[CSCAN][TR-PY] Mode TEST — scan {len(domains)} domain pertama")

    total = len(domains)
    success = 0
    failed  = 0

    print(f"[CSCAN][TR-PY] Host         : {HOST_ID}")
    print(f"[CSCAN][TR-PY] Log output   : {LOG_FILE}")
    print(f"[CSCAN][TR-PY] Total domain : {total}")
    print(f"[CSCAN][TR-PY] Scanning...\n")

    if exclude_domains is None:
        exclude_domains = set()

    for entry in domains:
        domain   = entry.get("domain", "")
        port     = entry.get("port", DEFAULT_PORT)
        category = entry.get("category", "external")  # internal / external

        if not domain:
            continue

        if domain in exclude_domains:
            print(f"  ⊘ [SKIP] {domain} (exclude_domains)")
            continue

        print(f"  → [{category.upper()}] {domain}:{port} ... ", end="", flush=True)

        lines = scan_tls(domain, port)
        for line in lines:
            write_log(line)

        if lines and "NODATA" not in lines[0].split("|VER:")[1][:10]:
            print("OK")
            success += 1
        else:
            print("FAILED/NODATA")
            failed += 1

    print(f"\n[CSCAN][TR-PY] Scan selesai.")
    print(f"[CSCAN][TR-PY] Berhasil    : {success}")
    print(f"[CSCAN][TR-PY] Gagal       : {failed}")
    print(f"[CSCAN][TR-PY] Log tersimpan: {LOG_FILE}")

# =====================================================================
# MAIN
# =====================================================================
def main():
    parser = argparse.ArgumentParser(
        description="CSCAN Traffic Active Scanner — Crypto Asset Inventory"
    )
    parser.add_argument(
        "--config",
        default=CONFIG_FILE,
        help=f"Path ke file konfigurasi JSON (default: {CONFIG_FILE})"
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Mode test — hanya scan 3 domain pertama"
    )
    args = parser.parse_args()

    setup_logging()
    domains, exclude_domains = load_config(args.config)
    print(f"[CSCAN][TR-PY] Config       : {args.config}")
    print(f"[CSCAN][TR-PY] Exclude      : {len(exclude_domains)} domain dilewati")
    scan_domains(domains, test_mode=args.test, exclude_domains=exclude_domains)

if __name__ == "__main__":
    main()
