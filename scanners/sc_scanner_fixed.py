#!/usr/bin/env python3
"""
CSCAN - Source Code Scanner
Tugas Akhir: Sistem Monitoring & Inventarisasi Aset Kriptografi
Modul: SC (Source Code)
Target: Python (AST + Regex), JavaScript/Node.js (Regex), Java (Regex)
Referensi: NIST SP 800-57, CWE-321/326/327/328/329/338/760/780, CycloneDX 1.6

Cara pakai:
  python3 sc_scanner.py --path /project              --> scan folder project
  python3 sc_scanner.py --path /project --test       --> scan + verbose output
  python3 sc_scanner.py --path /project --lang py    --> scan Python saja
"""

import os
import sys
import ast
import re
import json
import socket
import logging
import argparse
from datetime import datetime, timezone
from pathlib import Path

# =====================================================================
# KONFIGURASI
# =====================================================================
LOG_DIR     = "/var/ossec/logs/cscan"
LOG_FILE    = os.path.join(LOG_DIR, "sourcecode.log")
CONFIG_FILE = os.path.join(os.path.dirname(__file__), "sc_config.json")
HOST_ID     = socket.gethostname()
MODULE      = "SC"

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
        print(f"[CSCAN][SC] File konfigurasi tidak ditemukan: {config_path}")
        print(f"[CSCAN][SC] Buat file sc_config.json terlebih dahulu.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[CSCAN][SC] Format sc_config.json tidak valid: {e}")
        sys.exit(1)

# Ekstensi per bahasa
LANG_EXTENSIONS = {
    ".py":   "PY",
    ".pyw":  "PY",
    ".js":   "JS",
    ".mjs":  "JS",
    ".cjs":  "JS",
    ".ts":   "TS",
    ".java": "JAVA",
}

# Direktori yang di-skip
# Direktori yang di-skip secara default
SKIP_DIRS_DEFAULT = {
    ".git", ".svn", ".hg",
    "node_modules", "__pycache__", ".pytest_cache",
    "venv", ".venv", "env", ".env",
    "dist", "build", "target", ".gradle",
    ".idea", ".vscode",
}

# Set aktif — akan diperluas dari config
SKIP_DIRS  = set(SKIP_DIRS_DEFAULT)
SKIP_FILES = set()

# =====================================================================
# GLOSARIUM: ALG → ST, QR, SEV
# Referensi: NIST SP 800-57, NIST SP 800-131A, NIST SP 1800-38B
# =====================================================================
# NOTE (v2.3): ALG_PROFILE (tabel klasifikasi hardcoded terpisah) dihapus.
# Nilainya dihitung tetapi tidak pernah dikonsumsi oleh Finding (dead code) --
# lihat penggunaan classify_keylength() di bagian "Key length check" di bawah,
# yang sudah menjadi satu-satunya sumber ST/SEV untuk temuan keylength literal.

# =====================================================================
# SUMBER KLASIFIKASI TUNGGAL: cscan_dictionary.json
# Ambang panjang kunci (keylength_thresholds) dibaca HANYA dari kamus ini,
# konsisten dengan arsitektur modul EP/TR (lihat ep_scanner.py/tr_scanner_active.py
# dan cscan_classify.py). Sebelum v2.2.0, fungsi ini memakai ambang ter-hardcode
# yang menyimpang dari kamus (mis. EC-192 SEV salah, AES-192 jatuh ke UNK) —
# resolved: _pending_keylength_conflict kamus v2.2.0.
# Bila kamus tidak dapat dimuat, scanner berhenti (fail-fast) alih-alih diam-diam
# memakai nilai cadangan.
# =====================================================================
DICT_FILE = os.path.join(os.path.dirname(__file__), "cscan_dictionary.json")
_CLASS_DICT = None  # cache

# Alias basis algoritma SC -> nama keluarga di keylength_thresholds kamus
_KL_FAMILY_ALIAS = {
    "RSA": "RSA", "DSA": "DSA", "DH": "DH",
    "ECDSA": "EC", "ECDH": "EC", "EC": "EC",
    "AES": "AES",
}

def load_classification_dict():
    global _CLASS_DICT
    if _CLASS_DICT is not None:
        return _CLASS_DICT
    try:
        with open(DICT_FILE, "r", encoding="utf-8") as f:
            _CLASS_DICT = json.load(f)
    except Exception as e:
        print(f"[CSCAN][SC][ERROR] Kamus wajib '{os.path.basename(DICT_FILE)}' gagal dimuat: {e}")
        print("[CSCAN][SC][ERROR] Sistem digerakkan kamus tunggal; sediakan kamus valid lalu jalankan ulang.")
        sys.exit(1)
    if "keylength_thresholds" not in _CLASS_DICT:
        print("[CSCAN][SC][ERROR] Kamus tidak lengkap; seksi wajib 'keylength_thresholds' hilang.")
        sys.exit(1)
    print(f"[CSCAN][SC] Klasifikasi dimuat dari {os.path.basename(DICT_FILE)} (sumber tunggal).")
    return _CLASS_DICT

# Key length classifier
# Referensi: NIST SP 800-57 Table 2 / NIST SP 800-131A Rev 2 (via keylength_thresholds kamus)
def classify_keylength(alg_base, kl_str):
    """Validasi ukuran kunci terhadap ambang di kamus (bukan hardcode)."""
    try:
        kl = int(kl_str)
    except (ValueError, TypeError):
        return "UNK", "M"

    family = _KL_FAMILY_ALIAS.get(alg_base)
    if family is None:
        return "UNK", "M"

    bands = load_classification_dict()["keylength_thresholds"].get(family)
    if not bands:
        return "UNK", "M"

    for band in bands:
        if kl <= band["max"]:
            return band["st"], band["sev"]
    return "UNK", "M"

SEV_ORDER = {"C": 4, "H": 3, "M": 2, "L": 1, "I": 0}
ST_ORDER  = {"DEP": 4, "LEG": 3, "ACC": 2, "REC": 1, "UNK": 0}

def worst_sev(a, b):
    return a if SEV_ORDER.get(a, 0) >= SEV_ORDER.get(b, 0) else b

def worst_st(a, b):
    return a if ST_ORDER.get(a, 0) >= ST_ORDER.get(b, 0) else b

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

def sanitize(value, max_len=60):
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

def normalize_path(fp):
    return str(fp).replace("\\", "/")

# =====================================================================
# BUILDER: LOG LINE
# =====================================================================
def build_log(fp, lang, lib, fn, alg, kl, issues, issuetype, line_no, st, qr, sev):
    issues_str = ",".join(issues) if issues else "NOISSUE"
    return (
        f"CSCAN|MOD:{MODULE}|TS:{get_timestamp()}|HID:{HOST_ID}|"
        f"FP:{sanitize(normalize_path(fp), 100)}|LANG:{lang}|"
        f"LIB:{sanitize(lib, 20)}|FN:{sanitize(fn, 40)}|"
        f"ALG:{alg}|KL:{kl}|"
        f"ISSUE:{issues_str}|ISSUETYPE:{issuetype}|LINE:{line_no}|"
        f"ST:{st}|QR:{qr}|SEV:{sev}"
    )

def write_log(line):
    logging.info(line)

# =====================================================================
# FINDING CLASS
# =====================================================================
class Finding:
    """Representasi satu temuan kriptografi di source code."""
    def __init__(self, fp, lang, lib, fn, alg, kl, issues, issuetype, line_no, st, qr, sev):
        self.fp        = fp
        self.lang      = lang
        self.lib       = lib
        self.fn        = fn
        self.alg       = alg
        self.kl        = kl
        self.issues    = issues      # list
        self.issuetype = issuetype
        self.line_no   = str(line_no)
        self.st        = st
        self.qr        = qr
        self.sev       = sev

    def to_log(self):
        return build_log(
            self.fp, self.lang, self.lib, self.fn,
            self.alg, self.kl, self.issues, self.issuetype,
            self.line_no, self.st, self.qr, self.sev
        )

# =====================================================================
# REGEX PATTERNS — UNIVERSAL (semua bahasa)
# =====================================================================

# Hardcoded secrets — CWE-321, CWE-259, CWE-760, CWE-329
HARDCODED_PATTERNS = [
    # Private key embedded langsung di kode
    (re.compile(r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----', re.IGNORECASE),
     "HARDKEY", "HARDCODE", "C"),

    # Password/secret string assignment
    (re.compile(
        r'(?:password|passwd|secret|api[_\-]?key|private[_\-]?key|token|auth[_\-]?token)'
        r'(?:\s*:\s*[A-Za-z_][\w.<>\[\]|]*)?\s*[=:]\s*["\'][^"\']{8,}["\']',
        re.IGNORECASE),
     "HARDPASS", "HARDCODE", "H"),

    # JWT secret
    (re.compile(
        r'(?:jwt[_\-]?secret|signing[_\-]?key|secret[_\-]?key)(?:\s*:\s*[A-Za-z_][\w.<>\[\]|]*)?\s*[=:]\s*["\'][^"\']{8,}["\']',
        re.IGNORECASE),
     "HARDKEY", "HARDCODE", "C"),

    # Hardcoded IV/nonce
    (re.compile(
        r'(?:iv|nonce|initialization[_\-]?vector)\s*[=:]\s*(?:b?["\'][^"\']{8,}["\']|bytes\.fromhex|b\\x)',
        re.IGNORECASE),
     "HARDIV", "HARDCODE", "H"),

    # Hardcoded salt
    (re.compile(
        r'(?:salt)\s*[=:]\s*(?:b?["\'][^"\']{4,}["\']|bytes\.fromhex)',
        re.IGNORECASE),
     "HARDSALT", "HARDCODE", "H"),

    # API key patterns umum
    (re.compile(
        r'(?:AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{32,})',
        re.IGNORECASE),
     "HARDKEY", "HARDCODE", "C"),
]

# Weak algorithm patterns — CWE-327, CWE-326, CWE-328
WEAK_ALG_PATTERNS = [
    # MD5
    (re.compile(r'\bMD5\b|hashlib\.md5|MessageDigest\.getInstance\(["\']MD5["\']\)|'
                r'crypto\.createHash\(["\']md5["\']\)', re.IGNORECASE),
     "MD5", "BROKENHASH", "WEAKPRIM", "DEP", "QU", "C"),

    # SHA1
    (re.compile(r'\bSHA[_\-]?1\b|hashlib\.sha1|MessageDigest\.getInstance\(["\']SHA-1["\']\)|'
                r'crypto\.createHash\(["\']sha1["\']\)', re.IGNORECASE),
     "SHA1", "BROKENHASH", "WEAKPRIM", "DEP", "QU", "C"),

    # DES
    (re.compile(r'\bDES\b(?!\.key)|DES\.new|Cipher\.getInstance\(["\']DES|'
                r'createCipheriv\(["\']des', re.IGNORECASE),
     "DES56", "WEAKALG", "WEAKPRIM", "DEP", "QU", "C"),

    # 3DES
    (re.compile(r'\b3DES\b|DES3|Triple.?DES|TripleDES|DESede|'
                r'createCipheriv\(["\']des-ede', re.IGNORECASE),
     "3DES168", "WEAKALG", "WEAKPRIM", "DEP", "QU", "C"),

    # RC4
    (re.compile(r'\bRC4\b|ARC4|arcfour|createCipheriv\(["\']rc4', re.IGNORECASE),
     "RC4", "WEAKALG", "WEAKPRIM", "DEP", "QU", "C"),

    # RC2
    (re.compile(r'\bRC2\b|createCipheriv\(["\']rc2', re.IGNORECASE),
     "RC2", "WEAKALG", "WEAKPRIM", "DEP", "QU", "C"),

    # Blowfish
    (re.compile(r'\bBlowfish\b|Cipher\.getInstance\(["\']Blowfish', re.IGNORECASE),
     "BLOWFISH", "WEAKALG", "WEAKPRIM", "DEP", "QU", "H"),

    # ECB mode — CWE-327
    (re.compile(r'ECB|AES\.MODE_ECB|Cipher\.getInstance\(["\']AES/ECB|'
                r'createCipheriv\(["\']aes-\d+-ecb', re.IGNORECASE),
     "ECB", "ECBMODE,WEAKMODE", "MISUSE", "DEP", "QU", "C"),

    # Weak RNG — CWE-338
    (re.compile(r'\bMath\.random\(\)|new Random\(\)|random\.random\(\)|'
                r'random\.randint\b(?!.*secrets)', re.IGNORECASE),
     "WEAKRNG", "WEAKRNG", "MISUSE", "DEP", "QU", "H"),

    # RSA PKCS1v15 untuk enkripsi (bukan signature) — CWE-780
    (re.compile(r'PKCS1v15\(\)|PKCS1_OAEP|padding\.PKCS1v15', re.IGNORECASE),
     "RSA2048", "WEAKPAD", "MISUSE", "LEG", "QV", "H"),
]

# =====================================================================
# [PRIORITAS #2] SAFE ALGORITHM PATTERNS — JS/TS/JAVA (inventaris)
# ST/QR/SEV TIDAK di-hardcode: diambil dari kamus via lookup_profile()
# saat scan berjalan (konsisten dengan prinsip kamus-tunggal).
# Format: (regex, seksi_kamus, fungsi_kunci(match), butuh_konteks_call)
# =====================================================================
SAFE_ALG_PATTERNS = [
    # --- Node.js crypto (JS/TS) ---
    (re.compile(r'createHash\(\s*["\'](sha256|sha384|sha512)["\']', re.IGNORECASE),
     "hash_map", lambda m: m.group(1).lower(), False),
    (re.compile(r'createHmac\(\s*["\']sha(256|384|512)["\']', re.IGNORECASE),
     "hmac_map", lambda m: "HMACSHA" + m.group(1), False),
    (re.compile(r'create(?:De)?Cipheriv\(\s*["\']aes-(?:128|192|256)-gcm["\']', re.IGNORECASE),
     "symmetric_map", lambda m: "AESGCM", False),
    (re.compile(r'create(?:De)?Cipheriv\(\s*["\']chacha20-poly1305["\']', re.IGNORECASE),
     "symmetric_map", lambda m: "CHACHA20POLY1305", False),
    (re.compile(r'create(?:De)?Cipheriv\(\s*["\']aes-(?:128|192|256)-(?:cbc|ctr)["\']', re.IGNORECASE),
     "symmetric_map", lambda m: "AESCBC" if "cbc" in m.group(0).lower() else "AESCTR", False),
    # --- WebCrypto / SubtleCrypto (JS/TS) — butuh konteks pemanggilan ---
    (re.compile(r'["\']SHA-(256|384|512)["\']'),
     "hash_map", lambda m: "sha" + m.group(1), True),
    (re.compile(r'["\']AES-GCM["\']'),
     "symmetric_map", lambda m: "AESGCM", True),
    (re.compile(r'["\']ChaCha20-Poly1305["\']'),
     "symmetric_map", lambda m: "CHACHA20POLY1305", True),
    # --- Java JCA/JCE ---
    (re.compile(r'MessageDigest\.getInstance\(\s*["\']SHA-(256|384|512)["\']'),
     "hash_map", lambda m: "sha" + m.group(1), False),
    (re.compile(r'Mac\.getInstance\(\s*["\']HmacSHA(256|384|512)["\']'),
     "hmac_map", lambda m: "HMACSHA" + m.group(1), False),
    (re.compile(r'Cipher\.getInstance\(\s*["\']AES/GCM', re.IGNORECASE),
     "symmetric_map", lambda m: "AESGCM", False),
    (re.compile(r'Cipher\.getInstance\(\s*["\']ChaCha20-Poly1305', re.IGNORECASE),
     "symmetric_map", lambda m: "CHACHA20POLY1305", False),
    # --- [FN-FIX 29] CSPRNG & kunci asimetris (JS/TS/Java) ---
    (re.compile(r'\brandomBytes\s*\(|\brandomUUID\s*\(|getRandomValues\s*\('),
     "rng_map", lambda m: "CSPRNG", False),
    (re.compile(r'new\s+SecureRandom\s*\(|SecureRandom\.getInstanceStrong\s*\('),
     "rng_map", lambda m: "CSPRNG", False),
    (re.compile(r'generateKeyPair(?:Sync)?\(\s*["\']ed25519["\']', re.IGNORECASE),
     "asymmetric_algorithms", lambda m: "ED25519", False),
    (re.compile(r'generateKeyPair(?:Sync)?\(\s*["\']x25519["\']', re.IGNORECASE),
     "asymmetric_algorithms", lambda m: "X25519", False),
    (re.compile(r'(?:KeyPairGenerator|KeyFactory|Signature)\.getInstance\(\s*["\']Ed25519["\']'),
     "asymmetric_algorithms", lambda m: "ED25519", False),
    (re.compile(
        r'namedCurve\s*:\s*["\'](?:'
        r'P-(256|384|521)|'
        r'(prime256v1|secp256r1)|'
        r'(secp384r1)|'
        r'(secp521r1)'
        r')["\']',
        re.IGNORECASE
     ),
     "asymmetric_algorithms",
     lambda m: (
         "ECDSA" + m.group(1)
         if m.group(1)
         else "ECDSA256"
         if m.group(2)
         else "ECDSA384"
         if m.group(3)
         else "ECDSA521"
     ),
     False),
]

# [FN-FIX 29] Keygen dengan ukuran kunci yang kerap berada pada baris berbeda
# (Java init()/initialize(); JS modulusLength). Melihat maks. 3 baris berikut.
KEYGEN_LOOKAHEAD_PATTERNS = [
    (re.compile(r'generateKeyPair(?:Sync)?\(\s*["\']rsa["\']', re.IGNORECASE), "RSA"),
    (re.compile(r'KeyPairGenerator\.getInstance\(\s*["\']RSA["\']'), "RSA"),
    (re.compile(r'KeyGenerator\.getInstance\(\s*["\']AES["\']'), "AES"),
]
_KEYGEN_SIZE_RE = re.compile(
    r'(?:modulusLength\s*[:=]\s*|\.initialize\(\s*|\.init\(\s*)(\d{3,4})\b')

# Token konteks pemanggilan API kripto — dipakai (a) pola SAFE generik
# berbasis string (WebCrypto) dan (b) penekan false-positive string literal.
_CRYPTO_CALL_TOKENS = (
    "createhash(", "createhmac(", "createcipheriv(", "createdecipheriv(",
    "getinstance(", "hashlib.", "subtle.", "messagedigest", "webcrypto",
    "digest(", "deriveKey".lower(), "importkey", "generatekey(",
)

def _has_crypto_call_context(line):
    low = line.lower()
    return any(tok in low for tok in _CRYPTO_CALL_TOKENS)

def _string_literal_spans(line):
    """Span (start, end) interior string literal pada satu baris ('' "" ``)."""
    spans, quote, start, i = [], None, 0, 0
    while i < len(line):
        ch = line[i]
        if quote is None:
            if ch in ("'", '"', '`'):
                quote, start = ch, i
        else:
            if ch == "\\":
                i += 1
            elif ch == quote:
                spans.append((start, i + 1))
                quote = None
        i += 1
    if quote is not None:
        spans.append((start, len(line)))
    return spans

def _is_string_literal_mention(line, match):
    """[PRIORITAS #3] True bila match sepenuhnya berada di dalam string literal
    DAN baris tidak memuat konteks pemanggilan API kripto — pola khas
    deny-list / konfigurasi kebijakan / pesan log, bukan penggunaan nyata
    (mis. DENY = ["md5", "sha1"]). Sebutan dalam string yang menjadi argumen
    API kripto (crypto.createHash('md5')) TETAP dilaporkan."""
    s, e = match.start(), match.end()
    for a, b in _string_literal_spans(line):
        if a <= s and e <= b:
            return not _has_crypto_call_context(line)
    return False

# Key length patterns untuk RSA/AES
KEYLENGTH_PATTERNS = [
    # RSA key generation
    (re.compile(r'(?:generate_private_key|RSA\.generate|genrsa|KeyPairGenerator)'
                r'.*?(?<!\w)(\d{3,4})(?!\w)', re.IGNORECASE),
     "RSA", "KEYGEN"),

    # AES key
    (re.compile(r'AES.*?(?<!\w)(\d{3})(?:\s*(?:bit|_bit))?(?!\w)', re.IGNORECASE),
     "AES", "KEYGEN"),

    # get_random_bytes / os.urandom dengan ukuran kecil
    (re.compile(r'(?:get_random_bytes|os\.urandom)\((\d+)\)', re.IGNORECASE),
     "KEYBYTES", "KEYGEN"),
]

# Deprecated library patterns
DEPRECATED_LIB_PATTERNS = [
    (re.compile(r'\bimport\s+Crypto\b|from\s+Crypto\b', re.IGNORECASE),
     "PYCRYPTO", "DEPLIB", "DEPUSE", "LEG", "QU", "M"),

    (re.compile(r'require\(["\']crypto-js["\']\)', re.IGNORECASE),
     "CRYPTOJS", "DEPLIB", "DEPUSE", "LEG", "QU", "M"),

    (re.compile(r'require\(["\']node-forge["\']\)', re.IGNORECASE),
     "NODEFORGE", "DEPLIB", "DEPUSE", "ACC", "QU", "L"),

    (re.compile(r'import\s+.*?(?:md5|sha1)\s*(?:from|=\s*require)', re.IGNORECASE),
     "WEAKLIB", "DEPLIB", "DEPUSE", "DEP", "QU", "C"),
]

# CATATAN: QV_PATTERNS (deteksi algoritma quantum-vulnerable berbasis regex)
# dihapus karena merupakan kode mati -- tidak pernah dipanggil oleh
# regex_scan_file(). Pola \bEC\b/\bDH\b di dalamnya berpotensi false-positive
# tinggi. Deteksi QV yang aktif ditangani via WEAK_ALG_PATTERNS + AST (Python).

# =====================================================================
# PYTHON AST ANALYZER
# =====================================================================

# Mapping library kriptografi Python → kode LIB
PY_LIB_MAP = {
    "cryptography":  "CRYPTOGRAPHY",
    "Crypto":        "PYCRYPTO",
    "OpenSSL":       "OPENSSL",
    "hashlib":       "HASHLIB",
    "hmac":          "HASHLIB",
    "ssl":           "OPENSSL",
    "nacl":          "SODIUM",
    "pynacl":        "SODIUM",
    "secrets":       "STDLIB",
    "os":            "STDLIB",
    "random":        "STDLIB",
    "jwt":           "PYJWT",
    "paramiko":      "PARAMIKO",
    "pyotp":         "PYOTP",
}

# Mapping fungsi → algoritma (Python)
# =====================================================================
# SUMBER KLASIFIKASI TUNGGAL (lanjutan): pemetaan fungsi Python -> kamus
# Migrasi v2.3: PY_FUNC_ALG_MAP sebelumnya menyimpan (ST, QR, SEV) secara
# hardcoded per fungsi -- menyimpang dari klaim "kamus tunggal" pada
# III.3.3.d. Sejak revisi ini, tabel di bawah HANYA memetakan nama
# fungsi -> (seksi kamus, kode kanonis di seksi tersebut). Nilai ST/QR/SEV
# aktual selalu diambil dari cscan_dictionary.json saat runtime lewat
# lookup_profile(). "issue"/"issuetype" bukan bagian dari skema ST/QR/SEV
# -- itu label kategori pola kode (mis. BROKENHASH, WEAKALG), sehingga
# tetap dipertahankan sebagai metadata statis, konsisten dengan pola yang
# sudah dipakai HARDCODED_PATTERNS/WEAK_ALG_PATTERNS di modul ini.
# =====================================================================
PY_FUNC_ALG_MAP = {
    # hashlib -> hash_map
    "md5":          ("hash_map", "md5",     "BROKENHASH", "WEAKPRIM"),
    "sha1":         ("hash_map", "sha1",    "BROKENHASH", "WEAKPRIM"),
    "sha224":       ("hash_map", "sha224",  "NOISSUE",    "INVENTORY"),
    "sha256":       ("hash_map", "sha256",  "NOISSUE",    "INVENTORY"),
    "sha384":       ("hash_map", "sha384",  "NOISSUE",    "INVENTORY"),
    "sha512":       ("hash_map", "sha512",  "NOISSUE",    "INVENTORY"),
    "sha3_256":     ("hash_map", "sha3_256","NOISSUE",    "INVENTORY"),
    "sha3_512":     ("hash_map", "sha3_512","NOISSUE",    "INVENTORY"),
    "blake2b":      ("hash_map", "blake2b", "NOISSUE",    "INVENTORY"),
    "blake2s":      ("hash_map", "blake2s", "NOISSUE",    "INVENTORY"),
    # "new" SENGAJA tidak dipetakan di sini -- hashlib.new("md5") ditangani
    # oleh cabang elif fn_short=="new" khusus di bawah, yang membaca nama
    # algoritma dari argumen string. Memasukkannya di sini akan membuat
    # cabang "if mapping" menangkapnya lebih dulu dengan profil kosong.
    # PyCrypto/PyCryptodome -> symmetric_map
    "DES.new":      ("symmetric_map", "DES",      "WEAKALG", "WEAKPRIM"),
    "DES3.new":     ("symmetric_map", "3DES",     "WEAKALG", "WEAKPRIM"),
    "ARC4.new":     ("symmetric_map", "RC4",      "WEAKALG", "WEAKPRIM"),
    "Blowfish.new": ("symmetric_map", "BLOWFISH", "WEAKALG", "WEAKPRIM"),
    "AES.new":      ("symmetric_map", "AES128",   "NOISSUE", "INVENTORY"),  # disempurnakan oleh classify_keylength bila ukuran eksplisit
    # PyCryptodome/PyCA asimetris -> alg_map (butuh ukuran kunci; lihat classify_asym_call)
    "RSA.generate": ("alg_map", "RSA",   "QVALG",   "WEAKPRIM"),
    "RSA.import_key":("alg_map","RSA",   "QVALG",   "WEAKPRIM"),
    "DSA.generate": ("alg_map", "DSA",   "WEAKALG", "WEAKPRIM"),
    "ECC.generate": ("alg_map", "EC",    "QVALG",   "WEAKPRIM"),
    "generate_private_key":     (None, None,   "NOISSUE", "INVENTORY"),  # nama generik, ambigu tanpa konteks impor
    "rsa.generate_private_key": ("alg_map", "RSA", "QVALG",   "WEAKPRIM"),
    "ec.generate_private_key":  ("alg_map", "EC",  "QVALG",   "WEAKPRIM"),
    "dsa.generate_private_key": ("alg_map", "DSA", "WEAKALG", "WEAKPRIM"),
    # Fernet selalu AES-128-CBC + HMAC-SHA256 (fakta spesifikasi, bukan judgment call)
    "Fernet":       ("symmetric_map", "AES128",           "NOISSUE", "INVENTORY"),
    "AESGCM":       ("symmetric_map", "AESGCM",           "NOISSUE", "INVENTORY"),
    "ChaCha20Poly1305": ("symmetric_map", "CHACHA20POLY1305", "NOISSUE", "INVENTORY"),
    # HMAC generik: hash penyusun tidak selalu dapat diekstrak dari argumen
    # panggilan tanpa analisis tambahan di luar cakupan revisi ini -- dicatat
    # eksplisit sebagai batasan (lihat catatan pada BAB III/BAB VI), bukan
    # disembunyikan sebagai entri kamus baru yang seakan sudah lengkap.
    "hmac.new":     ("hmac_map", "HMACSHA256", "NOISSUE", "INVENTORY"),
    # random (insecure) -> rng_map
    "random.random":  ("rng_map", "RANDOM", "WEAKRNG", "MISUSE"),
    "random.randint": ("rng_map", "RANDOM", "WEAKRNG", "MISUSE"),
    "random.choice":  ("rng_map", "RANDOM", "WEAKRNG", "MISUSE"),
}

_ASYM_FAMILIES = {"RSA", "DSA", "EC", "DH"}

# [FN-FIX 29] Perluasan pemetaan fungsi Python -> kamus (via update() agar
# blok asli tidak berubah): padding OAEP/PSS, Ed25519/X25519, KDF, CSPRNG.
PY_FUNC_ALG_MAP.update({
    "padding.OAEP":               ("padding_map", "OAEP",   "NOISSUE", "INVENTORY"),
    "OAEP":                       ("padding_map", "OAEP",   "NOISSUE", "INVENTORY"),
    "padding.PSS":                ("padding_map", "PSS",    "NOISSUE", "INVENTORY"),
    "Ed25519PrivateKey.generate": ("asymmetric_algorithms", "ED25519", "NOISSUE", "INVENTORY"),
    "X25519PrivateKey.generate":  ("asymmetric_algorithms", "X25519",  "NOISSUE", "INVENTORY"),
    "HKDF":                       ("kdf_map", "HKDF",   "NOISSUE", "INVENTORY"),
    "HKDFExpand":                 ("kdf_map", "HKDF",   "NOISSUE", "INVENTORY"),
    "PBKDF2HMAC":                 ("kdf_map", "PBKDF2", "NOISSUE", "INVENTORY"),
    "Scrypt":                     ("kdf_map", "SCRYPT", "NOISSUE", "INVENTORY"),
    "secrets.token_bytes":        ("rng_map", "CSPRNG", "NOISSUE", "INVENTORY"),
    "secrets.token_hex":          ("rng_map", "CSPRNG", "NOISSUE", "INVENTORY"),
    "secrets.token_urlsafe":      ("rng_map", "CSPRNG", "NOISSUE", "INVENTORY"),
    "secrets.SystemRandom":       ("rng_map", "CSPRNG", "NOISSUE", "INVENTORY"),
    "os.urandom":                 ("rng_map", "CSPRNG", "NOISSUE", "INVENTORY"),
})

def lookup_profile(section, code):
    """Ambil (kode, ST, QR, SEV) dari seksi kamus tertentu. alg_map ditangani terpisah."""
    if section is None or code is None:
        return ("UNK", "UNK", "QU", "M")
    if section == "alg_map":
        return None  # ditangani classify_asym_call, butuh argumen ukuran
    d = load_classification_dict()
    entry = d.get(section, {}).get(code)
    if entry is None:
        print(f"[CSCAN][SC][WARN] Kode '{code}' tidak ditemukan pada seksi '{section}' kamus.")
        return ("UNK", "UNK", "QU", "M")
    if len(entry) == 3:
        # Seksi 3-kolom (mis. padding_map): [kode, ST, SEV]; QR default QU.
        alg, st, sev = entry
        qr = "QU"
    else:
        alg, st, qr, sev = entry
    return (alg, st, qr, sev)

def classify_asym_call(family, kl_str):
    """
    Klasifikasi pembuatan kunci asimetris (RSA/DSA/EC/DH) memakai
    keylength_thresholds kamus, sama seperti classify_keylength() untuk
    temuan literal keylength. Bila ukuran tidak dapat diekstrak dari
    argumen pemanggilan (mis. objek kurva EC tanpa literal integer),
    status dilaporkan UNK/M secara jujur, bukan menebak severitas
    tertentu tanpa bukti ukuran kunci yang sebenarnya.
    """
    if kl_str in (None, "NODATA"):
        return "UNK", "QV", "M"
    st, sev = classify_keylength(family, kl_str)
    return st, "QV", sev

# [FN-FIX 29] Deteksi nama algoritma PQC (FIPS 203/204) pada teks/argumen.
_PQC_NAME_RE = [
    (re.compile(r"ML-?KEM-?(512|768|1024)", re.IGNORECASE), "MLKEM"),
    (re.compile(r"ML-?DSA-?(44|65|87)", re.IGNORECASE), "MLDSA"),
    (re.compile(r"KYBER-?(512|768|1024)", re.IGNORECASE), "MLKEM"),
]

def _pqc_code_from_name(text):
    # Kembalikan (alg, ST, QR, SEV) bila teks memuat nama algoritma PQC.
    d = load_classification_dict()
    for rx, fam in _PQC_NAME_RE:
        m = rx.search(text)
        if not m:
            continue
        size = m.group(1)
        entry = d.get("alg_map", {}).get(fam, {}).get(size)
        if entry:
            return tuple(entry)
        entry = d.get("pqc_map", {}).get(fam)
        if entry:
            return (f"{fam}{size}", entry[1], entry[2], entry[3])
    return None

class PythonASTAnalyzer(ast.NodeVisitor):
    """
    Analisis AST Python untuk deteksi penggunaan kriptografi.
    Mendeteksi: import library, pemanggilan fungsi, assignment hardcoded.
    """

    def __init__(self, filepath, source_lines):
        self.filepath     = filepath
        self.source_lines = source_lines
        self.findings     = []
        self.imports      = {}   # alias → lib kode (e.g. 'AES' → 'PYCRYPTO')
        self.lib_aliases  = {}   # alias → nama modul asli

    def _get_lib_code(self, module_name):
        for key, code in PY_LIB_MAP.items():
            if module_name.startswith(key):
                return code
        return "UNK"

    def _add_finding(self, node, lib, fn, alg, kl, issues, issuetype, st, qr, sev):
        if isinstance(issues, str):
            issues = [issues]
        self.findings.append(Finding(
            fp=self.filepath,
            lang="PY",
            lib=lib,
            fn=fn,
            alg=alg,
            kl=kl,
            issues=issues,
            issuetype=issuetype,
            line_no=getattr(node, "lineno", "NODATA"),
            st=st, qr=qr, sev=sev
        ))

    def visit_Import(self, node):
        """Tangkap: import cryptography, import Crypto, dll."""
        for alias in node.names:
            lib_code = self._get_lib_code(alias.name)
            name = alias.asname or alias.name.split(".")[0]
            self.lib_aliases[name] = alias.name
            if lib_code != "UNK":
                self.imports[name] = lib_code
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        """Tangkap: from Crypto.Cipher import AES, dll."""
        module = node.module or ""
        lib_code = self._get_lib_code(module)
        for alias in node.names:
            name = alias.asname or alias.name
            self.lib_aliases[name] = f"{module}.{alias.name}"
            if lib_code != "UNK":
                self.imports[name] = lib_code
        self.generic_visit(node)

    def visit_Call(self, node):
        """Tangkap pemanggilan fungsi kriptografi."""
        fn_name = self._extract_call_name(node)
        lib_code = self._resolve_lib(fn_name)

        # Cek apakah ada di fungsi map
        fn_short = fn_name.split(".")[-1] if "." in fn_name else fn_name
        fn_full  = fn_name

        fn_tail2 = ".".join(fn_full.split(".")[-2:])
        mapping = (PY_FUNC_ALG_MAP.get(fn_full)
                   or PY_FUNC_ALG_MAP.get(fn_tail2)
                   or PY_FUNC_ALG_MAP.get(fn_short))

        if mapping:
            section, code, issue, issuetype = mapping
            kl = self._extract_keylength_arg(node) or "NODATA"

            if section == "alg_map":
                # Keluarga asimetris: klasifikasi bergantung ukuran kunci,
                # diambil dari kamus lewat classify_asym_call/classify_keylength.
                # [FN-FIX 29] Objek kurva EC (mis. ec.SECP384R1()) tidak membawa
                # literal integer -- ekstrak ukurannya dari nama kurva argumen.
                if code == "EC" and kl == "NODATA":
                    curve_kl = self._extract_curve_bits(node)
                    if curve_kl:
                        kl = curve_kl
                st, qr, sev = classify_asym_call(code, kl if kl != "NODATA" else None)
                alg = f"{code}{kl}" if kl != "NODATA" else code
                if code == "EC" and kl != "NODATA":
                    alg = f"ECDSA{kl}"
            else:
                alg, st, qr, sev = lookup_profile(section, code)
                # Perbaiki ALG/AES kalau ukuran kunci simetris eksplisit tersedia
                if alg in ("AES128", "AES192", "AES256", "AES") and kl != "NODATA":
                    kl_st, kl_sev = classify_keylength("AES", kl)
                    st  = worst_st(st, kl_st)
                    sev = worst_sev(sev, kl_sev)
                    alg = f"AES{kl}"

            self._add_finding(node, lib_code, fn_name, alg, kl,
                              [issue], issuetype, st, qr, sev)

        # [FN-FIX 29] PQC via liboqs: oqs.KeyEncapsulation("ML-KEM-768"),
        # oqs.Signature("ML-DSA-65"), dll. Nama mekanisme dibaca dari argumen.
        elif fn_short in ("KeyEncapsulation", "Signature") and "oqs" in fn_full.lower():
            pqc_name = self._extract_string_arg(node, 0) or ""
            pqc = _pqc_code_from_name(pqc_name)
            if pqc:
                p_alg, p_st, p_qr, p_sev = pqc
                self._add_finding(node, "OQS", fn_full, p_alg, "NODATA",
                                  ["NOISSUE"], "INVENTORY", p_st, p_qr, p_sev)

        # Deteksi hashlib.new("md5") style
        elif fn_short == "new" and self._is_hashlib_call(node):
            alg_name = self._extract_string_arg(node, 0)
            if alg_name:
                hash_key = alg_name.lower().replace("-", "_")
                alg, st, qr, sev = lookup_profile("hash_map", hash_key)
                if alg != "UNK":
                    issue = "BROKENHASH" if alg.upper() in ("MD5", "SHA1") else "NOISSUE"
                    issuetype = "WEAKPRIM" if issue == "BROKENHASH" else "INVENTORY"
                    self._add_finding(node, "HASHLIB", f"hashlib.new({alg_name})",
                                     alg, "NODATA", [issue], issuetype, st, qr, sev)

        self.generic_visit(node)

    def visit_Assign(self, node):
        """Deteksi hardcoded secrets dalam assignment."""
        # Cek value berupa string literal
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value

            # Cek panjang string — terlalu pendek bukan key
            if len(val) < 8:
                self.generic_visit(node)
                return

            # Cek nama variabel
            targets = []
            for t in node.targets:
                if isinstance(t, ast.Name):
                    targets.append(t.id.lower())
                elif isinstance(t, ast.Attribute):
                    targets.append(t.attr.lower())

            for tname in targets:
                issue, sev = None, "C"
                if any(k in tname for k in ["key", "private", "secret", "token"]):
                    issue = "HARDKEY"
                elif any(k in tname for k in ["password", "passwd", "pass"]):
                    issue = "HARDPASS"
                elif "salt" in tname:
                    issue = "HARDSALT"
                    sev = "H"
                elif "iv" in tname or "nonce" in tname:
                    issue = "HARDIV"
                    sev = "H"

                if issue:
                    self._add_finding(
                        node, "NODATA", f"assign:{tname}",
                        "NODATA", "NODATA", [issue], "HARDCODE",
                        "DEP", "QU", sev
                    )
                    break

        self.generic_visit(node)

    def _extract_call_name(self, node):
        """Ekstrak nama fungsi dari Call node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts = []
            curr = node.func
            while isinstance(curr, ast.Attribute):
                parts.append(curr.attr)
                curr = curr.value
            if isinstance(curr, ast.Name):
                parts.append(curr.id)
            return ".".join(reversed(parts))
        return "UNKNOWN"

    def _resolve_lib(self, fn_name):
        """Coba resolve library dari nama fungsi."""
        root = fn_name.split(".")[0]
        return self.imports.get(root, "UNK")

    def _is_hashlib_call(self, node):
        """Cek apakah call adalah hashlib.new()."""
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                mod = self.lib_aliases.get(node.func.value.id, "")
                return "hashlib" in mod
        return False

    def _extract_string_arg(self, node, idx):
        """Ekstrak argumen string dari Call node."""
        try:
            arg = node.args[idx]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value
        except IndexError:
            pass
        return None

    def _extract_curve_bits(self, node):
        # [FN-FIX 29] Ekstrak ukuran kunci dari nama kurva EC pada argumen call.
        for sub in ast.walk(node):
            name = ""
            if isinstance(sub, ast.Attribute):
                name = sub.attr
            elif isinstance(sub, ast.Name):
                name = sub.id
            if not name:
                continue
            m = re.search("SEC[PT]([0-9]{3})[RK][0-9]", name, re.IGNORECASE)
            if m:
                return m.group(1)
            if re.search("PRIME256V1|X9_62", name, re.IGNORECASE):
                return "256"
        return None

    def _extract_keylength_arg(self, node):
        """Ekstrak key length dari argumen numerik."""
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, int):
                val = arg.value
                # Hanya ambil yang masuk akal sebagai key length
                if val in (128, 192, 256, 512, 1024, 2048, 3072, 4096, 521, 384, 256, 224):
                    return str(val)
        for kw in node.keywords:
            if kw.arg in ("key_size", "key_bits", "bits", "length", "size"):
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    return str(kw.value.value)
        return None

def analyze_python_ast(filepath):
    """Jalankan AST analysis pada file Python."""
    findings = []
    try:
        source = Path(filepath).read_text(encoding="utf-8", errors="replace")
        source_lines = source.splitlines()
        tree = ast.parse(source, filename=str(filepath))
        analyzer = PythonASTAnalyzer(filepath, source_lines)
        analyzer.visit(tree)
        findings.extend(analyzer.findings)
    except SyntaxError:
        pass
    except Exception:
        pass
    return findings

# =====================================================================
# REGEX SCANNER — semua bahasa
# =====================================================================

def detect_language(filepath):
    """Deteksi bahasa dari ekstensi file."""
    ext = Path(filepath).suffix.lower()
    return LANG_EXTENSIONS.get(ext, "UNK")

def get_lib_from_context(line, lang):
    """Coba tebak library dari konteks baris."""
    line_lower = line.lower()
    if lang == "PY":
        if "from cryptography" in line_lower or "import cryptography" in line_lower:
            return "CRYPTOGRAPHY"
        if "from crypto" in line_lower or "import crypto" in line_lower:
            return "PYCRYPTO"
        if "hashlib" in line_lower:
            return "HASHLIB"
        if "ssl" in line_lower:
            return "OPENSSL"
    elif lang in ("JS", "TS"):
        if "crypto-js" in line_lower:
            return "CRYPTOJS"
        if "node-forge" in line_lower:
            return "NODEFORGE"
        if "require('crypto')" in line_lower or 'require("crypto")' in line_lower:
            return "NODECRYPTO"
        if "webcrypto" in line_lower or "subtle" in line_lower:
            return "WEBCRYPTO"
    elif lang == "JAVA":
        if "javax.crypto" in line_lower:
            return "JAVACRYPTO"
        if "bouncycastle" in line_lower or "org.bouncycastle" in line_lower:
            return "BOUNCYCASTLE"
        if "java.security" in line_lower:
            return "JAVACRYPTO"
    return "UNK"

def regex_scan_file(filepath, lang):
    """
    Scan file dengan regex untuk deteksi:
    - Hardcoded secrets
    - Weak algorithms
    - Deprecated libraries
    """
    findings = []
    try:
        source = Path(filepath).read_text(encoding="utf-8", errors="replace")
        lines  = source.splitlines()

        for line_no, line in enumerate(lines, start=1):
            # Skip komentar
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*", "<!--")):
                continue

            lib = get_lib_from_context(line, lang)

            # 1. Hardcoded secrets
            for pattern, issue, issuetype, sev in HARDCODED_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib,
                        fn=f"hardcoded:{issue.lower()}",
                        alg="HARDCODED", kl="NODATA",
                        issues=[issue], issuetype=issuetype,
                        line_no=line_no,
                        st="DEP", qr="QU", sev=sev
                    ))

            # 2. Weak algorithms
            for pattern, alg, issue_raw, issuetype, st, qr, sev in WEAK_ALG_PATTERNS:
                fn_match = pattern.search(line)
                if fn_match:
                    # [PRIORITAS #3] Lewati sebutan algoritma di dalam string
                    # literal tanpa konteks pemanggilan API kripto (deny-list,
                    # kebijakan, pesan log) -- bukan penggunaan kriptografi.
                    if _is_string_literal_mention(line, fn_match):
                        continue
                    issues = issue_raw.split(",") if "," in issue_raw else [issue_raw]
                    fn_str = fn_match.group(0)[:40] if fn_match else "NODATA"
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib,
                        fn=sanitize(fn_str, 40),
                        alg=alg, kl="NODATA",
                        issues=issues, issuetype=issuetype,
                        line_no=line_no,
                        st=st, qr=qr, sev=sev
                    ))

            # 3. Deprecated libraries
            for pattern, lib_name, issue, issuetype, st, qr, sev in DEPRECATED_LIB_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib_name,
                        fn=f"import:{lib_name.lower()}",
                        alg="NODATA", kl="NODATA",
                        issues=[issue], issuetype=issuetype,
                        line_no=line_no,
                        st=st, qr=qr, sev=sev
                    ))

            # 4. Key length check untuk RSA/AES yang eksplisit
            for pattern, alg_base, _ in KEYLENGTH_PATTERNS:
                match = pattern.search(line)
                if match:
                    try:
                        kl_val = match.group(1)
                        kl_st, kl_sev = classify_keylength(alg_base, kl_val)
                        # Hanya report kalau ada masalah
                        if kl_st in ("DEP", "LEG"):
                            issues = ["WEAKKL"]
                            alg_code = f"{alg_base}{kl_val}" if alg_base != "KEYBYTES" else "AES"
                            findings.append(Finding(
                                fp=filepath, lang=lang, lib=lib,
                                fn=sanitize(match.group(0)[:40], 40),
                                alg=alg_code, kl=kl_val,
                                issues=issues, issuetype="WEAKPRIM",
                                line_no=line_no,
                                st=kl_st, qr="QV", sev=kl_sev
                            ))
                    except (IndexError, ValueError):
                        pass

            # 5. [PRIORITAS #2] Algoritma AMAN (inventaris) -- JS/TS/JAVA.
            #    Python sudah ditangani AST analyzer; regex hanya untuk bahasa
            #    yang belum punya analyzer khusus. ST/QR/SEV diambil dari kamus.
            if lang in ("JS", "TS", "JAVA"):
                for pattern, section, key_fn, needs_ctx in SAFE_ALG_PATTERNS:
                    m = pattern.search(line)
                    if not m:
                        continue
                    if needs_ctx and not _has_crypto_call_context(line):
                        continue
                    alg_code, p_st, p_qr, p_sev = lookup_profile(section, key_fn(m))
                    if p_st == "UNK":
                        continue
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib,
                        fn=sanitize(m.group(0)[:40], 40),
                        alg=alg_code, kl="NODATA",
                        issues=[], issuetype="INVENTORY",
                        line_no=line_no,
                        st=p_st, qr=p_qr, sev=p_sev
                    ))

            # 6. [FN-FIX 29] Nama algoritma PQC (ML-KEM/ML-DSA) via regex.
            #    Python TIDAK ikut: sudah ditangani AST (oqs) agar tidak ganda.
            if lang != "PY":
                pqc = _pqc_code_from_name(line)
                if pqc:
                    alg_p, q_st, q_qr, q_sev = pqc
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib,
                        fn="pqc:" + alg_p.lower(),
                        alg=alg_p, kl="NODATA",
                        issues=[], issuetype="INVENTORY",
                        line_no=line_no,
                        st=q_st, qr=q_qr, sev=q_sev
                    ))

            # 6b. [FN-FIX 29] Keygen dgn ukuran kunci lintas-baris (JS/TS/JAVA):
            #     Java initialize()/init() dan JS/TS modulusLength kerap berada
            #     pada baris berbeda dari getInstance()/generateKeyPair().
            if lang in ("JS", "TS", "JAVA"):
                for kg_pattern, kg_fam in KEYGEN_LOOKAHEAD_PATTERNS:
                    if not kg_pattern.search(line):
                        continue
                    ctx = " ".join(lines[line_no - 1: line_no + 3])
                    size_m = _KEYGEN_SIZE_RE.search(ctx)
                    kl_val = size_m.group(1) if size_m else None
                    if kg_fam == "AES":
                        if not kl_val:
                            continue
                        alg_code, k_st, k_qr, k_sev = lookup_profile(
                            "symmetric_map", f"AES{kl_val}")
                        if k_st == "UNK":
                            continue
                    else:
                        k_st, k_qr, k_sev = classify_asym_call(kg_fam, kl_val)
                        alg_code = f"{kg_fam}{kl_val}" if kl_val else kg_fam
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib,
                        fn="keygen:" + kg_fam.lower(),
                        alg=alg_code, kl=kl_val or "NODATA",
                        issues=[], issuetype="INVENTORY",
                        line_no=line_no,
                        st=k_st, qr=k_qr, sev=k_sev
                    ))

    except Exception:
        pass

    return findings

# =====================================================================
# INVENTORY SCAN (kalau tidak ada issue — tetap catat)
# =====================================================================

# Import patterns untuk inventory
INVENTORY_IMPORT_PATTERNS = {
    "PY": [
        (re.compile(r'from\s+cryptography'), "CRYPTOGRAPHY"),
        (re.compile(r'import\s+hashlib'),    "HASHLIB"),
        (re.compile(r'from\s+Crypto'),       "PYCRYPTO"),
        (re.compile(r'import\s+ssl\b'),      "OPENSSL"),
        (re.compile(r'import\s+hmac\b'),     "HASHLIB"),
        (re.compile(r'import\s+secrets\b'),  "STDLIB"),
        (re.compile(r'import\s+nacl\b|from\s+nacl'), "SODIUM"),
    ],
    "JS": [
        (re.compile(r"require\(['\"]crypto['\"]\)"),      "NODECRYPTO"),
        (re.compile(r"require\(['\"]crypto-js['\"]\)"),   "CRYPTOJS"),
        (re.compile(r"require\(['\"]node-forge['\"]\)"),  "NODEFORGE"),
        (re.compile(r"window\.crypto|self\.crypto"),      "WEBCRYPTO"),
        (re.compile(r"subtle\."),                         "WEBCRYPTO"),
    ],
    "TS": [
        (re.compile(r"import.*from ['\"]crypto['\"]"),    "NODECRYPTO"),
        (re.compile(r"window\.crypto|crypto\.subtle"),    "WEBCRYPTO"),
    ],
    "JAVA": [
        (re.compile(r"import\s+javax\.crypto"),           "JAVACRYPTO"),
        (re.compile(r"import\s+java\.security"),          "JAVACRYPTO"),
        (re.compile(r"import\s+org\.bouncycastle"),       "BOUNCYCASTLE"),
    ],
}

def inventory_scan_file(filepath, lang):
    """Scan untuk inventory — catat library yang digunakan meski tidak ada issue."""
    findings = []
    try:
        source = Path(filepath).read_text(encoding="utf-8", errors="replace")
        lines  = source.splitlines()
        patterns = INVENTORY_IMPORT_PATTERNS.get(lang, [])

        for line_no, line in enumerate(lines, start=1):
            for pattern, lib_code in patterns:
                if pattern.search(line):
                    findings.append(Finding(
                        fp=filepath, lang=lang, lib=lib_code,
                        fn=sanitize(line.strip()[:40], 40),
                        alg="NODATA", kl="NODATA",
                        issues=["NOISSUE"], issuetype="INVENTORY",
                        line_no=line_no,
                        st="UNK", qr="QU", sev="I"
                    ))
    except Exception:
        pass
    return findings

# =====================================================================
# DEDUPLICATION
# =====================================================================
def deduplicate(findings):
    """
    Hapus duplikat finding yang BENAR-BENAR identik: file + baris +
    algoritma + konteks pencocokan (fn). Pertahankan yang paling parah
    kalau ada konflik severitas pada kunci yang sama.

    [PERBAIKAN BUG] Kunci LAMA (file, line, issue_type) SALAH: dua
    algoritma BERBEDA pada baris yang sama dengan issue_type yang sama
    akan saling menimpa dan salah satunya HILANG DIAM-DIAM. Contoh nyata
    yang terbukti pada korpus testbed:
      - MD5 vs SHA1 (keduanya berlabel issue "BROKENHASH") pada baris
        yang sama -> SHA1 hilang, hanya MD5 yang tersisa.
      - DES vs RC4 (keduanya berlabel issue "WEAKALG") pada baris yang
        sama -> RC4 hilang, hanya DES56 yang tersisa.
    Kunci baru memakai nama ALGORITMA (f.alg) sebagai pembeda utama,
    bukan kategori issue-nya, sehingga dua algoritma berbeda pada baris
    yang sama tidak lagi dianggap "duplikat".
    """
    seen = {}
    for f in findings:
        key = (f.fp, f.line_no, f.alg, f.fn)
        if key not in seen:
            seen[key] = f
        else:
            # Pertahankan yang lebih parah
            existing = seen[key]
            if SEV_ORDER.get(f.sev, 0) > SEV_ORDER.get(existing.sev, 0):
                seen[key] = f
    return list(seen.values())

# =====================================================================
# FILE SCANNER
# =====================================================================
def scan_file(filepath):
    """Scan satu file dan return list Finding."""
    lang = detect_language(filepath)
    if lang == "UNK":
        return []

    findings = []

    # 1. AST analysis (Python only)
    if lang == "PY":
        findings.extend(analyze_python_ast(filepath))

    # 2. Regex scan (semua bahasa)
    findings.extend(regex_scan_file(filepath, lang))

    # 3. Inventory scan (tangkap library yang digunakan)
    findings.extend(inventory_scan_file(filepath, lang))

    # 4. Kalau tidak ada temuan sama sekali, tetap catat file sebagai INVENTORY
    if not findings:
        findings.append(Finding(
            fp=filepath, lang=lang, lib="NODATA",
            fn="NODATA", alg="NODATA", kl="NODATA",
            issues=["NOISSUE"], issuetype="INVENTORY",
            line_no="NODATA",
            st="UNK", qr="QU", sev="I"
        ))

    return deduplicate(findings)

# =====================================================================
# FILESYSTEM WALKER
# =====================================================================
def should_skip(path):
    name = os.path.basename(path)
    return name in SKIP_DIRS or name.startswith(".")

def should_skip_file(filename):
    """Cek apakah file harus di-skip berdasarkan config."""
    return filename in SKIP_FILES

def scan_project(root_path, lang_filter=None, verbose=False):
    """Scan seluruh project directory."""
    total_files    = 0
    total_findings = 0

    print(f"[CSCAN][SC] Host         : {HOST_ID}")
    print(f"[CSCAN][SC] Project path : {root_path}")
    print(f"[CSCAN][SC] Log output   : {LOG_FILE}")
    if lang_filter:
        print(f"[CSCAN][SC] Filter bahasa: {lang_filter}")
    print(f"[CSCAN][SC] Scanning...\n")

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        # Filter direktori yang di-skip
        dirnames[:] = [
            d for d in dirnames
            if not should_skip(os.path.join(dirpath, d))
        ]

        for filename in filenames:
            filepath = os.path.join(dirpath, filename)
            ext = Path(filename).suffix.lower()

            if ext not in LANG_EXTENSIONS:
                continue

            if should_skip_file(filename):
                continue

            lang = LANG_EXTENSIONS[ext]
            if lang_filter and lang not in lang_filter:
                continue

            # Skip file terlalu besar (>2MB)
            try:
                if os.path.getsize(filepath) > 2 * 1024 * 1024:
                    continue
            except Exception:
                continue

            total_files += 1
            findings = scan_file(filepath)

            for f in findings:
                log_line = f.to_log()
                write_log(log_line)
                total_findings += 1

                if verbose:
                    sev_icon = {"C": "🔴", "H": "🟠", "M": "🟡", "L": "🟢", "I": "⚪"}.get(f.sev, "⚪")
                    print(f"  {sev_icon} [{f.sev}] {os.path.relpath(filepath, root_path)}:{f.line_no} "
                          f"| {f.alg} | {','.join(f.issues)}")

    print(f"\n[CSCAN][SC] Scan selesai.")
    print(f"[CSCAN][SC] File di-scan  : {total_files}")
    print(f"[CSCAN][SC] Total findings: {total_findings}")
    print(f"[CSCAN][SC] Log tersimpan : {LOG_FILE}")

# =====================================================================
# MAIN
# =====================================================================
def main():
    parser = argparse.ArgumentParser(
        description="CSCAN Source Code Scanner — Crypto Asset Inventory"
    )
    parser.add_argument(
        "--config",
        default=CONFIG_FILE,
        help=f"Path ke file konfigurasi JSON (default: {CONFIG_FILE})"
    )
    parser.add_argument(
        "--path",
        required=False,
        help="Override scan path (opsional, menggantikan scan_paths di config)"
    )
    parser.add_argument(
        "--lang",
        nargs="+",
        choices=["PY", "JS", "TS", "JAVA"],
        default=None,
        help="Override filter bahasa (opsional, menggantikan lang_filter di config)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Tampilkan setiap finding saat scan"
    )
    args = parser.parse_args()

    # =========================================================
    # LOAD KONFIGURASI
    # =========================================================
    global SKIP_DIRS, SKIP_FILES
    cfg = load_config(args.config)

    # Gabungkan SKIP_DIRS dari default + config
    extra_skip = set(cfg.get("exclude_dirs", []))
    SKIP_DIRS  = SKIP_DIRS_DEFAULT | extra_skip
    SKIP_FILES = set(cfg.get("exclude_files", []))

    # Tentukan path yang akan di-scan
    if args.path:
        # --path dari CLI mengoverride config
        scan_paths = [args.path]
    else:
        scan_paths = cfg.get("scan_paths", [])
        if not scan_paths:
            print("[CSCAN][SC] Tidak ada scan_paths di config dan --path tidak diberikan.")
            sys.exit(1)

    # Tentukan lang_filter
    lang_filter = args.lang or (cfg.get("lang_filter") or None)

    # =========================================================
    # VALIDASI PATH
    # =========================================================
    valid_paths = []
    for p in scan_paths:
        if os.path.exists(p):
            valid_paths.append(p)
        else:
            print(f"[CSCAN][SC] Path tidak ditemukan (dilewati): {p}")

    if not valid_paths:
        print("[CSCAN][SC] Tidak ada path valid yang bisa di-scan.")
        sys.exit(1)

    setup_logging()

    print(f"[CSCAN][SC] Config        : {args.config}")
    print(f"[CSCAN][SC] Exclude dirs  : {len(SKIP_DIRS)} direktori")
    print(f"[CSCAN][SC] Exclude files : {len(SKIP_FILES)} file")

    for root_path in valid_paths:
        scan_project(
            root_path=root_path,
            lang_filter=lang_filter,
            verbose=args.verbose
        )

if __name__ == "__main__":
    main()
