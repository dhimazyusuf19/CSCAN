#!/usr/bin/env python3
"""
cscan_classify.py — Logika klasifikasi otoritatif CSCAN (rekonstruksi).

Modul ini adalah sumber kebenaran (single source of truth) untuk:
1. CLASSICAL_BITS   : kekuatan keamanan klasik efektif (NIST SP 800-57 Part 1
                      Rev.5, Tabel 2) per (keluarga algoritma, ukuran kunci).
2. BROKEN_PRIMITIVES: primitif yang SUDAH PATAH secara klasik (bukan sekadar
                      usang) -> SEV selalu C.
3. derive_sev()     : fungsi penurunan SEV dari (ST, QR, bits, broken) sesuai
                      Tabel 3.4 (BAB III). Dipakai test_sev_consistency.py
                      untuk menegakkan konsistensi kamus terhadap aturan.

Aturan Tabel 3.4 (ringkas):
  - broken (patah klasik)                  -> C
  - QV  + DEP  + bits <  112               -> C   (di bawah ambang minimum)
  - QV  + DEP  + bits >= 112               -> H
  - QV  + LEG                              -> H
  - QV  + ACC/REC                          -> M   (harvest-now-decrypt-later)
  - QV  + bits tidak diketahui             -> tidak dapat diturunkan (None)
  - QS/QU + DEP                            -> H
  - QS/QU + LEG                            -> M
  - QS/QU + ACC                            -> L   (aman, tercatat di inventaris)
  - QS/QU + REC                            -> I   (target migrasi PQC)
  - selain itu (UNK)                       -> M
"""

# =====================================================================
# Kekuatan keamanan klasik efektif (bits) — NIST SP 800-57 Pt.1 Rev.5
# Key: (family, key_size) -> effective classical security bits
# =====================================================================
CLASSICAL_BITS = {
    # Faktorisasi / logaritma diskrit (RSA, DSA, DH)
    ("RSA", 512): 56,   ("RSA", 768): 64,   ("RSA", 1024): 80,
    ("RSA", 2048): 112, ("RSA", 3072): 128, ("RSA", 4096): 152,
    ("RSA", 7680): 192, ("RSA", 15360): 256,
    ("DSA", 1024): 80,  ("DSA", 2048): 112, ("DSA", 3072): 128,
    ("DH", 1024): 80,   ("DH", 2048): 112,  ("DH", 3072): 128,
    ("DH", 4096): 152,
    # Kurva eliptik (bits ~ n/2)
    ("EC", 192): 96,    ("EC", 224): 112,   ("EC", 256): 128,
    ("EC", 384): 192,   ("EC", 521): 256,
    ("ECDSA", 192): 96, ("ECDSA", 224): 112, ("ECDSA", 256): 128,
    ("ECDSA", 384): 192, ("ECDSA", 521): 256,
    ("ECDH", 192): 96,  ("ECDH", 224): 112, ("ECDH", 256): 128,
    ("ECDH", 384): 192, ("ECDH", 521): 256,
    ("ED25519", 256): 128, ("ED448", 448): 224,
    ("X25519", 256): 128,  ("X448", 448): 224,
    # Simetris (bits = ukuran kunci; Grover memangkas setengah eksponen)
    ("AES", 128): 128, ("AES", 192): 192, ("AES", 256): 256,
    ("CHACHA", 256): 256,
}

# =====================================================================
# Primitif yang patah secara klasik (collision/keyspace/desain) -> SEV C
# Berisi KODE algoritma sebagaimana dipakai kamus (kolom pertama entri).
# =====================================================================
BROKEN_PRIMITIVES = {
    # Hash dengan collision praktis
    "MD5", "SHA1",
    # Cipher simetris patah / keyspace terlalu kecil / desain lemah
    "DES", "DES56", "3DES", "3DES168", "TDES",
    "RC4", "RC2", "RC5", "BLOWFISH",
    # Mode tanpa kerahasiaan semantik
    "ECB", "AESECB",
    # Konstruksi turunan dari primitif patah
    "HMACMD5", "MD5CRYPT", "SHA1CRYPT",
}


def derive_sev(st, qr, bits=None, broken=False):
    """Turunkan SEV dari (ST, QR, kekuatan klasik, status patah) — Tabel 3.4.

    Return None jika QV dengan ukuran kunci tidak diketahui (tidak dapat
    diverifikasi), sesuai kontrak test_sev_consistency.py.
    """
    if broken:
        return "C"

    if qr == "QV":
        if bits is None:
            return None
        if st == "DEP":
            return "C" if bits < 112 else "H"
        if st == "LEG":
            return "H"
        # ACC / REC / UNK: klasik masih kuat, tapi rentan kuantum
        # (harvest-now-decrypt-later) -> M
        return "M"

    # QS / QU (tidak relevan kuantum)
    if st == "DEP":
        return "H"
    if st == "LEG":
        return "M"
    if st == "ACC":
        return "L"
    if st == "REC":
        return "I"
    return "M"
