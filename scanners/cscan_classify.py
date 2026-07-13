"""
cscan_classify.py — Otoritas klasifikasi tunggal CSCAN.

Modul ini adalah SATU-SATUNYA sumber logika klasifikasi. Scanner (EP/TR/SC)
dan konverter CBOM membaca dari sini; tidak ada tabel severitas hardcoded lain.

Tiga dimensi klasifikasi bersifat ORTOGONAL:
  ST (lifecycle status)  — turunan pemetaan dari kategori NIST SP 800-131A Rev.3
                           (Acceptable/Deprecated/Disallowed/Legacy), ditambah
                           REC (Recommended) dan UNK (Unknown) sebagai perluasan
                           operasional. BUKAN padanan identik NIST.
  QR (quantum risk)      — mengacu NIST IR 8547 + FIPS 203/204/205.
  SEV (severity)         — KEPUTUSAN DESAIN, diturunkan deterministik oleh
                           derive_sev(). Bukan standar. Reproducible & teruji.

Referensi ambang bit: NIST SP 800-57 Part 1 Rev.5 (kekuatan keamanan),
NIST SP 800-131A Rev.3 (transisi: 112-bit = minimum, <112-bit disallowed).
"""

STATUS_CODES = {
    "REC": "Recommended — direkomendasikan, aman untuk deployment baru",
    "ACC": "Acceptable — masih diterima, akan digantikan",
    "LEG": "Legacy — beroperasi tapi tak untuk deployment baru",
    "DEP": "Deprecated/Disallowed — tidak boleh digunakan",
    "UNK": "Unknown — tidak dikenal / tidak teridentifikasi",
}
QR_CODES = {
    "QS": "Quantum-Safe",
    "QV": "Quantum-Vulnerable (rentan Shor)",
    "QU": "Quantum-Unknown / Not-Applicable",
}
SEV_CODES = {"C": "Critical", "H": "High", "M": "Medium", "L": "Low", "I": "Informational"}
SEV_ORDER = {"C": 4, "H": 3, "M": 2, "L": 1, "I": 0}

# Kekuatan keamanan klasik efektif (bit) — NIST SP 800-57 Part 1 Rev.5.
CLASSICAL_BITS = {
    ("RSA", 512): 56, ("RSA", 768): 64, ("RSA", 1024): 80, ("RSA", 2048): 112,
    ("RSA", 3072): 128, ("RSA", 4096): 152, ("RSA", 7680): 192,
    ("DSA", 1024): 80, ("DSA", 2048): 112, ("DSA", 3072): 128,
    ("DH", 1024): 80, ("DH", 2048): 112, ("DH", 3072): 128, ("DH", 4096): 152,
    ("EC", 192): 96, ("EC", 224): 112, ("EC", 256): 128, ("EC", 384): 192, ("EC", 521): 256,
    ("ECDH", 192): 96, ("ECDH", 224): 112, ("ECDH", 256): 128, ("ECDH", 384): 192, ("ECDH", 521): 256,
    ("ED25519", 256): 128, ("ED448", 448): 224,
}

# Primitif yang patah secara KLASIK (serangan praktis nyata) -> selalu Critical.
# Catatan: RIPEMD-160 TIDAK termasuk (belum ada serangan collision praktis);
# statusnya legacy/deprecated ditangani lewat dimensi ST, bukan "patah".
BROKEN_PRIMITIVES = {
    "MD5", "SHA1", "DES", "DES56", "RC4", "3DES", "3DES168", "BLOWFISH",
    "RC2", "RC5", "ECB", "AESECB",
}  # RC2/RC5: cipher usang berkelemahan terdokumentasi. ECB/AESECB: CWE-327,
   # membocorkan pola plaintext -- diperlakukan setara "patah" (selalu Critical),
   # bukan sekadar deprecated biasa. Ditambahkan 2.2.0 setelah verifikasi
   # test_sev_consistency.py menemukan drift kamus vs derive_sev().

# Komponen severitas daur hidup (dari ST). Turunan sikap NIST SP 800-131A:
# Deprecated/Disallowed = urgensi tinggi untuk berhenti pakai.
LIFECYCLE_SEV = {"DEP": "H", "LEG": "M", "ACC": "L", "REC": "I", "UNK": "M"}


def _worst(a, b):
    return a if SEV_ORDER[a] >= SEV_ORDER[b] else b


def _quantum_sev(qr, bits):
    """Komponen severitas dari risiko kuantum + kekuatan bit."""
    if qr == "QV":
        if bits is None:
            return None                 # ukuran tak diketahui
        if bits < 112:
            return "C"                  # di bawah minimum NIST
        if bits < 128:
            return "H"                  # 112-bit, legacy
        return "M"                      # >=128-bit, tetap rentan kuantum
    return "I"                          # QS / QU: tak ada urgensi kuantum tersendiri


def derive_sev(st, qr, bits=None, broken=False):
    """
    Severitas = kasus TERBURUK antara urgensi daur hidup dan urgensi kuantum.
    (Aturan terdokumentasi di BAB III.)

      (1) Primitif patah klasik                       -> C  (override)
      (2) SEV = worst( LIFECYCLE_SEV[ST] , quantum_sev(QR,bit) )
            quantum_sev: QV bit<112->C, 112..127->H, >=128->M; QS/QU->I
      (3) QV dengan ukuran tak diketahui -> None
            (caller di SC memasok entri kasus-terburuk famili, mis. DSA->DSA1024)

    Contoh: DSA-3072 (DEP/QV/128) = worst(H, M) = H  (status disallowed menang).
            EC-224   (LEG/QV/112) = worst(M, H) = H.
    """
    if broken:
        return "C"
    life = LIFECYCLE_SEV.get(st, "M")
    quant = _quantum_sev(qr, bits)
    if quant is None:
        return None
    return _worst(life, quant)
