#!/usr/bin/env python3

# Estimasi tingkat keamanan klasik efektif dalam bit.
CLASSICAL_BITS = {
    ("RSA", 1024): 80,
    ("RSA", 2048): 112,
    ("RSA", 3072): 128,
    ("RSA", 4096): 152,
    ("RSA", 7680): 192,
    ("RSA", 15360): 256,

    ("DSA", 1024): 80,
    ("DSA", 2048): 112,
    ("DSA", 3072): 128,

    ("DH", 1024): 80,
    ("DH", 2048): 112,
    ("DH", 3072): 128,
    ("DH", 4096): 152,
    ("DH", 7680): 192,
    ("DH", 15360): 256,

    ("EC", 192): 96,
    ("EC", 224): 112,
    ("EC", 256): 128,
    ("EC", 384): 192,
    ("EC", 521): 256,

    ("ECDH", 192): 96,
    ("ECDH", 224): 112,
    ("ECDH", 256): 128,
    ("ECDH", 384): 192,
    ("ECDH", 521): 256,

    ("ED25519", 255): 128,
    ("ED448", 448): 224,

    ("AES", 128): 128,
    ("AES", 192): 192,
    ("AES", 256): 256,
}

# Primitive yang secara praktis sudah dianggap rusak atau tidak layak.
BROKEN_PRIMITIVES = {
    "MD2",
    "MD4",
    "MD5",
    "SHA1",
    "DES",
    "3DES",
    "TDES",
    "RC2",
    "RC4",
    "BLOWFISH",
}


def derive_sev(st, qr, classical_bits=None, broken=False):
    """
    Menurunkan severity CSCAN secara konservatif.

    C = Critical
    H = High
    M = Medium
    L = Low
    """
    st = str(st or "").upper()
    qr = str(qr or "").upper()

    if broken:
        return "C"

    if st in {"DEP", "PRO", "FORBIDDEN"}:
        return "C"

    if qr == "QV":
        if classical_bits is None:
            return None
        if classical_bits < 112:
            return "C"
        if classical_bits < 128:
            return "H"
        return "M"

    if qr == "QU":
        if classical_bits is not None and classical_bits < 112:
            return "H"
        return "M"

    if qr == "QS":
        if st in {"REC", "APP"}:
            return "L"
        return "M"

    return "M"
