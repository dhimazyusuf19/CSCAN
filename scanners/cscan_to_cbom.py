#!/usr/bin/env python3
"""
cscan_to_cbom.py — Konverter log CSCAN (EP/TR/SC) -> CBOM CycloneDX 1.7.

TUJUAN
------
Mengubah baris log pipe-delimited yang dihasilkan build_log() pada
ep_scanner.py / tr_scanner_active.py / sc_scanner_fixed.py menjadi satu
dokumen CBOM (Cryptography Bill of Materials) sesuai skema resmi
CycloneDX v1.7 (bomFormat=CycloneDX, specVersion=1.7, component
type="cryptographic-asset").

KEPUTUSAN DESAIN PENTING (dokumentasikan di BAB IV, jangan didiamkan)
----------------------------------------------------------------------
1. ST/QR/SEV BUKAN field native CycloneDX. CycloneDX tidak punya konsep
   "status daur-hidup NIST 800-131A" atau "risiko kuantum biner
   QS/QV/QU" sebagai field terstruktur di cryptoProperties. Field yang
   namanya mirip, `nistQuantumSecurityLevel`, adalah level keamanan PQC
   1-5 (kategori keamanan NIST utk parameter PQC) -- SEMANTIKANYA BEDA
   dan TIDAK setara dengan QR milik CSCAN. Memaksakan QR ke field itu
   adalah override semantik yang salah dan akan menyesatkan tool CBOM
   pihak ketiga (mis. CBOMkit-viewer) yang membaca field itu apa adanya.
   -> ST/QR/SEV dipetakan ke `properties` generik (mekanisme ekstensi
      resmi CycloneDX untuk metadata custom), dengan namespace "cscan:".
      Ini konsisten dengan cara IBM CBOM/CycloneDX menyarankan vendor
      menambahkan atribut tambahan tanpa merusak interoperabilitas.

2. `classicalSecurityLevel` (field NATIVE CycloneDX, satuan: bit
   keamanan klasik efektif) DIISI dari CLASSICAL_BITS di
   cscan_classify.py -- bukan tabel baru. Ini menjaga prinsip "sumber
   klasifikasi tunggal": konverter CBOM tidak boleh menjadi sumber
   kedua yang independen dari cscan_classify.py / cscan_dictionary.json.

3. Primitive (`algorithmProperties.primitive`) untuk kunci asimetris
   (RSA/DSA/EC/DH) TIDAK SELALU bisa ditentukan pasti dari log CSCAN,
   karena scanner tidak selalu tahu apakah kunci dipakai untuk
   signature, key-agreement, atau pke murni tanpa konteks pemanggilan.
   Heuristik dipakai (lihat PRIMITIVE_HINT) dan HARUS ditandai sebagai
   [PERLU VERIFIKASI] di BAB IV/V jika dipakai untuk klaim akurasi CBOM
   -- ini bukan kesalahan implementasi, tapi keterbatasan yang jujur
   diakui, konsisten dengan gaya pelaporan proyek ini.

4. Deduplikasi: aset yang identik (nama algoritma+ukuran, atau sertifikat
   dengan fingerprint SPKI yang sama) MUNCUL SATU KALI di BOM akhir,
   bukan sekali per baris log. CBOM adalah inventaris aset, bukan log
   event. Deduplikasi memakai bom-ref sebagai kunci.

5. Baris log yang tidak bisa diparse (format tak dikenal, atau field
   NODATA/UNK dominan) TIDAK membuat konverter gagal total -- baris
   dilewati dan dihitung di ringkasan akhir (skip_count), konsisten
   dengan prinsip "tidak ada temuan yang membuat pipeline berhenti".

CARA PAKAI
----------
    python3 cscan_to_cbom.py --input wazuh_alerts.log --output cbom.json
    # atau dari beberapa file / stdin:
    cat ep.log tr.log sc.log | python3 cscan_to_cbom.py --output cbom.json
"""
import argparse
import json
import re
import sys
import uuid
from datetime import datetime, timezone

from cscan_classify import CLASSICAL_BITS, BROKEN_PRIMITIVES

CBOM_SPEC_VERSION = "1.7"

# ---------------------------------------------------------------------
# Heuristik primitive untuk keluarga algoritma asimetris.
# Ditandai eksplisit sebagai heuristik, bukan fakta pasti dari log.
# ---------------------------------------------------------------------
PRIMITIVE_HINT = {
    "RSA": "unknown",     # RSA bisa signature ATAU pke; log tidak selalu bisa bedakan
    "DSA": "signature",   # DSA hanya dipakai untuk signature (tak ada mode enkripsi standar)
    "EC": "unknown",      # bisa ECDSA (signature) atau ECDH (keyagree)
    "ECDH": "keyagree",
    "DH": "keyagree",
    "ED25519": "signature",
    "ED448": "signature",
}

HASH_NAMES = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512",
              "sha3_256", "sha3_512", "blake2b", "blake2s", "ripemd160"}

SYMMETRIC_BLOCK_NAMES = {"AES", "DES", "3DES", "TDES", "BLOWFISH", "RC2",
                          "RC5", "CAMELLIA", "SM4"}
SYMMETRIC_STREAM_NAMES = {"RC4", "CHACHA20", "SALSA20"}


# =====================================================================
# PARSING BARIS LOG
# =====================================================================
def parse_line(line):
    """
    Parse satu baris CSCAN|MOD:...|... menjadi dict {field: value}.
    Mengembalikan None bila baris bukan format CSCAN yang dikenal.
    """
    line = line.strip()
    if not line.startswith("CSCAN|"):
        return None
    fields = {}
    for part in line.split("|"):
        if ":" not in part:
            continue
        key, _, val = part.partition(":")
        fields[key] = val
    if "MOD" not in fields:
        return None
    return fields


# =====================================================================
# BOM-REF & DEDUP
# =====================================================================
_BAD_SIZE_VALUES = {"NODATA", "UNK", "None", None, ""}


def bomref_algorithm(alg_name, size=None, disambiguator=None):
    """
    [PERBAIKAN BUG] Sebelumnya bom-ref HANYA dari (alg_name, size), tanpa
    lokasi. Akibatnya dua TEMUAN BERBEDA (file/baris/modul berbeda) yang
    kebetulan punya algoritma+ukuran yang SAMA akan memakai bom-ref yang
    SAMA -> di `components` (dict biasa, keyed by ref) salah satu MENIMPA
    yang lain, dan yang tertimpa HILANG TOTAL dari CBOM tanpa jejak/log.
    Terbukti lewat pengujian terisolasi: 3 temuan SHA256 di 3 file
    berbeda -> hanya 1 komponen tersisa di CBOM.

    `disambiguator` (modul:lokasi:baris) membuat bom-ref unik PER INSTANS
    fisik aset, sesuai tujuan inventarisasi BAB III/IV (bukan sekadar
    "algoritma apa saja yang ada", tapi "di mana saja algoritma itu ada").
    Ini TIDAK mengganggu korelasi lintas-lapis EP<->TR, karena korelasi
    itu memakai SPKI fingerprint pada bomref_certificate/bomref_key,
    bukan bom-ref algoritma ini.
    """
    if size not in _BAD_SIZE_VALUES and str(size) not in _BAD_SIZE_VALUES:
        base = f"crypto/algorithm/{alg_name}@{size}"
    else:
        base = f"crypto/algorithm/{alg_name}"
    if disambiguator and disambiguator not in ("NODATA:NODATA:NODATA", "::"):
        return f"{base}#{disambiguator}"
    return base


def bomref_certificate(fpr, subject):
    ident = fpr if fpr and fpr != "NODATA" else re.sub(r"\W+", "_", subject or "unknown")
    return f"crypto/certificate/{ident}"


def bomref_key(fpr, alg_name, size):
    ident = fpr if fpr and fpr != "NODATA" else f"{alg_name}-{size}"
    return f"crypto/key/{ident}"


def bomref_protocol(name, version):
    return f"crypto/protocol/{name}@{version}"


# =====================================================================
# KONVERSI SATU ENTRI ALGORITMA -> component CBOM
# =====================================================================
def make_algorithm_component(alg_name, family, size, st, qr, sev, extra_props):
    bits = CLASSICAL_BITS.get((family, int(size))) if (family and size and str(size).isdigit()) else None
    primitive = "hash" if alg_name.lower() in HASH_NAMES else PRIMITIVE_HINT.get(family, "unknown")
    if family in SYMMETRIC_BLOCK_NAMES:
        primitive = "blockcipher"
    elif family in SYMMETRIC_STREAM_NAMES:
        primitive = "streamcipher"

    algo_props = {"primitive": primitive}
    if size and str(size) not in ("NODATA", "UNK", "None"):
        algo_props["parameterSetIdentifier"] = str(size)
    if bits is not None:
        algo_props["classicalSecurityLevel"] = bits

    # Disambiguator lokasi -- lihat catatan [PERBAIKAN BUG] di bomref_algorithm().
    _p = {p["name"]: p["value"] for p in extra_props}
    _loc = _p.get("cscan:source_path") or _p.get("cscan:domain") or "NODATA"
    _line = _p.get("cscan:line", "NODATA")
    _mod = _p.get("cscan:module", "NODATA")
    bom_ref = bomref_algorithm(alg_name, size, disambiguator=f"{_mod}:{_loc}:{_line}")
    props = [
        {"name": "cscan:st", "value": st},
        {"name": "cscan:qr", "value": qr},
        {"name": "cscan:sev", "value": sev},
    ]
    props.extend(extra_props)

    return bom_ref, {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": alg_name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algo_props,
        },
        "properties": props,
    }


def make_certificate_component(subject, issuer, not_after, fpr, subject_pubkey_ref, extra_props):
    """
    CATATAN KETERBATASAN [PERLU VERIFIKASI, dokumentasikan di BAB IV/V]:
    EP/TR scanner MEMBACA cert.signature_hash_algorithm (algoritma tanda
    tangan sertifikat, mis. SHA256), tapi hanya memakainya untuk
    memperberat SEV agregat -- namanya TIDAK PERNAH diemisi sebagai
    field log terpisah (lihat build_log() di tr_scanner_active.py /
    ep_scanner.py). Akibatnya `signatureAlgorithmRef` CBOM TIDAK BISA
    diisi dari log yang ada sekarang tanpa menebak, dan sengaja
    dikosongkan di sini -- bukan diisi dari ALG milik subject public
    key, yang secara semantik adalah komponen berbeda (kunci publik
    subjek != algoritma tanda tangan penerbit). `subjectPublicKeyRef`
    diisi karena itu identitas kunci publik subjek yang benar-benar
    dikenali scanner.
    """
    bom_ref = bomref_certificate(fpr, subject)
    cert_props = {
        "subjectName": subject if subject not in ("NODATA", None) else None,
        "issuerName": issuer if issuer not in ("NODATA", None) else None,
        "notValidAfter": not_after if not_after not in ("NODATA", None) else None,
        "certificateFormat": "X.509",
    }
    if subject_pubkey_ref:
        cert_props["subjectPublicKeyRef"] = subject_pubkey_ref
    cert_props = {k: v for k, v in cert_props.items() if v is not None}

    return bom_ref, {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": subject if subject not in ("NODATA", None) else bom_ref,
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": cert_props,
        },
        "properties": extra_props,
    }


def make_key_component(alg_ref, family, size, fpr, extra_props):
    bom_ref = bomref_key(fpr, family, size)
    key_props = {"type": "public-key"}
    if size and str(size).isdigit():
        key_props["size"] = int(size)
    if alg_ref:
        key_props["algorithmRef"] = alg_ref
    return bom_ref, {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": f"{family}-{size}" if family and size else bom_ref,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": key_props,
        },
        "properties": extra_props,
    }


def make_protocol_component(tls_version, cipher_name, cipher_alg_refs, cert_ref, extra_props):
    bom_ref = bomref_protocol("TLS", tls_version)
    proto_props = {
        "type": "tls",
        "version": tls_version,
    }
    if cipher_name and cipher_name != "NODATA":
        cs = {"name": cipher_name}
        if cipher_alg_refs:
            cs["algorithms"] = cipher_alg_refs
        proto_props["cipherSuites"] = [cs]
    if cert_ref:
        proto_props["cryptoRefArray"] = [cert_ref]
    return bom_ref, {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": tls_version if tls_version else "TLS",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": proto_props,
        },
        "properties": extra_props,
    }


# =====================================================================
# PER-MODUL: EP / TR / SC
# =====================================================================
def common_props(f):
    return [
        {"name": "cscan:module", "value": f.get("MOD", "UNK")},
        {"name": "cscan:host_id", "value": f.get("HID", "NODATA")},
        {"name": "cscan:timestamp", "value": f.get("TS", "NODATA")},
    ]


def handle_ep(f, components):
    alg = f.get("ALG", "UNK")
    kl = f.get("KL", "NODATA")
    st, qr, sev = f.get("ST", "UNK"), f.get("QR", "QU"), f.get("SEV", "M")
    if alg in ("UNK", "NODATA", ""):
        return
    # [PERBAIKAN] Properti klasifikasi juga dibawa ke komponen non-algoritma
    # (certificate/key/protocol). Sebelumnya hanya komponen algorithm yang
    # memuat cscan:st/qr/sev, sehingga evaluasi & rule Wazuh tidak bisa
    # membaca klasifikasi dari komponen lain.
    cls_props = [
        {"name": "cscan:st", "value": st},
        {"name": "cscan:qr", "value": qr},
        {"name": "cscan:sev", "value": sev},
    ]
    props = common_props(f) + [
        {"name": "cscan:source_path", "value": f.get("FP", "NODATA")},
        {"name": "cscan:file_type", "value": f.get("FT", "NODATA")},
    ]
    family = re.sub(r"\d+$", "", alg) if alg not in HASH_NAMES else alg
    ref, comp = make_algorithm_component(alg, family, kl, st, qr, sev, props)
    components[ref] = comp

    iss, sub, exp = f.get("ISS", "NODATA"), f.get("SUB", "NODATA"), f.get("EXP", "NODATA")
    # [PERBAIKAN] Komponen certificate hanya bila ADA issuer (ISS).
    # Temuan SSHCFG mengisi SUB dengan nama direktif (CIPHERS/MACS/
    # KEXALGORITHMS/...) tanpa ISS -- itu BUKAN sertifikat; sebelumnya
    # setiap direktif SSH menghasilkan komponen certificate palsu.
    if iss != "NODATA":
        # `ref` = bom-ref komponen algoritma (ALG/KL milik EP). EP tidak
        # memisahkan entitas "kunci publik sertifikat" dari entitas
        # "algoritma", jadi ref algoritma dipakai langsung sbg
        # subjectPublicKeyRef -- pendekatan lebih sederhana dari TR
        # (yang punya komponen key terpisah), cukup untuk level skripsi
        # tapi didokumentasikan sbg penyederhanaan, bukan disamarkan.
        fpr = f.get("FPR", "NODATA")
        cref, ccomp = make_certificate_component(sub, iss, exp, fpr, ref, props + cls_props)
        components[cref] = ccomp


# [FP-FIX] Klasifikasi komponen protocol menurut VERSInya (NIST SP 800-52r2).
# QR=QS utk TLS1.3: negosiasi versi bukan materi rentan-kuantum; kerentanan
# kuantum melekat pada sertifikat/kunci yang dinilai di komponen lain.
_VER_CLS = {
    "TLS13": ("ACC", "QS", "I"),
    "TLS12": ("ACC", "QV", "M"),
    "TLS11": ("DEP", "QV", "C"),
    "TLS10": ("DEP", "QV", "C"),
    "SSL3":  ("DEP", "QV", "C"),
    "SSL2":  ("DEP", "QV", "C"),
}

def handle_tr(f, components):
    alg = f.get("ALG", "UNK")
    kl = f.get("KL", "NODATA")
    st, qr, sev = f.get("ST", "UNK"), f.get("QR", "QU"), f.get("SEV", "M")
    # [PERBAIKAN] Properti klasifikasi juga dibawa ke komponen non-algoritma
    # (certificate/key/protocol). Sebelumnya hanya komponen algorithm yang
    # memuat cscan:st/qr/sev, sehingga evaluasi & rule Wazuh tidak bisa
    # membaca klasifikasi dari komponen lain.
    cls_props = [
        {"name": "cscan:st", "value": st},
        {"name": "cscan:qr", "value": qr},
        {"name": "cscan:sev", "value": sev},
    ]
    props = common_props(f) + [
        {"name": "cscan:domain", "value": f.get("DOM", "NODATA")},
        {"name": "cscan:ip", "value": f.get("IP", "NODATA")},
    ]
    key_ref = None
    if alg not in ("UNK", "NODATA", ""):
        family = re.sub(r"\d+$", "", alg)
        aref, acomp = make_algorithm_component(alg, family, kl, st, qr, sev, props)
        components[aref] = acomp
        fpr = f.get("FPR", "NODATA")
        kref, kcomp = make_key_component(aref, family, kl, fpr, props + cls_props)
        components[kref] = kcomp
        key_ref = kref

    iss, sub, exp = f.get("ISS", "NODATA"), f.get("SUB", "NODATA"), f.get("EXP", "NODATA")
    cert_ref = None
    if iss != "NODATA" or sub != "NODATA":
        fpr = f.get("FPR", "NODATA")
        cref, ccomp = make_certificate_component(sub, iss, exp, fpr, key_ref, props + cls_props)
        components[cref] = ccomp
        cert_ref = cref

    ver, cs = f.get("VER", "NODATA"), f.get("CS", "NODATA")
    if ver != "NODATA":
        cipher_refs = [key_ref] if key_ref else []
        v_st, v_qr, v_sev = _VER_CLS.get(ver, (st, qr, sev))
        ver_cls_props = [
            {"name": "cscan:st", "value": v_st},
            {"name": "cscan:qr", "value": v_qr},
            {"name": "cscan:sev", "value": v_sev},
        ]
        pref, pcomp = make_protocol_component(ver, cs, cipher_refs, cert_ref, props + ver_cls_props)
        components[pref] = pcomp


def handle_sc(f, components):
    alg = f.get("ALG", "UNK")
    kl = f.get("KL", "NODATA")
    st, qr, sev = f.get("ST", "UNK"), f.get("QR", "QU"), f.get("SEV", "M")
    if alg in ("UNK", "NODATA", ""):
        return
    props = common_props(f) + [
        {"name": "cscan:source_path", "value": f.get("FP", "NODATA")},
        {"name": "cscan:function", "value": f.get("FN", "NODATA")},
        {"name": "cscan:language", "value": f.get("LANG", "NODATA")},
        {"name": "cscan:line", "value": f.get("LINE", "NODATA")},
        {"name": "cscan:issue", "value": f.get("ISSUE", "NOISSUE")},
    ]
    family = re.sub(r"\d+$", "", alg) if alg not in HASH_NAMES else alg
    ref, comp = make_algorithm_component(alg, family, kl, st, qr, sev, props)
    components[ref] = comp


HANDLERS = {"EP": handle_ep, "TR": handle_tr, "SC": handle_sc}


# =====================================================================
# MAIN
# =====================================================================
def convert(lines):
    components = {}
    skipped = 0
    processed = 0
    for line in lines:
        f = parse_line(line)
        if f is None:
            skipped += 1
            continue
        handler = HANDLERS.get(f.get("MOD"))
        if handler is None:
            skipped += 1
            continue
        handler(f, components)
        processed += 1

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": "CSCAN",
                "description": "Cryptographic asset discovery, hasil konversi log EP/TR/SC menjadi CBOM.",
            },
            "properties": [
                {"name": "cscan:lines_processed", "value": str(processed)},
                {"name": "cscan:lines_skipped", "value": str(skipped)},
            ],
        },
        "components": list(components.values()),
    }
    return bom, processed, skipped


def main():
    ap = argparse.ArgumentParser(description="Konversi log CSCAN (EP/TR/SC) menjadi CBOM CycloneDX 1.7")
    ap.add_argument("--input", "-i", nargs="*", default=None,
                     help="Path file log (bisa lebih dari satu). Default: baca dari stdin.")
    ap.add_argument("--output", "-o", default="cbom.json", help="Path file output CBOM JSON")
    args = ap.parse_args()

    if args.input:
        lines = []
        for path in args.input:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines.extend(fh.readlines())
    else:
        lines = sys.stdin.readlines()

    bom, processed, skipped = convert(lines)

    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2, ensure_ascii=False)

    print(f"[cscan_to_cbom] {processed} baris diproses, {skipped} baris dilewati "
          f"(format tak dikenal / bukan CSCAN).")
    print(f"[cscan_to_cbom] {len(bom['components'])} komponen unik (setelah dedup) ditulis ke {args.output}")


if __name__ == "__main__":
    main()
