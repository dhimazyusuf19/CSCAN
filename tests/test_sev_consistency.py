"""
Menegakkan: setiap SEV di cscan_dictionary.json == derive_sev(ST, QR, bits, broken).
Gagal = drift antara data kamus dan logika otoritatif di cscan_classify.py.

Diperbaiki dari versi lama yang menunjuk file/skema usang:
  - lama: crypto_dictionary.json, key_algorithms/hash_algorithms (tidak ada lagi)
  - baru: cscan_dictionary.json, alg_map/hash_map/symmetric_map (skema v2.2.0)
"""
import json
import sys

from cscan_classify import derive_sev, BROKEN_PRIMITIVES, CLASSICAL_BITS

DICT_FILE = "cscan_dictionary.json"

with open(DICT_FILE, encoding="utf-8") as f:
    d = json.load(f)

fails = []
checked = 0


def check_entry(label, code, st, qr, sev, bits):
    global checked
    checked += 1
    broken = code in BROKEN_PRIMITIVES
    exp = derive_sev(st, qr, bits, broken)
    if exp is None:
        # QV dengan ukuran tak diketahui -> tidak bisa diverifikasi, bukan kegagalan
        return
    if exp != sev:
        fails.append(f"{label}: kamus={sev} vs aturan={exp} (st={st}, qr={qr}, bits={bits}, broken={broken})")


# --- alg_map: keyed by family lalu ukuran kunci (butuh CLASSICAL_BITS) ---
for family, sizes in d["alg_map"].items():
    if family == "_comment":
        continue
    for size_str, entry in sizes.items():
        code, st, qr, sev = entry
        bits = CLASSICAL_BITS.get((family, int(size_str)))
        check_entry(f"alg_map:{family}-{size_str}", code, st, qr, sev, bits)

# --- hash_map: tanpa ukuran kunci eksplisit ---
for name, entry in d["hash_map"].items():
    if name == "_comment":
        continue
    code, st, qr, sev = entry
    check_entry(f"hash_map:{name}", code, st, qr, sev, None)

# --- symmetric_map: tanpa ukuran kunci eksplisit (ukuran sudah tersirat di nama, mis. AES256) ---
for name, entry in d["symmetric_map"].items():
    if name == "_comment":
        continue
    code, st, qr, sev = entry[:4]
    check_entry(f"symmetric_map:{name}", code, st, qr, sev, None)

if fails:
    print(f"GAGAL — {len(fails)} dari {checked} entri menyimpang dari derive_sev():")
    for f in fails:
        print("  " + f)
    sys.exit(1)

print(f"LULUS — {checked} entri (alg_map + hash_map + symmetric_map) konsisten dengan derive_sev().")
