#!/usr/bin/env python3
"""
CSCAN - Generator Config Scanner
=================================
Cukup taruh skrip ini di direktori kerja (dhimaz/josh1/josh2), jalankan,
masukkan direktori yang mau discan -- skrip menulis *_config.json dengan
skema yang BENAR untuk scanner terkait (ketiganya beda skema, sudah
diverifikasi terhadap kode ep_scanner_FIXED.py/sc_scanner_fixed.py/
tr_scanner_active.py).

MODE INTERAKTIF (tanpa argumen):
  python generate_scanner_config.py

MODE LANGSUNG (satu baris, cocok utk dipakai ulang tiap sesi):
  python generate_scanner_config.py --module ep --paths "C:\\cscan\\assets" "C:\\CSCAN-Test"
  python generate_scanner_config.py --module sc --paths "C:\\cscan\\corpus"
  python generate_scanner_config.py --module tr --targets 192.168.102.237:8444:internal 192.168.102.237:8443:internal

Selalu menulis TEPAT SATU file config per modul (ep_config.json /
sc_config.json / tr_config.json) di direktori saat ini, kecuali --output
diisi path lain.
"""

import sys
import json
import platform
import argparse
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"


# =====================================================================
# HELPER TAMPILAN
# =====================================================================
def header(title):
    print(f"\n=== {title} ===")

def check_path(p):
    exists = Path(p).exists()
    tag = "[ADA]" if exists else "[BELUM ADA -- akan tetap ditulis ke config, buat direktorinya sebelum scan]"
    print(f"  - {p} {tag}")
    return exists


# =====================================================================
# INPUT INTERAKTIF
# =====================================================================
def prompt_paths(label):
    print(f"\nMasukkan direktori {label} satu per satu.")
    print("(Enter kosong untuk selesai)")
    paths = []
    i = 1
    while True:
        p = input(f"  Direktori #{i} > ").strip()
        if not p:
            break
        paths.append(p)
        i += 1
    return paths

def prompt_targets():
    print("\nMasukkan target TLS satu per satu, format: host:port:kategori")
    print("kategori: internal / external (default internal). Contoh: 192.168.102.237:8443:internal")
    print("(Enter kosong untuk selesai)")
    targets = []
    i = 1
    while True:
        raw = input(f"  Target #{i} > ").strip()
        if not raw:
            break
        parts = raw.split(":")
        host = parts[0]
        port = int(parts[1]) if len(parts) > 1 and parts[1] else 443
        category = parts[2] if len(parts) > 2 and parts[2] else "internal"
        targets.append({"domain": host, "port": port, "category": category})
        i += 1
    return targets


# =====================================================================
# BUILDER SKEMA PER MODUL (diverifikasi thd load_config() masing² scanner)
# =====================================================================
def build_ep_config(paths):
    """Skema ep_scanner_FIXED.py: scan_paths.{windows,linux} sbg dict."""
    os_key = "windows" if IS_WINDOWS else "linux"
    other_key = "linux" if IS_WINDOWS else "windows"
    return {
        "scan_paths": {os_key: paths, other_key: []},
        "exclude_dirs": {os_key: [], other_key: []},
    }

def build_sc_config(paths):
    """Skema sc_scanner_fixed.py: scan_paths sbg list datar."""
    return {
        "scan_paths": paths,
        "exclude_dirs": [],
        "exclude_files": [],
        "lang_filter": None,
    }

def build_tr_config(targets):
    """Skema tr_scanner_active.py: domains sbg list of dict."""
    return {
        "domains": targets,
        "exclude_domains": [],
    }


MODULE_INFO = {
    "ep": {"filename": "ep_config.json", "label": "direktori aset endpoint (sertifikat, kunci, PFX, dst.)"},
    "sc": {"filename": "sc_config.json", "label": "direktori korpus/proyek source code"},
    "tr": {"filename": "tr_config.json", "label": None},  # TR pakai target, bukan direktori
}


# =====================================================================
# MAIN
# =====================================================================
def run_interactive():
    header("CSCAN Config Generator")
    print(f"OS terdeteksi: {platform.system()}")
    print("\nPilih modul scanner:")
    print("  1. EP (Endpoint)")
    print("  2. SC (Source Code)")
    print("  3. TR (Traffic)")
    choice = input("Pilihan [1-3] > ").strip()
    module = {"1": "ep", "2": "sc", "3": "tr"}.get(choice)
    if module is None:
        print("Pilihan tidak valid. Keluar.")
        sys.exit(1)

    if module in ("ep", "sc"):
        paths = prompt_paths(MODULE_INFO[module]["label"])
        if not paths:
            print("Tidak ada direktori dimasukkan. Keluar tanpa menulis config.")
            sys.exit(1)
        header("Verifikasi direktori")
        for p in paths:
            check_path(p)
        cfg = build_ep_config(paths) if module == "ep" else build_sc_config(paths)
    else:
        targets = prompt_targets()
        if not targets:
            print("Tidak ada target dimasukkan. Keluar tanpa menulis config.")
            sys.exit(1)
        cfg = build_tr_config(targets)

    write_config(module, cfg, output=None)

def run_direct(args):
    module = args.module
    if module in ("ep", "sc"):
        if not args.paths:
            print(f"--module {module} butuh --paths <dir1> [dir2 ...]")
            sys.exit(1)
        header("Verifikasi direktori")
        for p in args.paths:
            check_path(p)
        cfg = build_ep_config(args.paths) if module == "ep" else build_sc_config(args.paths)
    else:
        if not args.targets:
            print("--module tr butuh --targets host:port:kategori [...]")
            sys.exit(1)
        targets = []
        for raw in args.targets:
            parts = raw.split(":")
            host = parts[0]
            port = int(parts[1]) if len(parts) > 1 and parts[1] else 443
            category = parts[2] if len(parts) > 2 and parts[2] else "internal"
            targets.append({"domain": host, "port": port, "category": category})
        cfg = build_tr_config(targets)

    write_config(module, cfg, output=args.output)

def write_config(module, cfg, output):
    filename = output or MODULE_INFO[module]["filename"]
    out_path = Path(filename)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)

    header(f"{out_path.name} berhasil ditulis")
    print(json.dumps(cfg, indent=2, ensure_ascii=False))
    print(f"\nLokasi: {out_path.resolve()}")


def main():
    parser = argparse.ArgumentParser(description="CSCAN - Generator config scanner (satu file per jalan)")
    parser.add_argument("--module", choices=["ep", "sc", "tr"], help="Modul scanner target")
    parser.add_argument("--paths", nargs="+", help="Direktori yang akan discan (utk modul ep/sc)")
    parser.add_argument("--targets", nargs="+", help="Target host:port:kategori (utk modul tr)")
    parser.add_argument("--output", help="Nama/lokasi file output (default: <modul>_config.json di direktori saat ini)")
    args = parser.parse_args()

    if args.module:
        run_direct(args)
    else:
        run_interactive()


if __name__ == "__main__":
    main()
