#!/usr/bin/env python3
"""
score_against_manifest.py — Bandingkan CBOM keluaran CSCAN terhadap MANIFEST.csv.

Menegakkan pemisahan yang ditetapkan di III.3.5 (Metode Evaluasi):
  (a) METRIK DETEKSI  : precision, recall, F1 dihitung atas SELURUH
                        positif ground-truth (apakah asetnya ditemukan
                        sama sekali) -- TIDAK peduli benar/salah label.
  (b) METRIK KLASIFIKASI: akurasi ST/QR/SEV (+ confusion matrix per
                        dimensi) dihitung HANYA atas true positive
                        (aset yang sudah pasti ditemukan).
Mencampur keduanya mengaburkan sumber kesalahan (deteksi vs klasifikasi)
-- lihat catatan metodologis di BAB III.

DUA PARAMETER YANG MASIH [PERLU KEPUTUSAN] (Anda, bukan skrip ini):
  1. --line-tolerance : toleransi pencocokan baris utk entri SC.
                         Default 0 (pencocokan persis). Set >0 jika
                         Anda memutuskan toleransi ±N baris.
  2. Komposisi korpus (sintetis vs sintetis+OSS nyata) TIDAK memengaruhi
     skrip ini secara langsung, tapi memengaruhi ISI MANIFEST.csv yang
     jadi input -- keputusan itu tetap ada di tangan Anda, bukan skrip.

CATATAN PENCOCOKAN ENTRI NEGATIF (entry_type/true_alg == NONE):
  Entri manifest dengan true_alg="NONE" adalah baris ground-truth
  "seharusnya tidak ada finding". Entri ini TIDAK dihitung sbg positif
  ground-truth pada precision/recall (karena bukan aset), tapi setiap
  finding CSCAN yang bersinggungan dengan file+line entri ini otomatis
  dihitung sbg false positive terpisah (false_positive_on_negative).

EVALUASI PER MODUL (--module {EP,TR,SC}) [PENAMBAHAN]
-------------------------------------------------------
  Tanpa --module: perilaku LAMA, metrik GABUNGAN atas seluruh manifest
    (EP+TR+SC bersama). Ini yang dipakai utk klaim tingkat SISTEM (RQ3),
    karena kebaruan CSCAN ada pada integrasi lintas-lapis -- metrik
    gabungan tidak boleh dihilangkan dari BAB V hanya karena versi
    per-modul tersedia.

  Dengan --module SC (atau EP / TR): filter DUA SISI, bukan satu sisi:
    (a) manifest difilter ke baris dengan id berawalan "SC-" (konvensi
        penamaan id, BUKAN kolom baru pada skema manifest III.3.5);
    (b) temuan CBOM difilter ke properti `cscan:module` == "SC", yang
        diisi langsung dari field MOD pada log build_log() tiap
        scanner -- bukan tebakan/heuristik.
    Tanpa (b), false positive dari modul lain akan ikut dibebankan ke
    modul yang sedang dievaluasi -- itu justru membuat metrik TIDAK adil,
    kebalikan dari tujuan permintaan fitur ini.

  HARD GUARD: bila --module diberikan dan tidak ada satu pun baris
    manifest yang cocok konvensi "<MODULE>-*", skrip BERHENTI dengan
    error (bukan melanjutkan dengan himpunan kosong yang secara diam-diam
    menghasilkan precision/recall "nan" yang terlihat valid). Ini
    menutup kelas bug yang sama dengan kasus TEMPLATE_REPLACE.

CARA PAKAI
----------
    # Metrik gabungan (klaim tingkat sistem, RQ3)
    python3 score_against_manifest.py \\
        --manifest MANIFEST.csv \\
        --cbom cbom.json \\
        --line-tolerance 0

    # Metrik per modul (diagnosis sumber error, BAB V pembahasan)
    python3 score_against_manifest.py \\
        --manifest MANIFEST_safe.csv \\
        --cbom cbom_safe.json \\
        --module SC \\
        --line-tolerance 2
"""
import argparse
import csv
import json
import sys
from collections import defaultdict


VALID_MODULES = ("EP", "TR", "SC")


def infer_module_from_id(entry_id):
    """
    Modul disimpulkan dari KONVENSI PENAMAAN id ('EP-...', 'TR-...',
    'SC-...'), bukan dari kolom baru. Skema 11-kolom manifest (III.3.5)
    tidak diubah. Baris dengan id yang tidak mengikuti konvensi ini
    akan dikembalikan sebagai None -- caller WAJIB menganggapnya sebagai
    baris yang tidak dapat diatribusi ke modul mana pun.
    """
    prefix = entry_id.split("-", 1)[0].strip().upper() if entry_id else ""
    return prefix if prefix in VALID_MODULES else None


def load_manifest(path, module=None):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    if module:
        module = module.strip().upper()
        if module not in VALID_MODULES:
            sys.exit(f"[ERROR] --module '{module}' tidak dikenal. Pilih salah satu: {VALID_MODULES}.")
        matched = [r for r in rows if infer_module_from_id(r.get("id", "")) == module]
        unattributed = [r["id"] for r in rows if infer_module_from_id(r.get("id", "")) is None]
        if unattributed:
            print(f"[PERINGATAN] {len(unattributed)} baris manifest tidak mengikuti konvensi "
                  f"id '<MODUL>-...' sehingga tidak diikutsertakan pada evaluasi --module: "
                  f"{unattributed[:10]}{' ...' if len(unattributed) > 10 else ''}", file=sys.stderr)
        if not matched:
            sys.exit(f"[ERROR HARD GUARD] Tidak ada baris manifest dengan id berawalan "
                      f"'{module}-'. Filter --module TIDAK dijalankan dengan himpunan kosong "
                      f"(itu akan menghasilkan metrik 'nan' yang menyesatkan). Periksa penamaan "
                      f"id pada {path}.")
        rows = matched

    positives = [r for r in rows if r["true_alg"].strip().upper() != "NONE"]
    negatives = [r for r in rows if r["true_alg"].strip().upper() == "NONE"]
    return positives, negatives


def load_cbom_findings(path, module=None):
    """
    Ekstrak "temuan" dari CBOM: setiap komponen cryptographic-asset,
    beserta metadata provenance (cscan:module, cscan:source_path /
    cscan:domain, cscan:line, ST/QR/SEV) dari properties.

    `cscan:module` diisi cscan_to_cbom.py langsung dari field MOD pada
    log build_log() tiap scanner (EP/TR/SC) -- SUMBER PASTI, bukan
    inferensi dari nama file atau path. Filter --module memakai field
    ini, bukan menebak dari source_path, agar penyaringan andal bahkan
    bila EP dan SC kelak memindai path yang bertumpang tindih.
    """
    with open(path, encoding="utf-8") as f:
        bom = json.load(f)
    findings = []
    skipped_other_module = 0
    for comp in bom.get("components", []):
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        comp_module = props.get("cscan:module", "UNK")
        if module and comp_module.strip().upper() != module.strip().upper():
            skipped_other_module += 1
            continue
        # [PERUBAHAN EVALUASI] HANYA komponen algorithm/protocol yang dinilai
        # sebagai temuan deteksi. Komponen certificate & related-crypto-material
        # adalah inventaris ikutan yang memang benar diterbitkan CBOM (CycloneDX),
        # tetapi baris ground-truth manifest merepresentasikan ALGORITMA/PROTOKOL,
        # sehingga menghitung komponen ikutan sbg FP menyesatkan (BAB IV).
        if comp.get("cryptoProperties", {}).get("assetType") not in ("algorithm", "protocol"):
            continue
        findings.append({
            "name": comp.get("name"),
            "asset_type": comp.get("cryptoProperties", {}).get("assetType"),
            "module": comp_module,
            "st": props.get("cscan:st", "UNK"),
            "qr": props.get("cscan:qr", "QU"),
            "sev": props.get("cscan:sev", "M"),
            "source_path": props.get("cscan:source_path") or props.get("cscan:domain"),
            "line": props.get("cscan:line"),
        })
    if module and skipped_other_module:
        print(f"[INFO] {skipped_other_module} komponen CBOM dari modul lain dikeluarkan "
              f"dari perbandingan (evaluasi dibatasi --module {module}).", file=sys.stderr)
    return findings


def alg_matches(manifest_alg, finding_name):
    """
    Pencocokan nama algoritma antara manifest (mis. 'RSA-2048') dan
    komponen CBOM (mis. 'RSA2048'). Normalisasi longgar: hilangkan
    tanda baca, uppercase. Ini SEDERHANA (substring/exact setelah
    normalisasi) -- jika korpus Anda punya nama yang lebih beragam,
    perketat/perlonggar sesuai kebutuhan dan DOKUMENTASIKAN aturannya
    di BAB IV, karena aturan pencocokan memengaruhi validitas metrik.
    """
    a = manifest_alg.upper().replace("-", "").replace("_", "").replace(" ", "")
    b = (finding_name or "").upper().replace("-", "").replace("_", "").replace(" ", "")
    return a == b or a in b or b in a


def match_positive(entry, findings, line_tolerance, used_ids=None):
    """Cari finding yang cocok utk satu baris ground-truth positif.

    [PERBAIKAN] Pencocokan kini 1-ke-1: finding yang sudah dipasangkan ke
    baris ground-truth lain (used_ids) tidak dipakai lagi. Tanpa ini, SATU
    finding dapat memuaskan BANYAK baris manifest sekaligus (inflasi TP)
    sementara finding kembarnya tetap terhitung false positive.
    """
    for f in findings:
        if used_ids and id(f) in used_ids:
            continue
        if not alg_matches(entry["true_alg"], f["name"]):
            continue
        if entry.get("file") and entry["file"] not in ("", "TEMPLATE_REPLACE"):
            if f["source_path"] and entry["file"] not in f["source_path"] and f["source_path"] not in entry["file"]:
                continue
        if entry.get("line") and f.get("line"):
            try:
                if abs(int(entry["line"]) - int(f["line"])) > line_tolerance:
                    continue
            except (ValueError, TypeError):
                pass
        return f
    return None


def score(manifest_path, cbom_path, line_tolerance, module=None):
    positives, negatives = load_manifest(manifest_path, module=module)
    findings = load_cbom_findings(cbom_path, module=module)

    tp, fn = [], []
    used_ids = set()
    for entry in positives:
        match = match_positive(entry, findings, line_tolerance, used_ids)
        if match:
            tp.append((entry, match))
            used_ids.add(id(match))
        else:
            fn.append(entry)

    matched_finding_ids = used_ids
    fp_general = [f for f in findings if id(f) not in matched_finding_ids]

    fp_on_negative = []
    for neg in negatives:
        for f in findings:
            if not neg.get("file") or not f["source_path"]:
                continue
            if neg["file"] not in f["source_path"] and f["source_path"] not in neg["file"]:
                continue
            # [PERBAIKAN BUG] Sebelumnya hanya mencocokkan FILE, sehingga
            # SATU temuan terhitung sbg false positive terhadap SEMUA
            # entri negatif pada file yang sama -- inflasi berlipat pada
            # baris "False Positive pada entri NEGATIF eksplisit". Kini
            # turut mencocokkan BARIS (toleransi sama dgn match_positive)
            # bila kedua sisi punya nomor baris. Entri negatif tanpa
            # baris (cakupan seluruh file, mis. "seluruh file ini bersih")
            # tetap dicocokkan hanya lewat file -- perilaku ini disengaja,
            # bukan bug, untuk kasus semacam itu.
            if neg.get("line") and f.get("line"):
                try:
                    if abs(int(neg["line"]) - int(f["line"])) > line_tolerance:
                        continue
                except (ValueError, TypeError):
                    pass
            fp_on_negative.append((neg, f))

    n_tp, n_fn, n_fp = len(tp), len(fn), len(fp_general)
    precision = n_tp / (n_tp + n_fp) if (n_tp + n_fp) else float("nan")
    recall = n_tp / (n_tp + n_fn) if (n_tp + n_fn) else float("nan")
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) and precision == precision and recall == recall and (precision + recall) > 0
          else float("nan"))

    dims = ["st", "qr", "sev"]
    confusion = {d: defaultdict(lambda: defaultdict(int)) for d in dims}
    correct = {d: 0 for d in dims}
    for entry, f in tp:
        for d in dims:
            true_val = entry[f"true_{d}"].strip().upper()
            pred_val = str(f[d]).strip().upper()
            confusion[d][true_val][pred_val] += 1
            if true_val == pred_val:
                correct[d] += 1

    scope_label = f"MODUL {module}" if module else "GABUNGAN (EP+TR+SC)"
    print("=" * 70)
    print(f"METRIK DETEKSI [{scope_label}] (atas seluruh ground-truth positif -- III.3.5.a)")
    print("=" * 70)
    print(f"  True Positive  : {n_tp}")
    print(f"  False Negative : {n_fn}  (ground-truth tidak terdeteksi)")
    print(f"  False Positive : {n_fp}  (finding CSCAN tanpa padanan ground-truth)")
    print(f"  Precision      : {precision:.3f}" if precision == precision else "  Precision      : n/a")
    print(f"  Recall         : {recall:.3f}" if recall == recall else "  Recall         : n/a")
    print(f"  F1-Score       : {f1:.3f}" if f1 == f1 else "  F1-Score       : n/a")
    if fn:
        print("  Daftar False Negative (ground-truth ID):", [e["id"] for e in fn])

    print()
    print(f"  False Positive pada entri NEGATIF eksplisit: {len(fp_on_negative)}")
    if fp_on_negative:
        print("  Detail:", [(n["id"], f["name"]) for n, f in fp_on_negative])

    print()
    print("=" * 70)
    print(f"METRIK KLASIFIKASI [{scope_label}] (HANYA atas true positive -- III.3.5.a)")
    print("=" * 70)
    if n_tp == 0:
        print("  (Tidak ada true positive -- akurasi klasifikasi tidak dapat dihitung.)")
    for d in dims:
        acc = correct[d] / n_tp if n_tp else float("nan")
        print(f"  Akurasi {d.upper()}: {acc:.3f}" if acc == acc else f"  Akurasi {d.upper()}: n/a")
        for true_val, preds in confusion[d].items():
            for pred_val, cnt in preds.items():
                marker = "OK" if true_val == pred_val else "SALAH"
                print(f"    [{marker}] true={true_val:>4} pred={pred_val:>4}  n={cnt}")
    print()
    print("CATATAN: hasil di atas hanya sahih jika MANIFEST.csv sudah diisi data")
    print("korpus SUNGGUHAN (bukan baris TEMPLATE_REPLACE) dan kedua keputusan")
    print("terbuka (toleransi baris, komposisi korpus) sudah difinalisasi.")


def main():
    ap = argparse.ArgumentParser(description="Skor deteksi & klasifikasi CSCAN terhadap MANIFEST.csv")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--cbom", required=True)
    ap.add_argument("--line-tolerance", type=int, default=0,
                     help="[PERLU KEPUTUSAN] toleransi baris SC, default 0 = persis")
    ap.add_argument("--module", choices=list(VALID_MODULES), default=None,
                     help="Batasi evaluasi ke satu modul (EP/TR/SC). Memfilter manifest "
                          "(via konvensi id) DAN temuan CBOM (via properti cscan:module) "
                          "secara bersamaan. Default: gabungan seluruh modul (perilaku lama).")
    args = ap.parse_args()
    score(args.manifest, args.cbom, args.line_tolerance, module=args.module)


if __name__ == "__main__":
    main()
