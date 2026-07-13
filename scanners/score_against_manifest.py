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

CARA PAKAI
----------
    python3 score_against_manifest.py \\
        --manifest MANIFEST.csv \\
        --cbom cbom.json \\
        --line-tolerance 0
"""
import argparse
import csv
import json
import sys
from collections import defaultdict


def load_manifest(path):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    positives = [r for r in rows if r["true_alg"].strip().upper() != "NONE"]
    negatives = [r for r in rows if r["true_alg"].strip().upper() == "NONE"]
    return positives, negatives


def load_cbom_findings(path):
    """
    Ekstrak "temuan" dari CBOM: setiap komponen cryptographic-asset,
    beserta metadata provenance (cscan:source_path / cscan:domain,
    cscan:line, ST/QR/SEV) dari properties.
    """
    with open(path, encoding="utf-8") as f:
        bom = json.load(f)
    findings = []
    for comp in bom.get("components", []):
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        findings.append({
            "name": comp.get("name"),
            "asset_type": comp.get("cryptoProperties", {}).get("assetType"),
            "st": props.get("cscan:st", "UNK"),
            "qr": props.get("cscan:qr", "QU"),
            "sev": props.get("cscan:sev", "M"),
            "source_path": props.get("cscan:source_path") or props.get("cscan:domain"),
            "line": props.get("cscan:line"),
        })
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


def match_positive(entry, findings, line_tolerance):
    """Cari finding yang cocok utk satu baris ground-truth positif."""
    for f in findings:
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


def score(manifest_path, cbom_path, line_tolerance):
    positives, negatives = load_manifest(manifest_path)
    findings = load_cbom_findings(cbom_path)

    tp, fn = [], []
    for entry in positives:
        match = match_positive(entry, findings, line_tolerance)
        if match:
            tp.append((entry, match))
        else:
            fn.append(entry)

    matched_finding_ids = {id(m) for _, m in tp}
    fp_general = [f for f in findings if id(f) not in matched_finding_ids]

    fp_on_negative = []
    for neg in negatives:
        for f in findings:
            if neg.get("file") and f["source_path"] and neg["file"] in f["source_path"]:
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

    print("=" * 70)
    print("METRIK DETEKSI (atas seluruh ground-truth positif -- III.3.5.a)")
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
    print("METRIK KLASIFIKASI (HANYA atas true positive -- III.3.5.a)")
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
    args = ap.parse_args()
    score(args.manifest, args.cbom, args.line_tolerance)


if __name__ == "__main__":
    main()
