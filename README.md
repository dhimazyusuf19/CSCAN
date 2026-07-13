# CSCAN Testbed Repository

Repo ini berisi skrip provisioning, konfigurasi scanner, korpus uji, dan
manifest ground-truth untuk testbed penelitian CSCAN. **Repo ini WAJIB
private** -- lihat `.gitignore` untuk alasan (berisi materi yang bisa
menghasilkan kunci privat/kredensial sungguhan kalau skrip provisioning
dijalankan).

## Struktur

```
scanners/          Scanner inti + kamus klasifikasi + penilai skor
  ep_scanner_FIXED.py       Modul EP (endpoint: sertifikat, kunci, PFX, dst.)
  sc_scanner_fixed.py       Modul SC (source code: Python AST + regex JS/TS/Java)
  tr_scanner_active.py      Modul TR (traffic: probing TLS aktif)
  cscan_dictionary.json     Sumber klasifikasi tunggal (ST/QR/SEV)
  score_against_manifest.py Penilai precision/recall/F1 terhadap manifest

config/             Konfigurasi tiap scanner per simpul
  ep_config.json     scan_paths: C:\cscan\assets + C:\CSCAN-Test (dhimaz)
  sc_config.json      scan_paths: C:\cscan\corpus (dhimaz)
  tr_config.json       domains: listener TLS dhimaz (192.168.102.237:8443/8444)

provisioning/dhimaz/  Skrip PowerShell provisioning simpul Windows (dhimaz)
  cscan_windows_provision.ps1              Aset EP resmi Tabel 4.10 (legacy+modern cert/PFX)
  cscan_windows_schannel_listener.ps1       Listener TLS utk modul TR
  cscan_windows_register_listener_task.ps1  Daftarkan listener sbg Scheduled Task (persist)
  create_cscan_testbed_v2.ps1               Testbed cakupan jenis-berkas EP lebih luas (C:\CSCAN-Test)

corpus/sc/           Korpus sintetis modul SC (36 baris beraset, sudah diverifikasi via eksekusi nyata)
  mixed_corpus.py / .js / .ts / MixedCorpus.java

manifest/            Ground-truth (skema kompatibel MANIFEST.csv proyek)
  MANIFEST_base_template.csv           8 baris contoh asli proyek (EX-*)
  MANIFEST_additions_sc_windows.csv    36 baris korpus SC (SC-WIN-*)
  MANIFEST_additions_ep_windows.csv    4 baris aset EP resmi dhimaz (EP-WIN-*)
  MANIFEST_additions_ep_cscan_test.csv 20 baris testbed C:\CSCAN-Test (EP-TEST-*)

wazuh/              Integrasi SIEM (belum diverifikasi lewat load nyata ke Wazuh Manager)
  cscan_decoders.xml          Decoder log CSCAN -> field Wazuh
  cscan_rules.xml              92 rule spesifik-algoritma + fallback severity-tier
  cscan_correlation_rules.xml  Korelasi EP<->TR via SPKI (same_field, timeframe=300 -- BELUM diverifikasi thd interval scan aktual)

tests/              Uji konsistensi internal (bukan uji akurasi thd ground truth)
  test_sev_consistency.py   71 kasus konsistensi ST/QR/SEV kamus (per riwayat: 71/71 lulus)
```

Berkas tambahan ini (Wazuh + `cscan_classify.py`/`cscan_to_cbom.py` di
`scanners/`) BELUM diuji ulang atau diverifikasi lewat eksekusi dalam sesi
kerja ini -- disalin apa adanya dari project knowledge tanpa audit
tambahan. Jangan asumsikan statusnya setara dengan
`scanners/ep_scanner_FIXED.py`/`sc_scanner_fixed.py` yang sudah
diverifikasi lewat eksekusi nyata berulang kali di sesi ini.

## Cara pakai (ringkas)

```bash
# Simpul Windows (dhimaz)
scp -r scanners config provisioning/dhimaz dhimaz@192.168.102.237:C:/cscan/
# jalankan provisioning, lalu:
python ep_scanner_FIXED.py --path C:\cscan\assets --verbose
python sc_scanner_fixed.py --path C:\cscan\corpus --verbose

# Simpul orkestrasi (josh1) -- modul TR
scp scanners/tr_scanner_active.py scanners/cscan_dictionary.json config/tr_config.json josh1@192.168.102.198:~/cscan/
python3 tr_scanner_active.py --config tr_config.json

# Penilaian
python score_against_manifest.py --manifest manifest/MANIFEST_combined.csv --log <hasil-scan>
```

Gabungkan seluruh berkas `manifest/MANIFEST_additions_*.csv` (tanpa header
duplikat) ke `MANIFEST_base_template.csv` sebelum dipakai
`score_against_manifest.py` -- lihat perintah `tail -n +2 ... >> ...` di
riwayat percakapan pembuatan repo ini.

## STATUS & ISU TERBUKA (baca sebelum sidang)

### Belum diverifikasi lewat eksekusi nyata
Semua isi `manifest/MANIFEST_additions_ep_*.csv` diturunkan dari **membaca
kode** `ep_scanner_FIXED.py` + lookup terprogram ke `cscan_dictionary.json`,
BUKAN dari menjalankan scanner sungguhan terhadap asetnya (berbeda dengan
`MANIFEST_additions_sc_windows.csv` yang sudah diverifikasi lewat eksekusi
nyata `sc_scanner_fixed.py`). Jalankan `ep_scanner_FIXED.py` sungguhan di
`dhimaz` dan cocokkan hasilnya dengan tabel prediksi sebelum dipakai sebagai
data BAB V.

### [PRIORITAS TINGGI] Kontradiksi Tabel 3.4 vs contoh MANIFEST.csv
Tabel 3.4 BAB III eksplisit menyatakan REC (recommended) *"dicadangkan
khusus untuk target PQC... by design"*, dan RSA 2048-<3072 bit = LEG.
Tapi `MANIFEST_base_template.csv` (baris `EX-EP-001`, `EX-EP-003`) memberi
RSA-2048=ACC dan Ed25519=REC -- keduanya melanggar Tabel 3.4 miliknya
sendiri. Perlu diputuskan: revisi kedua baris contoh itu, atau longgarkan
definisi Tabel 3.4. Ini memengaruhi semua entri `EP-WIN-003/004` dan
`EP-TEST-001/002/003/004/007/008/020`.

### Pola sistemik: REC diberikan ke algoritma klasik non-PQC
Ditemukan di `cscan_dictionary.json` pada `hash_map` (SHA-256), `symmetric_map`
(AES-256-GCM), dan `ssh_alg_map` (curve25519-sha256, ssh-ed25519, chacha20-
poly1305, hmac-sha2-256/512) -- semuanya diberi REC padahal bukan target
PQC. Rekomendasi: audit menyeluruh seluruh seksi kamus terhadap aturan
Tabel 3.4 sebelum sidang, bukan tambal satu-satu.

### Temuan struktural: modul EP tidak bisa klasifikasi kunci simetris
`parse_private_key()` hanya punya loader untuk kunci ASIMETRIS (RSA/EC/DSA/
Ed25519 via PEM/DER/SSH). Tidak ada jalur untuk kunci simetris (AES) berdiri
sendiri -- lihat `EP-TEST-009` (secret.key). Ini gap cakupan yang layak
dilaporkan di BAB V/VI sbg batasan, bukan diperbaiki diam-diam di korpus.

### Keputusan desain yang belum final
- Toleransi pencocokan baris SC: PERSIS (dipakai di korpus ini) vs
  toleransi +-1-2 baris -- ada kontradiksi antar dokumen proyek yang belum
  direkonsiliasi (lihat `Penguatan_Modul_TR_Tools_dan_Landasan.docx`).
- `timeframe="300"` di `cscan_correlation_rules.xml` belum diverifikasi
  terhadap interval scan aktual.
- Jaringan `dhimaz` bridged (bukan host-only) -- mitigasi firewall
  `RemoteAddress` sudah diterapkan di `cscan_windows_schannel_listener.ps1`,
  tapi status ini perlu dinyatakan eksplisit sbg batasan metodologi di BAB
  III/IV, bukan disembunyikan.

## Riwayat singkat
Dibangun iteratif lewat sesi kerja dengan Claude: mulai dari testbed
Windows (dhimaz) modul EP/TR/SC, korpus SC diverifikasi via eksekusi nyata,
testbed cakupan-jenis-berkas EP (`C:\CSCAN-Test`) hasil gabungan dua draf
skrip, dan koreksi diri atas kesalahan interpretasi awal soal aturan
Tabel 3.4 (RSA-2048 ternyata LEG sesuai desain, bukan bug kamus).
