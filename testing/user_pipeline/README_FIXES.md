# CSCAN User Pipeline Fixes

## Perbaikan

1. Menambahkan deteksi TypeScript untuk kurva:
   - prime256v1
   - secp256r1
   - P-256
   - secp384r1
   - secp521r1

2. Memperbaiki path pipeline:
   - /data/cscan menjadi direktori pipeline pengguna
   - /var/log/cscan menjadi /var/ossec/logs/cscan

3. Menambahkan dependensi cscan_classify.py yang sebelumnya tidak disertakan.

4. Menyesuaikan konfigurasi endpoint scanner:
   - private key
   - PKCS#12/PFX
   - password kandidat: cscan

5. Menggunakan truncate untuk membersihkan log agar file tetap dipantau
   oleh wazuh-logcollector.

6. Menjalankan builder aset dengan hak yang sesuai dan memastikan aset
   dapat dibaca oleh scanner.

## Hasil pengujian akhir

- Endpoint log: 26
- Static-code log: 56
- Traffic log: 3
- Total log: 85
- Komponen CBOM unik: 76

### Metrik deteksi

- True Positive: 58
- False Negative: 0
- False Positive: 7
- Precision: 0.892
- Recall: 1.000
- F1-Score: 0.943

### Metrik klasifikasi

- Akurasi ST: 1.000
- Akurasi QR: 1.000
- Akurasi SEV: 1.000
