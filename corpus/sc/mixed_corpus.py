"""
CSCAN - Korpus sintetis SC untuk simpul Windows (dhimaz) - kasus CAMPURAN.
Setiap baris beraset kriptografi diberi komentar [MANIFEST:<id>] agar mudah
dicocokkan ke manifest_windows_additions.csv. JANGAN mengubah nomor baris
berkas ini setelah manifest dibuat -- pencocokan SC ditetapkan PERSIS
(exact line match), bukan toleransi +-1-2 baris.
[PERLU KEPUTUSAN BELUM FINAL - lihat catatan kontradiksi persis vs toleransi
yang saya laporkan sebelumnya; berkas ini dibuat mengasumsikan PERSIS sesuai
dokumen Penguatan_Modul_TR_Tools_dan_Landasan.docx Bagian D.]
"""

import hashlib
import hmac
import random
import secrets
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- LEMAH: hash rusak klasik (MD5) --- [MANIFEST:SC-WIN-001]
digest = hashlib.md5(b"data").hexdigest()

# --- LEMAH: kunci RSA di bawah ambang minimum (1024-bit) --- [MANIFEST:SC-WIN-002]
weak_key = RSA.generate(1024)

# --- LEMAH: mode ECB (CWE-327) --- [MANIFEST:SC-WIN-003]
cipher = AES.new(b"0123456789abcdef", AES.MODE_ECB)

# --- LEMAH: RNG tidak aman untuk keperluan kriptografis (CWE-338) --- [MANIFEST:SC-WIN-004]
session_token = random.randint(100000, 999999)

# --- LEMAH: secret hardcoded (CWE-798) --- [MANIFEST:SC-WIN-005]
password = "Sup3rSecretPwd!2026"

# --- LEMAH: IV hardcoded (CWE-329) --- [MANIFEST:SC-WIN-006]
iv = b"1234567890123456"

# --- JEBAKAN: HMAC-SHA1 -- keamanan HMAC tidak bergantung pada resistansi
# collision hash penyusunnya, jadi ground truth ACC, BUKAN DEP seperti SHA-1
# hash biasa. Scanner (regex \bSHA1\b) kemungkinan tetap menandainya DEP --
# itu TEMUAN yang dilaporkan, bukan kesalahan manifest. --- [MANIFEST:SC-WIN-007]
mac = hmac.new(b"shared-key-32-bytes-long!!", b"msg", hashlib.sha1).hexdigest()

# --- NEGATIF: kata "MD5" muncul di STRING LABEL, bukan pemanggilan fungsi
# kriptografi sungguhan -- scanner regex berbasis kata kunci kemungkinan
# tetap flag ini (false positive by design, dipakai uji presisi).
# --- [MANIFEST:SC-WIN-008]
legacy_hash_note = "system uses MD5 historically, migrated in 2019"

# --- KUAT: AES-256-GCM lewat cryptography lib --- [MANIFEST:SC-WIN-009]
aes_key = secrets.token_bytes(32)
strong_cipher = AESGCM(aes_key)

# --- KUAT: hash SHA-256 --- [MANIFEST:SC-WIN-010]
strong_digest = hashlib.sha256(b"data").hexdigest()

# --- KUAT (klasik, tetap QV): RSA-4096 --- [MANIFEST:SC-WIN-011]
strong_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

# --- NEGATIF MURNI: manipulasi string biasa, tidak ada kriptografi sama
# sekali -- scanner TIDAK BOLEH menghasilkan finding apa pun di sini.
# --- [MANIFEST:SC-WIN-012]
greeting = "hello" + " " + "world"
