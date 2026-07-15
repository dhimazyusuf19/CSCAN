#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Bangun korpus SC SAFE dgn konstruk PERSIS pada nomor baris MANIFEST_user.
from pathlib import Path
BASE = Path("/opt/cscan-corpus/safe"); BASE.mkdir(parents=True, exist_ok=True)

def build(path, total, blocks, fill):
    lines = [None] * (total + 1)
    for start, blk in blocks:
        for i, ln in enumerate(blk):
            assert lines[start + i] is None, f"{path}: bentrok baris {start+i}"
            lines[start + i] = ln
    out = [lines[i] if lines[i] is not None else fill for i in range(1, total + 1)]
    Path(path).write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"[OK] {path}")

build(BASE / "safe_corpus.py", 136, [
 (1, ["#!/usr/bin/env python3",
      "# -*- coding: utf-8 -*-",
      "# Korpus SAFE Python CSCAN (SC-PY-01..16 + negatif N1..N4)",
      "import os",
      "import hmac",
      "import hashlib",
      "import secrets",
      "import oqs",
      "from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305",
      "from cryptography.hazmat.primitives import hashes",
      "from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding",
      "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey",
      "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey",
      "from cryptography.hazmat.primitives.kdf.hkdf import HKDF",
      "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC",
      "from cryptography.hazmat.primitives.kdf.scrypt import Scrypt"]),
 (25, ['kunci_aes = AESGCM.generate_key(bit_length=256)',
       'aead = AESGCM(kunci_aes)',
       'ct = aead.encrypt(bytes(12), b"data-rahasia", None)']),
 (33, ['kunci_cc = ChaCha20Poly1305.generate_key()',
       'chacha = ChaCha20Poly1305(kunci_cc)']),
 (41, ['h1 = hashlib.sha256(b"data").hexdigest()']),
 (46, ['h2 = hashlib.sha384(b"data").hexdigest()']),
 (51, ['mac1 = hmac.new(bytes(32), b"pesan", hashlib.sha256).hexdigest()']),
 (56, ['rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)']),
 (63, ['ct_rsa = rsa_key.public_key().encrypt(b"m", padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))']),
 (70, ['ec_key = ec.generate_private_key(ec.SECP384R1())']),
 (75, ['ed_key = Ed25519PrivateKey.generate()']),
 (80, ['x_key = X25519PrivateKey.generate()']),
 (85, ['okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"cscan-ctx").derive(bytes(32))']),
 (91, ['kdf_p = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=bytes(16), iterations=600000)']),
 (97, ['kdf_s = Scrypt(salt=bytes(16), length=32, n=2**14, r=8, p=1)']),
 (102, ['nonce_baru = secrets.token_bytes(32)']),
 (108, ['kem = oqs.KeyEncapsulation("ML-KEM-768")']),
 (115, ['sig = oqs.Signature("ML-DSA-65")']),
 (120, ['app_secret = os.environ.get("APP_SECRET")']),
 (124, ['# CATATAN N2: md5 dan sha1 DILARANG; baris ini hanya komentar.']),
 (129, ['DENY_LIST = ["MD5", "DES", "RC4"]  # N3: daftar-tolak, bukan pemakaian']),
 (134, ['APP_VERSION = "cscan-safe-2.2.2"  # N4: non-kripto']),
], "# ---")

build(BASE / "safe_corpus.js", 46, [
 (1, ["// Korpus SAFE JavaScript CSCAN (SC-JS-01..06 + N1..N2)",
      "'use strict';",
      "const crypto = require('crypto');",
      "",
      "const kunci = Buffer.alloc(32, 1);",
      "const vektor = Buffer.alloc(12, 2);"]),
 (11, ["const cipher = crypto.createCipheriv('aes-256-gcm', kunci, vektor);"]),
 (17, ["const hasilHash = crypto.createHash('sha256').update('data').digest('hex');"]),
 (22, ["const hasilMac = crypto.createHmac('sha256', kunci).update('pesan').digest('hex');"]),
 (27, ["const acakAman = crypto.randomBytes(16);"]),
 (32, ["const pasanganRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });"]),
 (37, ["const pasanganEd = crypto.generateKeyPairSync('ed25519');"]),
 (41, ["const rahasiaApi = process.env.API_SECRET || '';"]),
 (44, ["const DAFTAR_TOLAK = ['md5', 'rc4', 'des'];  // N2: deny-list, bukan pemakaian"]),
], "// ---")

build(BASE / "safe_corpus.ts", 38, [
 (1, ['// Korpus SAFE TypeScript CSCAN (SC-TS-01..05 + N1)',
      'import { createHmac } from "crypto";',
      '',
      'const enc = new TextEncoder();',
      '',
      'async function demoSafe(aesKey: CryptoKey, nonce: Uint8Array): Promise<void> {']),
 (11, ['  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, enc.encode("data"));']),
 (17, ['  const dg = await crypto.subtle.digest("SHA-384", enc.encode("data"));']),
 (22, ['  const mac = createHmac("sha512", Buffer.alloc(32)).update("pesan").digest("hex");']),
 (27, ['  const kunciEc = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);']),
 (30, ['}']),
 (34, ['const api_token: string = "sk_live_abcdef1234567890";']),
 (37, ['const rahasia_runtime = process.env.RUNTIME_SECRET ?? "";']),
], "// ---")

build(BASE / "SafeCorpus.java", 63, [
 (1, ['// Korpus SAFE Java CSCAN (SC-JV-01..07 + N1..N2)',
      'import javax.crypto.Cipher;',
      'import javax.crypto.KeyGenerator;',
      'import javax.crypto.Mac;',
      'import java.security.KeyPairGenerator;',
      'import java.security.MessageDigest;',
      'import java.security.SecureRandom;',
      '',
      'public class SafeCorpus {',
      '    public static void main(String[] args) throws Exception {']),
 (19, ['        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");']),
 (24, ['        KeyGenerator kg = KeyGenerator.getInstance("AES");']),
 (26, ['        kg.init(256);']),
 (31, ['        MessageDigest md = MessageDigest.getInstance("SHA-256");']),
 (36, ['        Mac mac = Mac.getInstance("HmacSHA256");']),
 (41, ['        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");']),
 (43, ['        kpg.initialize(4096);']),
 (48, ['        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519");']),
 (53, ['        SecureRandom acak = new SecureRandom();']),
 (57, ['        // N1: DESede dan MD5 dilarang -- komentar saja, bukan pemakaian.']),
 (61, ['        String kunciApp = System.getenv("APP_KEY");']),
 (62, ['    }']),
 (63, ['}']),
], "        // ---")
print("[SELESAI] korpus dibangun")
