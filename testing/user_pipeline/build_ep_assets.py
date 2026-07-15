#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Bangun aset EP SAFE persis sesuai path MANIFEST_user.
import datetime
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, dh
from cryptography.hazmat.primitives.serialization import pkcs12, BestAvailableEncryption

EP = Path("/opt/cscan-assets/safe/ep"); EP.mkdir(parents=True, exist_ok=True)
SSH = Path("/etc/ssh"); SSH.mkdir(parents=True, exist_ok=True)
USR = Path("/home/josh1/.ssh"); USR.mkdir(parents=True, exist_ok=True)
TR = Path("/home/josh1/paket_user/testbed_user/tr"); TR.mkdir(parents=True, exist_ok=True)
NOW = datetime.datetime.now(datetime.timezone.utc)

def pem_priv(key):
    return key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

def make_cert(key, cn, expired=False):
    nb = NOW - datetime.timedelta(days=730 if expired else 1)
    na = NOW + datetime.timedelta(days=-365 if expired else 365)
    nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(na))
    halg = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return b.sign(key, halg)

def wcrt(p, c): Path(p).write_bytes(c.public_bytes(serialization.Encoding.PEM))

k_r3 = rsa.generate_private_key(65537, 3072)
k_r4 = rsa.generate_private_key(65537, 4096)
k_p256 = ec.generate_private_key(ec.SECP256R1())
k_p384 = ec.generate_private_key(ec.SECP384R1())
k_ed = ed25519.Ed25519PrivateKey.generate()

(EP/"rsa3072.key").write_bytes(pem_priv(k_r3))
c_r3 = make_cert(k_r3, "safe-rsa3072.cscan.local"); wcrt(EP/"rsa3072.crt", c_r3)
(EP/"rsa4096.key").write_bytes(pem_priv(k_r4))
(EP/"ecdsa_p256.key").write_bytes(pem_priv(k_p256))
c_p256 = make_cert(k_p256, "safe-ec256.cscan.local"); wcrt(EP/"ecdsa_p256.crt", c_p256)
c_p384 = make_cert(k_p384, "safe-ec384.cscan.local"); wcrt(EP/"ecdsa_p384.crt", c_p384)
(EP/"ed25519.key").write_bytes(pem_priv(k_ed))
c_ed = make_cert(k_ed, "safe-ed25519.cscan.local"); wcrt(EP/"ed25519.crt", c_ed)

# EP-S09: PKCS#12 dgn password "cscan"
p12 = pkcs12.serialize_key_and_certificates(b"bundle_rsa3072", k_r3, c_r3, None,
                                            BestAvailableEncryption(b"cscan"))
(EP/"bundle_rsa3072.p12").write_bytes(p12)

# EP-S10: sertifikat expired (jebakan: ST/QR tidak boleh berubah krn expired)
k_tmp = ec.generate_private_key(ec.SECP256R1())
wcrt(EP/"expired_ecdsa_p256.crt", make_cert(k_tmp, "expired.cscan.local", expired=True))

# Negatif EP-SN1 (.txt di luar TARGET_EXTENSIONS) & jebakan EP-SN2 (DH params)
(EP/"README_ASET.txt").write_text("Inventaris aset SAFE CSCAN. RSA-3072, ECDSA, Ed25519 disebut di sini tidak boleh terdeteksi.\n")
dhp = dh.generate_parameters(generator=2, key_size=512)  # trap: parameter, bukan kunci
(EP/"dhparam3072.pem").write_bytes(dhp.parameter_bytes(
    serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))

# EP-S11: kunci privat OpenSSH tanpa ekstensi
(USR/"id_ed25519").write_bytes(k_ed.private_bytes(serialization.Encoding.PEM,
    serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
# EP-S12: kunci publik host
(SSH/"ssh_host_ed25519_key.pub").write_bytes(
    k_ed.public_key().public_bytes(serialization.Encoding.OpenSSH,
    serialization.PublicFormat.OpenSSH) + b" root@cscan-safe\n")
# EP-S13..S20: sshd_config
(SSH/"sshd_config").write_text(
"""# /etc/ssh/sshd_config - SAFE testbed CSCAN
Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
""")

# Kunci/sertifikat utk 3 server TLS (fpr = SPKI aset EP: pakai kunci yg sama)
for nm, k, c in (("rsa3072", k_r3, c_r3), ("ec256", k_p256, c_p256), ("ed25519", k_ed, c_ed)):
    (TR/f"{nm}.key").write_bytes(pem_priv(k)); wcrt(TR/f"{nm}.crt", c)

print("[SELESAI] aset EP/TR dibuat:")
for p in sorted(EP.iterdir()): print("  ", p)
print("  ", USR/"id_ed25519"); print("  ", SSH/"sshd_config"); print("  ", SSH/"ssh_host_ed25519_key.pub")
