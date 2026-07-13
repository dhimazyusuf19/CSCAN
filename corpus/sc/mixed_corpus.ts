// CSCAN - Korpus sintetis SC (TypeScript) untuk simpul Windows (dhimaz).
// Pencocokan baris PERSIS -- jangan ubah nomor baris setelah manifest dibuat.

import * as crypto from 'crypto';

interface CryptoConfig {
  algorithm: string;
}

// --- LEMAH: hash SHA-1 eksplisit --- [MANIFEST:SC-WIN-023]
const legacyDigest: string = crypto.createHash('sha1').update('data').digest('hex');

// --- LEMAH: RNG tidak aman untuk token sesi --- [MANIFEST:SC-WIN-024]
function generateSessionId(): number {
  return Math.random() * 1000000;
}

// --- LEMAH: secret hardcoded pada konfigurasi --- [MANIFEST:SC-WIN-025]
const jwtSecret: string = "MyHardcodedJwtSigningKey2026";

// --- KUAT: Web Crypto API, AES-GCM lewat subtle --- [MANIFEST:SC-WIN-026]
async function encryptStrong(key: CryptoKey, data: BufferSource): Promise<ArrayBuffer> {
  return window.crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, key, data);
}

// --- NEGATIF MURNI: interface dan tipe biasa, tidak ada kriptografi ---
// [MANIFEST:SC-WIN-027]
const label: CryptoConfig = { algorithm: "display-only-not-executed" };
