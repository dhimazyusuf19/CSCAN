// CSCAN - Korpus sintetis SC (JavaScript) untuk simpul Windows (dhimaz).
// Setiap baris beraset diberi tag [MANIFEST:<id>]. Pencocokan baris PERSIS
// -- jangan ubah nomor baris setelah manifest dibuat.

const crypto = require('crypto');
const CryptoJS = require('crypto-js');

// --- LEMAH: hash MD5 --- [MANIFEST:SC-WIN-013]
const weakHash = crypto.createHash('md5').update('data').digest('hex');

// --- LEMAH: cipher DES --- [MANIFEST:SC-WIN-014]
const desCipher = crypto.createCipheriv('des-cbc', weakKey, weakIv);

// --- LEMAH: mode ECB pada AES --- [MANIFEST:SC-WIN-015]
const ecbCipher = crypto.createCipheriv('aes-128-ecb', weakKey, null);

// --- LEMAH: RNG tidak aman --- [MANIFEST:SC-WIN-016]
const otp = Math.random().toString().slice(2, 8);

// --- LEMAH: API key hardcoded (pola AWS-like) --- [MANIFEST:SC-WIN-017]
const apiKey = "AKIAABCDEFGHIJKLMNOP";

// --- LEMAH: pustaka deprecated crypto-js (finding sesungguhnya ada di BARIS 6
// require('crypto-js'), BUKAN di baris ini -- lihat SC-WIN-018 di manifest,
// line=6). Baris di bawah ini (pemakaian CryptoJS.HmacSHA256) TIDAK
// menghasilkan finding tambahan apa pun -- scanner regex JS hanya menangkap
// pernyataan import/require, bukan pemanggilan fungsi pustaka pihak ketiga
// sesudahnya. Dicatat sebagai SC-WIN-035 (gap visibilitas). --- [MANIFEST:SC-WIN-035]
const legacyHmac = CryptoJS.HmacSHA256('msg', 'key');

// --- JEBAKAN: HMAC-SHA1 -- ground truth ACC (lihat penjelasan di
// mixed_corpus.py baris setara), bukan DEP seperti SHA-1 hash biasa.
// --- [MANIFEST:SC-WIN-019]
const mac = crypto.createHmac('sha1', 'shared-key-32-bytes-long!!').update('msg').digest('hex');

// --- KUAT: hash SHA-256 --- [MANIFEST:SC-WIN-020]
const strongHash = crypto.createHash('sha256').update('data').digest('hex');

// --- KUAT: RNG aman kriptografis --- [MANIFEST:SC-WIN-021]
const secureToken = crypto.randomBytes(32).toString('hex');

// --- NEGATIF MURNI: tidak ada kriptografi --- [MANIFEST:SC-WIN-022]
const greeting = "hello" + " " + "world";
