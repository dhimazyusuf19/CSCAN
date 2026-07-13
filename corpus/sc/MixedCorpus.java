// CSCAN - Korpus sintetis SC (Java, regex dangkal) untuk simpul Windows (dhimaz).
// Pencocokan baris PERSIS -- jangan ubah nomor baris setelah manifest dibuat.

import java.security.MessageDigest;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
import javax.crypto.Mac;

public class MixedCorpus {

    // --- LEMAH: hash MD5 --- [MANIFEST:SC-WIN-028]
    static MessageDigest md5Digest() throws Exception { return MessageDigest.getInstance("MD5"); }

    // --- LEMAH: cipher DES --- [MANIFEST:SC-WIN-029]
    static Cipher desCipher() throws Exception { return Cipher.getInstance("DES"); }

    // --- LEMAH: mode ECB pada AES --- [MANIFEST:SC-WIN-030]
    static Cipher ecbCipher() throws Exception { return Cipher.getInstance("AES/ECB/PKCS5Padding"); }

    // --- LEMAH: secret hardcoded --- [MANIFEST:SC-WIN-031]
    static String signingSecret = "MyHardcodedSigningSecret2026";

    // --- KUAT: hash SHA-256 --- [MANIFEST:SC-WIN-032]
    static MessageDigest sha256Digest() throws Exception { return MessageDigest.getInstance("SHA-256"); }

    // --- KEMUNGKINAN FALSE NEGATIVE (didokumentasikan, bukan diperbaiki):
    // HmacSHA1 di Java tidak mengandung pemisah kata sebelum "SHA1" ("HmacSHA1"
    // adalah satu token tanpa batas kata), sehingga regex \bSHA[_\-]?1\b milik
    // scanner TIDAK match di sini. Ini asimetri akurasi Java (regex dangkal)
    // yang sudah diakui terbuka sebagai keterbatasan (BAB III.3.3). Ground
    // truth tetap ACC (HMAC-SHA1 acceptable), scanner diperkirakan tidak
    // menghasilkan finding sama sekali di baris ini -- true negative yang
    // benar secara kebetulan, bukan karena scanner memahami HMAC.
    // --- [MANIFEST:SC-WIN-033]
    static Mac hmacSha1() throws Exception { return Mac.getInstance("HmacSHA1"); }

    // --- NEGATIF MURNI: tidak ada kriptografi --- [MANIFEST:SC-WIN-034]
    static String greet() { return "hello" + " " + "world"; }
}
