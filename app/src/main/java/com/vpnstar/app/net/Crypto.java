package com.vpnstar.app.net;

import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class Crypto {
    private Crypto() {}
    private static final SecureRandom RND = new SecureRandom();

    public static byte[] rnd(int n) { byte[] b = new byte[n]; RND.nextBytes(b); return b; }
    public static int rndInt() { return RND.nextInt(); }

    public static byte[] hmacSha1(byte[] key, byte[]... data) {
        try {
            Mac m = Mac.getInstance("HmacSHA1");
            m.init(new SecretKeySpec(key, "HmacSHA1"));
            for (byte[] d : data) m.update(d);
            return m.doFinal();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static byte[] sha1(byte[]... data) { return digest("SHA-1", data); }
    public static byte[] md5(byte[]... data) { return digest("MD5", data); }
    private static byte[] digest(String alg, byte[]... data) {
        try {
            MessageDigest md = MessageDigest.getInstance(alg);
            for (byte[] d : data) md.update(d);
            return md.digest();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** CBC without padding. alg is "AES" or "DESede". */
    public static byte[] cbc(boolean encrypt, String alg, byte[] key, byte[] iv, byte[] data) {
        try {
            Cipher c = Cipher.getInstance(alg + "/CBC/NoPadding");
            c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(key, alg), new IvParameterSpec(iv));
            return c.doFinal(data);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    public static byte[] desEcb(byte[] key8, byte[] data8) {
        try {
            Cipher c = Cipher.getInstance("DES/ECB/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key8, "DES"));
            return c.doFinal(data8);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** MD4 (RFC 1320); needed for MS-CHAPv2's NT hash. */
    public static byte[] md4(byte[] m) {
        int len = m.length;
        int total = ((len + 8) / 64 + 1) * 64;
        byte[] buf = new byte[total];
        System.arraycopy(m, 0, buf, 0, len);
        buf[len] = (byte) 0x80;
        long bits = (long) len * 8;
        for (int i = 0; i < 8; i++) buf[total - 8 + i] = (byte) (bits >>> (8 * i));
        int a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
        int[] x = new int[16];
        int[] s1 = {3, 7, 11, 19}, s2 = {3, 5, 9, 13}, s3 = {3, 9, 11, 15};
        int[] k2 = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
        int[] k3 = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
        for (int off = 0; off < total; off += 64) {
            for (int i = 0; i < 16; i++)
                x[i] = (buf[off + 4 * i] & 0xFF) | ((buf[off + 4 * i + 1] & 0xFF) << 8)
                        | ((buf[off + 4 * i + 2] & 0xFF) << 16) | ((buf[off + 4 * i + 3] & 0xFF) << 24);
            int aa = a, bb = b, cc = c, dd = d;
            for (int i = 0; i < 16; i++) {
                int t = Integer.rotateLeft(a + ((b & c) | (~b & d)) + x[i], s1[i % 4]);
                a = d; d = c; c = b; b = t;
            }
            for (int i = 0; i < 16; i++) {
                int t = Integer.rotateLeft(a + ((b & c) | (b & d) | (c & d)) + x[k2[i]] + 0x5A827999, s2[i % 4]);
                a = d; d = c; c = b; b = t;
            }
            for (int i = 0; i < 16; i++) {
                int t = Integer.rotateLeft(a + (b ^ c ^ d) + x[k3[i]] + 0x6ED9EBA1, s3[i % 4]);
                a = d; d = c; c = b; b = t;
            }
            a += aa; b += bb; c += cc; d += dd;
        }
        byte[] out = new byte[16];
        int[] v = {a, b, c, d};
        for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (byte) (v[i] >>> (8 * j));
        return out;
    }
}
