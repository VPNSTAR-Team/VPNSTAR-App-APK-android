package com.vpnstar.app.net;

import java.security.MessageDigest;

/** One ESP security association (AES-CBC or 3DES-CBC + HMAC-SHA1-96). */
public final class Esp {
    public final int spi;
    private final boolean aes;
    private final byte[] encKey, authKey;
    private final int bs;
    private int seq = 0;

    public Esp(int spi, boolean aes, byte[] encKey, byte[] authKey) {
        this.spi = spi; this.aes = aes; this.encKey = encKey; this.authKey = authKey;
        this.bs = aes ? 16 : 8;
    }
    private String alg() { return aes ? "AES" : "DESede"; }

    public synchronized byte[] encrypt(byte[] inner, int nextHeader) {
        int padLen = (bs - ((inner.length + 2) % bs)) % bs;
        byte[] plain = new byte[inner.length + padLen + 2];
        System.arraycopy(inner, 0, plain, 0, inner.length);
        for (int i = 0; i < padLen; i++) plain[inner.length + i] = (byte) (i + 1);
        plain[plain.length - 2] = (byte) padLen;
        plain[plain.length - 1] = (byte) nextHeader;
        byte[] iv = Crypto.rnd(bs);
        byte[] ct = Crypto.cbc(true, alg(), encKey, iv, plain);
        seq++;
        byte[] body = Bytes.concat(Bytes.be32(spi), Bytes.be32(seq), iv, ct);
        byte[] icv = Bytes.sub(Crypto.hmacSha1(authKey, body), 0, 12);
        return Bytes.concat(body, icv);
    }

    /** Returns the inner payload (a UDP datagram) or null if the packet is invalid / not UDP. */
    public byte[] decrypt(byte[] pkt) {
        if (pkt.length < 8 + bs + bs + 12) return null;
        int bodyLen = pkt.length - 12;
        byte[] icv = Bytes.sub(pkt, bodyLen, pkt.length);
        byte[] calc = Bytes.sub(Crypto.hmacSha1(authKey, Bytes.sub(pkt, 0, bodyLen)), 0, 12);
        if (!MessageDigest.isEqual(icv, calc)) return null;
        byte[] iv = Bytes.sub(pkt, 8, 8 + bs);
        byte[] ct = Bytes.sub(pkt, 8 + bs, bodyLen);
        if (ct.length == 0 || ct.length % bs != 0) return null;
        byte[] plain = Crypto.cbc(false, alg(), encKey, iv, ct);
        int next = plain[plain.length - 1] & 0xFF;
        int padLen = plain[plain.length - 2] & 0xFF;
        if (padLen + 2 > plain.length || next != 17) return null;
        return Bytes.sub(plain, 0, plain.length - 2 - padLen);
    }
}
