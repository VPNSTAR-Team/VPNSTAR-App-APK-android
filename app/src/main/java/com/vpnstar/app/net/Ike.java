package com.vpnstar.app.net;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * IKEv1 (RFC 2409) initiator: Main Mode with pre-shared key, NAT-T (RFC 3947) and
 * Quick Mode for ESP transport mode carrying L2TP (UDP 1701), as used by MikroTik L2TP/IPsec.
 */
public final class Ike {
    public interface Io {
        void send(byte[] b) throws IOException;
        /** Returns null on timeout. */
        byte[] recv(int timeoutMs) throws IOException, InterruptedException;
    }

    public static final class IkeException extends IOException {
        public final int code;
        public IkeException(int code, String m) { super(m); this.code = code; }
    }

    public static final class QmResult {
        public Esp in, out;
        public int lifetime = 3600;
    }

    static final int P_SA = 1, P_KE = 4, P_ID = 5, P_HASH = 8, P_NONCE = 10, P_NOTIFY = 11, P_DELETE = 12,
            P_VID = 13, P_NATD = 20, P_NATOA = 21;
    static final int X_MAIN = 2, X_INFO = 5, X_QM = 32;

    static final byte[] VID_NATT = Bytes.unhex("4a131c81070358455c5728f20e95452f");
    static final byte[] VID_DPD = Bytes.unhex("afcad71368a1f1c96b8696fc77570100");

    static final BigInteger G = BigInteger.valueOf(2);
    static final BigInteger P2 = new BigInteger("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16);
    static final BigInteger P14 = new BigInteger("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);

    private final byte[] psk, localIp, serverIp;
    byte[] ckyI, ckyR, skeyid, skeyidD, skeyidA, p1Last;
    private byte[] encKey, saBody, myPub, peerPub;
    private boolean aes = true;
    private int bs = 16;
    public volatile boolean peerDeleted;

    public Ike(byte[] psk, byte[] localIp, byte[] serverIp) {
        this.psk = psk; this.localIp = localIp; this.serverIp = serverIp;
    }

    // ---------------------------------------------------------------- message helpers

    static final class Item {
        final int type; final byte[] body;
        Item(int t, byte[] b) { type = t; body = b; }
    }
    static Item item(int t, byte[] b) { return new Item(t, b); }

    static byte[] chain(Item... items) {
        Bytes.W w = new Bytes.W();
        for (int i = 0; i < items.length; i++) {
            int next = i + 1 < items.length ? items[i + 1].type : 0;
            w.u8(next).u8(0).u16(4 + items[i].body.length).bytes(items[i].body);
        }
        return w.out();
    }

    static byte[] msg(byte[] ci, byte[] cr, int first, int exch, int flags, int mid, byte[] payloads) {
        return new Bytes.W().bytes(ci).bytes(cr).u8(first).u8(0x10).u8(exch).u8(flags).u32(mid)
                .u32(28 + payloads.length).bytes(payloads).out();
    }

    static final class Pl {
        int type; byte[] body; int start, end;
    }

    static List<Pl> parse(byte[] d, int off, int end, int first) throws IOException {
        List<Pl> r = new ArrayList<Pl>();
        int type = first;
        while (type != 0) {
            if (off + 4 > end) throw new IOException("IKE: truncated payload");
            int next = Bytes.u8(d, off);
            int len = Bytes.u16(d, off + 2);
            if (len < 4 || off + len > end) throw new IOException("IKE: bad payload length");
            Pl p = new Pl();
            p.type = type; p.body = Bytes.sub(d, off + 4, off + len); p.start = off; p.end = off + len;
            r.add(p);
            off += len;
            type = next;
        }
        return r;
    }

    static Pl find(List<Pl> l, int type) {
        for (Pl p : l) if (p.type == type) return p;
        return null;
    }

    static Map<Integer, Integer> attrs(byte[] b, int off, int end) {
        Map<Integer, Integer> m = new HashMap<Integer, Integer>();
        while (off + 4 <= end) {
            int t = Bytes.u16(b, off);
            if ((t & 0x8000) != 0) { m.put(t & 0x7FFF, Bytes.u16(b, off + 2)); off += 4; }
            else {
                int l = Bytes.u16(b, off + 2);
                int v = 0;
                for (int i = 0; i < l && i < 4 && off + 4 + i < end; i++) v = (v << 8) | Bytes.u8(b, off + 4 + i);
                m.put(t, v); off += 4 + l;
            }
        }
        return m;
    }

    private static void attr(Bytes.W w, int type, int val) { w.u16(0x8000 | type).u16(val); }

    static byte[] fixed(BigInteger v, int len) {
        byte[] b = v.toByteArray();
        if (b.length == len) return b;
        byte[] r = new byte[len];
        if (b.length > len) System.arraycopy(b, b.length - len, r, 0, len);
        else System.arraycopy(b, 0, r, len - b.length, b.length);
        return r;
    }

    static String notifyName(int t) {
        switch (t) {
            case 1: return "INVALID-PAYLOAD-TYPE";
            case 14: return "NO-PROPOSAL-CHOSEN";
            case 17: return "INVALID-KEY-INFORMATION";
            case 18: return "INVALID-ID-INFORMATION";
            case 23: return "INVALID-HASH-INFORMATION";
            case 24: return "AUTHENTICATION-FAILED";
            case 29: return "UNSUPPORTED-EXCHANGE-TYPE";
            default: return "type " + t;
        }
    }

    // ---------------------------------------------------------------- crypto helpers

    private byte[] pad(byte[] p) {
        int n = (bs - p.length % bs) % bs;
        return n == 0 ? p : Bytes.concat(p, new byte[n]);
    }
    private byte[] enc(byte[] iv, byte[] plain) { return Crypto.cbc(true, aes ? "AES" : "DESede", encKey, iv, pad(plain)); }
    private byte[] dec(byte[] iv, byte[] ct) { return Crypto.cbc(false, aes ? "AES" : "DESede", encKey, iv, ct); }
    private byte[] qmIv(int mid) { return Bytes.sub(Crypto.sha1(p1Last, Bytes.be32(mid)), 0, bs); }

    private static byte[] expand(byte[] seedKey, int len) {
        if (len <= seedKey.length) return Bytes.sub(seedKey, 0, len);
        byte[] out = new byte[0];
        byte[] k = Crypto.hmacSha1(seedKey, new byte[]{0});
        out = Bytes.concat(out, k);
        while (out.length < len) { k = Crypto.hmacSha1(seedKey, k); out = Bytes.concat(out, k); }
        return Bytes.sub(out, 0, len);
    }

    // ---------------------------------------------------------------- IO helpers

    private byte[] waitFor(Io io, int mid, int timeoutMs) throws IOException, InterruptedException {
        long end = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < end) {
            byte[] p = io.recv((int) Math.max(50, Math.min(500, end - System.currentTimeMillis())));
            if (p == null || p.length < 28) continue;
            if (!Arrays.equals(Bytes.sub(p, 0, 8), ckyI)) continue;
            int ex = Bytes.u8(p, 18);
            int pm = Bytes.u32(p, 20);
            if (ex == X_INFO) { checkInfoError(p); continue; }
            if (pm == mid) return p;
        }
        return null;
    }

    private byte[] sendWait(Io io, byte[] m, int mid, int tries, int ms, String err) throws IOException, InterruptedException {
        for (int i = 0; i < tries; i++) {
            io.send(m);
            byte[] r = waitFor(io, mid, ms);
            if (r != null) return r;
            NetLog.d("IKE: no reply, retry " + (i + 1) + "/" + tries);
        }
        throw new IOException(err);
    }

    /** Throws IkeException when an Informational message carries an error notification. */
    private void checkInfoError(byte[] p) throws IOException {
        try {
            int flags = Bytes.u8(p, 19);
            int len = Math.min(Bytes.u32(p, 24), p.length);
            byte[] plain;
            int first = Bytes.u8(p, 16);
            if ((flags & 1) != 0) {
                if (skeyidA == null) return;
                byte[] ct = Bytes.sub(p, 28, len);
                if (ct.length == 0 || ct.length % bs != 0) return;
                plain = dec(qmIv(Bytes.u32(p, 20)), ct);
            } else {
                plain = Bytes.sub(p, 28, len);
            }
            List<Pl> pls = parse(plain, 0, plain.length, first);
            for (Pl pl : pls) {
                if (pl.type == P_NOTIFY && pl.body.length >= 8) {
                    int t = Bytes.u16(pl.body, 6);
                    if (t < 16384) throw new IkeException(t, "server rejected: " + notifyName(t));
                } else if (pl.type == P_DELETE) {
                    NetLog.d("IKE: server sent DELETE");
                    peerDeleted = true;
                }
            }
        } catch (IkeException e) {
            throw e;
        } catch (Exception e) {
            // ignore undecodable informational messages
        }
    }

    // ---------------------------------------------------------------- Phase 1

    private byte[] buildP1Sa() {
        int[][] ts = {  // enc, keylen, group
                {7, 128, 2}, {5, 0, 2}, {7, 256, 2}, {7, 128, 14}, {7, 256, 14}, {5, 0, 14}};
        Bytes.W trans = new Bytes.W();
        for (int i = 0; i < ts.length; i++) {
            Bytes.W t = new Bytes.W();
            t.u8(i + 1).u8(1).u16(0);
            attr(t, 1, ts[i][0]); attr(t, 2, 2); attr(t, 3, 1); attr(t, 4, ts[i][2]);
            attr(t, 11, 1); attr(t, 12, 28800);
            if (ts[i][1] > 0) attr(t, 14, ts[i][1]);
            byte[] tb = t.out();
            trans.u8(i + 1 < ts.length ? 3 : 0).u8(0).u16(4 + tb.length).bytes(tb);
        }
        byte[] tr = trans.out();
        byte[] propBody = new Bytes.W().u8(1).u8(1).u8(0).u8(ts.length).bytes(tr).out();
        byte[] prop = new Bytes.W().u8(0).u8(0).u16(4 + propBody.length).bytes(propBody).out();
        return new Bytes.W().u32(1).u32(1).bytes(prop).out();
    }

    public void phase1(Io io500, Io io4500) throws Exception {
        ckyI = Crypto.rnd(8);
        saBody = buildP1Sa();
        byte[] m1 = msg(ckyI, new byte[8], P_SA, X_MAIN, 0, 0,
                chain(item(P_SA, saBody), item(P_VID, VID_NATT), item(P_VID, VID_DPD)));
        NetLog.d("IKE phase 1: sending proposal (Main Mode, PSK)");
        byte[] r2 = sendWait(io500, m1, 0, 3, 4000, "No reply from server on UDP 500. Check the server address / firewall.");
        List<Pl> p2 = parse(r2, 28, Math.min(Bytes.u32(r2, 24), r2.length), Bytes.u8(r2, 16));
        Pl saPl = find(p2, P_SA);
        if (saPl == null) throw new IOException("IKE: server reply has no SA");
        ckyR = Bytes.sub(r2, 8, 16);
        byte[] sa = saPl.body;
        int spiSize = Bytes.u8(sa, 8 + 6);
        int t = 8 + 8 + spiSize;
        int tlen = Bytes.u16(sa, t + 2);
        Map<Integer, Integer> at = attrs(sa, t + 8, t + tlen);
        Integer encAlg = at.get(1), hash = at.get(2), auth = at.get(3), grp = at.get(4);
        if (encAlg == null || hash == null || grp == null || auth == null) throw new IOException("IKE: incomplete transform");
        if (hash != 2) throw new IOException("IKE: server chose unsupported hash " + hash);
        if (auth != 1) throw new IOException("IKE: server wants auth method " + auth + " (only PSK supported)");
        int keyLen;
        if (encAlg == 7) { aes = true; bs = 16; Integer kl = at.get(14); keyLen = (kl == null ? 128 : kl) / 8; }
        else if (encAlg == 5) { aes = false; bs = 8; keyLen = 24; }
        else throw new IOException("IKE: server chose unsupported cipher " + encAlg);
        BigInteger p = grp == 2 ? P2 : grp == 14 ? P14 : null;
        if (p == null) throw new IOException("IKE: server chose unsupported DH group " + grp);
        int plen = grp == 2 ? 128 : 256;
        NetLog.d("IKE phase 1: server chose " + (aes ? "AES-" + keyLen * 8 : "3DES") + "/SHA1/MODP" + (grp == 2 ? 1024 : 2048));

        BigInteger x = new BigInteger(256, new java.security.SecureRandom()).setBit(255);
        myPub = fixed(G.modPow(x, p), plen);
        byte[] ni = Crypto.rnd(20);
        byte[] port500 = Bytes.be16(500);
        byte[] nd1 = Crypto.sha1(ckyI, ckyR, serverIp, port500);
        byte[] nd2 = Crypto.sha1(ckyI, ckyR, new byte[4], new byte[2]); // deliberately wrong => peer detects NAT => NAT-T on 4500
        byte[] m3 = msg(ckyI, ckyR, P_KE, X_MAIN, 0, 0, chain(item(P_KE, myPub), item(P_NONCE, ni), item(P_NATD, nd1), item(P_NATD, nd2)));
        byte[] r4 = sendWait(io500, m3, 0, 3, 4000, "IKE: no reply to key exchange");
        List<Pl> p4 = parse(r4, 28, Math.min(Bytes.u32(r4, 24), r4.length), Bytes.u8(r4, 16));
        Pl ke = find(p4, P_KE), nr = find(p4, P_NONCE);
        if (ke == null || nr == null) throw new IOException("IKE: bad key exchange reply");
        peerPub = ke.body;
        byte[] shared = fixed(new BigInteger(1, peerPub).modPow(x, p), plen);
        skeyid = Crypto.hmacSha1(psk, ni, nr.body);
        skeyidD = Crypto.hmacSha1(skeyid, shared, ckyI, ckyR, new byte[]{0});
        skeyidA = Crypto.hmacSha1(skeyid, skeyidD, shared, ckyI, ckyR, new byte[]{1});
        byte[] skeyidE = Crypto.hmacSha1(skeyid, skeyidA, shared, ckyI, ckyR, new byte[]{2});
        encKey = expand(skeyidE, keyLen);

        byte[] idBody = Bytes.concat(new byte[]{1, 0, 0, 0}, localIp);
        byte[] hashI = Crypto.hmacSha1(skeyid, myPub, peerPub, ckyI, ckyR, saBody, idBody);
        byte[] plain5 = chain(item(P_ID, idBody), item(P_HASH, hashI));
        byte[] iv5 = Bytes.sub(Crypto.sha1(myPub, peerPub), 0, bs);
        byte[] ct5 = enc(iv5, plain5);
        byte[] m5 = msg(ckyI, ckyR, P_ID, X_MAIN, 1, 0, ct5);
        NetLog.d("IKE phase 1: authenticating (NAT-T, UDP 4500)");
        byte[] r6 = sendWait(io4500, m5, 0, 3, 4000, "IKE: no reply to authentication (UDP 4500 blocked?)");
        int len6 = Math.min(Bytes.u32(r6, 24), r6.length);
        if ((Bytes.u8(r6, 19) & 1) == 0) throw new IOException("IKE: server reply to authentication was not encrypted");
        byte[] ct6 = Bytes.sub(r6, 28, len6);
        if (ct6.length == 0 || ct6.length % bs != 0) throw new IOException("IKE: bad encrypted length");
        byte[] plain6 = dec(Bytes.last(ct5, bs), ct6);
        List<Pl> p6;
        try { p6 = parse(plain6, 0, plain6.length, Bytes.u8(r6, 16)); }
        catch (IOException e) { throw new IOException("IKE: cannot decrypt reply (wrong IPsec secret?)"); }
        Pl idr = find(p6, P_ID), hr = find(p6, P_HASH);
        if (idr == null || hr == null) throw new IOException("IKE: reply lacks ID/HASH");
        byte[] expect = Crypto.hmacSha1(skeyid, peerPub, myPub, ckyR, ckyI, saBody, idr.body);
        if (!java.security.MessageDigest.isEqual(expect, hr.body))
            throw new IOException("IKE: authentication failed (wrong IPsec secret?)");
        p1Last = Bytes.last(ct6, bs);
        NetLog.d("IKE phase 1 complete");
    }

    // ---------------------------------------------------------------- Phase 2 (Quick Mode)

    private byte[] buildQmSa(int spi, boolean pfs) {
        int[][] ts = {{12, 128}, {12, 256}, {3, 0}};
        Bytes.W trans = new Bytes.W();
        for (int i = 0; i < ts.length; i++) {
            Bytes.W t = new Bytes.W();
            t.u8(i + 1).u8(ts[i][0]).u16(0);
            attr(t, 1, 1); attr(t, 2, 3600);
            if (pfs) attr(t, 3, 2);
            attr(t, 4, 4);   // UDP-Encapsulated-Transport
            attr(t, 5, 2);   // HMAC-SHA1
            if (ts[i][1] > 0) attr(t, 6, ts[i][1]);
            byte[] tb = t.out();
            trans.u8(i + 1 < ts.length ? 3 : 0).u8(0).u16(4 + tb.length).bytes(tb);
        }
        byte[] propBody = new Bytes.W().u8(1).u8(3).u8(4).u8(ts.length).u32(spi).bytes(trans.out()).out();
        byte[] prop = new Bytes.W().u8(0).u8(0).u16(4 + propBody.length).bytes(propBody).out();
        return new Bytes.W().u32(1).u32(1).bytes(prop).out();
    }

    private byte[] keymat(byte[] pfsShared, int spi, byte[] ni, byte[] nr, int len) {
        byte[] seed = Bytes.concat(pfsShared == null ? new byte[0] : pfsShared, new byte[]{3}, Bytes.be32(spi), ni, nr);
        byte[] k = Crypto.hmacSha1(skeyidD, seed);
        byte[] out = k;
        while (out.length < len) { k = Crypto.hmacSha1(skeyidD, k, seed); out = Bytes.concat(out, k); }
        return Bytes.sub(out, 0, len);
    }

    public QmResult quickMode(Io io, boolean pfs) throws Exception {
        int mid = Crypto.rndInt();
        if (mid == 0) mid = 1;
        int ourSpi = (Crypto.rndInt() & 0x7FFFFFFF) | 0x1000;
        byte[] ni = Crypto.rnd(20);
        BigInteger x = null; byte[] qPub = null;
        List<Item> items = new ArrayList<Item>();
        items.add(item(P_SA, buildQmSa(ourSpi, pfs)));
        items.add(item(P_NONCE, ni));
        if (pfs) {
            x = new BigInteger(256, new java.security.SecureRandom()).setBit(255);
            qPub = fixed(G.modPow(x, P2), 128);
            items.add(item(P_KE, qPub));
        }
        byte[] port1701 = Bytes.be16(1701);
        items.add(item(P_ID, Bytes.concat(new byte[]{1, 17}, port1701, localIp)));
        items.add(item(P_ID, Bytes.concat(new byte[]{1, 17}, port1701, serverIp)));
        items.add(item(P_NATOA, Bytes.concat(new byte[]{1, 0, 0, 0}, localIp)));
        items.add(item(P_NATOA, Bytes.concat(new byte[]{1, 0, 0, 0}, serverIp)));
        byte[] rest = chain(items.toArray(new Item[0]));
        byte[] hash1 = Crypto.hmacSha1(skeyidA, Bytes.be32(mid), rest);
        byte[] plain = Bytes.concat(new Bytes.W().u8(P_SA).u8(0).u16(4 + hash1.length).bytes(hash1).out(), rest);
        byte[] ct1 = enc(qmIv(mid), plain);
        byte[] m1 = msg(ckyI, ckyR, P_HASH, X_QM, 1, mid, ct1);
        NetLog.d("IKE phase 2: proposing ESP transport (PFS " + (pfs ? "on" : "off") + ")");
        byte[] r2 = sendWait(io, m1, mid, 3, 4000, "IKE phase 2: no reply from server");
        int len2 = Math.min(Bytes.u32(r2, 24), r2.length);
        byte[] ct2 = Bytes.sub(r2, 28, len2);
        if ((Bytes.u8(r2, 19) & 1) == 0 || ct2.length == 0 || ct2.length % bs != 0) throw new IOException("IKE phase 2: bad reply");
        byte[] plain2 = dec(Bytes.last(ct1, bs), ct2);
        List<Pl> p2 = parse(plain2, 0, plain2.length, Bytes.u8(r2, 16));
        Pl h2 = find(p2, P_HASH), sa2 = find(p2, P_SA), nr = find(p2, P_NONCE);
        if (h2 == null || sa2 == null || nr == null) throw new IOException("IKE phase 2: incomplete reply");
        byte[] rest2 = Bytes.sub(plain2, h2.end, p2.get(p2.size() - 1).end);
        byte[] exp = Crypto.hmacSha1(skeyidA, Bytes.be32(mid), ni, rest2);
        if (!java.security.MessageDigest.isEqual(exp, h2.body)) throw new IOException("IKE phase 2: hash mismatch");

        byte[] sa = sa2.body;
        int spiSize = Bytes.u8(sa, 8 + 6);
        if (spiSize != 4) throw new IOException("IKE phase 2: unexpected SPI size");
        int peerSpi = Bytes.u32(sa, 8 + 8);
        int t = 8 + 8 + spiSize;
        int transId = Bytes.u8(sa, t + 5);
        int tlen = Bytes.u16(sa, t + 2);
        Map<Integer, Integer> at = attrs(sa, t + 8, t + tlen);
        Integer encap = at.get(4), auth = at.get(5);
        if (auth != null && auth != 2) throw new IOException("IKE phase 2: server chose unsupported auth " + auth);
        if (encap != null && encap != 4 && encap != 61444)
            throw new IOException("IKE phase 2: server chose encapsulation " + encap + " (NAT-T transport expected)");
        boolean useAes; int keyLen;
        if (transId == 12) { useAes = true; Integer kl = at.get(6); keyLen = (kl == null ? 128 : kl) / 8; }
        else if (transId == 3) { useAes = false; keyLen = 24; }
        else throw new IOException("IKE phase 2: server chose unsupported cipher " + transId);
        byte[] pfsShared = null;
        if (pfs) {
            Pl ke = find(p2, P_KE);
            if (ke == null) throw new IOException("IKE phase 2: PFS requested but no KE in reply");
            pfsShared = fixed(new BigInteger(1, ke.body).modPow(x, P2), 128);
        }
        QmResult res = new QmResult();
        Integer life = at.get(2);
        if (life != null && life > 60) res.lifetime = life;
        byte[] kIn = keymat(pfsShared, ourSpi, ni, nr.body, keyLen + 20);
        byte[] kOut = keymat(pfsShared, peerSpi, ni, nr.body, keyLen + 20);
        res.in = new Esp(ourSpi, useAes, Bytes.sub(kIn, 0, keyLen), Bytes.sub(kIn, keyLen, keyLen + 20));
        res.out = new Esp(peerSpi, useAes, Bytes.sub(kOut, 0, keyLen), Bytes.sub(kOut, keyLen, keyLen + 20));

        byte[] hash3 = Crypto.hmacSha1(skeyidA, new byte[]{0}, Bytes.be32(mid), ni, nr.body);
        byte[] plain3 = chain(item(P_HASH, hash3));
        byte[] ct3 = enc(Bytes.last(ct2, bs), plain3);
        io.send(msg(ckyI, ckyR, P_HASH, X_QM, 1, mid, ct3));
        NetLog.d("IKE phase 2 complete (" + (useAes ? "AES-" + keyLen * 8 : "3DES") + ", lifetime " + res.lifetime + "s)");
        return res;
    }

    // ---------------------------------------------------------------- Informational (DPD, delete)

    public void handleInfo(byte[] p, Io io) {
        try {
            if (p.length < 28 || Bytes.u8(p, 18) != X_INFO || (Bytes.u8(p, 19) & 1) == 0) return;
            if (!Arrays.equals(Bytes.sub(p, 0, 8), ckyI) || !Arrays.equals(Bytes.sub(p, 8, 16), ckyR)) return;   // stale session
            int mid = Bytes.u32(p, 20);
            byte[] ct = Bytes.sub(p, 28, Math.min(Bytes.u32(p, 24), p.length));
            if (ct.length == 0 || ct.length % bs != 0) return;
            byte[] plain = dec(qmIv(mid), ct);
            for (Pl pl : parse(plain, 0, plain.length, Bytes.u8(p, 16))) {
                if (pl.type == P_DELETE) { NetLog.d("IKE: server deleted the SA"); peerDeleted = true; }
                if (pl.type == P_NOTIFY && pl.body.length >= 8) {
                    int type = Bytes.u16(pl.body, 6);
                    int sz = Bytes.u8(pl.body, 5);
                    if (type == 36136) { // R-U-THERE -> R-U-THERE-ACK
                        byte[] data = Bytes.sub(pl.body, 8 + sz, pl.body.length);
                        byte[] nb = new Bytes.W().u32(1).u8(1).u8(16).u16(36137).bytes(ckyI).bytes(ckyR).bytes(data).out();
                        int nm = Crypto.rndInt();
                        byte[] npl = chain(item(P_NOTIFY, nb));
                        byte[] h = Crypto.hmacSha1(skeyidA, Bytes.be32(nm), npl);
                        byte[] body = Bytes.concat(new Bytes.W().u8(P_NOTIFY).u8(0).u16(4 + h.length).bytes(h).out(), npl);
                        io.send(msg(ckyI, ckyR, P_HASH, X_INFO, 1, nm, enc(qmIv(nm), body)));
                    } else if (type < 16384) {
                        NetLog.d("IKE: server notify " + notifyName(type));
                    }
                }
            }
        } catch (Exception e) {
            NetLog.d("IKE: info message ignored (" + e.getMessage() + ")");
        }
    }
}
