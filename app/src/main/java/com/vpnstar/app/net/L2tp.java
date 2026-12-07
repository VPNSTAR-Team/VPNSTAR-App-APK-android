package com.vpnstar.app.net;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/** Minimal L2TPv2 client: one tunnel, one session. */
public final class L2tp {
    public interface Tx { void send(byte[] udpPayload) throws IOException; }
    public interface Rx { byte[] recv(int ms) throws InterruptedException; }

    public static final class Msg {
        public boolean control;
        public int tid, sid, ns, nr, type = -1;
        public boolean hasSeq;
        public byte[] payload;                       // data message: PPP frame
        public Map<Integer, byte[]> avps = new HashMap<Integer, byte[]>();
    }

    private int lTid, lSid, pTid, pSid, ns, nr;
    public volatile boolean closed;
    public volatile String closeReason = "";

    public static Msg parse(byte[] d) {
        if (d.length < 6) return null;
        Msg m = new Msg();
        int flags = Bytes.u16(d, 0);
        if ((flags & 0x0F) != 2) return null;
        m.control = (flags & 0x8000) != 0;
        int off = 2, end = d.length;
        if ((flags & 0x4000) != 0) { end = Math.min(end, Bytes.u16(d, off)); off += 2; }
        if (off + 4 > end) return null;
        m.tid = Bytes.u16(d, off); m.sid = Bytes.u16(d, off + 2); off += 4;
        if ((flags & 0x0800) != 0) {
            if (off + 4 > end) return null;
            m.ns = Bytes.u16(d, off); m.nr = Bytes.u16(d, off + 2); m.hasSeq = true; off += 4;
        }
        if ((flags & 0x0200) != 0) {
            if (off + 2 > end) return null;
            off += 2 + Bytes.u16(d, off);
        }
        if (off > end) return null;
        if (!m.control) { m.payload = Bytes.sub(d, off, end); return m; }
        while (off + 6 <= end) {
            int len = Bytes.u16(d, off) & 0x03FF;
            if (len < 6 || off + len > end) break;
            int vendor = Bytes.u16(d, off + 2), attr = Bytes.u16(d, off + 4);
            if (vendor == 0) {
                byte[] v = Bytes.sub(d, off + 6, off + len);
                m.avps.put(attr, v);
                if (attr == 0 && v.length >= 2) m.type = Bytes.u16(v, 0);
            }
            off += len;
        }
        return m;
    }

    /** Human readable form of a Result Code AVP (result, error, optional text). */
    static String describe(byte[] rc) {
        if (rc == null || rc.length < 2) return "no reason given";
        StringBuilder sb = new StringBuilder("result " + Bytes.u16(rc, 0));
        if (rc.length >= 4) sb.append(", error ").append(Bytes.u16(rc, 2));
        if (rc.length > 4) {
            try { sb.append(", message: ").append(new String(rc, 4, rc.length - 4, "UTF-8")); } catch (Exception e) { /* ignore */ }
        }
        return sb.toString();
    }

    private static byte[] avp(int attr, byte[] val) {
        return new Bytes.W().u16(0x8000 | (6 + val.length)).u16(0).u16(attr).bytes(val).out();
    }
    private static byte[] avp16(int attr, int v) { return avp(attr, Bytes.be16(v)); }
    private static byte[] avp32(int attr, int v) { return avp(attr, Bytes.be32(v)); }

    private byte[] control(int tid, int sid, byte[]... avps) {
        byte[] body = Bytes.concat(avps);
        byte[] m = new Bytes.W().u16(0xC802).u16(12 + body.length).u16(tid).u16(sid).u16(ns).u16(nr).bytes(body).out();
        ns = (ns + 1) & 0xFFFF;
        return m;
    }

    private byte[] zlb() {
        return new Bytes.W().u16(0xC802).u16(12).u16(pTid).u16(0).u16(ns).u16(nr).out();
    }

    public byte[] dataMessage(byte[] pppFrame) {
        return new Bytes.W().u16(0x4002).u16(8 + pppFrame.length).u16(pTid).u16(pSid).bytes(pppFrame).out();
    }

    /** Politely close the session and tunnel so the server frees the user's session at once. */
    public void sendClose(Tx tx) throws IOException {
        if (pTid == 0) return;
        if (pSid != 0)
            tx.send(control(pTid, pSid, avp16(0, 14), avp(1, new Bytes.W().u16(3).u16(0).out()), avp16(14, lSid)));
        tx.send(control(pTid, 0, avp16(0, 4), avp(1, new Bytes.W().u16(1).u16(0).out()), avp16(9, lTid)));
    }

    /** Handle a control message after establishment (acks, hello, tear-down). */
    public void onControl(Msg m, Tx tx) throws IOException {
        if (m.type == -1 && m.avps.isEmpty()) return;         // ZLB
        if (m.hasSeq) {
            if (m.ns == nr) nr = (nr + 1) & 0xFFFF;
            tx.send(zlb());
        }
        if (m.type == 4) { closeReason = "StopCCN, " + describe(m.avps.get(1)); NetLog.d("L2TP: server closed the tunnel (" + closeReason + ")"); closed = true; }
        if (m.type == 14) { closeReason = "CDN, " + describe(m.avps.get(1)); NetLog.d("L2TP: server closed the session (" + closeReason + ")"); closed = true; }
    }

    private Msg waitType(Rx rx, Tx tx, int type, byte[] resend, int tries, String err) throws Exception {
        for (int i = 0; i < tries; i++) {
            tx.send(resend);
            long end = System.currentTimeMillis() + 3000;
            while (System.currentTimeMillis() < end) {
                byte[] p = rx.recv(500);
                if (p == null) continue;
                Msg m = parse(p);
                if (m == null || !m.control) continue;
                if (m.type == type) {
                    if (m.hasSeq) nr = (m.ns + 1) & 0xFFFF;
                    return m;
                }
                if (m.type == 4 || m.type == 14) {
                    byte[] rc = m.avps.get(1);
                    throw new IOException("L2TP: server refused (" + (m.type == 4 ? "StopCCN, " : "CDN, ") + describe(rc) + ")");
                }
            }
            NetLog.d("L2TP: no reply, retry " + (i + 1));
        }
        throw new IOException(err);
    }

    public void establish(Rx rx, Tx tx, String hostName) throws Exception {
        lTid = 1 + (Crypto.rndInt() & 0x3FFF);
        lSid = 1 + (Crypto.rndInt() & 0x3FFF);
        ns = 0; nr = 0; pTid = 0; pSid = 0;
        NetLog.d("L2TP: opening tunnel");
        byte[] sccrq = control(0, 0, avp16(0, 1), avp(2, new byte[]{1, 0}), avp32(3, 3),
                avp(7, hostName.getBytes("US-ASCII")), avp16(9, lTid), avp16(10, 4));
        Msg rp = waitType(rx, tx, 2, sccrq, 3, "L2TP: no reply to tunnel request");
        byte[] a = rp.avps.get(9);
        if (a == null || a.length < 2) throw new IOException("L2TP: server gave no tunnel id");
        pTid = Bytes.u16(a, 0);
        tx.send(control(pTid, 0, avp16(0, 3)));
        NetLog.d("L2TP: tunnel up, opening session");
        byte[] icrq = control(pTid, 0, avp16(0, 10), avp16(14, lSid), avp32(15, Crypto.rndInt()), avp32(18, 1));
        Msg ic = waitType(rx, tx, 11, icrq, 3, "L2TP: no reply to session request");
        byte[] s = ic.avps.get(14);
        if (s == null || s.length < 2) throw new IOException("L2TP: server gave no session id");
        pSid = Bytes.u16(s, 0);
        tx.send(control(pTid, pSid, avp16(0, 12), avp32(24, 100000000), avp32(19, 1)));
        NetLog.d("L2TP: session up");
    }
}
