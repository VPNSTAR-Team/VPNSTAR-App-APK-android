package com.vpnstar.app.net;

import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;

public class MockTest {
    static final String USER = "User", PASS = "clientPass", PSK = "vpnstar";
    static int fails = 0;
    static void check(String name, boolean ok) { System.out.println((ok ? "PASS " : "FAIL ") + name); if (!ok) fails++; }

    // ---------------------------------------------------------------- mock L2TP/IPsec server
    static class Server {
        DatagramSocket A, B;
        byte[] psk = PSK.getBytes();
        byte[] ckyI, ckyR, gxi, gxr, ni, nr, saBodyI, skeyid, skeyidD, skeyidA, encKey, p1Last, qLast, qNi, qNr;
        int qMid, clientSpi, serverSpi, qStep = 0;
        Esp sIn, sOut;
        SocketAddress natPeer;
        int cTid, cSid, sNs = 0, sNr = 0;
        BlockingQueue<byte[]> gotIp = new LinkedBlockingQueue<byte[]>();
        byte[] authCh = Crypto.rnd(16);
        boolean lcpOurAcked, lcpPeerAcked, chapSent, ipcpDone;
        volatile boolean pppReady;

        Server() throws Exception {
            A = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
            B = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
            start(A, false); start(B, true);
        }
        void start(final DatagramSocket s, final boolean nat) {
            Thread t = new Thread(new Runnable() { public void run() {
                byte[] buf = new byte[4096];
                while (true) {
                    try {
                        DatagramPacket p = new DatagramPacket(buf, buf.length);
                        s.receive(p);
                        byte[] d = Arrays.copyOfRange(buf, 0, p.getLength());
                        synchronized (Server.this) {
                            if (nat) { natPeer = p.getSocketAddress(); }
                            if (nat && !(d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 0)) onEsp(d);
                            else onIke(nat ? Arrays.copyOfRange(d, 4, d.length) : d, s, p.getSocketAddress(), nat);
                        }
                    } catch (SocketException e) { return; }
                    catch (Throwable e) { System.out.println("SERVER ERROR " + e); e.printStackTrace(System.out); }
                }
            }});
            t.setDaemon(true); t.start();
        }
        void send(DatagramSocket s, SocketAddress to, byte[] b, boolean marker) throws IOException {
            if (marker) b = Bytes.concat(new byte[4], b);
            s.send(new DatagramPacket(b, b.length, to));
        }
        byte[] dec(byte[] iv, byte[] ct) { return Crypto.cbc(false, "AES", encKey, iv, ct); }
        byte[] enc(byte[] iv, byte[] p) {
            int n = (16 - p.length % 16) % 16; return Crypto.cbc(true, "AES", encKey, iv, Bytes.concat(p, new byte[n]));
        }
        byte[] keymat(int spi, byte[] a, byte[] b, int len) {
            byte[] seed = Bytes.concat(new byte[]{3}, Bytes.be32(spi), a, b);
            byte[] k = Crypto.hmacSha1(skeyidD, seed), out = k;
            while (out.length < len) { k = Crypto.hmacSha1(skeyidD, k, seed); out = Bytes.concat(out, k); }
            return Bytes.sub(out, 0, len);
        }

        void onIke(byte[] d, DatagramSocket s, SocketAddress from, boolean nat) throws Exception {
            int exch = Bytes.u8(d, 18), flags = Bytes.u8(d, 19), mid = Bytes.u32(d, 20);
            int len = Bytes.u32(d, 24);
            if (exch == 2 && (flags & 1) == 0) {
                List<Ike.Pl> pl = Ike.parse(d, 28, len, Bytes.u8(d, 16));
                if (ckyR == null) {
                    ckyI = Bytes.sub(d, 0, 8); ckyR = Crypto.rnd(8);
                    saBodyI = Ike.find(pl, Ike.P_SA).body;
                    Bytes.W at = new Bytes.W();
                    at.u16(0x8001).u16(7).u16(0x8002).u16(2).u16(0x8003).u16(1).u16(0x8004).u16(2)
                      .u16(0x800B).u16(1).u16(0x800C).u16(28800).u16(0x800E).u16(128);
                    byte[] tb = new Bytes.W().u8(1).u8(1).u16(0).bytes(at.out()).out();
                    byte[] tp = new Bytes.W().u8(0).u8(0).u16(4 + tb.length).bytes(tb).out();
                    byte[] pb = new Bytes.W().u8(1).u8(1).u8(0).u8(1).bytes(tp).out();
                    byte[] pp = new Bytes.W().u8(0).u8(0).u16(4 + pb.length).bytes(pb).out();
                    byte[] sa = new Bytes.W().u32(1).u32(1).bytes(pp).out();
                    send(s, from, Ike.msg(ckyI, ckyR, Ike.P_SA, 2, 0, 0, Ike.chain(Ike.item(Ike.P_SA, sa), Ike.item(Ike.P_VID, Ike.VID_NATT))), nat);
                } else {
                    gxi = Ike.find(pl, Ike.P_KE).body; ni = Ike.find(pl, Ike.P_NONCE).body;
                    java.math.BigInteger y = new java.math.BigInteger(256, new java.security.SecureRandom()).setBit(255);
                    gxr = Ike.fixed(Ike.G.modPow(y, Ike.P2), 128); nr = Crypto.rnd(20);
                    byte[] shared = Ike.fixed(new java.math.BigInteger(1, gxi).modPow(y, Ike.P2), 128);
                    skeyid = Crypto.hmacSha1(psk, ni, nr);
                    skeyidD = Crypto.hmacSha1(skeyid, shared, ckyI, ckyR, new byte[]{0});
                    skeyidA = Crypto.hmacSha1(skeyid, skeyidD, shared, ckyI, ckyR, new byte[]{1});
                    byte[] e = Crypto.hmacSha1(skeyid, skeyidA, shared, ckyI, ckyR, new byte[]{2});
                    encKey = Bytes.sub(e, 0, 16);
                    send(s, from, Ike.msg(ckyI, ckyR, Ike.P_KE, 2, 0, 0, Ike.chain(Ike.item(Ike.P_KE, gxr),
                            Ike.item(Ike.P_NONCE, nr), Ike.item(Ike.P_NATD, Crypto.rnd(20)), Ike.item(Ike.P_NATD, Crypto.rnd(20)))), nat);
                }
            } else if (exch == 2) {
                byte[] ct = Bytes.sub(d, 28, len);
                byte[] iv = Bytes.sub(Crypto.sha1(gxi, gxr), 0, 16);
                byte[] plain = dec(iv, ct);
                List<Ike.Pl> pl = Ike.parse(plain, 0, plain.length, Bytes.u8(d, 16));
                byte[] idb = Ike.find(pl, Ike.P_ID).body;
                byte[] exp = Crypto.hmacSha1(skeyid, gxi, gxr, ckyI, ckyR, saBodyI, idb);
                if (!Arrays.equals(exp, Ike.find(pl, Ike.P_HASH).body)) throw new RuntimeException("server: HASH_I mismatch");
                byte[] idr = Bytes.concat(new byte[]{1, 0, 0, 0}, new byte[]{127, 0, 0, 1});
                byte[] hr = Crypto.hmacSha1(skeyid, gxr, gxi, ckyR, ckyI, saBodyI, idr);
                byte[] ct6 = enc(Bytes.last(ct, 16), Ike.chain(Ike.item(Ike.P_ID, idr), Ike.item(Ike.P_HASH, hr)));
                p1Last = Bytes.last(ct6, 16);
                send(s, from, Ike.msg(ckyI, ckyR, Ike.P_ID, 2, 1, 0, ct6), nat);
            } else if (exch == 32) {
                byte[] ct = Bytes.sub(d, 28, len);
                if (qStep == 0) {
                    qMid = mid;
                    byte[] plain = dec(Bytes.sub(Crypto.sha1(p1Last, Bytes.be32(mid)), 0, 16), ct);
                    List<Ike.Pl> pl = Ike.parse(plain, 0, plain.length, Bytes.u8(d, 16));
                    Ike.Pl h = Ike.find(pl, Ike.P_HASH);
                    byte[] rest = Bytes.sub(plain, h.end, pl.get(pl.size() - 1).end);
                    if (!Arrays.equals(Crypto.hmacSha1(skeyidA, Bytes.be32(mid), rest), h.body)) throw new RuntimeException("server: QM HASH(1) mismatch");
                    byte[] sab = Ike.find(pl, Ike.P_SA).body;
                    clientSpi = Bytes.u32(sab, 16);
                    qNi = Ike.find(pl, Ike.P_NONCE).body; qNr = Crypto.rnd(20);
                    serverSpi = 0x2000 | (Crypto.rndInt() & 0xFFFFF);
                    List<byte[]> ids = new ArrayList<byte[]>();
                    for (Ike.Pl p : pl) if (p.type == Ike.P_ID) ids.add(p.body);
                    Bytes.W at = new Bytes.W();
                    at.u16(0x8001).u16(1).u16(0x8002).u16(3600).u16(0x8004).u16(4).u16(0x8005).u16(2).u16(0x8006).u16(128);
                    byte[] tb = new Bytes.W().u8(1).u8(12).u16(0).bytes(at.out()).out();
                    byte[] tp = new Bytes.W().u8(0).u8(0).u16(4 + tb.length).bytes(tb).out();
                    byte[] pb = new Bytes.W().u8(1).u8(3).u8(4).u8(1).u32(serverSpi).bytes(tp).out();
                    byte[] pp = new Bytes.W().u8(0).u8(0).u16(4 + pb.length).bytes(pb).out();
                    byte[] sa = new Bytes.W().u32(1).u32(1).bytes(pp).out();
                    byte[] rest2 = Ike.chain(Ike.item(Ike.P_SA, sa), Ike.item(Ike.P_NONCE, qNr), Ike.item(Ike.P_ID, ids.get(0)),
                            Ike.item(Ike.P_ID, ids.get(1)));
                    byte[] h2 = Crypto.hmacSha1(skeyidA, Bytes.be32(mid), qNi, rest2);
                    byte[] pl2 = Bytes.concat(new Bytes.W().u8(Ike.P_SA).u8(0).u16(4 + h2.length).bytes(h2).out(), rest2);
                    byte[] ct2 = enc(Bytes.last(ct, 16), pl2);
                    qLast = Bytes.last(ct2, 16);
                    send(s, from, Ike.msg(ckyI, ckyR, Ike.P_HASH, 32, 1, mid, ct2), nat);
                    byte[] kIn = keymat(serverSpi, qNi, qNr, 36), kOut = keymat(clientSpi, qNi, qNr, 36);
                    sIn = new Esp(serverSpi, true, Bytes.sub(kIn, 0, 16), Bytes.sub(kIn, 16, 36));
                    sOut = new Esp(clientSpi, true, Bytes.sub(kOut, 0, 16), Bytes.sub(kOut, 16, 36));
                    qStep = 1;
                } else {
                    byte[] plain = dec(qLast, ct);
                    List<Ike.Pl> pl = Ike.parse(plain, 0, plain.length, Bytes.u8(d, 16));
                    byte[] exp = Crypto.hmacSha1(skeyidA, new byte[]{0}, Bytes.be32(qMid), qNi, qNr);
                    if (!Arrays.equals(exp, Ike.find(pl, Ike.P_HASH).body)) throw new RuntimeException("server: QM HASH(3) mismatch");
                    System.out.println("   [server] IKE phase 2 verified");
                    qStep = 2;
                }
            }
        }

        // ---------------- ESP / L2TP / PPP
        void sendL2tp(byte[] l2tp) throws IOException {
            byte[] udp = new Bytes.W().u16(1701).u16(1701).u16(8 + l2tp.length).u16(0).bytes(l2tp).out();
            byte[] esp = sOut.encrypt(udp, 17);
            B.send(new DatagramPacket(esp, esp.length, natPeer));
        }
        byte[] avp(int attr, byte[] v) { return new Bytes.W().u16(0x8000 | (6 + v.length)).u16(0).u16(attr).bytes(v).out(); }
        void ctl(int tid, int sid, byte[]... avps) throws IOException {
            byte[] body = Bytes.concat(avps);
            sendL2tp(new Bytes.W().u16(0xC802).u16(12 + body.length).u16(tid).u16(sid).u16(sNs).u16(sNr).bytes(body).out());
            sNs++;
        }
        void sendPppFrame(byte[] f) throws IOException {
            sendL2tp(new Bytes.W().u16(0x4002).u16(8 + f.length).u16(cTid).u16(cSid).bytes(f).out());
        }
        void ppp(int proto, int code, int id, byte[] data) throws IOException {
            sendPppFrame(Bytes.concat(new byte[]{(byte) 0xFF, 3}, Bytes.be16(proto),
                    new Bytes.W().u8(code).u8(id).u16(4 + data.length).bytes(data).out()));
        }
        public void sendIp(byte[] ip) throws IOException { sendPppFrame(Ppp.ipFrame(ip)); }

        void onEsp(byte[] d) throws Exception {
            if (sIn == null) return;
            byte[] inner = sIn.decrypt(d);
            if (inner == null) { System.out.println("   [server] ESP decrypt failed"); return; }
            L2tp.Msg m = L2tp.parse(Bytes.sub(inner, 8, inner.length));
            if (m == null) return;
            if (m.control) {
                if (m.hasSeq) sNr = (m.ns + 1) & 0xFFFF;
                if (m.type == 1) { cTid = Bytes.u16(m.avps.get(9), 0);
                    ctl(cTid, 0, avp(0, Bytes.be16(2)), avp(2, new byte[]{1, 0}), avp(3, Bytes.be32(3)), avp(7, "mock".getBytes()), avp(9, Bytes.be16(77))); }
                else if (m.type == 10) { cSid = Bytes.u16(m.avps.get(14), 0);
                    ctl(cTid, cSid, avp(0, Bytes.be16(11)), avp(14, Bytes.be16(88))); }
                else if (m.type == 12) {
                    byte[] o = new Bytes.W().u8(1).u8(4).u16(1200).u8(3).u8(5).u16(0xC223).u8(0x81).u8(5).u8(6).u32(0x12345678).out();
                    ppp(0xC021, 1, 1, o);
                }
                return;
            }
            byte[] f = m.payload;
            int proto = Ppp.proto(f);
            byte[] p = Ppp.payload(f);
            if (proto == 0x0021) { gotIp.offer(p); return; }
            int code = Bytes.u8(p, 0), id = Bytes.u8(p, 1), len = Bytes.u16(p, 2);
            if (proto == 0xC021) {
                if (code == 1) { ppp(0xC021, 2, id, Bytes.sub(p, 4, len)); lcpPeerAcked = true; }
                if (code == 2) lcpOurAcked = true;
                if (lcpOurAcked && lcpPeerAcked && !chapSent) {
                    chapSent = true;
                    ppp(0xC223, 1, 9, Bytes.concat(new byte[]{16}, authCh, "mockserver".getBytes()));
                }
            } else if (proto == 0xC223 && code == 2) {
                byte[] v = Bytes.sub(p, 5, 5 + p[4]);
                byte[] peerCh = Bytes.sub(v, 0, 16);
                byte[] want = MsChap.ntResponse(authCh, peerCh, USER, PASS);
                if (Arrays.equals(want, Bytes.sub(v, 24, 48))) {
                    ppp(0xC223, 3, id, "S=00".getBytes());
                    ppp(0x8021, 1, 5, new byte[]{3, 6, 10, 10, 10, 1});
                } else ppp(0xC223, 4, id, "E=691".getBytes());
            } else if (proto == 0x8021) {
                if (code == 1) {
                    boolean has = false;
                    for (int o = 4; o < len; o += p[o + 1] & 0xFF) if ((p[o] & 0xFF) == 3 && p[o + 2] == 10) has = true;
                    if (has) { ppp(0x8021, 2, id, Bytes.sub(p, 4, len)); pppReady = true; }
                    else ppp(0x8021, 3, id, new byte[]{3, 6, 10, 10, 10, 5, (byte) 0x81, 6, 1, 1, 1, 1, (byte) 0x83, 6, 9, 9, 9, 9});
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        // ---- unit vectors
        check("MD4('')", Bytes.hex(Crypto.md4(new byte[0])).equals("31d6cfe0d16ae931b73c59d7e0c089c0"));
        check("MD4('abc')", Bytes.hex(Crypto.md4("abc".getBytes())).equals("a448017aaf21d8525fc10ae87aa6729d"));
        check("MD4(long)", Bytes.hex(Crypto.md4("12345678901234567890123456789012345678901234567890123456789012345678901234567890".getBytes())).equals("e33b4ddc9c38f2199c3e7b164fcc0536"));
        byte[] ac = Bytes.unhex("5B5D7C7D7B3F2F3E3C2C602132262628"), pc = Bytes.unhex("21402324255E262A28295F2B3A337C7E");
        check("MS-CHAPv2 RFC2759 NT-Response", Bytes.hex(MsChap.ntResponse(ac, pc, "User", "clientPass")).equalsIgnoreCase("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"));
        for (boolean aes : new boolean[]{true, false}) {
            Esp e = new Esp(0x1234, aes, Crypto.rnd(aes ? 16 : 24), Crypto.rnd(20));
            byte[] msg = Crypto.rnd(101);
            check("ESP roundtrip " + (aes ? "AES" : "3DES"), Arrays.equals(msg, e.decrypt(e.encrypt(msg, 17))));
        }

        // ---- full stack against the mock server
        final Server srv = new Server();
        final L2tpIpsecEngine eng = new L2tpIpsecEngine();
        L2tpIpsecEngine.Config c = new L2tpIpsecEngine.Config();
        c.server = "127.0.0.1"; c.psk = PSK; c.user = USER; c.pass = PASS; c.mtu = 1400;
        c.ikePort = srv.A.getLocalPort(); c.natPort = srv.B.getLocalPort(); c.localNatPort = 0 + 45123;
        L2tpIpsecEngine.Result r = null;
        try {
            r = eng.negotiate(new L2tpIpsecEngine.Protector() { public void protect(DatagramSocket s) {} }, c);
        } catch (Exception e) { e.printStackTrace(System.out); }
        check("negotiate succeeded", r != null);
        if (r != null) {
            check("assigned IP 10.10.10.5", "10.10.10.5".equals(r.ip));
            check("DNS from server", r.dns.size() == 2 && r.dns.get(0).equals("1.1.1.1"));
            check("MTU capped to server MRU (1200)", r.mtu == 1200);
            final PipedOutputStream toTun = new PipedOutputStream();
            PipedInputStream tunIn = new PipedInputStream(toTun, 65536);
            final ByteArrayOutputStream tunOut = new ByteArrayOutputStream();
            final PipedInputStream fin = tunIn;
            Thread pt = new Thread(new Runnable() { public void run() { try { eng.pump(fin, tunOut); } catch (Exception e) { e.printStackTrace(System.out); } } });
            pt.setDaemon(true); pt.start();
            byte[] ipPkt = new byte[60]; ipPkt[0] = 0x45; for (int i = 1; i < 60; i++) ipPkt[i] = (byte) i;
            toTun.write(ipPkt); toTun.flush();
            byte[] got = srv.gotIp.poll(3, TimeUnit.SECONDS);
            check("client->server IP packet through ESP/L2TP/PPP", got != null && Arrays.equals(got, ipPkt));
            byte[] down = new byte[80]; down[0] = 0x45; for (int i = 1; i < 80; i++) down[i] = (byte) (255 - i);
            srv.sendIp(down);
            Thread.sleep(800);
            check("server->client IP packet", Arrays.equals(tunOut.toByteArray(), down));
        }

        // ---- wrong password must surface as AuthFailedException
        final Server srv2 = new Server();
        L2tpIpsecEngine e2 = new L2tpIpsecEngine();
        L2tpIpsecEngine.Config c2 = new L2tpIpsecEngine.Config();
        c2.server = "127.0.0.1"; c2.psk = PSK; c2.user = USER; c2.pass = "wrong"; c2.mtu = 1400;
        c2.ikePort = srv2.A.getLocalPort(); c2.natPort = srv2.B.getLocalPort(); c2.localNatPort = 45124;
        boolean authEx = false;
        try { e2.negotiate(new L2tpIpsecEngine.Protector() { public void protect(DatagramSocket s) {} }, c2); }
        catch (AuthFailedException e) { authEx = true; } catch (Exception e) { e.printStackTrace(System.out); }
        check("wrong password -> AuthFailedException", authEx);
        e2.stop();
        eng.stop();
        System.out.println(fails == 0 ? "ALL TESTS PASSED" : (fails + " FAILURES"));
        System.exit(fails == 0 ? 0 : 1);
    }
}
