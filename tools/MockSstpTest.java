package com.vpnstar.app.net;

import java.io.*;
import java.net.*;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Self-test of the SSTP engine against a small SSTP server written for the test (needs a JDK with keytool). */
public class MockSstpTest {
    static final String USER = "User", PASS = "clientPass";
    static int fails = 0;
    static void check(String n, boolean ok) { System.out.println((ok ? "PASS " : "FAIL ") + n); if (!ok) fails++; }

    static class Server {
        final SSLServerSocket ss;
        final byte[] certDer;
        final int expectOrder;          // key order this server accepts in the crypto binding
        final byte[] nonce = Crypto.rnd(32);
        final byte[] authCh = Crypto.rnd(16);
        volatile boolean connectedMsg, ipcpAllowed, bindingOk, gotEchoResponse, abortedBinding;
        final BlockingQueue<byte[]> gotIp = new LinkedBlockingQueue<byte[]>();
        OutputStream out; InputStream in;
        final Object lock = new Object();
        boolean lcpOurAcked, lcpPeerAcked, chapSent;
        byte[] ntResp;

        Server(int expectOrder) throws Exception {
            this.expectOrder = expectOrder;
            File ks = File.createTempFile("sstp", ".jks"); ks.delete();
            Process p = new ProcessBuilder("keytool", "-genkeypair", "-alias", "s", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
                    "-keystore", ks.getPath(), "-storepass", "changeit", "-keypass", "changeit", "-dname", "CN=localhost").redirectErrorStream(true).start();
            while (p.getInputStream().read() >= 0) { }
            p.waitFor();
            KeyStore k = KeyStore.getInstance("JKS"); k.load(new FileInputStream(ks), "changeit".toCharArray());
            certDer = ((X509Certificate) k.getCertificate("s")).getEncoded();
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); kmf.init(k, "changeit".toCharArray());
            SSLContext ctx = SSLContext.getInstance("TLS"); ctx.init(kmf.getKeyManagers(), null, null);
            ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(0);
            Thread t = new Thread(new Runnable() { public void run() { try { serve(); } catch (Throwable e) { System.out.println("SERVER: " + e); } } });
            t.setDaemon(true); t.start();
        }

        void send(boolean control, byte[] payload) throws IOException {
            int len = payload.length + 4;
            byte[] pkt = new byte[len];
            pkt[0] = 0x10; pkt[1] = (byte) (control ? 1 : 0); pkt[2] = (byte) ((len >> 8) & 0x0F); pkt[3] = (byte) len;
            System.arraycopy(payload, 0, pkt, 4, payload.length);
            synchronized (lock) { out.write(pkt); out.flush(); }
        }
        byte[] attr(int id, byte[] v) { return new Bytes.W().u8(0).u8(id).u16(4 + v.length).bytes(v).out(); }
        void ctl(int type, byte[]... attrs) throws IOException {
            Bytes.W w = new Bytes.W().u16(type).u16(attrs.length);
            for (byte[] a : attrs) w.bytes(a);
            send(true, w.out());
        }
        void ppp(int proto, int code, int id, byte[] data) throws IOException {
            send(false, Bytes.concat(new byte[]{(byte) 0xFF, 3}, Bytes.be16(proto),
                    new Bytes.W().u8(code).u8(id).u16(4 + data.length).bytes(data).out()));
        }
        public void sendIp(byte[] ip) throws IOException { send(false, Ppp.ipFrame(ip)); }

        void serve() throws Exception {
            Socket s = ss.accept();
            in = s.getInputStream(); out = s.getOutputStream();
            // HTTP request
            StringBuilder sb = new StringBuilder(); int st = 0;
            while (st < 4) { int b = in.read(); sb.append((char) b); st = (b == '\r' && (st == 0 || st == 2)) || (b == '\n' && (st == 1 || st == 3)) ? st + 1 : (b == '\r' ? 1 : 0); }
            if (!sb.toString().startsWith("SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1")) { System.out.println("SERVER: bad request " + sb); return; }
            synchronized (lock) { out.write("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: Mock\r\n\r\n".getBytes("US-ASCII")); out.flush(); }
            byte[] h = new byte[4];
            while (true) {
                readFully(h, 4);
                int len = ((h[2] & 0x0F) << 8) | (h[3] & 0xFF);
                byte[] body = new byte[len - 4]; readFully(body, body.length);
                if ((h[1] & 1) != 0) onControl(h, body); else onData(body);
            }
        }
        void readFully(byte[] b, int n) throws IOException { int o = 0; while (o < n) { int r = in.read(b, o, n - o); if (r < 0) throw new EOFException(); o += r; } }

        void onControl(byte[] h, byte[] body) throws Exception {
            int type = Bytes.u16(body, 0);
            if (type == 1) {   // connect request -> ack with crypto binding request, then start PPP
                ctl(2, attr(4, Bytes.concat(new byte[]{0, 0, 0, 0x02}, nonce)));
                ppp(0xC021, 1, 1, new Bytes.W().u8(1).u8(4).u16(1200).u8(3).u8(5).u16(0xC223).u8(0x81).u8(5).u8(6).u32(0x12345678).out());
            } else if (type == 8) {
                ctl(9);
            } else if (type == 9) {
                gotEchoResponse = true;
            } else if (type == 4) {   // call connected: verify the crypto binding
                byte[] pkt = Bytes.concat(h, body);
                byte[] val = Bytes.sub(body, 8, body.length);                 // attribute value (after msg type, count, attribute header)
                boolean sha256 = (val[3] & 0xFF) == 0x02;
                boolean nonceOk = Arrays.equals(Bytes.sub(val, 4, 36), nonce);
                byte[] certHash = SstpEngine.hash(sha256, certDer);
                boolean certOk = Arrays.equals(Bytes.sub(val, 36, 36 + certHash.length), certHash);
                byte[] mac = Bytes.sub(val, 68, 100);
                byte[] zeroed = pkt.clone();
                Arrays.fill(zeroed, zeroed.length - 32, zeroed.length, (byte) 0);
                byte[] cmk = SstpEngine.cmk(sha256, SstpEngine.hlak(PASS, ntResp, expectOrder));
                byte[] exp = new byte[32];
                byte[] full = SstpEngine.hmac(sha256, cmk, zeroed);
                System.arraycopy(full, 0, exp, 0, full.length);
                bindingOk = nonceOk && certOk && Arrays.equals(exp, mac);
                connectedMsg = true;
                if (!bindingOk) { abortedBinding = true; ctl(5, attr(2, new byte[]{0, 0, 0, 0, 2})); return; }
                ipcpAllowed = true;
                ppp(0x8021, 1, 5, new byte[]{3, 6, 10, 10, 10, 1});
            }
        }

        void onData(byte[] f) throws Exception {
            int proto = Ppp.proto(f); byte[] p = Ppp.payload(f);
            if (proto == 0x0021) { gotIp.offer(p); return; }
            int code = Bytes.u8(p, 0), id = Bytes.u8(p, 1), len = Bytes.u16(p, 2);
            if (proto == 0xC021) {
                if (code == 1) { ppp(0xC021, 2, id, Bytes.sub(p, 4, len)); lcpPeerAcked = true; }
                if (code == 2) lcpOurAcked = true;
                if (lcpOurAcked && lcpPeerAcked && !chapSent) { chapSent = true; ppp(0xC223, 1, 9, Bytes.concat(new byte[]{16}, authCh, "mockserver".getBytes())); }
            } else if (proto == 0xC223 && code == 2) {
                byte[] v = Bytes.sub(p, 5, 5 + p[4]);
                byte[] want = MsChap.ntResponse(authCh, Bytes.sub(v, 0, 16), USER, PASS);
                if (Arrays.equals(want, Bytes.sub(v, 24, 48))) { ntResp = want; ppp(0xC223, 3, id, "S=00".getBytes()); }
                else ppp(0xC223, 4, id, "E=691".getBytes());
            } else if (proto == 0x8021 && code == 1) {
                if (!ipcpAllowed) return;     // a strict server ignores IPCP before "call connected"
                boolean has = false;
                for (int o = 4; o < len; o += p[o + 1] & 0xFF) if ((p[o] & 0xFF) == 3 && p[o + 2] == 10) has = true;
                if (has) ppp(0x8021, 2, id, Bytes.sub(p, 4, len));
                else ppp(0x8021, 3, id, new byte[]{3, 6, 10, 10, 10, 5, (byte) 0x81, 6, 1, 1, 1, 1, (byte) 0x83, 6, 9, 9, 9, 9});
            }
        }
    }

    static SstpEngine.Config cfg(Server s, String pass) {
        SstpEngine.Config c = new SstpEngine.Config();
        c.server = "localhost"; c.ip = "127.0.0.1"; c.port = s.ss.getLocalPort(); c.user = USER; c.pass = pass; c.mtu = 1400; c.allowUntrusted = true;
        return c;
    }
    static final SstpEngine.TcpProtector NOP = new SstpEngine.TcpProtector() { public void protect(Socket s) { } };

    public static void main(String[] a) throws Exception {
        // ---- 1) normal login, crypto binding, data in both directions, echo
        SstpEngine.keyOrder = 0;
        Server srv = new Server(0);
        final SstpEngine eng = new SstpEngine();
        SstpEngine.Result r = null;
        try { r = eng.negotiate(NOP, cfg(srv, PASS)); } catch (Exception e) { e.printStackTrace(System.out); }
        check("SSTP negotiate", r != null);
        if (r != null) {
            check("assigned IP 10.10.10.5", "10.10.10.5".equals(r.ip));
            check("crypto binding verified by server", srv.bindingOk);
            check("MTU limited", r.mtu == 1200);
            final PipedOutputStream toTun = new PipedOutputStream();
            final PipedInputStream fin = new PipedInputStream(toTun, 65536);
            final ByteArrayOutputStream tunOut = new ByteArrayOutputStream();
            Thread pt = new Thread(new Runnable() { public void run() { try { eng.pump(fin, tunOut); } catch (Exception e) { e.printStackTrace(System.out); } } });
            pt.setDaemon(true); pt.start();
            byte[] up = new byte[70]; up[0] = 0x45; for (int i = 1; i < 70; i++) up[i] = (byte) i;
            toTun.write(up); toTun.flush();
            byte[] got = srv.gotIp.poll(3, TimeUnit.SECONDS);
            check("client->server IP packet over SSTP", got != null && Arrays.equals(got, up));
            byte[] down = new byte[90]; down[0] = 0x45; for (int i = 1; i < 90; i++) down[i] = (byte) (255 - i);
            srv.sendIp(down);
            Thread.sleep(600);
            check("server->client IP packet over SSTP", Arrays.equals(tunOut.toByteArray(), down));
            srv.ctl(8);
            Thread.sleep(400);
            check("echo request answered", srv.gotEchoResponse);
            eng.requestStop();
        }

        // ---- 2) wrong password => AuthFailedException
        Server srv2 = new Server(0);
        boolean authEx = false;
        SstpEngine e2 = new SstpEngine();
        try { e2.negotiate(NOP, cfg(srv2, "wrong")); } catch (AuthFailedException e) { authEx = true; } catch (Exception e) { e.printStackTrace(System.out); }
        check("wrong password -> AuthFailedException", authEx);
        e2.stop();

        // ---- 3) server expects the other key order: first attempt is rejected, the second one (flipped) works
        SstpEngine.keyOrder = 0;
        Server srv3 = new Server(1);
        SstpEngine e3 = new SstpEngine();
        boolean firstFailed = false;
        try { e3.negotiate(NOP, cfg(srv3, PASS)); } catch (IOException e) { firstFailed = true; }
        e3.stop();
        check("binding with the wrong key order is rejected", firstFailed && srv3.abortedBinding);
        check("key order flipped for the next attempt", SstpEngine.keyOrder == 1);
        Server srv4 = new Server(1);
        SstpEngine e4 = new SstpEngine();
        SstpEngine.Result r4 = null;
        try { r4 = e4.negotiate(NOP, cfg(srv4, PASS)); } catch (Exception e) { e.printStackTrace(System.out); }
        check("second attempt (other key order) succeeds", r4 != null && srv4.bindingOk);
        e4.stop();

        System.out.println(fails == 0 ? "ALL SSTP TESTS PASSED" : (fails + " FAILURES"));
        System.exit(fails == 0 ? 0 : 1);
    }
}
