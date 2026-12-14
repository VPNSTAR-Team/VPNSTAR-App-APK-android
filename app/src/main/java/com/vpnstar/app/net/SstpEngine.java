package com.vpnstar.app.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * SSTP client (MS-SSTP): PPP over TLS on TCP 443, with the "crypto binding" step.
 * Independent of the L2TP/IPsec engine; it only reuses the PPP and MS-CHAPv2 helpers.
 */
public final class SstpEngine {
    public interface TcpProtector { void protect(Socket s) throws IOException; }

    public static final class Config {
        public String server = "", user = "", pass = "", dns1 = "", dns2 = "";
        public int mtu = 1200;
        public int port = 443;
        public String ip = "";                      // optional: connect to this IP, but verify the certificate against "server"
        public int echoEveryMs = 10000, deadAfterMs = 30000;   // link check (settings)
        public boolean allowUntrusted = false;     // accept self-signed / untrusted server certificates
    }

    public static final class Result {
        public String ip;
        public List<String> dns = new ArrayList<String>();
        public int mtu;
    }

    private static final class Pkt {
        boolean control, closed;
        int msgType;
        Map<Integer, byte[]> attrs = new HashMap<Integer, byte[]>();
        byte[] data;
    }

    // SSTP message types
    private static final int MSG_CONNECT_REQUEST = 0x0001, MSG_CONNECT_ACK = 0x0002, MSG_CONNECT_NAK = 0x0003,
            MSG_CONNECTED = 0x0004, MSG_ABORT = 0x0005, MSG_DISCONNECT = 0x0006, MSG_DISCONNECT_ACK = 0x0007,
            MSG_ECHO_REQUEST = 0x0008, MSG_ECHO_RESPONSE = 0x0009;
    // attribute ids
    private static final int ATTR_ENCAP_PROTOCOL = 1, ATTR_STATUS = 2, ATTR_CRYPTO_BINDING = 3, ATTR_CRYPTO_BINDING_REQ = 4;

    private static final String SSTP_URI = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
    private static final byte[] MAGIC1 = ascii("This is the MPPE Master Key");
    private static final byte[] MAGIC2 = ascii("On the client side, this is the send key; on the server side, it is the receive key.");
    private static final byte[] MAGIC3 = ascii("On the client side, this is the receive key; on the server side, it is the send key.");

    /** Order of the two MPPE keys inside the HLAK: 0 = send|recv, 1 = recv|send. Flipped after a rejected binding. */
    static volatile int keyOrder = 0;

    private volatile boolean running = true;
    private volatile boolean pumping = false;
    private volatile long lastRx = System.currentTimeMillis();
    private Socket plain;
    private SSLSocket tls;
    private InputStream in;
    private OutputStream out;
    private final Object sendLock = new Object();
    private final BlockingQueue<Pkt> queue = new LinkedBlockingQueue<Pkt>();
    private Ppp ppp;
    private byte[] serverCertDer;
    private byte[] nonce;
    private int hashBitmask;
    private boolean connectedSent;
    private volatile int echoEveryMs = 10000, deadAfterMs = 30000;

    private static byte[] ascii(String s) {
        try { return s.getBytes("US-ASCII"); } catch (Exception e) { throw new IllegalStateException(e); }
    }

    // ------------------------------------------------------------------ crypto binding helpers (package-private for tests)

    static byte[] hmac(boolean sha256, byte[] key, byte[]... data) {
        try {
            String alg = sha256 ? "HmacSHA256" : "HmacSHA1";
            Mac m = Mac.getInstance(alg);
            m.init(new SecretKeySpec(key, alg));
            for (byte[] d : data) m.update(d);
            return m.doFinal();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static byte[] hash(boolean sha256, byte[] data) {
        try { return MessageDigest.getInstance(sha256 ? "SHA-256" : "SHA-1").digest(data); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    private static byte[] asymmetricKey(byte[] master, byte[] magic) {
        byte[] pad2 = new byte[40];
        Arrays.fill(pad2, (byte) 0xF2);
        return Bytes.sub(Crypto.sha1(master, new byte[40], magic, pad2), 0, 16);
    }

    /** HLAK (32 bytes) from the MS-CHAPv2 login; all zeros when no MS-CHAPv2 key material exists. */
    static byte[] hlak(String password, byte[] ntResponse, int order) {
        if (ntResponse == null) return new byte[32];
        byte[] hashHash = Crypto.md4(MsChap.ntHash(password));
        byte[] master = Bytes.sub(Crypto.sha1(hashHash, ntResponse, MAGIC1), 0, 16);
        byte[] sendKey = asymmetricKey(master, MAGIC2);   // client send key
        byte[] recvKey = asymmetricKey(master, MAGIC3);   // client receive key
        return order == 0 ? Bytes.concat(sendKey, recvKey) : Bytes.concat(recvKey, sendKey);
    }

    /** CMK = HMAC(HLAK, "SSTP inner method derived CMK" | LEN | 0x01). */
    static byte[] cmk(boolean sha256, byte[] hlak) {
        return hmac(sha256, hlak, ascii("SSTP inner method derived CMK"),
                new byte[]{(byte) (sha256 ? 0x20 : 0x14), 0}, new byte[]{1});
    }

    // ------------------------------------------------------------------ framing

    private void sendPacket(boolean control, byte[] payload) throws IOException {
        int len = payload.length + 4;
        byte[] pkt = new byte[len];
        pkt[0] = 0x10;
        pkt[1] = (byte) (control ? 1 : 0);
        pkt[2] = (byte) ((len >> 8) & 0x0F);
        pkt[3] = (byte) len;
        System.arraycopy(payload, 0, pkt, 4, payload.length);
        writeRaw(pkt);
    }

    private void writeRaw(byte[] pkt) throws IOException {
        synchronized (sendLock) {
            out.write(pkt);
            out.flush();
        }
    }

    private static byte[] attr(int id, byte[] value) {
        return new Bytes.W().u8(0).u8(id).u16(4 + value.length).bytes(value).out();
    }

    private void sendControl(int msgType, byte[]... attrs) throws IOException {
        Bytes.W w = new Bytes.W().u16(msgType).u16(attrs.length);
        for (byte[] a : attrs) w.bytes(a);
        sendPacket(true, w.out());
    }

    private void readFully(byte[] b, int off, int len) throws IOException {
        while (len > 0) {
            int n = in.read(b, off, len);
            if (n < 0) throw new IOException("connection closed by the server");
            off += n;
            len -= n;
        }
    }

    private void readLoop() {
        byte[] hdr = new byte[4];
        try {
            while (running) {
                readFully(hdr, 0, 4);
                if ((hdr[0] & 0xFF) != 0x10) throw new IOException("bad SSTP version byte " + (hdr[0] & 0xFF));
                boolean control = (hdr[1] & 1) != 0;
                int len = ((hdr[2] & 0x0F) << 8) | (hdr[3] & 0xFF);
                if (len < 4) throw new IOException("bad SSTP length " + len);
                byte[] body = new byte[len - 4];
                readFully(body, 0, body.length);
                lastRx = System.currentTimeMillis();
                Pkt p = new Pkt();
                p.control = control;
                if (control) {
                    if (body.length < 4) continue;
                    p.msgType = Bytes.u16(body, 0);
                    int n = Bytes.u16(body, 2);
                    int off = 4;
                    for (int i = 0; i < n && off + 4 <= body.length; i++) {
                        int id = Bytes.u8(body, off + 1);
                        int alen = Bytes.u16(body, off + 2);
                        if (alen < 4 || off + alen > body.length) break;
                        p.attrs.put(id, Bytes.sub(body, off + 4, off + alen));
                        off += alen;
                    }
                } else {
                    p.data = body;
                }
                queue.offer(p);
            }
        } catch (IOException e) {
            if (running) NetLog.d("SSTP: " + e.getMessage());
        } finally {
            Pkt c = new Pkt();
            c.closed = true;
            queue.offer(c);
        }
    }

    // ------------------------------------------------------------------ TLS

    private static SSLSocketFactory trustAllFactory() throws Exception {
        TrustManager[] tm = new TrustManager[]{new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) { }
            public void checkServerTrusted(X509Certificate[] chain, String authType) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }};
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tm, new SecureRandom());
        return ctx.getSocketFactory();
    }

    private static InetAddress resolve(String host) throws IOException {
        InetAddress[] all = InetAddress.getAllByName(host);
        List<InetAddress> v4 = new ArrayList<InetAddress>();
        for (InetAddress a : all) if (a instanceof Inet4Address) v4.add(a);
        if (v4.isEmpty()) throw new IOException("Cannot resolve " + host);
        return v4.get(new Random().nextInt(v4.size()));
    }

    private String readHttpHeaders() throws IOException {
        StringBuilder sb = new StringBuilder();
        int state = 0;
        while (state < 4) {
            int b = in.read();
            if (b < 0) throw new IOException("connection closed during the HTTP handshake");
            sb.append((char) b);
            if (sb.length() > 8192) throw new IOException("HTTP header too long");
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ connect / negotiate

    public Result negotiate(TcpProtector prot, Config c) throws Exception {
        echoEveryMs = c.echoEveryMs;
        deadAfterMs = c.deadAfterMs;
        InetAddress srv = (c.ip != null && !c.ip.isEmpty()) ? InetAddress.getByName(c.ip) : resolve(c.server.trim());
        NetLog.d("Server " + c.server + " -> " + srv.getHostAddress());

        plain = new Socket();
        plain.bind(null);                 // creates the socket (file descriptor); VpnService.protect() needs it
        prot.protect(plain);
        plain.connect(new InetSocketAddress(srv, c.port), 12000);
        plain.setTcpNoDelay(true);
        NetLog.d("SSTP: TCP connected, starting TLS");

        SSLSocketFactory f = c.allowUntrusted ? trustAllFactory() : (SSLSocketFactory) SSLSocketFactory.getDefault();
        tls = (SSLSocket) f.createSocket(plain, c.server.trim(), c.port, true);
        tls.setUseClientMode(true);
        tls.setSoTimeout(15000);
        try {
            tls.startHandshake();
        } catch (IOException e) {
            throw new IOException("TLS handshake failed: " + e.getMessage()
                    + (c.allowUntrusted ? "" : " (the server certificate must be valid, issued by a trusted authority for " + c.server + ", and the server must also send the intermediate certificate)"));
        }
        if (!c.allowUntrusted) {
            HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();
            if (!hv.verify(c.server.trim(), tls.getSession()))
                throw new IOException("The server certificate does not match the name " + c.server);
        }
        Certificate[] certs = tls.getSession().getPeerCertificates();
        serverCertDer = certs[0].getEncoded();
        NetLog.d("SSTP: TLS ok (" + tls.getSession().getProtocol() + ")");
        in = tls.getInputStream();
        out = tls.getOutputStream();

        String req = "SSTP_DUPLEX_POST " + SSTP_URI + " HTTP/1.1\r\n"
                + "SSTPCORRELATIONID: {" + java.util.UUID.randomUUID().toString() + "}\r\n"
                + "Content-Length: 18446744073709551615\r\n"
                + "Host: " + c.server.trim() + "\r\n\r\n";
        writeRaw(req.getBytes("US-ASCII"));
        String resp = readHttpHeaders();
        String first = resp.substring(0, resp.indexOf('\r') < 0 ? resp.length() : resp.indexOf('\r'));
        if (!first.contains(" 200")) throw new IOException("SSTP: unexpected HTTP answer: " + first);
        tls.setSoTimeout(0);
        lastRx = System.currentTimeMillis();

        Thread reader = new Thread(new Runnable() { public void run() { readLoop(); } }, "vpnstar-sstp-rx");
        reader.setDaemon(true);
        reader.start();

        sendControl(MSG_CONNECT_REQUEST, attr(ATTR_ENCAP_PROTOCOL, Bytes.be16(1)));
        NetLog.d("SSTP: call connect request sent");
        Pkt ack = waitControl(10000);
        if (ack.msgType == MSG_CONNECT_NAK) throw new IOException("SSTP: server refused the call (CONNECT_NAK)");
        if (ack.msgType != MSG_CONNECT_ACK) throw new IOException("SSTP: unexpected message " + ack.msgType);
        byte[] req4 = ack.attrs.get(ATTR_CRYPTO_BINDING_REQ);
        if (req4 == null || req4.length < 36) throw new IOException("SSTP: server sent no crypto binding request");
        hashBitmask = req4[3] & 0xFF;
        nonce = Bytes.sub(req4, 4, 36);
        NetLog.d("SSTP: call accepted (hash protocols 0x" + Integer.toHexString(hashBitmask) + ")");

        ppp = new Ppp(new Ppp.Tx() {
            public void send(byte[] frame) throws IOException { sendPacket(false, frame); }
        }, c.user, c.pass, Math.min(c.mtu, 1500));
        ppp.start();

        long end = System.currentTimeMillis() + 30000;
        while (running && System.currentTimeMillis() < end && !ppp.failed && !ppp.closed && !ppp.ipcpUp()) {
            Pkt p = queue.poll(500, TimeUnit.MILLISECONDS);
            if (p != null) {
                if (p.closed) throw new IOException("Server closed the connection during login");
                if (p.control) handleControl(p);
                else if (p.data.length > 2) ppp.handle(p.data);
            }
            ppp.tick();
            if (ppp.isAuthenticated() && !connectedSent) {
                sendCallConnected(c.pass);
                connectedSent = true;
                ppp.resendIpcp();
            }
        }
        if (ppp.authFailed) throw new AuthFailedException(ppp.failMsg);
        if (ppp.failed) throw new IOException(ppp.failMsg);
        if (!ppp.ipcpUp()) throw new IOException("PPP negotiation timed out");

        Result r = new Result();
        r.ip = Ppp.ipStr(ppp.ip);
        if (c.dns1 != null && !c.dns1.isEmpty()) r.dns.add(c.dns1);
        if (c.dns2 != null && !c.dns2.isEmpty()) r.dns.add(c.dns2);
        if (r.dns.isEmpty()) {
            if (ppp.dns1[0] != 0) r.dns.add(Ppp.ipStr(ppp.dns1));
            if (ppp.dns2[0] != 0) r.dns.add(Ppp.ipStr(ppp.dns2));
        }
        r.mtu = Math.max(576, Math.min(Math.min(c.mtu, ppp.peerMru), 1400));
        NetLog.d("Connected: ip " + r.ip + ", mtu " + r.mtu);
        return r;
    }

    private Pkt waitControl(int ms) throws Exception {
        long end = System.currentTimeMillis() + ms;
        while (System.currentTimeMillis() < end) {
            Pkt p = queue.poll(500, TimeUnit.MILLISECONDS);
            if (p == null) continue;
            if (p.closed) throw new IOException("Server closed the connection");
            if (p.control) return p;
        }
        throw new IOException("SSTP: no answer from the server");
    }

    /** Handles SSTP control messages (echo, abort, disconnect). */
    private void handleControl(Pkt p) throws IOException {
        switch (p.msgType) {
            case MSG_ECHO_REQUEST:
                sendControl(MSG_ECHO_RESPONSE);
                break;
            case MSG_ABORT: {
                byte[] st = p.attrs.get(ATTR_STATUS);
                String why = st == null ? "no status" : "status " + Bytes.hex(st);
                if (connectedSent && !ppp.ipcpUp()) {
                    keyOrder ^= 1;      // the binding was probably rejected: try the other key order next time
                    throw new IOException("SSTP: server aborted the call after the crypto binding (" + why + "); will retry with another key order");
                }
                throw new IOException("SSTP: server aborted the call (" + why + ")");
            }
            case MSG_DISCONNECT:
                try { sendControl(MSG_DISCONNECT_ACK); } catch (IOException e) { /* ignore */ }
                throw new IOException("SSTP: server closed the call");
            default:
                break;
        }
    }

    private void sendCallConnected(String pass) throws IOException {
        boolean sha256 = (hashBitmask & 0x02) != 0;
        byte[] certHash = hash(sha256, serverCertDer);
        byte[] ch = new byte[32];
        System.arraycopy(certHash, 0, ch, 0, certHash.length);
        byte[] hl = hlak(pass, ppp.ntResponse, keyOrder);
        byte[] key = cmk(sha256, hl);
        byte[] value = new Bytes.W().u8(0).u8(0).u8(0).u8(sha256 ? 0x02 : 0x01).bytes(nonce).bytes(ch).bytes(new byte[32]).out();
        byte[] payload = new Bytes.W().u16(MSG_CONNECTED).u16(1).bytes(attr(ATTR_CRYPTO_BINDING, value)).out();
        int len = payload.length + 4;
        byte[] pkt = new byte[len];
        pkt[0] = 0x10;
        pkt[1] = 1;
        pkt[2] = (byte) ((len >> 8) & 0x0F);
        pkt[3] = (byte) len;
        System.arraycopy(payload, 0, pkt, 4, payload.length);
        byte[] mac = hmac(sha256, key, pkt);               // computed with the MAC field set to zero
        System.arraycopy(mac, 0, pkt, len - 32, mac.length);
        writeRaw(pkt);
        NetLog.d("SSTP: call connected sent (crypto binding, " + (sha256 ? "SHA-256" : "SHA-1") + ", key order " + keyOrder + ")");
    }

    // ------------------------------------------------------------------ data pump

    /** Blocks until the connection ends. */
    public void pump(final InputStream tunIn, final OutputStream tunOut) throws Exception {
        lastRx = System.currentTimeMillis();
        pumping = true;
        Thread reader = new Thread(new Runnable() {
            public void run() {
                byte[] buf = new byte[4096];
                while (running) {
                    try {
                        int n = tunIn.read(buf);
                        if (n < 0) { NetLog.d("tun closed"); break; }
                        if (n == 0) continue;
                        if ((buf[0] & 0xF0) != 0x40) continue;   // IPv4 only
                        sendPacket(false, Ppp.ipFrame(Arrays.copyOfRange(buf, 0, n)));
                    } catch (IOException e) {
                        String m = String.valueOf(e.getMessage());
                        if (running && (m.contains("EAGAIN") || m.contains("EWOULDBLOCK"))) {
                            try { Thread.sleep(10); } catch (InterruptedException ie) { break; }
                            continue;
                        }
                        if (running) NetLog.d("tun/network write ended: " + m);
                        break;
                    }
                }
                running = false;
            }
        }, "vpnstar-sstp-tun");
        reader.setDaemon(true);
        reader.start();

        long nextEcho = System.currentTimeMillis() + echoEveryMs;
        String reason = "stopped";
        while (running) {
            Pkt p = queue.poll(1000, TimeUnit.MILLISECONDS);
            long now = System.currentTimeMillis();
            if (now >= nextEcho) { ppp.sendEcho(); nextEcho = now + echoEveryMs; }
            if (now - lastRx > deadAfterMs) { reason = "no response from server for " + (deadAfterMs / 1000) + " s"; break; }
            if (p == null) {
                if (ppp.closed) { reason = "server closed the PPP link"; break; }
                continue;
            }
            if (p.closed) { reason = "server closed the connection"; break; }
            if (p.control) {
                try { handleControl(p); }
                catch (IOException e) { reason = e.getMessage(); break; }
            } else if (p.data.length > 2) {
                if (Ppp.proto(p.data) == 0x0021) tunOut.write(Ppp.payload(p.data));
                else ppp.handle(p.data);
            }
            if (ppp.closed) { reason = "server closed the PPP link"; break; }
        }
        if (!running) reason = "network or tunnel closed";
        NetLog.d("Connection ended: " + reason);
        running = false;
        goodbye();
        pumping = false;
    }

    /** Tell the server we are leaving so it frees the session at once (best effort). */
    private void goodbye() {
        try {
            if (out == null) return;
            if (ppp != null && ppp.lcpUp()) ppp.sendTerminate();
            sendControl(MSG_DISCONNECT, attr(ATTR_STATUS, new byte[]{0, 0, 0, 0, 0}));
            Thread.sleep(150);
        } catch (Exception e) { /* network may already be gone */ }
    }

    public void requestStop() {
        running = false;
        if (!pumping) stop();
    }

    public void stop() {
        running = false;
        try { if (tls != null) tls.close(); } catch (Exception e) { /* ignore */ }
        try { if (plain != null) plain.close(); } catch (Exception e) { /* ignore */ }
    }
}
