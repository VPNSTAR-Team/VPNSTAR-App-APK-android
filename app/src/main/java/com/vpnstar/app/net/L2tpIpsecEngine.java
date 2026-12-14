package com.vpnstar.app.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/** L2TP over IPsec (IKEv1 PSK, NAT-T, ESP transport) client, implemented entirely in user space. */
public final class L2tpIpsecEngine {
    public interface Protector { void protect(DatagramSocket s) throws IOException; }

    public static final class Config {
        public String server = "", psk = "", user = "", pass = "", dns1 = "", dns2 = "";
        public int mtu = 1200;
        public int ikePort = 500, natPort = 4500, localNatPort = 4500;   // overridable for tests
    }

    public static final class Result {
        public String ip;
        public List<String> dns = new ArrayList<String>();
        public int mtu;
    }

    /** LCP echo interval and the silence after which the link is declared dead (set from the app settings). */
    public static volatile int ECHO_EVERY_MS = 10000;
    public static volatile int DEAD_AFTER_MS = 30000;

    private volatile boolean running = true;
    private volatile boolean pumping = false;
    private DatagramSocket s500, s4500;
    private final BlockingQueue<byte[]> ikeQ = new LinkedBlockingQueue<byte[]>();
    private final BlockingQueue<byte[]> l2tpQ = new LinkedBlockingQueue<byte[]>();
    private final ConcurrentHashMap<Integer, Esp> inSas = new ConcurrentHashMap<Integer, Esp>();
    private volatile Esp outSa;
    private Ike ike;
    private L2tp l2tp;
    private Ppp ppp;
    private byte[] localIp, serverIp;
    private boolean usePfs;
    private int lifetime = 3600;
    private Ike.Io io4500;
    private final Object sendLock = new Object();
    private volatile long lastRx = System.currentTimeMillis();

    // ------------------------------------------------------------------ plumbing

    private void sendRaw(byte[] b) throws IOException {
        synchronized (sendLock) { s4500.send(new DatagramPacket(b, b.length)); }
    }

    private byte[] udpPacket(byte[] data) {
        int len = 8 + data.length;
        byte[] u = new Bytes.W().u16(1701).u16(1701).u16(len).u16(0).bytes(data).out();
        // checksum with pseudo header (local ip -> server ip), as the NAT-OA rules expect
        long sum = 0;
        byte[] pseudo = Bytes.concat(localIp, serverIp, new byte[]{0, 17}, Bytes.be16(len));
        for (byte[] part : new byte[][]{pseudo, u}) {
            for (int i = 0; i < part.length; i += 2) {
                int hi = part[i] & 0xFF, lo = i + 1 < part.length ? part[i + 1] & 0xFF : 0;
                sum += (hi << 8) | lo;
            }
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        int cs = (int) (~sum & 0xFFFF);
        if (cs == 0) cs = 0xFFFF;
        u[6] = (byte) (cs >> 8); u[7] = (byte) cs;
        return u;
    }

    private final L2tp.Tx l2tpTx = new L2tp.Tx() {
        public void send(byte[] msg) throws IOException {
            Esp sa = outSa;
            if (sa == null) throw new IOException("no ESP SA");
            sendRaw(sa.encrypt(udpPacket(msg), 17));
        }
    };

    private final L2tp.Rx l2tpRx = new L2tp.Rx() {
        public byte[] recv(int ms) throws InterruptedException { return l2tpQ.poll(ms, TimeUnit.MILLISECONDS); }
    };

    private void demuxLoop() {
        byte[] buf = new byte[4096];
        while (running) {
            try {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                s4500.receive(p);
                int n = p.getLength();
                if (n < 8) continue;
                if (buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0) {
                    lastRx = System.currentTimeMillis();
                    ikeQ.offer(Arrays.copyOfRange(buf, 4, n));
                } else {
                    Esp sa = inSas.get(Bytes.u32(buf, 0));
                    if (sa == null) continue;
                    byte[] inner = sa.decrypt(Arrays.copyOfRange(buf, 0, n));
                    if (inner == null || inner.length < 8) continue;
                    lastRx = System.currentTimeMillis();
                    l2tpQ.offer(Arrays.copyOfRange(inner, 8, inner.length));
                }
            } catch (PortUnreachableException e) {
                try { Thread.sleep(200); } catch (InterruptedException ie) { return; }
            } catch (IOException e) {
                if (running) NetLog.d("socket error: " + e.getMessage());
                return;
            } catch (RuntimeException e) {
                NetLog.d("packet error: " + e);
            }
        }
    }

    private void ikeLoop() {
        long nextRekey = System.currentTimeMillis() + lifetime * 700L;
        long nextKeepalive = System.currentTimeMillis() + 20000;
        long dropOld = 0;
        int oldSpi = 0;
        while (running) {
            try {
                byte[] p = ikeQ.poll(1000, TimeUnit.MILLISECONDS);
                if (p != null) ike.handleInfo(p, io4500);
                long now = System.currentTimeMillis();
                if (now > nextKeepalive) { sendRaw(new byte[]{(byte) 0xFF}); nextKeepalive = now + 20000; }
                if (oldSpi != 0 && now > dropOld) { inSas.remove(oldSpi); oldSpi = 0; }
                if (now > nextRekey) {
                    NetLog.d("IKE: re-keying");
                    try {
                        Ike.QmResult r = ike.quickMode(io4500, usePfs);
                        inSas.put(r.in.spi, r.in);
                        Esp prev = outSa;
                        outSa = r.out;
                        if (prev != null) { oldSpi = 0; }
                        lifetime = r.lifetime;
                        nextRekey = System.currentTimeMillis() + lifetime * 700L;
                    } catch (IOException e) {
                        NetLog.d("IKE re-key failed: " + e.getMessage());
                        nextRekey = System.currentTimeMillis() + 20000;
                    }
                }
            } catch (InterruptedException e) {
                return;
            } catch (Exception e) {
                if (running) NetLog.d("IKE thread: " + e);
            }
        }
    }

    // ------------------------------------------------------------------ negotiation

    public Result negotiate(Protector prot, Config c) throws Exception {
        InetAddress srv = null;
        for (InetAddress a : InetAddress.getAllByName(c.server.trim())) {
            if (a instanceof Inet4Address) { srv = a; break; }
        }
        if (srv == null) throw new IOException("Cannot resolve server address: " + c.server);
        serverIp = srv.getAddress();
        NetLog.d("Server " + c.server + " -> " + srv.getHostAddress());

        s500 = new DatagramSocket();
        prot.protect(s500);
        s500.connect(srv, c.ikePort);
        InetAddress local = s500.getLocalAddress();
        if (local == null || local.isAnyLocalAddress() || !(local instanceof Inet4Address)) {
            local = null;
            java.util.Enumeration<java.net.NetworkInterface> en = java.net.NetworkInterface.getNetworkInterfaces();
            while (en != null && en.hasMoreElements() && local == null) {
                java.net.NetworkInterface ni = en.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                java.util.Enumeration<InetAddress> ad = ni.getInetAddresses();
                while (ad.hasMoreElements()) {
                    InetAddress x = ad.nextElement();
                    if (x instanceof Inet4Address && !x.isLoopbackAddress()) { local = x; break; }
                }
            }
        }
        if (local == null) throw new IOException("No IPv4 network address available (no internet connection?)");
        localIp = local.getAddress();
        NetLog.d("Local address " + Ppp.ipStr(localIp));

        try {
            s4500 = new DatagramSocket(null);
            s4500.setReuseAddress(true);
            s4500.bind(new InetSocketAddress(c.localNatPort));
        } catch (Exception e) {
            if (s4500 != null) s4500.close();
            s4500 = new DatagramSocket();
        }
        prot.protect(s4500);
        s4500.connect(srv, c.natPort);

        Thread demux = new Thread(new Runnable() { public void run() { demuxLoop(); } }, "vpnstar-rx");
        demux.setDaemon(true);
        demux.start();

        Ike.Io io500 = new Ike.Io() {
            public void send(byte[] b) throws IOException { s500.send(new DatagramPacket(b, b.length)); }
            public byte[] recv(int ms) throws IOException {
                s500.setSoTimeout(ms);
                try {
                    byte[] buf = new byte[2048];
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    s500.receive(p);
                    return Arrays.copyOfRange(buf, 0, p.getLength());
                } catch (SocketTimeoutException e) {
                    return null;
                } catch (PortUnreachableException e) {
                    try { Thread.sleep(ms); } catch (InterruptedException ie) { /* ignore */ }
                    return null;
                }
            }
        };
        io4500 = new Ike.Io() {
            public void send(byte[] b) throws IOException { sendRaw(Bytes.concat(new byte[4], b)); }
            public byte[] recv(int ms) throws InterruptedException { return ikeQ.poll(ms, TimeUnit.MILLISECONDS); }
        };

        ike = new Ike(c.psk.getBytes("UTF-8"), localIp, serverIp);
        ike.phase1(io500, io4500);

        Ike.QmResult qm;
        try {
            qm = ike.quickMode(io4500, false);
        } catch (Ike.IkeException e) {
            if (e.code != 14 && e.code != 17) throw e;
            NetLog.d("IKE: retrying with PFS");
            usePfs = true;
            qm = ike.quickMode(io4500, true);
        }
        inSas.put(qm.in.spi, qm.in);
        outSa = qm.out;
        lifetime = qm.lifetime;

        Thread ikeT = new Thread(new Runnable() { public void run() { ikeLoop(); } }, "vpnstar-ike");
        ikeT.setDaemon(true);
        ikeT.start();

        l2tp = new L2tp();
        l2tp.establish(l2tpRx, l2tpTx, "vpnstar");

        ppp = new Ppp(new Ppp.Tx() {
            public void send(byte[] f) throws IOException { l2tpTx.send(l2tp.dataMessage(f)); }
        }, c.user, c.pass, Math.min(c.mtu, 1500));
        ppp.start();
        long end = System.currentTimeMillis() + 30000;
        while (running && System.currentTimeMillis() < end && !ppp.failed && !ppp.closed && !ppp.ipcpUp()) {
            byte[] m = l2tpQ.poll(500, TimeUnit.MILLISECONDS);
            if (m != null) {
                L2tp.Msg msg = L2tp.parse(m);
                if (msg != null) {
                    if (msg.control) l2tp.onControl(msg, l2tpTx);
                    else if (msg.payload != null && msg.payload.length > 2) ppp.handle(msg.payload);
                }
            }
            ppp.tick();
            if (l2tp.closed) throw new IOException("Server closed the connection during login (" + l2tp.closeReason + ")");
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
        r.mtu = Math.max(576, Math.min(c.mtu, ppp.peerMru));
        NetLog.d("Connected: ip " + r.ip + ", mtu " + r.mtu);
        return r;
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
                        if ((buf[0] & 0xF0) != 0x40) continue;  // IPv4 only
                        l2tpTx.send(l2tp.dataMessage(Ppp.ipFrame(Arrays.copyOfRange(buf, 0, n))));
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
        }, "vpnstar-tun");
        reader.setDaemon(true);
        reader.start();

        long nextEcho = System.currentTimeMillis() + ECHO_EVERY_MS;
        String reason = "stopped";
        while (running) {
            byte[] m = l2tpQ.poll(1000, TimeUnit.MILLISECONDS);
            long now = System.currentTimeMillis();
            if (now >= nextEcho) { ppp.sendEcho(); nextEcho = now + ECHO_EVERY_MS; }
            if (now - lastRx > DEAD_AFTER_MS) { reason = "no response from server for " + (DEAD_AFTER_MS / 1000) + " s"; break; }
            if (m == null) {
                if (ike.peerDeleted) { reason = "server deleted the IPsec session"; break; }
                if (l2tp.closed) { reason = "server closed the L2TP session"; break; }
                if (ppp.closed) { reason = "server closed the PPP link"; break; }
                continue;
            }
            L2tp.Msg msg = L2tp.parse(m);
            if (msg == null) continue;
            if (msg.control) {
                l2tp.onControl(msg, l2tpTx);
            } else if (msg.payload != null && msg.payload.length > 2) {
                if (Ppp.proto(msg.payload) == 0x0021) tunOut.write(Ppp.payload(msg.payload));
                else ppp.handle(msg.payload);
            }
            if (l2tp.closed) { reason = "server closed the L2TP session"; break; }
            if (ppp.closed) { reason = "server closed the PPP link"; break; }
            if (ike.peerDeleted) { reason = "server deleted the IPsec session"; break; }
        }
        if (!running) reason = "network or tunnel closed";
        NetLog.d("Connection ended: " + reason);
        running = false;
        goodbye();
        pumping = false;
    }

    /** Tell the server we are leaving so it releases the session immediately (best effort). */
    private void goodbye() {
        try {
            if (outSa == null) return;
            if (ppp != null && ppp.lcpUp()) ppp.sendTerminate();
            if (l2tp != null) l2tp.sendClose(l2tpTx);
            Thread.sleep(150);
        } catch (Exception e) { /* network may already be gone */ }
    }

    /** Ask the connection to end. Safe to call from any thread; the data pump then says goodbye and returns. */
    public void requestStop() {
        running = false;
        if (!pumping) stop();
    }

    public void stop() {
        running = false;
        try { if (s500 != null) s500.close(); } catch (Exception e) { /* ignore */ }
        try { if (s4500 != null) s4500.close(); } catch (Exception e) { /* ignore */ }
    }
}
