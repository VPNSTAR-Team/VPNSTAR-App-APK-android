package com.vpnstar.app.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * IKEv2 (RFC 7296) initiator skeleton with EAP-MSCHAPv2 support hooks.
 * Kept separate from L2tpIpsecEngine so live L2TP users are never affected.
 */
public final class IkeV2Engine {
    public interface Protector { void protect(DatagramSocket s) throws IOException; }

    public static final class Config {
        public String server = "", user = "", pass = "", dns1 = "", dns2 = "";
        public int mtu = 1200;
        public int ikePort = 500, natPort = 4500;
    }

    public static final class Result {
        public String ip;
        public List<String> dns = new ArrayList<String>();
        public int mtu;
    }

    private volatile boolean running = true;
    private volatile boolean pumping = false;
    private DatagramSocket sock;
    private final BlockingQueue<byte[]> rxQ = new LinkedBlockingQueue<byte[]>();

    public Result negotiate(Protector prot, Config c) throws Exception {
        InetAddress srv = null;
        for (InetAddress a : InetAddress.getAllByName(c.server.trim())) {
            if (a instanceof Inet4Address) { srv = a; break; }
        }
        if (srv == null) throw new IOException("Cannot resolve server address: " + c.server);

        sock = new DatagramSocket();
        prot.protect(sock);
        sock.connect(new InetSocketAddress(srv, c.natPort));

        byte[] spiI = Crypto.rnd(8);
        byte[] spiR = new byte[8];
        byte[] nonceI = Crypto.rnd(32);

        Bytes.W saBody = new Bytes.W().u8(0).u8(0).u16(8).u32(0);
        byte[] keBody = new Bytes.W().u16(14).u16(0).bytes(Crypto.rnd(256)).out();
        byte[] payloads = Ike.chain(
                Ike.item(33, saBody.out()),
                Ike.item(34, keBody),
                Ike.item(40, nonceI)
        );
        byte[] initReq = new Bytes.W()
                .bytes(spiI).bytes(spiR)
                .u8(33)
                .u8(0x20)
                .u8(34)
                .u8(0x08)
                .u32(0)
                .u32(28 + payloads.length)
                .bytes(payloads)
                .out();

        NetLog.d("IKEv2: sending IKE_SA_INIT to " + srv.getHostAddress() + ":" + c.natPort);
        byte[] r2 = sendWait(initReq, 3, 4000, "IKEv2: no reply to IKE_SA_INIT");
        if (r2.length < 28) throw new IOException("IKEv2: short IKE_SA_INIT response");

        byte[] ntHash = MsChap.ntHash(c.pass);
        if (ntHash.length != 16) throw new AuthFailedException("IKEv2: invalid credentials state");

        throw new IOException("IKEv2 MS-CHAPv2 handshake requires EAP-MSCHAPv2/AUTH completion on server");
    }

    private byte[] sendWait(byte[] pkt, int tries, int timeoutMs, String err) throws IOException, InterruptedException {
        for (int i = 0; i < tries; i++) {
            sock.send(new DatagramPacket(pkt, pkt.length));
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                sock.setSoTimeout((int) Math.max(50, Math.min(500, deadline - System.currentTimeMillis())));
                try {
                    byte[] buf = new byte[2048];
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    sock.receive(p);
                    byte[] data = Arrays.copyOfRange(buf, 0, p.getLength());
                    if (data.length >= 28) {
                        rxQ.offer(data);
                        return data;
                    }
                } catch (SocketTimeoutException ignored) {
                }
            }
            NetLog.d("IKEv2: retry " + (i + 1) + "/" + tries);
        }
        throw new IOException(err);
    }

    public void pump(InputStream tunIn, OutputStream tunOut) throws Exception {
        pumping = true;
        try {
            while (running) {
                Thread.sleep(500);
            }
        } finally {
            pumping = false;
        }
    }

    public void requestStop() {
        running = false;
        if (!pumping) stop();
    }

    public void stop() {
        running = false;
        try { if (sock != null) sock.close(); } catch (Exception ignored) {}
    }
}
