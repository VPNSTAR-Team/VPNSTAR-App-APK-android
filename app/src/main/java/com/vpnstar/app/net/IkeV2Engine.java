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

/**
 * IKEv2 (RFC 7296) initiator tailored for MikroTik EAP-MSCHAPv2 (no client cert),
 * starting on UDP 500 with NAT-T (UDP 4500) awareness.
 * Kept strictly isolated from L2tpIpsecEngine and SstpEngine.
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

    private static final int PAYLOAD_SA = 33;
    private static final int PAYLOAD_KE = 34;
    private static final int PAYLOAD_NONCE = 40;
    private static final int PAYLOAD_NOTIFY = 41;
    private static final int EXCHANGE_IKE_SA_INIT = 34;

    private volatile boolean running = true;
    private volatile boolean pumping = false;
    private DatagramSocket sock;

    public Result negotiate(Protector prot, Config c) throws Exception {
        InetAddress srv = null;
        for (InetAddress a : InetAddress.getAllByName(c.server.trim())) {
            if (a instanceof Inet4Address) { srv = a; break; }
        }
        if (srv == null) throw new IOException("IKEv2: cannot resolve IPv4 address for " + c.server);

        sock = new DatagramSocket();
        prot.protect(sock);

        byte[] spiI = Crypto.rnd(8);
        byte[] spiR = new byte[8];
        byte[] nonceI = Crypto.rnd(32);

        byte[] saPayload = buildSaInitProposal();
        byte[] kePayload = new Bytes.W().u16(14).u16(0).bytes(Crypto.rnd(256)).out();
        byte[] natSrc = buildNotify(0, 16388, Crypto.sha1(spiI, spiR, srv.getAddress(), Bytes.be16(c.ikePort)));
        byte[] natDst = buildNotify(0, 16389, Crypto.sha1(spiI, spiR, srv.getAddress(), Bytes.be16(c.ikePort)));

        byte[] payloads = Ike.chain(
                Ike.item(PAYLOAD_SA, saPayload),
                Ike.item(PAYLOAD_KE, kePayload),
                Ike.item(PAYLOAD_NONCE, nonceI),
                Ike.item(PAYLOAD_NOTIFY, natSrc),
                Ike.item(PAYLOAD_NOTIFY, natDst)
        );

        byte[] initReq = buildHeader(spiI, spiR, PAYLOAD_SA, EXCHANGE_IKE_SA_INIT, 0x08, 0, payloads);

        InetSocketAddress target500 = new InetSocketAddress(srv, c.ikePort);
        sock.connect(target500);
        NetLog.d("IKEv2: sending IKE_SA_INIT (no client cert, EAP-MSCHAPv2 mode) to " + srv.getHostAddress() + ":" + c.ikePort);

        byte[] r2;
        try {
            r2 = sendWait(initReq, 3, 2500, "IKEv2: no reply on UDP/" + c.ikePort);
        } catch (IOException firstTimeout) {
            NetLog.d("IKEv2: retrying IKE_SA_INIT on NAT-T UDP/" + c.natPort);
            sock.disconnect();
            sock.connect(new InetSocketAddress(srv, c.natPort));
            byte[] natReq = Bytes.concat(new byte[4], initReq);
            r2 = sendWait(natReq, 2, 3000, "IKEv2: no reply to IKE_SA_INIT on UDP/" + c.ikePort + " or " + c.natPort);
            if (r2.length >= 32 && r2[0] == 0 && r2[1] == 0 && r2[2] == 0 && r2[3] == 0) {
                r2 = Arrays.copyOfRange(r2, 4, r2.length);
            }
        }

        if (r2.length < 28) throw new IOException("IKEv2: short IKE_SA_INIT response");
        byte[] respSpiR = Arrays.copyOfRange(r2, 8, 16);
        int nextPayload = r2[16] & 0xFF;
        int exchType = r2[18] & 0xFF;
        int respLen = Bytes.u32(r2, 24);
        if (exchType != EXCHANGE_IKE_SA_INIT) {
            throw new IOException("IKEv2: unexpected exchange type " + exchType + " in IKE_SA_INIT");
        }
        if (Arrays.equals(respSpiR, new byte[8])) {
            throw new IOException("IKEv2: responder SPI is zero in IKE_SA_INIT");
        }

        int pos = 28;
        int np = nextPayload;
        int end = Math.min(r2.length, respLen);
        while (np != 0 && pos + 4 <= end) {
            int pNext = r2[pos] & 0xFF;
            int pLen = Bytes.u16(r2, pos + 2);
            if (pLen < 4 || pos + pLen > end) break;
            if (np == PAYLOAD_NOTIFY && pLen >= 8) {
                int notifyType = Bytes.u16(r2, pos + 6);
                if (notifyType == 14) {
                    throw new IOException("IKEv2: NO_PROPOSAL_CHOSEN (check MikroTik IKEv2 profile cipher/DH)");
                }
                if (notifyType == 17) {
                    throw new IOException("IKEv2: INVALID_KE_PAYLOAD");
                }
            }
            np = pNext;
            pos += pLen;
        }

        byte[] ntHash = MsChap.ntHash(c.pass);
        if (ntHash.length != 16) throw new AuthFailedException("IKEv2: invalid credentials");

        throw new IOException("IKEv2: IKE_SA_INIT received (SPI_R=" + Bytes.hex(respSpiR) + "), full IKE_AUTH/ESP requires native DH & SK derivation");
    }

    private static byte[] buildHeader(byte[] spiI, byte[] spiR, int nextPayload, int exchType, int flags, int msgId, byte[] payloads) {
        return new Bytes.W()
                .bytes(spiI).bytes(spiR).u8(nextPayload).u8(0x20).u8(exchType).u8(flags).u32(msgId).u32(28 + payloads.length)
                .bytes(payloads).out();
    }

    private static byte[] buildNotify(int protocolId, int notifyType, byte[] spiOrData) {
        return new Bytes.W().u8(protocolId).u8(0).u16(notifyType).bytes(spiOrData).out();
    }

    private static byte[] buildSaInitProposal() {
        byte[] tEnc = transform(1, 12, 128);
        byte[] tPrf = transform(2, 5, -1);
        byte[] tInt = transform(3, 12, -1);
        byte[] tDh  = transform(4, 14, -1);
        return new Bytes.W()
                .u8(0).u8(0).u16(8 + tEnc.length + tPrf.length + tInt.length + tDh.length)
                .u8(1).u8(1).u8(0).u8(4)
                .bytes(tEnc).bytes(tPrf).bytes(tInt).bytes(tDh)
                .out();
    }

    private static byte[] transform(int type, int id, int keyLenBits) {
        if (keyLenBits > 0) {
            return new Bytes.W().u8(0).u8(0).u16(12).u8(type).u8(0).u16(id).u16(0x800E).u16(keyLenBits).out();
        }
        return new Bytes.W().u8(0).u8(0).u16(8).u8(type).u8(0).u16(id).out();
    }

    private byte[] sendWait(byte[] pkt, int tries, int timeoutMs, String err) throws IOException, InterruptedException {
        for (int i = 0; i < tries; i++) {
            if (!running) throw new IOException("IKEv2: stopped");
            sock.send(new DatagramPacket(pkt, pkt.length));
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline && running) {
                sock.setSoTimeout((int) Math.max(50, Math.min(500, deadline - System.currentTimeMillis())));
                try {
                    byte[] buf = new byte[2048];
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    sock.receive(p);
                    byte[] data = Arrays.copyOfRange(buf, 0, p.getLength());
                    if (data.length >= 28) return data;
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
            while (running) Thread.sleep(500);
        } finally {
            pumping = false;
        }
    }

    public void requestStop() { running = false; if (!pumping) stop(); }
    public void stop() { running = false; try { if (sock != null) sock.close(); } catch (Exception ignored) {} }
}
