package com.vpnstar.app.net;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

/** Minimal PPP client: LCP, PAP / CHAP-MD5 / MS-CHAPv2, IPCP (IPv4 + DNS). */
public final class Ppp {
    public interface Tx { void send(byte[] frame) throws IOException; }

    private final Tx tx;
    private final String user, pass;
    private final int wantMru;

    private int magic = Crypto.rndInt();
    private int lcpId = 0, ipcpId = 0, papId = 0;
    private boolean sendMru = true, sendMagic = true;
    private int ourMru;
    public int peerMru = 1500;
    private boolean ourLcpAcked, peerLcpAcked, lcpStarted, authStarted, authDone, ipcpStarted;
    private int authProto = 0, chapAlg = -1;
    public boolean failed, closed, authFailed;
    public String failMsg = "";

    public byte[] ip = new byte[4], dns1 = new byte[4], dns2 = new byte[4];
    private boolean rejDns1, rejDns2, ipcpOurAcked, ipcpPeerAcked;
    private long lastLcp, lastIpcp;
    private int lcpTries, ipcpTries;

    public Ppp(Tx tx, String user, String pass, int mru) {
        this.tx = tx; this.user = user; this.pass = pass; this.wantMru = mru; this.ourMru = mru;
    }

    private int echoId = 0;
    public void sendEcho() throws IOException { send(0xC021, 9, ++echoId & 0xFF, Bytes.be32(magic)); }

    public void sendTerminate() throws IOException { send(0xC021, 5, ++echoId & 0xFF, new byte[]{'b', 'y', 'e'}); }

    /** NT-Response of the last MS-CHAPv2 answer (null if another authentication method was used). */
    public byte[] ntResponse;

    /** True once the server accepted our login (CHAP success / PAP ack, or no authentication needed). */
    public boolean isAuthenticated() { return authDone; }

    /** Send the IPCP request again right away (used by SSTP after the "call connected" message). */
    public void resendIpcp() throws IOException { if (ipcpStarted && !ipcpUp()) sendIpcpReq(); }

    public boolean ipcpUp() { return ipcpOurAcked && ipcpPeerAcked; }
    public boolean lcpUp() { return ourLcpAcked && peerLcpAcked; }

    public static int proto(byte[] f) {
        int o = (f.length >= 2 && (f[0] & 0xFF) == 0xFF && (f[1] & 0xFF) == 0x03) ? 2 : 0;
        return f.length >= o + 2 ? Bytes.u16(f, o) : -1;
    }
    public static byte[] payload(byte[] f) {
        int o = (f.length >= 2 && (f[0] & 0xFF) == 0xFF && (f[1] & 0xFF) == 0x03) ? 2 : 0;
        return Bytes.sub(f, o + 2, f.length);
    }
    public static byte[] ipFrame(byte[] ip) {
        return Bytes.concat(new byte[]{(byte) 0xFF, 0x03, 0x00, 0x21}, ip);
    }

    private static String pname(int proto) {
        switch (proto) {
            case 0xC021: return "LCP"; case 0xC023: return "PAP"; case 0xC223: return "CHAP";
            case 0x8021: return "IPCP"; case 0x80FD: return "CCP"; case 0x8057: return "IPV6CP";
            default: return String.format("0x%04X", proto);
        }
    }
    private static String cname(int proto, int code) {
        if (proto == 0xC223) {
            switch (code) { case 1: return "Challenge"; case 2: return "Response"; case 3: return "Success"; case 4: return "Failure"; default: break; }
        } else if (proto == 0xC023) {
            switch (code) { case 1: return "AuthRequest"; case 2: return "AuthAck"; case 3: return "AuthNak"; default: break; }
        } else {
            switch (code) {
                case 1: return "ConfReq"; case 2: return "ConfAck"; case 3: return "ConfNak"; case 4: return "ConfRej";
                case 5: return "TermReq"; case 6: return "TermAck"; case 7: return "CodeRej"; case 8: return "ProtoRej";
                case 9: return "EchoReq"; case 10: return "EchoRep"; default: break;
            }
        }
        return "code" + code;
    }
    private static String optTypes(byte[] d, int len) {
        StringBuilder sb = new StringBuilder();
        for (int o = 4; o + 2 <= len; ) {
            int t = Bytes.u8(d, o), l = Bytes.u8(d, o + 1);
            if (l < 2) break;
            sb.append(t).append(' ');
            o += l;
        }
        return sb.toString().trim();
    }
    private static String text(byte[] d, int from, int len) {
        try { return len > from ? new String(d, from, len - from, "UTF-8") : ""; } catch (Exception e) { return ""; }
    }

    private void send(int proto, int code, int id, byte[] data) throws IOException {
        if (!(proto == 0xC021 && (code == 9 || code == 10)))
            NetLog.d("PPP tx " + pname(proto) + " " + cname(proto, code));
        byte[] pkt = new Bytes.W().u8(code).u8(id).u16(4 + data.length).bytes(data).out();
        tx.send(Bytes.concat(new byte[]{(byte) 0xFF, 0x03}, Bytes.be16(proto), pkt));
    }

    // ------------------------------------------------------------------ control

    public void start() throws IOException { lcpStarted = true; sendLcpReq(); }

    public void tick() throws IOException {
        long now = System.currentTimeMillis();
        if (lcpStarted && !lcpUp() && now - lastLcp > 3000) {
            if (++lcpTries > 8) { fail("PPP: no response to LCP (server not answering)"); return; }
            sendLcpReq();
        }
        if (ipcpStarted && !ipcpUp() && now - lastIpcp > 3000) {
            if (++ipcpTries > 8) { fail("PPP: IPCP timed out"); return; }
            sendIpcpReq();
        }
    }

    private void fail(String m) { failed = true; failMsg = m; NetLog.d(m); }

    public void handle(byte[] frame) throws IOException {
        int proto = proto(frame);
        byte[] d = payload(frame);
        if (proto != 0x0021 && d.length >= 4) {
            int c = Bytes.u8(d, 0), ln = Math.min(Bytes.u16(d, 2), d.length);
            if (!(proto == 0xC021 && (c == 9 || c == 10))) {
                String extra = "";
                if ((proto == 0xC021 || proto == 0x8021) && c >= 1 && c <= 4) extra = " [options: " + optTypes(d, ln) + "]";
                else if (c == 5 || (proto == 0xC223 && c >= 3) || (proto == 0xC023 && c == 3)) extra = " \"" + text(d, proto == 0xC023 ? 5 : 4, ln) + "\"";
                else if (proto == 0xC021 && c == 8 && ln >= 6) extra = " [rejected " + pname(Bytes.u16(d, 4)) + "]";
                NetLog.d("PPP rx " + pname(proto) + " " + cname(proto, c) + extra);
            }
        } else if (proto != 0x0021 && proto >= 0) {
            NetLog.d("PPP rx " + pname(proto) + " (short)");
        }
        switch (proto) {
            case 0xC021: lcp(d); break;
            case 0xC023: pap(d); break;
            case 0xC223: chap(d); break;
            case 0x8021: ipcp(d); break;
            default:
                if (proto >= 0 && lcpUp() && proto != 0x0021) {
                    send(0xC021, 8, ++lcpId, Bytes.concat(Bytes.be16(proto), Bytes.sub(d, 0, Math.min(d.length, 200))));
                }
        }
    }

    // ------------------------------------------------------------------ LCP

    private void sendLcpReq() throws IOException {
        Bytes.W o = new Bytes.W();
        if (sendMru) o.u8(1).u8(4).u16(ourMru);
        if (sendMagic) o.u8(5).u8(6).u32(magic);
        lcpId++;
        lastLcp = System.currentTimeMillis();
        send(0xC021, 1, lcpId, o.out());
    }

    private void lcp(byte[] d) throws IOException {
        if (d.length < 4) return;
        int code = Bytes.u8(d, 0), id = Bytes.u8(d, 1), len = Math.min(Bytes.u16(d, 2), d.length);
        switch (code) {
            case 1: lcpReq(id, d, len); break;
            case 2:
                if (id == lcpId) { ourLcpAcked = true; NetLog.d("PPP: LCP acknowledged by server"); afterLcp(); }
                break;
            case 3:
                for (int o = 4; o + 2 <= len; ) {
                    int t = Bytes.u8(d, o), l = Bytes.u8(d, o + 1);
                    if (l < 2 || o + l > len) break;
                    if (t == 1 && l == 4) ourMru = Bytes.u16(d, o + 2);
                    o += l;
                }
                sendLcpReq();
                break;
            case 4:
                for (int o = 4; o + 2 <= len; ) {
                    int t = Bytes.u8(d, o), l = Bytes.u8(d, o + 1);
                    if (l < 2 || o + l > len) break;
                    if (t == 1) sendMru = false;
                    if (t == 5) sendMagic = false;
                    o += l;
                }
                sendLcpReq();
                break;
            case 5:
                send(0xC021, 6, id, new byte[0]);
                NetLog.d("PPP: server terminated the link");
                closed = true;
                break;
            case 9: { // echo request
                byte[] rest = len > 8 ? Bytes.sub(d, 8, len) : new byte[0];
                send(0xC021, 10, id, Bytes.concat(Bytes.be32(magic), rest));
                break;
            }
            default: break;
        }
    }

    private void lcpReq(int id, byte[] d, int len) throws IOException {
        ByteArrayOutputStream rej = new ByteArrayOutputStream(), nak = new ByteArrayOutputStream();
        int newAuth = 0, newAlg = -1;
        for (int o = 4; o + 2 <= len; ) {
            int t = Bytes.u8(d, o), l = Bytes.u8(d, o + 1);
            if (l < 2 || o + l > len) break;
            switch (t) {
                case 1: if (l == 4) peerMru = Bytes.u16(d, o + 2); break;
                case 2: case 5: break;
                case 3: {
                    int ap = l >= 4 ? Bytes.u16(d, o + 2) : 0;
                    if (ap == 0xC223 && l >= 5 && (Bytes.u8(d, o + 4) == 5 || Bytes.u8(d, o + 4) == 0x81)) {
                        newAuth = ap; newAlg = Bytes.u8(d, o + 4);
                    } else if (ap == 0xC023) {
                        newAuth = ap;
                    } else {
                        nak.write(new byte[]{3, 5, (byte) 0xC2, 0x23, 5}, 0, 5);
                    }
                    break;
                }
                default: rej.write(d, o, l);
            }
            o += l;
        }
        if (rej.size() > 0) send(0xC021, 4, id, rej.toByteArray());
        else if (nak.size() > 0) send(0xC021, 3, id, nak.toByteArray());
        else {
            send(0xC021, 2, id, Bytes.sub(d, 4, len));
            peerLcpAcked = true; authProto = newAuth; chapAlg = newAlg;
            afterLcp();
        }
    }

    private void afterLcp() throws IOException {
        if (!lcpUp() || authStarted) return;
        authStarted = true;
        NetLog.d("PPP: LCP up, MRU " + peerMru + ", auth " + (authProto == 0xC023 ? "PAP"
                : authProto == 0xC223 ? (chapAlg == 0x81 ? "MS-CHAPv2" : "CHAP") : "none"));
        if (authProto == 0xC023) {
            byte[] u = user.getBytes("UTF-8"), p = pass.getBytes("UTF-8");
            send(0xC023, 1, ++papId, new Bytes.W().u8(u.length).bytes(u).u8(p.length).bytes(p).out());
        } else if (authProto == 0) {
            authDone = true; startIpcp();
        }
    }

    // ------------------------------------------------------------------ authentication

    private void pap(byte[] d) throws IOException {
        if (d.length < 4) return;
        int code = Bytes.u8(d, 0);
        if (code == 2) { NetLog.d("PPP: authenticated (PAP)"); authDone = true; startIpcp(); }
        else if (code == 3) { authFailed = true; fail("Authentication failed (wrong username or password)"); }
    }

    private void chap(byte[] d) throws IOException {
        if (d.length < 4) return;
        int code = Bytes.u8(d, 0), id = Bytes.u8(d, 1), len = Math.min(Bytes.u16(d, 2), d.length);
        if (code == 1) {
            int vs = Bytes.u8(d, 4);
            if (4 + 1 + vs > len) return;
            byte[] ch = Bytes.sub(d, 5, 5 + vs);
            byte[] name = user.getBytes("UTF-8");
            byte[] value;
            if (chapAlg == 0x81) { value = MsChap.responseValue(ch, user, pass, Crypto.rnd(16)); ntResponse = Bytes.sub(value, 24, 48); }
            else value = Crypto.md5(new byte[]{(byte) id}, pass.getBytes("UTF-8"), ch);
            send(0xC223, 2, id, new Bytes.W().u8(value.length).bytes(value).bytes(name).out());
        } else if (code == 3) {
            NetLog.d("PPP: authenticated (CHAP)");
            authDone = true; startIpcp();
        } else if (code == 4) {
            String msg = len > 4 ? new String(d, 4, len - 4, "UTF-8") : "";
            authFailed = true;
            fail("Authentication failed (wrong username or password) " + msg);
        }
    }

    // ------------------------------------------------------------------ IPCP

    private void startIpcp() throws IOException { ipcpStarted = true; sendIpcpReq(); }

    private void sendIpcpReq() throws IOException {
        Bytes.W o = new Bytes.W();
        o.u8(3).u8(6).bytes(ip);
        if (!rejDns1) o.u8(0x81).u8(6).bytes(dns1);
        if (!rejDns2) o.u8(0x83).u8(6).bytes(dns2);
        ipcpId++;
        lastIpcp = System.currentTimeMillis();
        send(0x8021, 1, ipcpId, o.out());
    }

    private void ipcp(byte[] d) throws IOException {
        if (d.length < 4) return;
        int code = Bytes.u8(d, 0), id = Bytes.u8(d, 1), len = Math.min(Bytes.u16(d, 2), d.length);
        switch (code) {
            case 1: {
                ByteArrayOutputStream rej = new ByteArrayOutputStream();
                for (int o = 4; o + 2 <= len; ) {
                    int t = Bytes.u8(d, o), l = Bytes.u8(d, o + 1);
                    if (l < 2 || o + l > len) break;
                    if (t != 3) rej.write(d, o, l);
                    o += l;
                }
                if (rej.size() > 0) send(0x8021, 4, id, rej.toByteArray());
                else { send(0x8021, 2, id, Bytes.sub(d, 4, len)); ipcpPeerAcked = true; }
                break;
            }
            case 2:
                if (id == ipcpId) { ipcpOurAcked = true; if (ipcpUp()) NetLog.d("PPP: IP configured " + ipStr(ip)); }
                break;
            case 3: case 4:
                for (int o = 4; o + 2 <= len; ) {
                    int t = Bytes.u8(d, o), l = Bytes.u8(d, o + 1);
                    if (l < 2 || o + l > len) break;
                    if (code == 3 && l == 6) {
                        if (t == 3) ip = Bytes.sub(d, o + 2, o + 6);
                        if (t == 0x81) dns1 = Bytes.sub(d, o + 2, o + 6);
                        if (t == 0x83) dns2 = Bytes.sub(d, o + 2, o + 6);
                    } else if (code == 4) {
                        if (t == 0x81) rejDns1 = true;
                        if (t == 0x83) rejDns2 = true;
                    }
                    o += l;
                }
                ipcpOurAcked = false;
                sendIpcpReq();
                break;
            default: break;
        }
    }

    public static String ipStr(byte[] b) {
        return (b[0] & 0xFF) + "." + (b[1] & 0xFF) + "." + (b[2] & 0xFF) + "." + (b[3] & 0xFF);
    }
}
