package com.vpnstar.app.net;

import java.nio.charset.Charset;

/** MS-CHAPv2 client side (RFC 2759). */
public final class MsChap {
    private MsChap() {}

    public static byte[] ntHash(String password) {
        return Crypto.md4(password.getBytes(Charset.forName("UTF-16LE")));
    }

    static byte[] challengeHash(byte[] peerChallenge, byte[] authChallenge, String user) {
        byte[] h = Crypto.sha1(peerChallenge, authChallenge, user.getBytes(Charset.forName("US-ASCII")));
        return Bytes.sub(h, 0, 8);
    }

    private static byte[] desKey(byte[] k, int off) {
        int[] b = new int[7];
        for (int i = 0; i < 7; i++) b[i] = k[off + i] & 0xFF;
        byte[] r = new byte[8];
        r[0] = (byte) (b[0] & 0xFE);
        r[1] = (byte) (((b[0] << 7) | (b[1] >> 1)) & 0xFE);
        r[2] = (byte) (((b[1] << 6) | (b[2] >> 2)) & 0xFE);
        r[3] = (byte) (((b[2] << 5) | (b[3] >> 3)) & 0xFE);
        r[4] = (byte) (((b[3] << 4) | (b[4] >> 4)) & 0xFE);
        r[5] = (byte) (((b[4] << 3) | (b[5] >> 5)) & 0xFE);
        r[6] = (byte) (((b[5] << 2) | (b[6] >> 6)) & 0xFE);
        r[7] = (byte) ((b[6] << 1) & 0xFE);
        return r;
    }

    public static byte[] ntResponse(byte[] challenge8, byte[] ntHash16) {
        byte[] padded = new byte[21];
        System.arraycopy(ntHash16, 0, padded, 0, 16);
        byte[] out = new byte[24];
        for (int i = 0; i < 3; i++)
            System.arraycopy(Crypto.desEcb(desKey(padded, 7 * i), challenge8), 0, out, 8 * i, 8);
        return out;
    }

    public static byte[] ntResponse(byte[] authChallenge, byte[] peerChallenge, String user, String password) {
        return ntResponse(challengeHash(peerChallenge, authChallenge, user), ntHash(password));
    }

    /** The 49-byte CHAP "Value" field: peerChallenge(16) | zeros(8) | NT-Response(24) | flags(1). */
    public static byte[] responseValue(byte[] authChallenge, String user, String password, byte[] peerChallenge) {
        byte[] nt = ntResponse(authChallenge, peerChallenge, user, password);
        return Bytes.concat(peerChallenge, new byte[8], nt, new byte[1]);
    }
}
