package com.vpnstar.app.net;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

public final class Bytes {
    private Bytes() {}
    public static int u8(byte[] b, int i) { return b[i] & 0xFF; }
    public static int u16(byte[] b, int i) { return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF); }
    public static int u32(byte[] b, int i) {
        return ((b[i] & 0xFF) << 24) | ((b[i + 1] & 0xFF) << 16) | ((b[i + 2] & 0xFF) << 8) | (b[i + 3] & 0xFF);
    }
    public static byte[] be16(int v) { return new byte[]{(byte) (v >> 8), (byte) v}; }
    public static byte[] be32(int v) { return new byte[]{(byte) (v >> 24), (byte) (v >> 16), (byte) (v >> 8), (byte) v}; }
    public static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] r = new byte[n];
        int o = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, r, o, p.length); o += p.length; }
        return r;
    }
    public static byte[] sub(byte[] b, int from, int to) { return Arrays.copyOfRange(b, from, to); }
    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }
    public static byte[] unhex(String s) {
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) r[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return r;
    }
    public static byte[] last(byte[] b, int n) { return Arrays.copyOfRange(b, b.length - n, b.length); }

    /** Small big-endian writer. */
    public static final class W {
        private final ByteArrayOutputStream o = new ByteArrayOutputStream();
        public W u8(int v) { o.write(v & 0xFF); return this; }
        public W u16(int v) { o.write((v >> 8) & 0xFF); o.write(v & 0xFF); return this; }
        public W u32(int v) { u16(v >>> 16); u16(v & 0xFFFF); return this; }
        public W bytes(byte[] b) { o.write(b, 0, b.length); return this; }
        public int size() { return o.size(); }
        public byte[] out() { return o.toByteArray(); }
    }
}
