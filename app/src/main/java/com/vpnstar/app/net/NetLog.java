package com.vpnstar.app.net;

/** Tiny logging hook so the pure-Java protocol code can report to the app's log screen. */
public final class NetLog {
    public interface Listener { void log(String line); }
    public static volatile Listener listener;
    public static void d(String s) {
        Listener l = listener;
        if (l != null) l.log(s); else System.out.println(s);
    }
    private NetLog() {}
}
