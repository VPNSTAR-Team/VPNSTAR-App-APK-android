package com.vpnstar.app.net;

import java.io.IOException;

/** The server rejected the username/password. */
public final class AuthFailedException extends IOException {
    private static final long serialVersionUID = 1L;
    public AuthFailedException(String m) { super(m); }
}
