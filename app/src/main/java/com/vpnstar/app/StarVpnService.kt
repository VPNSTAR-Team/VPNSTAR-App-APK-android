package com.vpnstar.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.vpnstar.app.net.AuthFailedException
import com.vpnstar.app.net.L2tpIpsecEngine
import com.vpnstar.app.net.NetLog
import com.vpnstar.app.net.SstpEngine
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONObject

enum class VpnState { IDLE, CONNECTING, CONNECTED, ERROR }

class StarVpnService : VpnService() {
    companion object {
        val state = MutableStateFlow(VpnState.IDLE)
        val connectedAt = MutableStateFlow(0L)       // when the connection came up (0 = not connected)
        val flagIso = MutableStateFlow("")           // ISO country code of the server we are connected to
        val notice = MutableStateFlow(0)             // 1 = the account has expired (login keeps failing)
        private const val SMART_ROUNDS = 2           // failed rounds before the Smart protocol switches
        private const val SMART_MAX_MS = 75_000L     // ... or this much time on one protocol
        const val ACTION_STOP = "stop"
        private const val CHANNEL = "vpnstar"
        private const val NOTIF_ID = 1
        private const val AUTH_RETRY_WINDOW_MS = 120_000L   // old session may linger on the server for ~2 min
        private const val AUTH_RETRY_DELAY_MS = 5_000L
    }

    private var tun: ParcelFileDescriptor? = null
    private var engine: L2tpIpsecEngine? = null
    private var sstpEngine: SstpEngine? = null
    private var blockTun: ParcelFileDescriptor? = null   // kill switch: traffic sink while no tunnel is up
    @Volatile private var worker: Thread? = null
    @Volatile private var userStop = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopVpn(); return START_NOT_STICKY }
        if (worker?.isAlive == true) return START_NOT_STICKY
        val s = Prefs.load(this)
        val proto = runCatching { Proto.valueOf(intent?.getStringExtra("proto") ?: "") }.getOrDefault(s.defaultProto)
        val user = intent?.getStringExtra("user").orEmpty()
        val pass = intent?.getStringExtra("pass").orEmpty()
        userStop = false
        notice.value = 0
        state.value = VpnState.CONNECTING
        goForeground(getString(R.string.st_connecting))
        worker = Thread { runLoop(proto, user, pass, s) }.also { it.start() }
        return START_NOT_STICKY
    }

    private fun buildNotif(text: String): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, StarVpnService::class.java).setAction(ACTION_STOP), flags)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_vpn).setContentTitle("VPN STAR").setContentText(text)
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
            .addAction(0, getString(R.string.disconnect), stop).build()
    }

    private fun goForeground(text: String) {
        runCatching {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            if (Build.VERSION.SDK_INT >= 26)
                nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW))
            val n = buildNotif(text)
            if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTIF_ID, n)
        }.onFailure { AppLog.d("Foreground notification failed: ${it.message}") }
    }

    private fun updateNotif(text: String) {
        runCatching { (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIF_ID, buildNotif(text)) }
    }

    /**
     * Kill switch: an interface that routes everything into a dead end. Our own app is excluded so
     * it can still resolve the server name and connect; every other app has no network until the
     * real tunnel replaces this interface.
     */
    private fun engageBlock() {
        if (blockTun != null) return
        runCatching {
            val b = Builder().setSession("VPN STAR (kill switch)").addAddress("10.255.255.1", 32).addRoute("0.0.0.0", 0)
            runCatching { b.addAddress("fd00:7a:7b::1", 128).addRoute("::", 0) }
            runCatching { b.addDisallowedApplication(packageName) }
            blockTun = b.establish()
            AppLog.d("Kill switch active")
        }.onFailure { AppLog.d("Kill switch could not start: ${it.message}") }
    }

    private fun releaseBlock() {
        runCatching { blockTun?.close() }
        blockTun = null
    }

    /** Builds the VPN interface; falls back to IPv4 only if this device refuses the IPv6 part. */
    private fun buildTun(res: L2tpIpsecEngine.Result): ParcelFileDescriptor {
        var lastError: Exception? = null
        for (withV6 in listOf(true, false)) {
            try {
                val b = Builder().setSession("VPN STAR").setMtu(res.mtu).setBlocking(true)
                    .addAddress(res.ip, 32).addRoute("0.0.0.0", 0)
                res.dns.forEach { b.addDnsServer(it) }
                if (withV6) { b.addAddress("fd00:7a:7a::1", 128); b.addRoute("::", 0) }   // block IPv6 leaks
                return b.establish() ?: throw IOException("VPN permission was revoked")
            } catch (e: Exception) {
                lastError = e
                AppLog.d("Tunnel setup ${if (withV6) "(with IPv6 block)" else "(IPv4 only)"} failed: ${e.message}")
            }
        }
        throw IOException("Could not create the VPN interface: ${lastError?.message}")
    }

    /** One connection attempt to one host. Returns normally only after the connection ended. */
    private fun connectOnce(host: String, user: String, pass: String, s: AppSettings, onUp: () -> Unit) {
        val eng = L2tpIpsecEngine().also { engine = it }
        try {
            val cfg = L2tpIpsecEngine.Config().apply {
                server = host; psk = s.psk; this.user = user; this.pass = pass
                dns1 = s.dns1; dns2 = s.dns2; mtu = s.mtu
            }
            val res = eng.negotiate({ sock -> if (!protect(sock)) throw IOException("protect() failed") }, cfg)
            onUp()      // the server now holds our session: from here on never fail over to another server
            tun = buildTun(res)
            releaseBlock()
            state.value = VpnState.CONNECTED
            updateNotif(getString(R.string.st_connected) + " • " + host)
            eng.pump(FileInputStream(tun!!.fileDescriptor), FileOutputStream(tun!!.fileDescriptor))
        } finally {
            if (s.killSwitch && !userStop) engageBlock()
            eng.stop(); engine = null
            runCatching { tun?.close() }; tun = null
        }
    }

    /** Same as [buildTun] for the SSTP engine (kept separate so the L2TP code path stays untouched). */
    private fun buildTunRaw(ip: String, mtu: Int, dns: List<String>): ParcelFileDescriptor {
        var lastError: Exception? = null
        for (withV6 in listOf(true, false)) {
            try {
                val b = Builder().setSession("VPN STAR").setMtu(mtu).setBlocking(true)
                    .addAddress(ip, 32).addRoute("0.0.0.0", 0)
                dns.forEach { b.addDnsServer(it) }
                if (withV6) { b.addAddress("fd00:7a:7a::1", 128); b.addRoute("::", 0) }   // block IPv6 leaks
                return b.establish() ?: throw IOException("VPN permission was revoked")
            } catch (e: Exception) {
                lastError = e
                AppLog.d("Tunnel setup ${if (withV6) "(with IPv6 block)" else "(IPv4 only)"} failed: ${e.message}")
            }
        }
        throw IOException("Could not create the VPN interface: ${lastError?.message}")
    }

    /** One SSTP connection attempt to one host. Returns normally only after the connection ended. */
    private fun connectOnceSstp(host: String, user: String, pass: String, s: AppSettings, onUp: () -> Unit) {
        val eng = SstpEngine().also { sstpEngine = it }
        try {
            val cfg = SstpEngine.Config().apply {
                server = host; this.user = user; this.pass = pass
                dns1 = s.dns1; dns2 = s.dns2; mtu = s.mtu; allowUntrusted = s.sstpInsecure
            }
            val res = eng.negotiate({ sock -> if (!protect(sock)) throw IOException("protect() failed") }, cfg)
            onUp()      // the server now holds our session: from here on never fail over to another server
            tun = buildTunRaw(res.ip, res.mtu, res.dns)
            releaseBlock()
            state.value = VpnState.CONNECTED
            updateNotif(getString(R.string.st_connected) + " • " + host)
            eng.pump(FileInputStream(tun!!.fileDescriptor), FileOutputStream(tun!!.fileDescriptor))
        } finally {
            if (s.killSwitch && !userStop) engageBlock()
            eng.stop(); sstpEngine = null
            runCatching { tun?.close() }; tun = null
        }
    }

    private fun onConnectedInfo(host: String, s: AppSettings, active: Proto) {
        connectedAt.value = System.currentTimeMillis()
        AppLog.d("Protocol in use: ${active.label}")
        val iso = if (s.server.isBlank() && s.country != Countries.SMART) Countries.isoOf(s.country) else ""
        flagIso.value = iso
        if (iso.isEmpty()) lookupCountry()        // smart server: ask where the exit IP is
    }

    /** Best effort: which country is the server in? (through the tunnel, so it answers for the VPN's exit IP) */
    private fun lookupCountry() {
        Thread {
            var waited = 0
            while (state.value != VpnState.CONNECTED && waited < 12000 && !userStop) { Thread.sleep(300); waited += 300 }
            if (state.value != VpnState.CONNECTED) return@Thread
            val services = listOf("https://ipwho.is/?fields=country_code" to "country_code", "https://api.country.is/" to "country")
            for ((u, key) in services) {
                val code = runCatching {
                    val c = URL(u).openConnection() as HttpURLConnection
                    c.connectTimeout = 6000; c.readTimeout = 6000
                    JSONObject(c.inputStream.bufferedReader().use { it.readText() }).optString(key)
                }.getOrDefault("")
                if (code.length == 2 && state.value == VpnState.CONNECTED) { flagIso.value = code.uppercase(); return@Thread }
            }
        }.start()
    }

    private fun runLoop(proto: Proto, user: String, pass: String, s: AppSettings) {
        NetLog.listener = NetLog.Listener { AppLog.d(it) }
        AppLog.clear()
        val hosts = Countries.hosts(s)
        AppLog.d("Start: ${proto.label}, servers: ${hosts.joinToString(" / ")}")

        var failed = ""
        when {
            !proto.ready -> failed = "${proto.label} cannot work on Android: the system does not let apps send GRE packets (needs root). Use L2TP, SSTP or Smart."
            user.isBlank() || pass.isBlank() -> failed = "Enter username and password"
        }
        var authFailSince = 0L
        var backoff = 2000L
        var quickDrops = 0
        var smartProto = Proto.L2TP                 // Smart protocol: L2TP first, SSTP after repeated failures
        var smartFails = 0
        var smartPhaseAt = System.currentTimeMillis()
        if (failed.isEmpty() && s.killSwitch) engageBlock()
        while (failed.isEmpty() && !userStop) {
            var connected = false
            var authFailed = false
            var upAt = 0L
            val active = if (proto == Proto.SMART) smartProto else proto
            // SSTP uses only the main domain; L2TP keeps using both (main, then backup) exactly as before
            val attemptHosts = if (active == Proto.SSTP) hosts.take(1) else hosts
            for ((i, host) in attemptHosts.withIndex()) {
                if (userStop) break
                AppLog.d("Connecting to $host")
                val markUp = { connected = true; upAt = System.currentTimeMillis(); onConnectedInfo(host, s, active) }
                try {
                    if (active == Proto.SSTP) {
                        connectOnceSstp(host, user, pass, s, markUp)
                    } else {
                        connectOnce(host, user, pass, s, markUp)
                    }
                    AppLog.d("Connection ended")
                } catch (e: AuthFailedException) {
                    authFailed = true
                    AppLog.d("Error: ${e.message}")
                } catch (e: Exception) {
                    AppLog.d("Error: ${e.message ?: e}")
                    if (!userStop && !connected && i < attemptHosts.lastIndex) AppLog.d("Trying backup server")
                }
                connectedAt.value = 0L
                flagIso.value = ""
                if (connected || authFailed) break      // backup server is only for "cannot connect"
            }
            if (proto == Proto.SMART && !userStop) {
                val nowMs = System.currentTimeMillis()
                if (connected) { smartFails = 0; smartPhaseAt = nowMs }
                else if (!authFailed) {
                    smartFails++
                    if (smartFails >= SMART_ROUNDS || nowMs - smartPhaseAt >= SMART_MAX_MS) {
                        smartProto = if (smartProto == Proto.L2TP) Proto.SSTP else Proto.L2TP
                        smartFails = 0; smartPhaseAt = nowMs
                        AppLog.d("Smart protocol: switching to ${smartProto.label}")
                    }
                }
            }
            if (userStop) break
            if (!s.autoReconnect) { if (!connected) failed = "Connection failed"; break }

            if (connected) {                             // dropped after being up: reconnect quickly
                authFailSince = 0; backoff = 2000L
                quickDrops = if (System.currentTimeMillis() - upAt < 8000) quickDrops + 1 else 0
                if (quickDrops >= 3) {
                    failed = "The connection keeps dropping right after it is established. Please send the log to support."
                    break
                }
                AppLog.d("Reconnecting…")
                sleepOrStop(2000L * (quickDrops + 1))
            } else if (authFailed) {
                val now = System.currentTimeMillis()
                if (authFailSince == 0L) authFailSince = now
                if (now - authFailSince >= AUTH_RETRY_WINDOW_MS) {
                    failed = "Authentication failed repeatedly for 2 minutes — stopped. Check username/password."
                    notice.value = 1        // tells the user that the account has expired
                    break
                }
                AppLog.d("Authentication failed - the old session may still be on the server; retrying (${(AUTH_RETRY_WINDOW_MS - (now - authFailSince)) / 1000}s left)")
                sleepOrStop(AUTH_RETRY_DELAY_MS)
            } else {
                authFailSince = 0
                AppLog.d("Retrying in ${backoff / 1000}s")
                sleepOrStop(backoff)
                backoff = minOf(backoff * 2, 15_000L)
            }
            if (!userStop) { state.value = VpnState.CONNECTING; updateNotif(getString(R.string.st_connecting)) }
        }
        connectedAt.value = 0L
        flagIso.value = ""
        releaseBlock()      // never leave the user without internet once we have given up
        if (failed.isNotEmpty()) { AppLog.d("Stopped: $failed"); state.value = VpnState.ERROR }
        else state.value = VpnState.IDLE
        runCatching { stopForeground(true) }
        stopSelf()
    }

    private fun sleepOrStop(ms: Long) {
        var left = ms
        while (left > 0 && !userStop) { Thread.sleep(minOf(left, 250)); left -= 250 }
    }

    private fun stopVpn() {
        userStop = true
        engine?.requestStop()
        sstpEngine?.requestStop()
        runCatching { tun?.close() }
        releaseBlock()
        connectedAt.value = 0L
        flagIso.value = ""
        state.value = VpnState.IDLE
        runCatching { stopForeground(true) }
        stopSelf()
    }

    override fun onRevoke() = stopVpn()
    override fun onDestroy() { stopVpn(); super.onDestroy() }
}
