package com.vpnstar.app

import android.content.Context

enum class Proto(val label: String, val ready: Boolean, val emergency: Boolean = false) {
    SMART("Smart", true),
    L2TP("L2TP/IPsec", true),
    SSTP("SSTP", true),
    IKEV2("IKEV2", true),
    PPTP("PPTP", false, emergency = true)
}

data class AppSettings(
    val server: String = "",                 // manual override; empty = use country/smart servers
    val country: String = Countries.SMART,
    val domain1: String = "vipshopstar.com",
    val domain2: String = "vpshopstar.com",
    val mtu: Int = 1200,
    val dns1: String = "",
    val dns2: String = "",
    val psk: String = "vpnstar",
    val autoReconnect: Boolean = true,
    val killSwitch: Boolean = false,
    val sstpPort: Int = 443,
    val checkSeconds: Int = 10,              // how fast a dead connection is noticed
    val sstpInsecure: Boolean = false,       // SSTP: accept a self-signed / untrusted server certificate
    val defaultProto: Proto = Proto.SMART,
)

object Prefs {
    private fun sp(c: Context) = c.getSharedPreferences("vpnstar", Context.MODE_PRIVATE)
    fun load(c: Context): AppSettings = sp(c).let {
        val d = AppSettings()
        AppSettings(
            server = it.getString("server", d.server)!!,
            country = it.getString("country", d.country)!!,
            domain1 = it.getString("d1", d.domain1)!!,
            domain2 = it.getString("d2", d.domain2)!!,
            mtu = it.getInt("mtu", d.mtu),
            dns1 = it.getString("dns1", d.dns1)!!,
            dns2 = it.getString("dns2", d.dns2)!!,
            psk = it.getString("psk", d.psk)!!,
            autoReconnect = it.getBoolean("auto", d.autoReconnect),
            killSwitch = it.getBoolean("kill", d.killSwitch),
            sstpPort = it.getInt("sstp_port", d.sstpPort),
            checkSeconds = it.getInt("check_s", d.checkSeconds),
            sstpInsecure = it.getBoolean("sstp_insecure", d.sstpInsecure),
            defaultProto = runCatching { Proto.valueOf(it.getString("proto2", d.defaultProto.name)!!) }.getOrDefault(d.defaultProto),
        )
    }
    fun save(c: Context, s: AppSettings) = sp(c).edit()
        .putString("server", s.server).putString("country", s.country)
        .putString("d1", s.domain1).putString("d2", s.domain2)
        .putInt("mtu", s.mtu).putString("dns1", s.dns1).putString("dns2", s.dns2)
        .putString("psk", s.psk).putBoolean("auto", s.autoReconnect).putBoolean("kill", s.killSwitch).putInt("sstp_port", s.sstpPort).putInt("check_s", s.checkSeconds).putBoolean("sstp_insecure", s.sstpInsecure)
        .putString("proto2", s.defaultProto.name).apply()
}
