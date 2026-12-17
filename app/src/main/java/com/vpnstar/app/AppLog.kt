package com.vpnstar.app

import kotlinx.coroutines.flow.MutableStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The log shown to the user. Server domains are hidden (smart.********) and IP addresses are partly
 * hidden (***.***.46.58), so the addresses of the servers are not revealed when a log is shared.
 */
object AppLog {
    val lines = MutableStateFlow<List<String>>(emptyList())
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val ipRegex = Regex("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")
    @Volatile private var domains: List<String> = listOf("vipshopstar.com", "vpshopstar.com")

    /** Domains to hide (main and backup domain from the settings, and the domain part of a custom server). */
    fun setDomains(vararg names: String) {
        val list = LinkedHashSet<String>()
        list.add("vipshopstar.com"); list.add("vpshopstar.com")
        for (n in names) {
            val d = n.trim().lowercase()
            if (d.contains('.')) list.add(d)
            val rest = d.substringAfter('.', "")
            if (rest.contains('.')) list.add(rest)      // custom server "vpn.example.com" -> hide "example.com"
        }
        domains = list.toList()
    }

    fun mask(msg: String): String {
        var out = msg
        for (d in domains) {
            val e = Regex.escape(d)
            out = Regex("(?i)\\b([A-Za-z0-9-]+)\\.$e").replace(out, "\$1.********")
            out = Regex("(?i)\\b$e").replace(out, "********")
        }
        return ipRegex.replace(out, "***.***.\$3.\$4")
    }

    @Synchronized
    fun d(msg: String) {
        lines.value = (lines.value + "${fmt.format(Date())}  ${mask(msg)}").takeLast(400)
    }

    fun clear() { lines.value = emptyList() }
}
