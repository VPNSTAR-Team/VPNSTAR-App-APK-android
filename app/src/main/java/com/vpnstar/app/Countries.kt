package com.vpnstar.app

/**
 * Server naming: subdomain = <two letters of the country> + "s",
 * default domain  <sub>.vipshopstar.com, backup domain <sub>.vpshopstar.com.
 * The first six come from the operator; the others follow the same pattern and
 * should be checked against the servers that really exist. Edit this list freely.
 */
data class Country(val code: String, val fa: String, val en: String, val sub: String = code + "s")

object Countries {
    const val SMART = "smart"

    /** Special servers: their sub-domain is not "<code>s"; they have no country flag of their own. */
    private val specialServers = setOf("free", "ytb", "ais")

    val list = listOf(
        Country("free", "رایگان", "Free", "free"),
        Country("ytb", "YouTube (بدون تبلیغات)", "YouTube (ad-free)", "ytb"),
        Country("ais", "هوش مصنوعی Ai", "AI (artificial intelligence)", "ais"),
        Country("de", "آلمان", "Germany"),
        Country("fr", "فرانسه", "France"),
        Country("uk", "انگلیس", "United Kingdom"),
        Country("nl", "هلند", "Netherlands"),
        Country("fn", "فنلاند", "Finland"),
        Country("pl", "لهستان", "Poland"),
        Country("us", "آمریکا", "United States"),
        Country("ca", "کانادا", "Canada"),
        Country("tr", "ترکیه", "Turkey"),
        Country("ae", "امارات", "UAE"),
        Country("se", "سوئد", "Sweden"),
        Country("ch", "سوئیس", "Switzerland"),
        Country("it", "ایتالیا", "Italy"),
        Country("es", "اسپانیا", "Spain"),
        Country("at", "اتریش", "Austria"),
        Country("be", "بلژیک", "Belgium"),
        Country("cz", "چک", "Czechia"),
        Country("ro", "رومانی", "Romania"),
        Country("no", "نروژ", "Norway"),
        Country("dk", "دانمارک", "Denmark"),
        Country("ie", "ایرلند", "Ireland"),
        Country("ru", "روسیه", "Russia"),
        Country("ua", "اوکراین", "Ukraine"),
        Country("jp", "ژاپن", "Japan"),
        Country("sg", "سنگاپور", "Singapore"),
        Country("in", "هند", "India"),
        Country("au", "استرالیا", "Australia"),
    )

    /** ISO 3166 code used for the flag (our sub-domain codes differ for UK and Finland). */
    fun isoOf(code: String): String = when {
        code in specialServers -> ""          // unknown exit country: it is looked up after connecting
        code == "uk" -> "GB"
        code == "fn" -> "FI"
        else -> code.uppercase()
    }

    /** Sub-domain of a server entry ("<code>s" for the countries). */
    fun subOf(code: String): String = list.firstOrNull { it.code == code }?.sub ?: (code + "s")

    /** Flag emoji from a two-letter ISO country code ("" if the code is not valid). */
    fun flagEmoji(iso: String): String {
        if (iso.length != 2 || !iso.all { it in 'A'..'Z' }) return ""
        val sb = StringBuilder()
        iso.forEach { sb.appendCodePoint(0x1F1E6 + (it - 'A')) }
        return sb.toString()
    }

    /** Hosts to try, in order: default domain first, then the backup domain. */
    fun hosts(s: AppSettings): List<String> {
        if (s.server.isNotBlank()) return listOf(s.server.trim())          // manual override
        val sub = if (s.country == SMART) "smart" else subOf(s.country)
        return listOf("$sub.${s.domain1}", "$sub.${s.domain2}")
    }
}
