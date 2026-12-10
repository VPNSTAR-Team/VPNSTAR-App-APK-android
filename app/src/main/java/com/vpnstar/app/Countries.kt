package com.vpnstar.app

/**
 * Server naming: subdomain = <two letters of the country> + "s",
 * default domain  <sub>.vipshopstar.com, backup domain <sub>.vpshopstar.com.
 * The first six come from the operator; the others follow the same pattern and
 * should be checked against the servers that really exist. Edit this list freely.
 */
data class Country(val code: String, val fa: String, val en: String)

object Countries {
    const val SMART = "smart"

    val list = listOf(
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
    fun isoOf(code: String): String = when (code) {
        "uk" -> "GB"
        "fn" -> "FI"
        else -> code.uppercase()
    }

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
        val sub = if (s.country == SMART) "smart" else s.country + "s"
        return listOf("$sub.${s.domain1}", "$sub.${s.domain2}")
    }
}
