package com.vpnstar.app

import kotlinx.coroutines.flow.MutableStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object AppLog {
    val lines = MutableStateFlow<List<String>>(emptyList())
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    @Synchronized
    fun d(msg: String) {
        lines.value = (lines.value + "${fmt.format(Date())}  $msg").takeLast(400)
    }
    fun clear() { lines.value = emptyList() }
}
