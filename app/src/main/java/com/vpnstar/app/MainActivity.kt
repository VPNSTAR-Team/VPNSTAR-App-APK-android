package com.vpnstar.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.util.Locale
import androidx.core.os.LocaleListCompat

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (AppCompatDelegate.getApplicationLocales().isEmpty)   // Persian by default
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("fa"))
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { Root(this) } } }
    }
}

enum class Screen { HOME, SETTINGS, LOG }

@Composable
fun Root(ctx: Context) {
    var screen by remember { mutableStateOf(Screen.HOME) }
    when (screen) {
        Screen.HOME -> HomeScreen(ctx, { screen = Screen.SETTINGS }, { screen = Screen.LOG })
        Screen.SETTINGS -> SettingsScreen(ctx) { screen = Screen.HOME }
        Screen.LOG -> LogScreen { screen = Screen.HOME }
    }
}

@Composable
fun HomeScreen(ctx: Context, openSettings: () -> Unit, openLog: () -> Unit) {
    val s = remember { Prefs.load(ctx) }
    var user by remember { mutableStateOf(Creds.user(ctx)) }
    var pass by remember { mutableStateOf(Creds.pass(ctx)) }
    var saveLogin by remember { mutableStateOf(Creds.remember(ctx)) }
    var proto by remember { mutableStateOf(s.defaultProto) }
    var country by remember { mutableStateOf(s.country) }
    val state by StarVpnService.state.collectAsState()
    val lines by AppLog.lines.collectAsState()

    fun start() {
        Creds.save(ctx, saveLogin, user, pass)
        ctx.startService(Intent(ctx, StarVpnService::class.java)
            .putExtra("user", user).putExtra("pass", pass).putExtra("proto", proto.name))
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) start()
    }

    Column(
        Modifier.fillMaxSize().padding(20.dp).verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton(onClick = openLog) { Text(stringResource(R.string.log)) }
            TextButton(onClick = openSettings) { Text(stringResource(R.string.settings)) }
        }
        Image(painterResource(R.drawable.logo), null, Modifier.size(110.dp))
        Text("VPN STAR", style = MaterialTheme.typography.headlineMedium)
        OutlinedTextField(
            value = user, onValueChange = { user = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
            label = { Text(stringResource(R.string.username)) })
        OutlinedTextField(
            value = pass, onValueChange = { pass = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
            label = { Text(stringResource(R.string.password)) },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = saveLogin, onCheckedChange = { saveLogin = it })
            Text(stringResource(R.string.remember_login))
        }
        CountryPicker(country) { country = it; Prefs.save(ctx, Prefs.load(ctx).copy(country = it)) }
        Text(stringResource(R.string.protocol), style = MaterialTheme.typography.titleMedium)
        Proto.values().forEach { p ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = proto == p, onClick = { proto = p })
                Column {
                    Text(p.label + if (p == Proto.L2TP) "  ★ " + stringResource(R.string.recommended) else "")
                    if (!p.ready) Text(stringResource(R.string.coming_soon), style = MaterialTheme.typography.bodySmall)
                    if (p.emergency) Text(
                        stringResource(R.string.emergency), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error)
                }
            }
        }
        val connected = state == VpnState.CONNECTED || state == VpnState.CONNECTING
        Button(
            onClick = {
                if (connected) {
                    ctx.startService(Intent(ctx, StarVpnService::class.java).setAction(StarVpnService.ACTION_STOP))
                } else {
                    val i = VpnService.prepare(ctx)
                    if (i == null) start() else permission.launch(i)
                }
            },
            modifier = Modifier.fillMaxWidth().height(52.dp)
        ) { Text(stringResource(if (connected) R.string.disconnect else R.string.connect)) }
        Text(stringResource(when (state) {
            VpnState.IDLE -> R.string.st_idle
            VpnState.CONNECTING -> R.string.st_connecting
            VpnState.CONNECTED -> R.string.st_connected
            VpnState.ERROR -> R.string.st_error
        }))
        if (state == VpnState.ERROR && lines.isNotEmpty())
            Text(lines.last(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)

        HorizontalDivider()
        Text(stringResource(R.string.get_account), style = MaterialTheme.typography.titleMedium)
        TextButton(onClick = { openUrl(ctx, Links.WEBSITE) }, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.website) + ": " + Links.WEBSITE)
        }
        TextButton(onClick = { openUrl(ctx, Links.BOT) }, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.telegram_bot) + ": " + Links.BOT)
        }
    }
}

fun openUrl(ctx: Context, url: String) {
    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
}

@Composable
fun LogScreen(back: () -> Unit) {
    val lines by AppLog.lines.collectAsState()
    val clip = LocalClipboardManager.current
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = back) { Text(stringResource(R.string.back)) }
            OutlinedButton(onClick = { clip.setText(AnnotatedString(lines.joinToString("\n"))) }) {
                Text(stringResource(R.string.copy))
            }
        }
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable
fun SettingsScreen(ctx: Context, back: () -> Unit) {
    var s by remember { mutableStateOf(Prefs.load(ctx)) }
    fun upd(n: AppSettings) { s = n; Prefs.save(ctx, n) }
    Column(
        Modifier.fillMaxSize().padding(20.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        TextButton(onClick = back) { Text(stringResource(R.string.back)) }
        Field(R.string.server, s.server) { upd(s.copy(server = it.trim())) }
        Field(R.string.domain1, s.domain1) { upd(s.copy(domain1 = it.trim())) }
        Field(R.string.domain2, s.domain2) { upd(s.copy(domain2 = it.trim())) }
        Field(R.string.mtu, s.mtu.toString(), number = true) {
            it.toIntOrNull()?.let { v -> upd(s.copy(mtu = v.coerceIn(576, 1500))) }
        }
        Field(R.string.dns1, s.dns1) { upd(s.copy(dns1 = it.trim())) }
        Field(R.string.dns2, s.dns2) { upd(s.copy(dns2 = it.trim())) }
        Field(R.string.psk, s.psk) { upd(s.copy(psk = it)) }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = s.autoReconnect, onCheckedChange = { upd(s.copy(autoReconnect = it)) })
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.auto_reconnect))
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = s.killSwitch, onCheckedChange = { upd(s.copy(killSwitch = it)) })
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.kill_switch))
        }
        Text(stringResource(R.string.kill_switch_hint), style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = {
            runCatching { ctx.startActivity(Intent("android.settings.VPN_SETTINGS")) }
                .onFailure { runCatching { ctx.startActivity(Intent("android.net.vpn.SETTINGS")) } }
        }) { Text(stringResource(R.string.system_vpn_settings)) }
        Text(stringResource(R.string.battery_hint), style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = {
            runCatching { ctx.startActivity(Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }) { Text(stringResource(R.string.battery_opt)) }
        Text(stringResource(R.string.default_protocol), style = MaterialTheme.typography.titleMedium)
        Proto.values().forEach { p ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = s.defaultProto == p, onClick = { upd(s.copy(defaultProto = p)) })
                Text(p.label)
            }
        }
        Text(stringResource(R.string.language), style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("fa")) }) { Text("فارسی") }
            OutlinedButton(onClick = { AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("en")) }) { Text("English") }
        }
    }
}

@Composable
fun Field(label: Int, value: String, number: Boolean = false, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value, onValueChange = onChange, modifier = Modifier.fillMaxWidth(), singleLine = true,
        label = { Text(stringResource(label)) },
        keyboardOptions = KeyboardOptions(keyboardType = if (number) KeyboardType.Number else KeyboardType.Text))
}

@Composable
fun CountryPicker(selected: String, onSelect: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val fa = Locale.getDefault().language == "fa"
    val smartLabel = stringResource(R.string.smart_server)
    fun label(code: String): String =
        if (code == Countries.SMART) smartLabel
        else Countries.list.firstOrNull { it.code == code }?.let { if (fa) it.fa else it.en } ?: code
    Column(Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.country), style = MaterialTheme.typography.titleMedium)
        Box {
            OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) { Text(label(selected)) }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                DropdownMenuItem(text = { Text(label(Countries.SMART)) }, onClick = { onSelect(Countries.SMART); open = false })
                Countries.list.forEach { c ->
                    DropdownMenuItem(text = { Text(label(c.code)) }, onClick = { onSelect(c.code); open = false })
                }
            }
        }
    }
}
