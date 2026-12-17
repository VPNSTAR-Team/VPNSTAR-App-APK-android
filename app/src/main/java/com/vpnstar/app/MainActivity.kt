package com.vpnstar.app

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.os.LocaleListCompat
import kotlinx.coroutines.delay
import java.util.Locale

/** Colors taken from the VPN STAR logo: deep red background, white emblem. */
object StarColors {
    val BgTop = Color(0xFF3A0505)
    val BgBottom = Color(0xFF1C0202)
    val Panel = Color(0x33000000)
    val PanelBorder = Color(0x33FFFFFF)
    val Red = Color(0xFFE53935)
    val Green = Color(0xFF22C55E)
    val Amber = Color(0xFFF59E0B)
    val Text = Color(0xFFFBEFEF)
    val Muted = Color(0xFFD7A9A9)
}

private val StarScheme = darkColorScheme(
    primary = StarColors.Red, onPrimary = Color.White,
    secondary = StarColors.Red, onSecondary = Color.White,
    background = StarColors.BgBottom, onBackground = StarColors.Text,
    surface = Color(0xFF2B0808), onSurface = StarColors.Text,
    surfaceVariant = Color(0xFF3A1010), onSurfaceVariant = StarColors.Muted,
    outline = Color(0xFF8E3A3A), error = Color(0xFFFF8A80),
)

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (AppCompatDelegate.getApplicationLocales().isEmpty)   // Persian by default
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("fa"))
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        setContent {
            MaterialTheme(colorScheme = StarScheme) {
                Box(
                    Modifier.fillMaxSize()
                        .background(Brush.verticalGradient(listOf(StarColors.BgTop, StarColors.BgBottom)))
                ) {
                    Surface(
                        modifier = Modifier.fillMaxSize(), color = Color.Transparent,
                        contentColor = StarColors.Text
                    ) { Root(this@MainActivity) }
                }
            }
        }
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

// ----------------------------------------------------------------------------------------- helpers

@Composable
fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = StarColors.Red, unfocusedBorderColor = Color(0x66FFFFFF),
    focusedLabelColor = StarColors.Red, unfocusedLabelColor = StarColors.Muted,
    cursorColor = StarColors.Red,
    focusedTextColor = StarColors.Text, unfocusedTextColor = StarColors.Text,
    focusedContainerColor = Color(0x22000000), unfocusedContainerColor = Color(0x22000000),
    focusedLeadingIconColor = StarColors.Red, unfocusedLeadingIconColor = StarColors.Muted,
)

@Composable
fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = StarColors.Panel),
        border = BorderStroke(1.dp, StarColors.PanelBorder),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

fun openUrl(ctx: Context, url: String) {
    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
}

// ----------------------------------------------------------------------------------------- home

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
    val flag by StarVpnService.flagIso.collectAsState()
    val since by StarVpnService.connectedAt.collectAsState()
    val notice by StarVpnService.notice.collectAsState()
    val checking by StarVpnService.checking.collectAsState()
    val shownState = if (state == VpnState.CONNECTED && checking) VpnState.CONNECTING else state
    var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(since) { while (since > 0L) { nowMs = System.currentTimeMillis(); delay(1000) } }

    fun start() {
        Creds.save(ctx, saveLogin, user, pass)
        ctx.startService(
            Intent(ctx, StarVpnService::class.java)
                .putExtra("user", user).putExtra("pass", pass).putExtra("proto", proto.name)
        )
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) start()
    }

    val connected = shownState == VpnState.CONNECTED
    val connecting = shownState == VpnState.CONNECTING
    val stateColor = when (shownState) {
        VpnState.CONNECTED -> StarColors.Green
        VpnState.CONNECTING -> StarColors.Amber
        else -> StarColors.Red
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            IconButton(onClick = openLog) {
                Icon(painterResource(R.drawable.ic_list), stringResource(R.string.log), tint = StarColors.Muted)
            }
            IconButton(onClick = openSettings) {
                Icon(painterResource(R.drawable.ic_tune), stringResource(R.string.settings), tint = StarColors.Muted)
            }
        }

        Image(
            painterResource(R.drawable.logo), "VPN STAR",
            modifier = Modifier.height(170.dp), contentScale = ContentScale.Fit
        )

        // status pill
        Row(
            Modifier.clip(RoundedCornerShape(50)).background(Color(0x33000000))
                .border(1.dp, stateColor.copy(alpha = 0.7f), RoundedCornerShape(50))
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(Modifier.size(10.dp).clip(CircleShape).background(stateColor))
            Spacer(Modifier.width(8.dp))
            val statusText = stringResource(
                when (shownState) {
                    VpnState.IDLE -> R.string.st_idle
                    VpnState.CONNECTING -> R.string.st_connecting
                    VpnState.CONNECTED -> R.string.st_connected
                    VpnState.ERROR -> R.string.st_error
                }
            )
            val flagText = if (shownState == VpnState.CONNECTED && flag.isNotEmpty()) "  " + Countries.flagEmoji(flag) else ""
            Text(statusText + flagText, color = stateColor, fontWeight = FontWeight.SemiBold)
        }

        // the main button: red when disconnected, amber while connecting, green when connected
        Button(
            onClick = {
                if (connected || connecting) {
                    ctx.startService(Intent(ctx, StarVpnService::class.java).setAction(StarVpnService.ACTION_STOP))
                } else {
                    val i = VpnService.prepare(ctx)
                    if (i == null) start() else permission.launch(i)
                }
            },
            modifier = Modifier.fillMaxWidth().height(62.dp),
            shape = RoundedCornerShape(31.dp),
            colors = ButtonDefaults.buttonColors(containerColor = stateColor, contentColor = Color.White)
        ) {
            Icon(painterResource(R.drawable.ic_power), null, Modifier.size(26.dp))
            Spacer(Modifier.width(10.dp))
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    stringResource(if (connected || connecting) R.string.disconnect else R.string.connect),
                    fontSize = 18.sp, fontWeight = FontWeight.Bold
                )
                if (connected && since > 0L)
                    Text(formatDuration(nowMs - since), fontSize = 13.sp, fontWeight = FontWeight.Medium)
            }
        }
        if (notice == 1) {
            Panel {
                Text(
                    stringResource(R.string.account_expired),
                    color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.Bold,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
        if (state == VpnState.ERROR && lines.isNotEmpty() && notice != 1)
            Text(lines.last(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)

        Panel {
            OutlinedTextField(
                value = user, onValueChange = { user = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(stringResource(R.string.username)) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_person), null) },
                shape = RoundedCornerShape(14.dp), colors = fieldColors()
            )
            OutlinedTextField(
                value = pass, onValueChange = { pass = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(stringResource(R.string.password)) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_lock), null) },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                shape = RoundedCornerShape(14.dp), colors = fieldColors()
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = saveLogin, onCheckedChange = { saveLogin = it },
                    colors = CheckboxDefaults.colors(checkedColor = StarColors.Red, uncheckedColor = StarColors.Muted)
                )
                Text(stringResource(R.string.remember_login), style = MaterialTheme.typography.bodyMedium)
            }
        }

        Panel {
            CountryPicker(country) { country = it; Prefs.save(ctx, Prefs.load(ctx).copy(country = it)) }
            Text(stringResource(R.string.protocol), style = MaterialTheme.typography.titleSmall, color = StarColors.Muted)
            Proto.values().forEach { p ->
                val selected = proto == p
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
                        .background(if (selected) Color(0x33E53935) else Color(0x14FFFFFF))
                        .border(1.dp, if (selected) StarColors.Red else Color.Transparent, RoundedCornerShape(14.dp))
                        .clickable { proto = p }
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(
                        selected = selected, onClick = { proto = p },
                        colors = RadioButtonDefaults.colors(selectedColor = StarColors.Red, unselectedColor = StarColors.Muted)
                    )
                    Column {
                        Text(
                            protoLabel(p) + if (p == Proto.SMART) "  ★ " + stringResource(R.string.recommended) else "",
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
                        )
                        if (p == Proto.SMART) Text(stringResource(R.string.smart_hint), style = MaterialTheme.typography.bodySmall, color = StarColors.Muted)
                        if (!p.ready) Text(stringResource(R.string.pptp_unavailable), style = MaterialTheme.typography.bodySmall, color = StarColors.Muted)
                        if (p.emergency) Text(stringResource(R.string.emergency), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }

        // links: website and Telegram bot
        Panel {
            Text(stringResource(R.string.get_account), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            LinkRow(R.drawable.ic_globe, stringResource(R.string.website), Links.WEBSITE) { openUrl(ctx, Links.WEBSITE) }
            LinkRow(R.drawable.ic_send, stringResource(R.string.telegram_bot), Links.BOT) { openUrl(ctx, Links.BOT) }
        }
        val versionName = remember { runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "" }
        Text("VPN STAR  v$versionName", style = MaterialTheme.typography.bodySmall, color = StarColors.Muted)
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
fun LinkRow(icon: Int, title: String, url: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color(0x1FFFFFFF))
            .clickable(onClick = onClick).padding(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(42.dp).clip(CircleShape).background(StarColors.Red), contentAlignment = Alignment.Center) {
            Icon(painterResource(icon), null, Modifier.size(22.dp), tint = Color.White)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(url, style = MaterialTheme.typography.bodySmall, color = StarColors.Muted)
        }
    }
}

/** Icon of a server entry: flag of the country, a star for the Smart server, the YouTube logo, a FREE / AI badge. */
@Composable
fun ServerIcon(code: String) {
    when (code) {
        Countries.SMART -> Icon(painterResource(R.drawable.ic_star), null, Modifier.size(22.dp), tint = StarColors.Amber)
        "ytb" -> Image(painterResource(R.drawable.ic_youtube), null, Modifier.size(24.dp))
        "free" -> IconBadge("FREE", Color(0xFF22C55E))
        "ais" -> IconBadge("AI", Color(0xFF7C3AED))
        else -> Text(Countries.flagEmoji(Countries.isoOf(code)), fontSize = 18.sp)
    }
}

@Composable
fun IconBadge(text: String, color: Color) {
    Box(Modifier.clip(RoundedCornerShape(6.dp)).background(color).padding(horizontal = 5.dp, vertical = 2.dp)) {
        Text(text, color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun ServerRow(code: String, name: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(34.dp), contentAlignment = Alignment.Center) { ServerIcon(code) }
        Spacer(Modifier.width(8.dp))
        Text(name)
    }
}

@Composable
fun CountryPicker(selected: String, onSelect: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val fa = Locale.getDefault().language == "fa"
    val smartLabel = stringResource(R.string.smart_server)
    fun label(code: String): String =
        if (code == Countries.SMART) smartLabel
        else Countries.list.firstOrNull { it.code == code }?.let { if (fa) it.fa else it.en } ?: code
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(stringResource(R.string.country), style = MaterialTheme.typography.titleSmall, color = StarColors.Muted)
        Box {
            OutlinedButton(
                onClick = { open = true }, modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, Color(0x66FFFFFF)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = StarColors.Text)
            ) {
                ServerIcon(selected)
                Spacer(Modifier.width(10.dp))
                Text(label(selected), modifier = Modifier.weight(1f))
            }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                DropdownMenuItem(
                    text = { ServerRow(Countries.SMART, label(Countries.SMART)) },
                    onClick = { onSelect(Countries.SMART); open = false })
                Countries.list.forEach { c ->
                    DropdownMenuItem(
                        text = { ServerRow(c.code, label(c.code)) },
                        onClick = { onSelect(c.code); open = false })
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------------------- log

@Composable
fun LogScreen(back: () -> Unit) {
    val lines by AppLog.lines.collectAsState()
    val clip = LocalClipboardManager.current
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = back) { Text(stringResource(R.string.back), color = StarColors.Red) }
            Button(
                onClick = { clip.setText(AnnotatedString(lines.joinToString("\n"))) },
                colors = ButtonDefaults.buttonColors(containerColor = StarColors.Red, contentColor = Color.White)
            ) { Text(stringResource(R.string.copy)) }
        }
        Panel(Modifier.weight(1f)) {
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
            }
        }
    }
}

// ----------------------------------------------------------------------------------------- settings

@Composable
fun SettingsScreen(ctx: Context, back: () -> Unit) {
    var s by remember { mutableStateOf(Prefs.load(ctx)) }
    fun upd(n: AppSettings) { s = n; Prefs.save(ctx, n) }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = back) { Text(stringResource(R.string.back), color = StarColors.Red) }
            Text(stringResource(R.string.settings), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Panel {
            Field(R.string.server, s.server) { upd(s.copy(server = it.trim())) }
            SecretField(R.string.domain1, s.domain1) { upd(s.copy(domain1 = it.trim())) }
            SecretField(R.string.domain2, s.domain2) { upd(s.copy(domain2 = it.trim())) }
            Field(R.string.psk, s.psk) { upd(s.copy(psk = it)) }
            Field(R.string.sstp_port, s.sstpPort.toString(), number = true) {
                it.toIntOrNull()?.let { v -> upd(s.copy(sstpPort = v.coerceIn(1, 65535))) }
            }
        }
        Panel {
            Field(R.string.mtu, s.mtu.toString(), number = true) {
                it.toIntOrNull()?.let { v -> upd(s.copy(mtu = v.coerceIn(576, 1500))) }
            }
            Field(R.string.check_seconds, s.checkSeconds.toString(), number = true) {
                it.toIntOrNull()?.let { v -> upd(s.copy(checkSeconds = v.coerceIn(3, 120))) }
            }
            Field(R.string.dns1, s.dns1) { upd(s.copy(dns1 = it.trim())) }
            Field(R.string.dns2, s.dns2) { upd(s.copy(dns2 = it.trim())) }
        }
        Panel {
            SwitchRow(R.string.auto_reconnect, s.autoReconnect) { upd(s.copy(autoReconnect = it)) }
            SwitchRow(R.string.kill_switch, s.killSwitch) { upd(s.copy(killSwitch = it)) }
            SwitchRow(R.string.sstp_insecure, s.sstpInsecure) { upd(s.copy(sstpInsecure = it)) }
            Text(stringResource(R.string.kill_switch_hint), style = MaterialTheme.typography.bodySmall, color = StarColors.Muted)
            OutlinedButton(
                onClick = {
                    runCatching { ctx.startActivity(Intent("android.settings.VPN_SETTINGS")) }
                        .onFailure { runCatching { ctx.startActivity(Intent("android.net.vpn.SETTINGS")) } }
                },
                border = BorderStroke(1.dp, Color(0x66FFFFFF)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = StarColors.Text)
            ) { Text(stringResource(R.string.system_vpn_settings)) }
            Text(stringResource(R.string.battery_hint), style = MaterialTheme.typography.bodySmall, color = StarColors.Muted)
            OutlinedButton(
                onClick = {
                    runCatching { ctx.startActivity(Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                },
                border = BorderStroke(1.dp, Color(0x66FFFFFF)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = StarColors.Text)
            ) { Text(stringResource(R.string.battery_opt)) }
        }
        Panel {
            Text(stringResource(R.string.default_protocol), style = MaterialTheme.typography.titleSmall, color = StarColors.Muted)
            Proto.values().forEach { p ->
                Row(Modifier.fillMaxWidth().clickable { upd(s.copy(defaultProto = p)) }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(
                        selected = s.defaultProto == p, onClick = { upd(s.copy(defaultProto = p)) },
                        colors = RadioButtonDefaults.colors(selectedColor = StarColors.Red, unselectedColor = StarColors.Muted)
                    )
                    Text(protoLabel(p))
                }
            }
        }
        Panel {
            Text(stringResource(R.string.language), style = MaterialTheme.typography.titleSmall, color = StarColors.Muted)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("fa")) },
                    colors = ButtonDefaults.buttonColors(containerColor = StarColors.Red, contentColor = Color.White)
                ) { Text("فارسی") }
                Button(
                    onClick = { AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("en")) },
                    colors = ButtonDefaults.buttonColors(containerColor = StarColors.Red, contentColor = Color.White)
                ) { Text("English") }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
fun SwitchRow(label: Int, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(label), modifier = Modifier.weight(1f))
        Switch(
            checked = checked, onCheckedChange = onChange,
            colors = SwitchDefaults.colors(checkedTrackColor = StarColors.Green, checkedThumbColor = Color.White)
        )
    }
}

@Composable
fun Field(label: Int, value: String, number: Boolean = false, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value, onValueChange = onChange, modifier = Modifier.fillMaxWidth(), singleLine = true,
        label = { Text(stringResource(label)) }, shape = RoundedCornerShape(14.dp), colors = fieldColors(),
        keyboardOptions = KeyboardOptions(keyboardType = if (number) KeyboardType.Number else KeyboardType.Text)
    )
}

@Composable
fun protoLabel(p: Proto): String =
    if (p == Proto.SMART) stringResource(R.string.smart_protocol) else p.label

fun formatDuration(ms: Long): String {
    val t = (ms / 1000).coerceAtLeast(0)
    return "%02d:%02d:%02d".format(t / 3600, (t % 3600) / 60, t % 60)
}

/** Text field that shows its content as dots, like a password (used for the server domains). */
@Composable
fun SecretField(label: Int, value: String, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value, onValueChange = onChange, modifier = Modifier.fillMaxWidth(), singleLine = true,
        label = { Text(stringResource(label)) }, shape = RoundedCornerShape(14.dp), colors = fieldColors(),
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password)
    )
}
