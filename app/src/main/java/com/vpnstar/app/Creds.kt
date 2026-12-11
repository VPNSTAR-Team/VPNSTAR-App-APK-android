package com.vpnstar.app

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Saved login. The password is encrypted with a key kept in the Android Keystore (Android 6+). */
object Creds {
    private const val ALIAS = "vpnstar_login"
    private fun sp(c: Context) = c.getSharedPreferences("vpnstar_login", Context.MODE_PRIVATE)

    private fun key(): SecretKey? {
        if (Build.VERSION.SDK_INT < 23) return null
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build()
        )
        return g.generateKey()
    }

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private fun enc(plain: String): String {
        val k = runCatching { key() }.getOrNull() ?: return "p:" + b64(plain.toByteArray())
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, k) }
        return "k:" + b64(c.iv) + ":" + b64(c.doFinal(plain.toByteArray()))
    }

    private fun dec(s: String): String = runCatching {
        if (s.startsWith("p:")) return String(unb64(s.substring(2)))
        val parts = s.split(":")
        val c = Cipher.getInstance("AES/GCM/NoPadding")
            .apply { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, unb64(parts[1]))) }
        String(c.doFinal(unb64(parts[2])))
    }.getOrDefault("")

    fun remember(c: Context): Boolean = sp(c).getBoolean("remember", true)          // on by default
    /** Until the user has saved a login of their own, both fields start with this real value (not a hint). */
    private const val DEFAULT_LOGIN = "vpnstar"

    fun user(c: Context): String {
        val raw = sp(c).getString("u", null)
        return if (remember(c) && raw != null) dec(raw) else DEFAULT_LOGIN
    }
    fun pass(c: Context): String {
        val raw = sp(c).getString("p", null)
        return if (remember(c) && raw != null) dec(raw) else DEFAULT_LOGIN
    }

    fun save(c: Context, remember: Boolean, user: String, pass: String) {
        val e = sp(c).edit().putBoolean("remember", remember)
        if (remember) e.putString("u", enc(user)).putString("p", enc(pass)) else e.remove("u").remove("p")
        e.apply()
    }
}
