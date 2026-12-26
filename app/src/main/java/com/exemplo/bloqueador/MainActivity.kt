package com.exemplo.bloqueador

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.text.InputFilter
import android.text.InputType
import android.util.Base64
import android.view.View
import android.view.WindowManager
import android.widget.*
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("sites", MODE_PRIVATE) }
    private val cofre by lazy { getSharedPreferences("pin", MODE_PRIVATE) }
    private var unlocked = false
    private var waitingVpn = false
    private var dialog: AlertDialog? = null

    private fun sites() = prefs.getStringSet("lista", emptySet())!!.toMutableSet()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // impede capturas de tela e a prévia nos apps recentes
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun onStart() { super.onStart(); if (!unlocked) showPin() }

    override fun onStop() {
        super.onStop()
        if (!waitingVpn) { unlocked = false; dialog?.dismiss(); setContentView(View(this)) }
    }

    private fun column(vararg views: View) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        fitsSystemWindows = true
        setPadding(32, 32, 32, 32)
        views.forEach { addView(it) }
    }

    private fun text(t: String) = TextView(this).apply { text = t; textSize = 16f }

    private fun pinField(h: String) = EditText(this).apply {
        hint = h
        inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        filters = arrayOf(InputFilter.LengthFilter(8))
    }

    private fun hash(pin: String, salt: ByteArray): String = Base64.encodeToString(
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(pin.toCharArray(), salt, 50_000, 256)).encoded, Base64.NO_WRAP)

    private fun showPin() {
        val saved = cofre.getString("hash", null)
        val first = pinField(if (saved == null) "Crie um PIN (4 a 8 números)" else "PIN")
        val second = pinField("Repita o PIN")
        val ok = Button(this).apply { text = if (saved == null) "Salvar PIN" else "Entrar" }
        ok.setOnClickListener {
            val pin = first.text.toString()
            if (saved == null) {
                if (pin.length < 4) { first.error = "Mínimo de 4 números"; return@setOnClickListener }
                if (pin != second.text.toString()) { second.error = "Os PINs são diferentes"; return@setOnClickListener }
                val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
                cofre.edit().putString("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
                    .putString("hash", hash(pin, salt)).apply()
                unlocked = true; showMain()
            } else {
                val wait = (cofre.getLong("until", 0) - System.currentTimeMillis()) / 1000
                if (wait > 0) { first.error = "Aguarde $wait s"; return@setOnClickListener }
                val salt = Base64.decode(cofre.getString("salt", ""), Base64.NO_WRAP)
                if (hash(pin, salt) == saved) {
                    cofre.edit().remove("tries").remove("until").apply()
                    unlocked = true; showMain()
                } else {
                    // 5 erros seguidos: espera de 1 minuto
                    val tries = cofre.getInt("tries", 0) + 1
                    val edit = cofre.edit().putInt("tries", tries % 5)
                    if (tries >= 5) edit.putLong("until", System.currentTimeMillis() + 60_000)
                    edit.apply()
                    first.text.clear(); first.error = "PIN incorreto"
                }
            }
        }
        setContentView(if (saved == null) column(text("Proteja o app com um PIN"), first, second, ok)
            else column(text("Digite seu PIN"), first, ok))
    }

    private fun showMain() {
        val input = EditText(this).apply { hint = "ex.: site.com ou uma palavra"; setSingleLine() }
        val add = Button(this).apply { text = "Adicionar bloqueio" }
        val adapter = ArrayAdapter<String>(this, android.R.layout.simple_list_item_1)
        adapter.addAll(sites().sorted())
        add.setOnClickListener {
            val d = normalize(input.text.toString())
            if (d.length < 4 || ' ' in d) { input.error = "Use ao menos 4 caracteres, sem espaços"; return@setOnClickListener }
            dialog = AlertDialog.Builder(this)
                .setTitle("Bloquear \"$d\"?")
                .setMessage(if ('.' in d) "Não dá para remover depois."
                    else "Todo endereço com essa palavra será bloqueado. Não dá para remover depois.")
                .setNegativeButton("Cancelar", null)
                .setPositiveButton("Bloquear") { _, _ ->
                    prefs.edit().putStringSet("lista", sites().apply { add(d) }).apply()
                    input.text.clear(); adapter.clear(); adapter.addAll(sites().sorted())
                }.show()
        }
        val views = mutableListOf<View>(text("Bloqueio de conteúdo adulto incluído"), input, add)
        if (Settings.Global.getString(contentResolver, "private_dns_mode") == "hostname")
            views.add(0, text("⚠ O DNS privado está ativo e fura o bloqueio. Desative-o nas configurações de rede."))
        views.add(ListView(this).apply { this.adapter = adapter })
        setContentView(column(*views.toTypedArray()))
        activate()
    }

    private fun activate() {
        val ask = VpnService.prepare(this)
        if (ask == null) startForegroundService(Intent(this, BlockVpnService::class.java))
        else { waitingVpn = true; startActivityForResult(ask, 1) }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        waitingVpn = false
        if (requestCode == 1 && resultCode == RESULT_OK)
            startForegroundService(Intent(this, BlockVpnService::class.java))
    }

    private fun normalize(url: String) = url.trim().lowercase()
        .substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#')
        .substringAfter('@').substringBefore(':').removePrefix("www.").trim('.')
}
