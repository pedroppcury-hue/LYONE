package com.exemplo.bloqueador

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.*

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("sites", MODE_PRIVATE) }
    private fun sites() = prefs.getStringSet("lista", emptySet())!!.toMutableSet()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val input = EditText(this).apply { hint = "ex.: facebook.com"; setSingleLine() }
        val add = Button(this).apply { text = "Adicionar site" }
        val toggle = Button(this)
        val list = ListView(this)
        val adapter = ArrayAdapter<String>(this, android.R.layout.simple_list_item_1)
        list.adapter = adapter

        fun refresh() { adapter.clear(); adapter.addAll(sites().sorted()) }
        fun label(on: Boolean) { toggle.text = if (on) "Desativar bloqueio" else "Ativar bloqueio" }

        add.setOnClickListener {
            val d = normalize(input.text.toString())
            if ('.' !in d || ' ' in d) { input.error = "Endereço inválido"; return@setOnClickListener }
            android.app.AlertDialog.Builder(this)
                .setTitle("Bloquear $d?")
                .setMessage("Não dá para remover depois. Só desinstalando o app.")
                .setNegativeButton("Cancelar", null)
                .setPositiveButton("Bloquear") { _, _ ->
                    prefs.edit().putStringSet("lista", sites().apply { add(d) }).apply()
                    input.text.clear(); refresh()
                }.show()
        }
        toggle.setOnClickListener { activate() }

        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            setPadding(32, 32, 32, 32)
            addView(input); addView(add); addView(toggle)
            addView(list)
        })
        this.toggle = toggle
        refresh()
        if (sites().isNotEmpty()) activate()
    }

    private lateinit var toggle: Button

    private fun label(on: Boolean) {
        toggle.text = if (on) "Bloqueio ativo" else "Ativar bloqueio"
        toggle.isEnabled = !on
    }

    override fun onResume() { super.onResume(); label(BlockVpnService.running) }

    private fun activate() {
        val ask = VpnService.prepare(this)
        if (ask != null) startActivityForResult(ask, 1) else startVpn()
    }

    private fun startVpn() {
        startForegroundService(Intent(this, BlockVpnService::class.java))
        label(true)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == 1 && resultCode == RESULT_OK) startVpn()
    }

    private fun normalize(url: String) = url.trim().lowercase()
        .substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#')
        .substringAfter('@').substringBefore(':').removePrefix("www.").trim('.')
}
