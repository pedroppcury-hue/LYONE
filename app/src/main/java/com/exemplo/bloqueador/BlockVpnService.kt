package com.exemplo.bloqueador

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors

/** VPN local: só as consultas DNS passam por aqui. */
class BlockVpnService : VpnService() {
    companion object { @Volatile var running = false }
    private var worker: Thread? = null
    @Volatile private var active = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        foreground()
        if (active) return START_STICKY
        val tun = Builder()
            .setSession("LYONE")
            .addAddress("10.111.0.1", 32)
            .addDnsServer("10.111.0.2")
            .addRoute("10.111.0.2", 32)
            .allowFamily(OsConstants.AF_INET6)
            .establish() ?: return START_NOT_STICKY
        active = true; running = true
        worker = Thread { loop(tun) }.also { it.start() }
        return START_STICKY
    }

    private fun foreground() {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("vpn", "Bloqueio", NotificationManager.IMPORTANCE_LOW))
        startForeground(1, Notification.Builder(this, "vpn")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Bloqueio de sites ativo").build())
    }

    private fun loop(tun: ParcelFileDescriptor) {
        val pool = Executors.newFixedThreadPool(8)
        val input = FileInputStream(tun.fileDescriptor)
        val output = FileOutputStream(tun.fileDescriptor)
        val buf = ByteArray(32767)
        val poll = StructPollfd().apply { fd = tun.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        try {
            while (active) {
                if (Os.poll(arrayOf(poll), 500) <= 0) continue
                val n = input.read(buf)
                if (n < 28) continue
                val p = buf.copyOf(n)
                val ihl = (p[0].toInt() and 0x0f) * 4
                // apenas IPv4 + UDP + porta 53
                if (p[0].toInt() shr 4 != 4 || p[9].toInt() != 17 || n < ihl + 20) continue
                if (p[ihl + 2].toInt() != 0 || p[ihl + 3].toInt() != 53) continue
                val query = p.copyOfRange(ihl + 8, n)
                pool.execute {
                    try {
                        val answer = if (isBlocked(domain(query))) nxdomain(query) else forward(query)
                        val packet = wrap(p, ihl, answer)
                        synchronized(output) { output.write(packet) }
                    } catch (_: Exception) { }
                }
            }
        } catch (_: Exception) {
        } finally {
            pool.shutdownNow()
            tun.close()
        }
    }

    private fun domain(q: ByteArray): String {
        val parts = mutableListOf<String>()
        var i = 12
        while (q[i].toInt() != 0) {
            val len = q[i].toInt() and 0xff
            parts += String(q, i + 1, len)
            i += len + 1
        }
        return parts.joinToString(".").lowercase()
    }

    // nomes usados pelo "DNS seguro" dos navegadores, que contornaria o bloqueio
    private val doh = listOf("use-application-dns.net", "dns.google", "cloudflare-dns.com",
        "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "dns.adguard-dns.com")

    // bloqueados sempre, em qualquer terminação (.com, .org, .net...)
    private val adultos = listOf("porn", "xvideos", "xnxx", "xhamster", "redtube", "xxx",
        "phncdn", "brazzers", "chaturbate", "hentai", "onlyfans")

    private fun isBlocked(host: String): Boolean {
        val lista = getSharedPreferences("sites", MODE_PRIVATE).getStringSet("lista", emptySet())!!
        return doh.any { host == it || host.endsWith(".$it") } ||
            adultos.any { it in host } ||
            lista.any { if ('.' in it) host == it || host.endsWith(".$it") else it in host }
    }

    /** Responde "esse domínio não existe". */
    private fun nxdomain(q: ByteArray): ByteArray {
        var i = 12
        while (q[i].toInt() != 0) i += (q[i].toInt() and 0xff) + 1
        val r = q.copyOf(i + 5)
        r[2] = 0x81.toByte(); r[3] = 0x83.toByte()
        r[4] = 0; r[5] = 1
        for (k in 6..11) r[k] = 0
        return r
    }

    private fun forward(q: ByteArray): ByteArray = DatagramSocket().use { s ->
        protect(s)
        s.soTimeout = 5000
        s.send(DatagramPacket(q, q.size, InetAddress.getByName("1.1.1.3"), 53))
        val r = DatagramPacket(ByteArray(4096), 4096)
        s.receive(r)
        r.data.copyOf(r.length)
    }

    /** Monta o pacote IPv4/UDP de volta, invertendo origem e destino. */
    private fun wrap(req: ByteArray, ihl: Int, dns: ByteArray): ByteArray {
        val r = ByteArray(28 + dns.size)
        fun put(at: Int, v: Int) { r[at] = (v shr 8).toByte(); r[at + 1] = v.toByte() }
        r[0] = 0x45; put(2, r.size); put(6, 0x4000); r[8] = 64; r[9] = 17
        req.copyInto(r, 12, 16, 20)
        req.copyInto(r, 16, 12, 16)
        var sum = 0
        for (k in 0 until 20 step 2) sum += ((r[k].toInt() and 0xff) shl 8) or (r[k + 1].toInt() and 0xff)
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum shr 16)
        put(10, sum.inv() and 0xffff)
        put(20, 53); req.copyInto(r, 22, ihl, ihl + 2); put(24, 8 + dns.size)
        dns.copyInto(r, 28)
        return r
    }

    private fun stop() { active = false; running = false; worker = null }
    override fun onRevoke() { stop(); stopSelf() }
    override fun onDestroy() { stop(); super.onDestroy() }
}

/** Religa o bloqueio quando o celular reinicia ou o app é atualizado. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        if (VpnService.prepare(context) == null)
            context.startForegroundService(Intent(context, BlockVpnService::class.java))
    }
}
