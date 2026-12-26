package com.dgrowth.wincarepro

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.ActivityInfo
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.text.InputType
import android.view.Gravity
import android.view.MotionEvent
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.inputmethod.InputMethodManager
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * WinCare Pro Android companion (free for everyone, no license/activation).
 * Pairs with the WinCare Pro Windows LAN remote server (default port 8765).
 * Host/token/settings live in app-private SharedPreferences, so installing a
 * newer APK over the old one (same package + same signing key) keeps them.
 */
class MainActivity : Activity() {

    companion object {
        private val NAVY = Color.parseColor("#071633")
        private val CARD = Color.parseColor("#10265C")
        private val CARD2 = Color.parseColor("#16307A")
        private val BLUE = Color.parseColor("#2563EB")
        private val GREEN = Color.parseColor("#22C55E")
        private val GREEN_DARK = Color.parseColor("#047857")
        private val RED = Color.parseColor("#DC2626")
        private val MUTED = Color.parseColor("#B9C7E8")
        private const val PREFS = "wincare"
        const val APP_VERSION = "0.3.6"
    }

    private lateinit var prefs: SharedPreferences
    private val ui = Handler(Looper.getMainLooper())
    private val cmdExec = Executors.newSingleThreadExecutor()   // ordered commands
    private val ioExec = Executors.newCachedThreadPool()        // status/apps/launchers/pair

    @Volatile private var host: String = ""
    @Volatile private var port: Int = 8765
    @Volatile private var token: String = ""
    @Volatile private var polling = false
    @Volatile private var screenGeneration = 0
    private var inControl = false
    private var aboutOpen = false
    private var desktopActive = false
    private var windowLayer: FrameLayout? = null
    private var startLayer: FrameLayout? = null
    private var clockView: TextView? = null
    private var trayView: TextView? = null
    private var lastErrorToastAt = 0L

    private var screenView: ImageView? = null
    // ---- fullscreen viewer state ----
    private var fullscreenActive = false
    private var fsView: ImageView? = null
    private var fsToolbar: LinearLayout? = null
    private var fsHandle: Button? = null
    private var fsKbBar: LinearLayout? = null
    private var fsScale = 1f
    private var fsPanX = 0f
    private var fsPanY = 0f
    private var fsHideRunnable: Runnable? = null
    private var fsOverlay: TouchOverlayView? = null
    private var fsTrackpad = false          // false = direct touch, true = trackpad
    // Display mode: STRETCH (default, whole PC fills phone) / FIT / CROP
    private var fsMode = FullscreenMath.MODE_STRETCH
    @Volatile private var qualityMode = QualityLogic.MODE_HD  // 0.2.3 HD default
    private var fsCursorX = 0.5             // PC cursor position (fraction)
    private var fsCursorY = 0.5
    private var statusView: TextView? = null
    private var fsAgeView: TextView? = null   // subtle frame-age pill (fullscreen)
    // ---- anti-freeze stream state (0.1.6) ----
    @Volatile private var lastAliveMs = 0L    // last 200/304 frame response
    @Volatile private var lastFrameMs = 0L    // last NEW frame shown
    @Volatile private var lastSeq = 0L
    @Volatile private var activeScreenConn: HttpURLConnection? = null
    @Volatile private var watchdogForcedFor = 0L
    // ---- install resilience (0.1.7) ----
    @Volatile private var streamNotice = StreamLogic.Notice.NONE
    @Volatile private var lastHealthOkMs = 0L  // last /api/health answer
    @Volatile private var lastGoodFrameMs = 0L // last 200/304 (0.1.8 notice gate)
    // ---- self-healing / rediscovery (0.2.0) ----
    @Volatile private var pcId: String = ""
    @Volatile private var pcHostname: String = ""
    @Volatile private var lastRediscoveryMs = 0L
    @Volatile private var rediscovering = false
    @Volatile private var lastInputBlockedToastAt = 0L
    @Volatile private var lastScrollToastAt = 0L  // 0.3.6 scroll-fail throttle
    @Volatile private var pcVersion = ""
    @Volatile private var installMode = false
    @Volatile private var installerName = ""
    private var appsBox: LinearLayout? = null
    private var launchersBox: LinearLayout? = null
    private var lastBitmap: Bitmap? = null

    // ---- file transfer state ----
    @Volatile private var transferActive = false
    @Volatile private var transferCancel = false
    @Volatile private var activeConn: HttpURLConnection? = null
    @Volatile private var filePolling = false
    private var transferStatusView: TextView? = null
    private var transferBar: ProgressBar? = null
    private var transferHistoryBox: LinearLayout? = null

    // ---------- lifecycle ----------
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        host = prefs.getString("host", "") ?: ""
        port = prefs.getInt("port", 8765)
        // Heal any saved "host:port" value from older builds.
        (HostParser.parse(host, port.toString()) as? HostParser.Result.Ok)
            ?.parsed?.let { host = it.host; port = it.port }
        token = prefs.getString("token", "") ?: ""
        pcId = prefs.getString("pc_id", "") ?: ""
        pcHostname = prefs.getString("pc_hostname", "") ?: ""
        fsTrackpad = prefs.getBoolean("fs_trackpad", false)
        fsMode = prefs.getInt("fs_mode", FullscreenMath.MODE_STRETCH)
        qualityMode = QualityLogic.modeFromPref(prefs.getString("quality_mode", null))
        if (fsMode !in 0..2) fsMode = FullscreenMath.MODE_STRETCH
        showDesktop()
        startClock()
    }

    override fun onResume() {
        super.onResume()
        if (inControl && !aboutOpen) startPolling()
        startFilePolling()
    }

    override fun onPause() {
        polling = false
        screenGeneration++
        try { activeScreenConn?.disconnect() } catch (e: Exception) { }
        filePolling = false
        super.onPause()
    }

    override fun onDestroy() {
        polling = false
        ui.removeCallbacksAndMessages(null)
        cmdExec.shutdownNow()
        ioExec.shutdownNow()
        super.onDestroy()
    }

    // ---------- small UI helpers ----------
    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun rounded(color: Int, radius: Int = 14, stroke: Int = 0): GradientDrawable {
        val d = GradientDrawable()
        d.shape = GradientDrawable.RECTANGLE
        d.cornerRadius = dp(radius).toFloat()
        d.setColor(color)
        if (stroke != 0) d.setStroke(dp(1), stroke)
        return d
    }

    private fun lp(w: Int = ViewGroup.LayoutParams.MATCH_PARENT,
                   h: Int = ViewGroup.LayoutParams.WRAP_CONTENT,
                   top: Int = 0, bottom: Int = 0, weight: Float = 0f): LinearLayout.LayoutParams {
        val p = LinearLayout.LayoutParams(w, h, weight)
        p.topMargin = dp(top); p.bottomMargin = dp(bottom)
        return p
    }

    private fun text(s: String, size: Float = 15f, bold: Boolean = false,
                     color: Int = Color.WHITE, gravity: Int = Gravity.START): TextView {
        val t = TextView(this)
        t.text = s; t.textSize = size; t.setTextColor(color); t.gravity = gravity
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        t.setLineSpacing(0f, 1.15f)
        return t
    }

    private fun button(label: String, color: Int = BLUE, onClick: () -> Unit): Button {
        val b = Button(this)
        b.text = label; b.isAllCaps = false; b.textSize = 14f
        b.setTextColor(Color.WHITE)
        b.setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        b.background = rounded(color, 12)
        b.setPadding(dp(10), dp(8), dp(10), dp(8))
        b.setOnClickListener { onClick() }
        return b
    }

    /** Large, unmistakable tap target (0.3.1 log buttons). */
    private fun bigButton(label: String, color: Int = BLUE,
                          onClick: () -> Unit): Button {
        val b = button(label, color, onClick)
        b.textSize = 17f
        b.minHeight = dp(58)
        b.setPadding(dp(14), dp(14), dp(14), dp(14))
        b.isClickable = true
        b.isFocusable = true
        return b
    }

    private fun card(): LinearLayout {
        val c = LinearLayout(this)
        c.orientation = LinearLayout.VERTICAL
        c.background = rounded(CARD, 16)
        c.setPadding(dp(16), dp(14), dp(16), dp(14))
        return c
    }

    private fun row(vararg views: View, gap: Int = 8): LinearLayout {
        val r = LinearLayout(this)
        r.orientation = LinearLayout.HORIZONTAL
        views.forEachIndexed { i, v ->
            val p = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            if (i > 0) p.leftMargin = dp(gap)
            r.addView(v, p)
        }
        return r
    }

    private fun scrollRoot(content: LinearLayout): ScrollView {
        val sv = ScrollView(this)
        sv.setBackgroundColor(NAVY)
        sv.isFillViewport = true
        content.setPadding(dp(16), dp(18), dp(16), dp(28))
        sv.addView(content, ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        return sv
    }

    private fun header(title: String, subtitle: String): LinearLayout {
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL
        val top = LinearLayout(this); top.orientation = LinearLayout.HORIZONTAL
        top.gravity = Gravity.CENTER_VERTICAL
        val t = text(title, 26f, true); top.addView(t, lp(0, weight = 1f))
        val badge = text("FREE", 12f, true, Color.WHITE, Gravity.CENTER)
        badge.background = rounded(GREEN, 20)
        badge.setPadding(dp(12), dp(4), dp(12), dp(4))
        top.addView(badge)
        box.addView(top)
        box.addView(text(subtitle, 14f, false, MUTED), lp(top = 2))
        return box
    }

    private fun toast(msg: String, force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force && now - lastErrorToastAt < 4000) return
        lastErrorToastAt = now
        ui.post { Toast.makeText(this, msg, Toast.LENGTH_SHORT).show() }
    }

    private fun field(hint: String, value: String, type: Int): EditText {
        val e = EditText(this)
        e.hint = hint; e.setText(value); e.inputType = type
        e.setTextColor(Color.WHITE); e.setHintTextColor(MUTED); e.textSize = 16f
        e.background = rounded(CARD2, 12)
        e.setPadding(dp(14), dp(12), dp(14), dp(12))
        e.setSingleLine(true)
        return e
    }

    // ---------- pairing screen ----------
    private fun showPairing(message: String? = null) {
        showDesktop()
        openWindow("Mobile Control", "📱", pairingView(message))
    }

    private fun pairingView(message: String? = null): LinearLayout {
        aboutOpen = false
        inControl = false
        polling = false; screenGeneration++
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(header("🛡️ WinCare Pro", "Clean • Optimize • Control — free for everyone"))
        val c = card()
        c.addView(text("Pair with your PC", 19f, true))
        c.addView(text("Open WinCare Pro on your Windows PC, turn on Mobile Control, " +
            "then enter the PC address and the 6-digit pairing code shown there. " +
            "You can paste the whole address (e.g. 192.168.1.10:8765) in the first box. " +
            "Phone and PC must be on the same Wi-Fi.", 14f, false, MUTED), lp(top = 6, bottom = 12))
        if (message != null) c.addView(text(message, 14f, true, Color.parseColor("#FCA5A5")), lp(bottom = 10))

        val hostField = field("PC IP / host  e.g. 192.168.1.10 or 192.168.1.10:8765", host,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val portField = field("Port", port.toString(), InputType.TYPE_CLASS_NUMBER)
        val codeField = field("6-digit pairing code", "", InputType.TYPE_CLASS_NUMBER)
        val savedName = prefs.getString("device_name", "") ?: ""
        val nameField = field("This phone's name", savedName.ifEmpty { Build.MODEL ?: "Android phone" },
            InputType.TYPE_CLASS_TEXT)
        c.addView(text("PC IP / host", 13f, true, MUTED)); c.addView(hostField, lp(top = 4, bottom = 10))
        c.addView(text("Port", 13f, true, MUTED)); c.addView(portField, lp(top = 4, bottom = 10))
        c.addView(text("Pairing code", 13f, true, MUTED)); c.addView(codeField, lp(top = 4, bottom = 10))
        c.addView(text("Device name", 13f, true, MUTED)); c.addView(nameField, lp(top = 4, bottom = 14))

        val status = text("", 14f, false, MUTED)
        val pairBtn = button("Pair & Connect", GREEN) {
            // Accepts "192.168.1.10", "192.168.1.10:8765",
            // "http://192.168.1.10:8765/" etc. A :port in the host box
            // wins and is synced into the Port box.
            val parsed = HostParser.parse(
                hostField.text.toString(), portField.text.toString())
            val code = codeField.text.toString().trim()
            val name = nameField.text.toString().trim().ifEmpty { "Android phone" }
            when {
                parsed is HostParser.Result.Error -> status.text = parsed.message
                code.length != 6 || !code.all { it.isDigit() } ->
                    status.text = "Pairing code must be exactly 6 digits."
                else -> {
                    val h = (parsed as HostParser.Result.Ok).parsed.host
                    val p = parsed.parsed.port
                    hostField.setText(h)
                    portField.setText(p.toString())
                    status.text = "Pairing with $h:$p …"
                    ioExec.execute {
                        try {
                            val body = JSONObject().put("code", code).put("device_name", name)
                            val (codeHttp, resp) = http("POST", h, p, "/api/pair", body.toString(), null)
                            if (codeHttp == 200) {
                                val o = JSONObject(resp)
                                val tok = o.optString("token")
                                if (tok.isEmpty()) {
                                    ui.post { status.text =
                                        "PC থেকে সাড়া পাওয়া যায়নি। আবার চেষ্টা করুন। " +
                                        "(The PC did not complete pairing. Please try again.)" }
                                    return@execute
                                }
                                host = h; port = p; token = tok
                                pcId = o.optString("pc_id", pcId)
                                pcHostname = o.optString("hostname", pcHostname)
                                prefs.edit().putString("host", h).putInt("port", p)
                                    .putString("pc_id", pcId)
                                    .putString("pc_hostname", pcHostname)
                                    .putString("token", tok).putString("device_name", name).apply()
                                ui.post { toast("Paired ✓", true); showControl() }
                            } else {
                                val err = try { JSONObject(resp).optString("error") } catch (e: Exception) { "" }
                                ui.post { status.text = "Pairing failed ($codeHttp)" +
                                    if (err.isNotEmpty()) ": $err" else ". Check the code and try again." }
                            }
                        } catch (e: Exception) {
                            // Friendly message only — never raw exception text.
                            ui.post { status.text =
                                "PC-তে পৌঁছানো যাচ্ছে না। PC আর মোবাইল একই Wi-Fi-তে আছে কিনা, " +
                                "PC-তে Mobile Control চালু আছে কিনা, আর IP ঠিক আছে কিনা দেখুন। " +
                                "(Could not reach the PC. Check both are on the same Wi-Fi, " +
                                "Mobile Control is on, and the IP is correct.)" }
                        }
                    }
                }
            }
        }
        c.addView(pairBtn, lp(bottom = 8))
        val findBtn = button("🔎 Find PC automatically (no IP needed)", CARD2) {
            status.text = "🔎 PC খুঁজছি… (searching your Wi-Fi)"
            ioExec.execute {
                val found = discoverPcUdp()
                ui.post {
                    if (found != null) {
                        hostField.setText(found.first)
                        portField.setText(found.second.toString())
                        val name = found.third.optString("hostname")
                        status.text = "🟢 PC পাওয়া গেছে: " +
                            (if (name.isNotEmpty()) "$name — " else "") +
                            "${found.first}:${found.second}। " +
                            "এবার PC-র 6-digit code দিয়ে Pair & Connect চাপুন।"
                    } else {
                        status.text = "PC পাওয়া যায়নি। PC-তে WinCare খুলে " +
                            "Mobile Control Turn On করুন, একই Wi-Fi-তে আছেন কিনা দেখুন। " +
                            "(No PC found — turn on Mobile Control on the PC, same Wi-Fi.)"
                    }
                }
            }
        }
        c.addView(findBtn, lp(bottom = 8))
        c.addView(status)
        // Auto-find on open: the user should not have to know an IP.
        ioExec.execute {
            val found = discoverPcUdp(2000)
            if (found != null) ui.post {
                if (hostField.text.toString().trim().isEmpty() ||
                    hostField.text.toString().trim() == host) {
                    hostField.setText(found.first)
                    portField.setText(found.second.toString())
                    status.text = "🟢 PC পাওয়া গেছে: ${found.first} — " +
                        "6-digit code দিয়ে Pair & Connect চাপুন।"
                }
            }
        }
        root.addView(c, lp(top = 16))
        root.addView(button("About WinCare Pro", CARD2) { showAbout { showPairing() } }, lp(top = 14))
        root.addView(text("WinCare Pro 0.3.6 · Free — no license, no activation, all features unlocked.",
            12f, false, MUTED, Gravity.CENTER), lp(top = 14))
        return root
    }

    private fun urlHost(h: String): String = if (h.contains(':')) "[$h]" else h

    private fun base(): String = "http://${urlHost(host)}:$port"

    // ---------- HTTP ----------
    /** Returns (statusCode, body). Throws on network failure. */
    private fun http(method: String, h: String, p: Int, path: String,
                     jsonBody: String?, bearer: String?): Pair<Int, String> {
        val conn = URL("http://${urlHost(h)}:$p$path").openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 5000
        conn.readTimeout = 8000
        conn.setRequestProperty("Accept", "application/json")
        if (!bearer.isNullOrEmpty()) conn.setRequestProperty("Authorization", "Bearer $bearer")
        if (jsonBody != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val body = if (stream == null) "" else BufferedReader(InputStreamReader(stream, Charsets.UTF_8))
            .use { it.readText() }
        conn.disconnect()
        return code to body
    }

    private fun api(method: String, path: String, jsonBody: String? = null): Pair<Int, String> =
        http(method, host, port, path, jsonBody, token)

    /**
     * Auth failure from the PC. Pairing is permanent until revoked on
     * the PC: only the definitive 401 pairing_revoked clears the token
     * and asks for a new code. Every transient failure (Wi-Fi drop, PC
     * restarting, generic 401 from an older PC build, 5xx) keeps the
     * token and reconnects — see ReconnectLogic.
     */
    private fun onUnauthorized(httpCode: Int = 401, body: String? = null) {
        if (ReconnectLogic.isRevoked(httpCode, body)) {
            ui.post {
                token = ""
                prefs.edit().remove("token").apply()
                toast("Pairing was removed on the PC — please pair again.", true)
                showPairing("This phone was unpaired on the PC. " +
                    "Enter a new code from the PC to pair again.")
            }
        } else {
            showReconnecting()
        }
    }

    /** Transient disconnect: pairing stays saved, auto-reconnect runs. */
    private fun showReconnecting() {
        showStreamNotice(StreamLogic.Notice.RECONNECTING)
    }

    /**
     * 0.1.7: show WHY the picture is paused (UAC permission screen /
     * PC busy installing / reconnecting) over the last frame, in
     * simple Bengali + English. Toast only when the state changes,
     * so an install does not spam toasts. NONE clears the overlay —
     * the picture resumed by itself.
     */
    private fun showStreamNotice(notice: StreamLogic.Notice) {
        // 0.1.8: small bottom pill only (frame-age label), never a
        // centre banner over the live screen, no toast. The pill
        // itself is gated by StreamLogic.visibleNotice (>3 s stale).
        streamNotice = notice
        val msg = StreamLogic.noticeMessage(notice)
        ui.post {
            if (inControl && msg.isNotEmpty()) statusView?.text = msg
            fsAgeView?.text = StreamLogic.ageLabel(
                System.currentTimeMillis(), lastFrameMs, lastAliveMs,
                streamNotice, lastGoodFrameMs)
        }
    }

    /** Remember which PC is ours (rediscovery identity, 0.2.0). */
    /** 0.3.1 version handshake: phone 0.2.9 vs PC server v0.2.7
     * in the real log — old PC background server survived upgrade
     * and no fix reached the PC. Warn clearly, every time. */
    private fun versionMismatchMessage(): String =
        if (pcVersion.isNotEmpty() && pcVersion != APP_VERSION)
            "⚠ PC-তে পুরনো WinCare v$pcVersion চলছে, মোবাইলে " +
                "v$APP_VERSION — PC-তেও v$APP_VERSION install করুন, " +
                "নাহলে touch/install ঠিক হবে না"
        else ""

    private fun notePcVersion(obj: JSONObject?) {
        val v = obj?.optString("version", "") ?: ""
        if (v.isEmpty() || v == pcVersion) return
        pcVersion = v
        val msg = versionMismatchMessage()
        if (msg.isNotEmpty()) ui.post {
            if (inControl) statusView?.text = msg
            fsAgeView?.text = msg
            toast(msg, true)
        }
    }

    private fun rememberPcIdentity(obj: JSONObject?) {
        if (obj == null) return
        notePcVersion(obj)
        val id = obj.optString("pc_id", "")
        val name = obj.optString("hostname", "")
        var changed = false
        if (id.isNotEmpty() && id != pcId) { pcId = id; changed = true }
        if (name.isNotEmpty() && name != pcHostname) {
            pcHostname = name; changed = true
        }
        if (changed) prefs.edit().putString("pc_id", pcId)
            .putString("pc_hostname", pcHostname).apply()
    }

    /**
     * UDP broadcast discovery (0.2.2): find the PC with NO IP.
     * After the 0.2.1 update the phone sat on "PC unreachable /
     * Reconnecting" against a stale address. Broadcast a probe;
     * the PC replies with its public identity (no secret). Caller
     * still proves pairing with the token over HTTP (or, on the
     * pairing screen, the 6-digit code) before trusting it.
     * Returns (host, port, identity) or null. Blocking — io thread.
     */
    private fun discoverPcUdp(timeoutMs: Int = 2500): Triple<String, Int, JSONObject>? {
        var lock: WifiManager.MulticastLock? = null
        var socket: DatagramSocket? = null
        try {
            try {
                val wifi = applicationContext
                    .getSystemService(WIFI_SERVICE) as WifiManager
                lock = wifi.createMulticastLock("wincare-discovery")
                lock.setReferenceCounted(false)
                lock.acquire()
            } catch (e: Exception) { /* broadcast may still work */ }
            socket = DatagramSocket()
            socket.broadcast = true
            socket.soTimeout = 400
            val probe = "WINCARE_DISCOVER v1".toByteArray(Charsets.UTF_8)
            val targets = mutableListOf("255.255.255.255")
            // Subnet broadcast too: some routers drop the global one.
            val parts = host.split(".")
            if (parts.size == 4) targets.add(
                "${parts[0]}.${parts[1]}.${parts[2]}.255")
            val deadline = System.currentTimeMillis() + timeoutMs
            var fallback: Triple<String, Int, JSONObject>? = null
            while (System.currentTimeMillis() < deadline) {
                for (target in targets) {
                    try {
                        socket.send(DatagramPacket(
                            probe, probe.size,
                            InetAddress.getByName(target), port))
                    } catch (e: Exception) { /* try next */ }
                }
                val buf = ByteArray(4096)
                val reply = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(reply)
                } catch (e: Exception) {
                    continue  // timeout: re-broadcast until deadline
                }
                try {
                    val o = JSONObject(String(
                        reply.data, 0, reply.length, Charsets.UTF_8))
                    if (o.optString("magic") != "WINCARE_HERE v1" ||
                        o.optString("server") != "wincare") continue
                    val foundHost = o.optString("lan_ip")
                        .ifEmpty { reply.address.hostAddress ?: "" }
                    val foundPort = o.optInt("port", port)
                    if (foundHost.isEmpty()) continue
                    val found = Triple(foundHost, foundPort, o)
                    // Our own PC (pc_id match) wins immediately;
                    // otherwise remember the first WinCare PC.
                    if (pcId.isEmpty() || o.optString("pc_id") == pcId) {
                        return found
                    }
                    if (fallback == null) fallback = found
                } catch (e: Exception) { /* not a WinCare reply */ }
            }
            return fallback
        } catch (e: Exception) {
            return null
        } finally {
            try { socket?.close() } catch (e: Exception) {}
            try { if (lock?.isHeld == true) lock.release() }
            catch (e: Exception) {}
        }
    }

    /**
     * PC rediscovery after an IP change (0.2.0): scan the saved
     * subnet on the saved port. Identity first WITHOUT the token;
     * only a matching WinCare PC gets the token health check, and
     * only a 200 (token accepted = our own PC) updates the saved
     * host. Runs on the screen-loop thread; parallel probes keep
     * a /24 scan to a few seconds. Returns true when found.
     */
    private fun rediscoverPc(): Boolean {
        if (rediscovering || token.isEmpty()) return false
        rediscovering = true
        lastRediscoveryMs = System.currentTimeMillis()
        val oldHost = host
        ui.post {
            if (inControl) statusView?.text =
                RediscoveryLogic.searchingMessage(oldHost)
        }
        try {
            // 0.2.2: UDP broadcast first — instant, no IP needed.
            val udp = discoverPcUdp()
            if (udp != null) {
                val (hcode, hbody) = try {
                    http("GET", udp.first, udp.second,
                        "/api/health", null, token)
                } catch (e: Exception) { 0 to "" }
                if (hcode == 200) {
                    rememberPcIdentity(udp.third)
                    host = udp.first; port = udp.second; lastSeq = 0L
                    prefs.edit().putString("host", host)
                        .putInt("port", port).apply()
                    ui.post {
                        if (inControl) statusView?.text =
                            "🟢 PC পাওয়া গেছে — $host, reconnect হচ্ছে…"
                        toast("PC found at $host — reconnecting", true)
                    }
                    return true
                }
            }
            val candidates = RediscoveryLogic.candidates(host)
            if (candidates.isEmpty()) return false
            val pool = Executors.newFixedThreadPool(32)
            val found = java.util.concurrent.atomic.AtomicReference<String?>(null)
            val latch = java.util.concurrent.CountDownLatch(candidates.size)
            for (candidate in candidates) {
                pool.execute {
                    try {
                        if (found.get() == null) {
                            val conn = URL("http://$candidate:$port/api/identity")
                                .openConnection() as HttpURLConnection
                            conn.connectTimeout = 350; conn.readTimeout = 350
                            conn.useCaches = false
                            val code = conn.responseCode
                            val body = try {
                                (if (code in 200..299) conn.inputStream
                                 else conn.errorStream)
                                    ?.bufferedReader()?.readText()
                            } catch (e: Exception) { null }
                            conn.disconnect()
                            if (code == 200 && body != null) {
                                val o = JSONObject(body)
                                if (RediscoveryLogic.isCandidate(
                                        o.optString("server"),
                                        o.optString("pc_id"), pcId)) {
                                    // Token proof: only our PC accepts it.
                                    val (hcode, hbody) = http(
                                        "GET", candidate, port,
                                        "/api/health", null, token)
                                    if (hcode == 200) {
                                        rememberPcIdentity(JSONObject(hbody))
                                        found.compareAndSet(null, candidate)
                                    }
                                }
                            }
                        }
                    } catch (e: Exception) { /* not our PC / unreachable */ }
                    latch.countDown()
                }
            }
            latch.await(20, java.util.concurrent.TimeUnit.SECONDS)
            pool.shutdownNow()
            val newHost = found.get() ?: return false
            host = newHost
            lastSeq = 0L
            prefs.edit().putString("host", newHost).apply()
            ui.post {
                if (inControl) statusView?.text =
                    "🟢 PC পাওয়া গেছে — নতুন IP $newHost, reconnect হচ্ছে…"
                toast("PC found at $newHost — reconnecting", true)
            }
            return true
        } catch (e: Exception) {
            return false
        } finally {
            rediscovering = false
        }
    }

    /** Copy text to the phone clipboard (Copy-log buttons). */
    private fun copyToClipboard(label: String, text: String) {
        try {
            val cm = getSystemService(ClipboardManager::class.java)
            cm?.setPrimaryClip(ClipData.newPlainText(label, text))
            toast("Copied — paste anywhere to send", true)
        } catch (e: Exception) {
            toast("Copy failed: ${e.message}", true)
        }
    }

    /**
     * "Test touch" (0.2.0): ask the PC to move its cursor and back.
     * Shows the real result — moved, or blocked because the
     * foreground app runs as administrator (Windows blocks touch
     * into it) — in clear Bengali, instead of taps silently doing
     * nothing after an install.
     */
    private fun testTouch() {
        ioExec.execute {
            try {
                val (code, resp) = api("POST", "/api/input-test", "{}")
                val o = try { JSONObject(resp) } catch (e: Exception) { JSONObject() }
                val msg = when {
                    code == 200 && o.optBoolean("ok") ->
                        "✅ Touch কাজ করছে — PC-র cursor নড়েছে"
                    o.optString("reason") == "foreground_elevated" -> {
                        val fg = o.optJSONObject("foreground")
                        val app = fg?.optString("process")?.ifEmpty { null }
                            ?: fg?.optString("title")?.ifEmpty { null }
                            ?: "একটা app"
                        "🔐 $app Administrator হিসেবে চলছে, কিন্তু PC-র " +
                            "WinCare Administrator mode-এ নেই। PC-তে " +
                            "WinCare খুলে Mobile Control-এ " +
                            "Administrator mode ON করুন (একবার " +
                            "Windows prompt আসবে) — তাহলে installer-" +
                            "এও touch কাজ করবে।"
                    }
                    code == 404 ->
                        "PC-র WinCare আপডেট লাগবে (0.2.2) touch test-এর জন্য"
                    else -> "⚠️ Touch test: ${o.optString("detail")
                        .ifEmpty { o.optString("reason").ifEmpty { "code $code" } }}"
                }
                ui.post {
                    if (inControl) statusView?.text = msg
                    toast(msg, true)
                }
            } catch (e: Exception) {
                ui.post {
                    val msg = "🔄 PC পাওয়া যাচ্ছে না — reconnect চেষ্টা চলছে"
                    if (inControl) statusView?.text = msg
                    toast(msg, true)
                }
            }
        }
    }

    private fun noteInstallHeaders(conn: HttpURLConnection) {
        installMode = conn.getHeaderField("X-Install-Mode") == "1"
        installerName = conn.getHeaderField("X-Installer") ?: ""
        if (installMode) ui.post {
            val msg = "⏳ Install চলছে" +
                (if (installerName.isNotEmpty()) " ($installerName)" else "") +
                " — screen ধীর, touch কাজ করবে"
            if (inControl) statusView?.text = msg
            fsAgeView?.text = msg
        }
    }

    /**
     * Ask the PC "are you alive?" independently of screen capture.
     * Returns the capture-state notice when health answers (PC alive,
     * screen busy/permission), or null when the PC is unreachable.
     * Short timeouts; called from the screen-loop thread on failure,
     * throttled by the caller.
     */
    private fun probeHealth(): StreamLogic.Notice? {
        return try {
            val conn = URL("${base()}/api/health").openConnection()
                as HttpURLConnection
            conn.connectTimeout = 1500; conn.readTimeout = 1500
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $token")
            val code = conn.responseCode
            val body = try {
                (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.readText()
            } catch (e: Exception) { null }
            conn.disconnect()
            when {
                code == 200 -> {
                    lastHealthOkMs = System.currentTimeMillis()
                    try { rememberPcIdentity(JSONObject(body ?: "")) }
                    catch (e: Exception) { }
                    val healthJson = try { JSONObject(body ?: "") }
                        catch (e: Exception) { null }
                    val cap = healthJson?.optJSONObject("capture")
                    // consent.exe = UAC approve screen on the PC.
                    // It is never shown on the phone (by design):
                    // wait patiently, it resumes after PC approve.
                    // Installers launched via 📦 Install app open
                    // elevated, so this screen does not appear.
                    val state = if (cap?.optString("installer")
                            ?.lowercase() == "consent.exe" ||
                        cap?.optBoolean("secure_desktop") == true)
                        "secure_desktop" else cap?.optString("state")
                    val notice = StreamLogic.noticeForReason(state)
                    // Alive but state ok/unknown while screen failed:
                    // still patient — the PC is there, just busy.
                    if (notice == StreamLogic.Notice.NONE)
                        StreamLogic.Notice.PC_BUSY else notice
                }
                code == 401 && ReconnectLogic.isRevoked(code, body) -> {
                    onUnauthorized(code, body); null
                }
                else -> null
            }
        } catch (e: Exception) { null }
    }

    /** Fire-and-forget ordered command; errors toast (throttled), 401 returns to pairing. */
    private fun send(path: String, body: JSONObject = JSONObject(), label: String? = null, retry: Int = 0,
                     allowRetry: Boolean = true) {
        cmdExec.execute {
            try {
                val (code, resp) = api("POST", path, body.toString())
                when {
                    code == 401 -> onUnauthorized(code, resp)
                    code == 503 && resp.contains("input_blocked") -> {
                        // Administrator wording ONLY when the PC
                        // really reports foreground_elevated (0.2.6:
                        // any input_blocked used to show it, so a
                        // busy-PC SendInput failure in front of
                        // Explorer looked like an elevation block).
                        val nowMs = System.currentTimeMillis()
                        val reason = try {
                            JSONObject(resp).optString("reason")
                        } catch (e: Exception) { "" }
                        // 0.2.8 touch retry: busy/timeout during
                        // install retries once automatically.
                        if (allowRetry && retry == 0 && reason != "foreground_elevated" &&
                            reason != "secure_desktop" &&
                            path in setOf("/api/click", "/api/key", "/api/type")) {
                            Thread.sleep(700)
                            send(path, body, label, retry = 1)
                            return@execute
                        }
                        val msg = if (reason == "secure_desktop")
                            "🔐 PC-তে approve করুন — এই screen " +
                                "মোবাইলে আসে না। পরেরবার 📦 Install " +
                                "app বাটন দিয়ে installer খুলুন, " +
                                "তাহলে approve screen আসবেই না।"
                        else if (reason == "foreground_elevated")
                            "🔐 সামনের app Administrator হিসেবে " +
                                "চলছে। PC-তে WinCare-এর " +
                                "Administrator mode ON করুন (একবার " +
                                "prompt) — তাহলে এখানেও touch " +
                                "কাজ করবে।"
                        else
                            "⏳ PC busy — touch পৌঁছায়নি, আবার চাপুন " +
                                "($reason)"
                        ui.post { if (inControl) statusView?.text = msg }
                        if (nowMs - lastInputBlockedToastAt > 10_000) {
                            lastInputBlockedToastAt = nowMs
                            toast(msg, true)
                        }
                    }
                    code !in 200..299 -> {
                        val err = try { JSONObject(resp).optString("error") } catch (e: Exception) { "" }
                        // 0.3.4: a lost click must never be silent.
                        if (label == "Click") toast(
                            "👆 Click পৌঁছায়নি — আবার tap করুন ($code" +
                                (if (err.isNotEmpty()) ": $err" else "") + ")", true)
                        else if (label == "Scroll") {
                            val n = System.currentTimeMillis()
                            if (n - lastScrollToastAt > 10_000) {
                                lastScrollToastAt = n
                                toast("↕️ Scroll পৌঁছায়নি — আবার drag করুন ($code" +
                                    (if (err.isNotEmpty()) ": $err" else "") + ")", true)
                            }
                        }
                        else toast((label ?: "Command") + " failed ($code)" + if (err.isNotEmpty()) ": $err" else "")
                    }
                }
            } catch (e: Exception) {
                if (label == "Click") toast(
                    "👆 Click পৌঁছায়নি — PC-র সঙ্গে connection নেই, আবার tap করুন", true)
                else if (label == "Scroll") {
                    val n = System.currentTimeMillis()
                    if (n - lastScrollToastAt > 10_000) {
                        lastScrollToastAt = n
                        toast("↕️ Scroll পৌঁছায়নি — PC-র সঙ্গে connection নেই, আবার drag করুন", true)
                    }
                }
                else toast("PC unreachable: ${e.message ?: "network error"}")
            }
        }
    }

    private fun clickAt(x: Double, y: Double, buttonName: String = "left", double: Boolean = false) =
        send("/api/click", JSONObject().put("x", x).put("y", y)
            .put("button", buttonName).put("double", double), "Click")

    /** 0.3.3: scroll AT a point. Windows sends the wheel to the window
     *  under the cursor; without x,y the cursor stayed wherever the
     *  last tap left it (taskbar/desktop), so drag-scroll looked dead. */
    private fun scrollAt(x: Double, y: Double, d: Int, n: Int) =
        send("/api/scroll", JSONObject().put("d", d).put("n", n)
            .put("x", x).put("y", y), "Scroll")

    private fun scrollAtCursor(d: Int, n: Int) = scrollAt(fsCursorX, fsCursorY, d, n)

    // ---------- control screen ----------
    private fun showControl() {
        aboutOpen = false
        desktopActive = false
        inControl = true
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(header("🛡️ WinCare Pro", "Clean • Optimize • Control — $host:$port"))
        root.addView(button("⌂ Desktop", CARD2) { showDesktop() }, lp(top = 10))

        val statusCard = card()
        val status = text("Connecting to $host:$port …", 14f, false, MUTED)
        statusView = status
        statusCard.addView(status)
        root.addView(statusCard, lp(top = 14))
        root.addView(bigButton("🧾 Connection log — কেন disconnect হলো?", GREEN) {
            showConnectionLog()
        }, lp(top = 10))
        root.addView(button("👆 Test touch — touch কাজ করে কিনা দেখুন", GREEN) {
            testTouch()
        }, lp(top = 10))
        root.addView(bigButton(
            "📦 Install app — মোবাইল থেকে PC-তে install করুন", GREEN) {
            openInstallApp()
        }, lp(top = 10))

        // Live screen
        val screenCard = card()
        screenCard.addView(text("PC Screen", 17f, true))
        screenCard.addView(text("Tap screen for full screen · Tap = click · Double-tap = app open · Drag = scroll · Hold = right-click",
            12f, false, MUTED), lp(top = 2, bottom = 8))
        val iv = ImageView(this)
        iv.scaleType = ImageView.ScaleType.FIT_CENTER
        iv.setBackgroundColor(Color.BLACK)
        iv.background = rounded(Color.BLACK, 10)
        iv.contentDescription = "Live PC screen"
        val screenH = (resources.displayMetrics.widthPixels * 0.62f).toInt()
        screenCard.addView(iv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, screenH))
        screenView = iv
        lastBitmap?.let { iv.setImageBitmap(it) }
        attachTouch(iv, iv, fullscreen = false)
        screenCard.addView(button("⛶ Full Screen", GREEN) { openFullscreen() }, lp(top = 10))
        screenCard.addView(row(
            button("🖱 Right-click", CARD2) {
                send("/api/click", JSONObject().put("button", "right").put("double", false), "Right-click") },
            button("Double-click", CARD2) {
                send("/api/click", JSONObject().put("button", "left").put("double", true), "Double-click") },
            button("⬆ Scroll", CARD2) { scrollAtCursor(1, 3) },
            button("⬇ Scroll", CARD2) { scrollAtCursor(-1, 3) }
        ), lp(top = 10))
        root.addView(screenCard, lp(top = 14))

        // Keyboard
        val kb = card()
        kb.addView(text("Keyboard", 17f, true), lp(bottom = 8))
        val typeField = field("Type text to send to PC…", "", InputType.TYPE_CLASS_TEXT)
        kb.addView(typeField, lp(bottom = 8))
        kb.addView(row(
            button("Send text", GREEN) {
                val t = typeField.text.toString()
                if (t.isNotEmpty()) { send("/api/type", JSONObject().put("text", t), "Type"); typeField.setText("") }
            },
            button("Send + Enter", BLUE) {
                val t = typeField.text.toString()
                if (t.isNotEmpty()) send("/api/type", JSONObject().put("text", t), "Type")
                send("/api/key", JSONObject().put("key", "enter"), "Enter")
                typeField.setText("")
            }
        ), lp(bottom = 8))
        kb.addView(row(
            button("Enter", CARD2) { key("enter") },
            button("⌫ Back", CARD2) { key("backspace") },
            button("Esc", CARD2) { key("esc") },
            button("Tab", CARD2) { key("tab") }
        ), lp(bottom = 8))
        kb.addView(row(
            button("⊞ Win", CARD2) { key("win") },
            button("Alt+Tab", CARD2) { key("alt+tab") },
            button("Ctrl+C", CARD2) { key("ctrl+c") },
            button("Ctrl+V", CARD2) { key("ctrl+v") }
        ))
        root.addView(kb, lp(top = 14))

        // Launchers
        val launchCard = card()
        launchCard.addView(text("Launch apps", 17f, true), lp(bottom = 8))
        val hsv = HorizontalScrollView(this); hsv.isHorizontalScrollBarEnabled = false
        val launchBox = LinearLayout(this); launchBox.orientation = LinearLayout.HORIZONTAL
        launchBox.addView(text("Loading…", 14f, false, MUTED))
        hsv.addView(launchBox)
        launchersBox = launchBox
        launchCard.addView(hsv)
        root.addView(launchCard, lp(top = 14))

        // Running apps
        val appsCard = card()
        val appsHead = LinearLayout(this); appsHead.orientation = LinearLayout.HORIZONTAL
        appsHead.gravity = Gravity.CENTER_VERTICAL
        appsHead.addView(text("Running apps", 17f, true), lp(0, weight = 1f))
        appsHead.addView(button("↻ Refresh", CARD2) { loadApps(); loadLaunchers(); loadStatus() })
        appsCard.addView(appsHead, lp(bottom = 8))
        val aBox = LinearLayout(this); aBox.orientation = LinearLayout.VERTICAL
        aBox.addView(text("Loading…", 14f, false, MUTED))
        appsBox = aBox
        appsCard.addView(aBox)
        root.addView(appsCard, lp(top = 14))

        // Power
        val power = card()
        power.addView(text("Power", 17f, true), lp(bottom = 8))
        power.addView(row(
            button("🔒 Lock", BLUE) { powerAction("lock", "Lock") },
            button("🌙 Sleep", CARD2) { confirmPower("sleep", "Sleep") },
            button("🖥 Screen off", CARD2) { powerAction("screenoff", "Screen off") }
        ), lp(bottom = 8))
        power.addView(row(
            button("↻ Restart", Color.parseColor("#D97706")) { confirmPower("restart", "Restart") },
            button("⏻ Shutdown", RED) { confirmPower("shutdown", "Shutdown") },
            button("✕ Cancel", CARD2) { powerAction("cancel", "Cancel") }
        ))
        root.addView(power, lp(top = 14))

        root.addView(row(
            button("About", CARD2) { showAbout { showControl() } },
            button("Disconnect / Unpair", RED) {
                AlertDialog.Builder(this)
                    .setTitle("Disconnect?")
                    .setMessage("This removes the pairing token from this phone. " +
                        "Your other settings stay saved. You can pair again with a new code.")
                    .setPositiveButton("Disconnect") { _, _ ->
                        token = ""
                        prefs.edit().remove("token").apply()
                        showPairing()
                    }
                    .setNegativeButton("Keep connected", null)
                    .show()
            }
        ), lp(top = 14))
        root.addView(text("WinCare Pro 0.3.6 · Free for everyone — all features unlocked.",
            12f, false, MUTED, Gravity.CENTER), lp(top = 14))

        setContentView(scrollRoot(root))
        startPolling()
        loadStatus(); loadApps(); loadLaunchers()
    }

    private fun key(k: String) = send("/api/key", JSONObject().put("key", k), "Key $k")

    private fun powerAction(action: String, label: String) {
        send("/api/power", JSONObject().put("action", action), label)
        toast("$label sent to PC", true)
    }

    private fun confirmPower(action: String, label: String) {
        AlertDialog.Builder(this)
            .setTitle("$label the PC?")
            .setMessage("Are you sure you want to $label the connected PC ($host)? " +
                "Unsaved work on the PC may be lost.")
            .setPositiveButton(label) { _, _ -> powerAction(action, label) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /**
     * Transparent touch layer above the (scaled) fullscreen ImageView.
     * It is never transformed itself, so touch coordinates arrive in plain
     * screen space and FullscreenMath undoes zoom/pan exactly once.
     * Also draws the tap ripple and the PC cursor indicator.
     */
    inner class TouchOverlayView : View(this@MainActivity) {
        private var rippleX = -1f; private var rippleY = -1f
        private var rippleAt = 0L; private var rippleColor = GREEN
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

        fun showRipple(x: Float, y: Float, color: Int = GREEN) {
            rippleX = x; rippleY = y; rippleColor = color
            rippleAt = System.currentTimeMillis()
            invalidate()
            postDelayed({ invalidate() }, 90)
            postDelayed({ invalidate() }, 200)
            postDelayed({ invalidate() }, 340)
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            // Cursor indicator: ring + crosshair at the PC cursor position.
            val iv = fsView
            val d = iv?.drawable
            if (iv != null && d != null && width > 0) {
                FullscreenMath.forwardPoint(fsCursorX, fsCursorY, width, height,
                    d.intrinsicWidth, d.intrinsicHeight, fsScale, fsPanX, fsPanY, fsMode)
                    ?.let { (cx, cy) ->
                        paint.style = Paint.Style.STROKE
                        paint.strokeWidth = dp(2).toFloat()
                        paint.color = Color.WHITE
                        canvas.drawCircle(cx, cy, dp(13).toFloat(), paint)
                        paint.color = GREEN
                        canvas.drawCircle(cx, cy, dp(4).toFloat(), paint)
                        val r = dp(19).toFloat()
                        canvas.drawLine(cx - r, cy, cx - dp(15), cy, paint)
                        canvas.drawLine(cx + dp(15), cy, cx + r, cy, paint)
                        canvas.drawLine(cx, cy - r, cx, cy - dp(15), paint)
                        canvas.drawLine(cx, cy + dp(15), cx, cy + r, paint)
                    }
            }
            // Tap ripple: expanding fading ring where the click landed.
            val age = System.currentTimeMillis() - rippleAt
            if (rippleX >= 0 && age in 0..340) {
                val t = age / 340f
                paint.style = Paint.Style.STROKE
                paint.strokeWidth = dp(3).toFloat()
                paint.color = rippleColor
                paint.alpha = (255 * (1f - t)).toInt()
                canvas.drawCircle(rippleX, rippleY, dp(10) + dp(26) * t, paint)
                paint.alpha = 255
                paint.style = Paint.Style.FILL
                canvas.drawCircle(rippleX, rippleY, dp(4).toFloat(), paint)
            }
        }
    }

    // ---------- fullscreen PC-screen viewer ----------
    private fun applyFsTransform() {
        fsOverlay?.invalidate()
        val iv = fsView ?: return
        fsScale = FullscreenMath.clampScale(fsScale)
        fsPanX = FullscreenMath.clampPan(fsPanX, iv.width, fsScale)
        fsPanY = FullscreenMath.clampPan(fsPanY, iv.height, fsScale)
        iv.scaleX = fsScale; iv.scaleY = fsScale
        iv.translationX = fsPanX; iv.translationY = fsPanY
    }

    /** Expand the side strip; it collapses back to the single edge
     *  handle after [delayMs] so the PC screen stays completely clean. */
    private fun showFsToolbar(delayMs: Long = 3500) {
        fsToolbar?.visibility = View.VISIBLE
        fsHandle?.visibility = View.GONE
        fsHideRunnable?.let { ui.removeCallbacks(it) }
        val r = Runnable {
            if (fullscreenActive && fsKbBar?.visibility != View.VISIBLE) {
                fsToolbar?.visibility = View.GONE
                fsHandle?.visibility = View.VISIBLE
            }
        }
        fsHideRunnable = r
        ui.postDelayed(r, delayMs)
    }

    private fun collapseFsToolbar() {
        fsHideRunnable?.let { ui.removeCallbacks(it) }
        fsToolbar?.visibility = View.GONE
        if (fullscreenActive) fsHandle?.visibility = View.VISIBLE
    }

    private fun applyImmersive(on: Boolean) {
        if (Build.VERSION.SDK_INT >= 30) {
            val controller = window.insetsController ?: return
            if (on) {
                controller.systemBarsBehavior =
                    WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                controller.hide(WindowInsets.Type.systemBars())
            } else {
                controller.show(WindowInsets.Type.systemBars())
            }
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = if (on)
                (View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY or View.SYSTEM_UI_FLAG_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION or View.SYSTEM_UI_FLAG_LAYOUT_STABLE)
            else View.SYSTEM_UI_FLAG_VISIBLE
        }
    }

    private fun fsScaleType(): ImageView.ScaleType = when (fsMode) {
        FullscreenMath.MODE_FIT -> ImageView.ScaleType.FIT_CENTER
        FullscreenMath.MODE_CROP -> ImageView.ScaleType.CENTER_CROP
        else -> ImageView.ScaleType.FIT_XY   // stretch: whole PC, full phone
    }

    private fun fsModeIcon(): String = when (fsMode) {
        FullscreenMath.MODE_FIT -> "▣"
        FullscreenMath.MODE_CROP -> "✂"
        else -> "⛶"
    }

    private fun openFullscreen() {
        if (fullscreenActive) return
        fullscreenActive = true
        fsScale = 1f; fsPanX = 0f; fsPanY = 0f
        requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
        applyImmersive(true)

        val frame = FrameLayout(this)
        frame.setBackgroundColor(Color.BLACK)
        val iv = ImageView(this)
        iv.scaleType = fsScaleType()
        iv.setBackgroundColor(Color.BLACK)
        iv.contentDescription = "Live PC screen, full screen"
        lastBitmap?.let { iv.setImageBitmap(it) }
        fsView = iv
        frame.addView(iv, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        // Untransformed touch layer above the image (see TouchOverlayView).
        val overlay = TouchOverlayView()
        fsOverlay = overlay
        attachTouch(overlay, iv, fullscreen = true)
        frame.addView(overlay, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        // Side strip on the right edge: compact icon-only round buttons,
        // semi-transparent, never covering the top of the PC screen
        // (browser tabs stay visible/tappable). Default state is ONE
        // small floating handle button; tap it to expand, it collapses
        // back automatically after use.
        val bar = LinearLayout(this); bar.orientation = LinearLayout.VERTICAL
        bar.background = rounded(Color.argb(150, 7, 22, 51), 26)
        bar.setPadding(dp(5), dp(6), dp(5), dp(6))
        bar.visibility = View.GONE
        fun fsBtn(label: String, desc: String, action: () -> Unit): Button {
            val b = button(label, Color.argb(190, 22, 48, 122)) {
                action(); showFsToolbar(1400)  // collapse back after use
            }
            b.textSize = 17f
            b.contentDescription = desc
            b.background = rounded(Color.argb(190, 22, 48, 122), 22)
            b.setPadding(0, 0, 0, 0)
            b.layoutParams = LinearLayout.LayoutParams(dp(44), dp(44))
            return b
        }
        bar.addView(fsBtn("⌨", "Keyboard") {
            val kb = fsKbBar
            if (kb != null) {
                kb.visibility = if (kb.visibility == View.VISIBLE) View.GONE else View.VISIBLE
                if (kb.visibility == View.VISIBLE) {
                    val field = kb.getChildAt(0) as? EditText
                    field?.requestFocus()
                    (getSystemService(INPUT_METHOD_SERVICE) as? InputMethodManager)
                        ?.showSoftInput(field, InputMethodManager.SHOW_IMPLICIT)
                }
            }
        })
        lateinit var modeBtn: Button
        modeBtn = fsBtn(if (fsTrackpad) "🖱" else "👆", "Mouse mode: direct or trackpad") {
            fsTrackpad = !fsTrackpad
            prefs.edit().putBoolean("fs_trackpad", fsTrackpad).apply()
            modeBtn.text = if (fsTrackpad) "🖱" else "👆"
            toast(if (fsTrackpad)
                "Trackpad 🖱: drag = cursor নাড়ানো · scroll = দুই আঙুল drag বা ⬆⬇ বাটন"
            else "Direct 👆: tap = click · এক আঙুল drag = scroll", true)
            fsOverlay?.invalidate()
        }
        bar.addView(modeBtn)
        bar.addView(fsBtn("🔍", "Zoom in/out") {
            fsScale = FullscreenMath.toggledScale(fsScale)
            if (FullscreenMath.isZoomed(fsScale)) {
                // Zoom toward the cursor so the point of interest stays visible.
                val d = iv.drawable
                val p = if (d != null) FullscreenMath.forwardPoint(fsCursorX, fsCursorY,
                    iv.width, iv.height, d.intrinsicWidth, d.intrinsicHeight, 1f, 0f, 0f, fsMode)
                else null
                fsPanX = FullscreenMath.panForTap(p?.first ?: iv.width / 2f, iv.width, fsScale)
                fsPanY = FullscreenMath.panForTap(p?.second ?: iv.height / 2f, iv.height, fsScale)
            } else { fsPanX = 0f; fsPanY = 0f }
            applyFsTransform()
            toast(if (FullscreenMath.isZoomed(fsScale))
                "Zoom ON: drag = pan · 🔍 আবার চাপলে zoom বন্ধ, drag-scroll ফিরবে"
            else "Zoom OFF: এক আঙুল drag = scroll", true)
        })
        lateinit var fitBtn: Button
        fitBtn = fsBtn(fsModeIcon(),
            "Screen mode: Stretch (whole PC fills phone) / Fit / Crop") {
            fsMode = (fsMode + 1) % 3
            prefs.edit().putInt("fs_mode", fsMode).apply()
            fitBtn.text = fsModeIcon()
            iv.scaleType = fsScaleType()
            toast(when (fsMode) {
                FullscreenMath.MODE_FIT ->
                    "Fit: whole PC screen, true shape (black bars)"
                FullscreenMath.MODE_CROP ->
                    "Crop: fills phone, top/bottom edges cut off"
                else ->
                    "Stretch: whole PC fills phone — Start + taskbar visible"
            }, true)
            fsOverlay?.invalidate()
        }
        bar.addView(fitBtn)
        lateinit var qualityBtn: Button
        qualityBtn = fsBtn(QualityLogic.label(qualityMode),
            "Quality: HD (clear) / Auto (weak Wi-Fi)") {
            qualityMode = QualityLogic.toggled(qualityMode)
            prefs.edit().putString("quality_mode", qualityMode).apply()
            qualityBtn.text = QualityLogic.label(qualityMode)
            qualityBtn.textSize = 13f
            toast(QualityLogic.toast(qualityMode), true)
        }
        qualityBtn.textSize = 13f
        bar.addView(qualityBtn)
        bar.addView(fsBtn("⋮", "Right-click") {
            clickAt(fsCursorX, fsCursorY, "right") })
        bar.addView(fsBtn("⬆", "Scroll up") { scrollAtCursor(1, 3) })
        bar.addView(fsBtn("⬇", "Scroll down") { scrollAtCursor(-1, 3) })
        // Close app (0.3.2): Alt+F4 closes the PC's front app. Labelled
        // "Close" in orange, wider than the icon buttons, so it can never
        // be mistaken for the red ✕ fullscreen-exit below it. No confirm,
        // and allowRetry=false: a retried Alt+F4 would close the NEXT app.
        val closeAppBtn = button("⏻ Close", Color.rgb(180, 83, 9)) {
            send("/api/key", JSONObject().put("key", "alt+f4"), "Close app",
                allowRetry = false)
            toast("PC-র সামনের app বন্ধ পাঠানো হয়েছে (Close app)", true)
            showFsToolbar(1400)
        }
        closeAppBtn.textSize = 12f
        closeAppBtn.contentDescription = "Close app on PC"
        closeAppBtn.background = rounded(Color.argb(215, 180, 83, 9), 22)
        closeAppBtn.setPadding(0, 0, 0, 0)
        closeAppBtn.layoutParams = LinearLayout.LayoutParams(dp(58), dp(44))
        bar.addView(closeAppBtn)
        val exitBtn = button("✕", RED) { closeFullscreen() }
        exitBtn.textSize = 17f
        exitBtn.contentDescription = "Exit full screen"
        exitBtn.background = rounded(Color.argb(210, 220, 38, 38), 22)
        exitBtn.setPadding(0, 0, 0, 0)
        exitBtn.layoutParams = LinearLayout.LayoutParams(dp(44), dp(44))
        bar.addView(exitBtn)
        for (i in 0 until bar.childCount) {
            val lp = bar.getChildAt(i).layoutParams as? LinearLayout.LayoutParams
                ?: LinearLayout.LayoutParams(dp(44), dp(44))
            if (i > 0) lp.topMargin = dp(6)
            bar.getChildAt(i).layoutParams = lp
        }
        fsToolbar = bar
        val barLp = FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        barLp.gravity = Gravity.CENTER_VERTICAL or Gravity.END
        barLp.rightMargin = dp(6)
        frame.addView(bar, barLp)

        // The one small floating handle (default state, AnyDesk-style).
        val handle = button("🛡", Color.argb(170, 22, 48, 122)) {
            if (fsToolbar?.visibility == View.VISIBLE) collapseFsToolbar()
            else showFsToolbar()
        }
        handle.textSize = 18f
        handle.contentDescription = "Show controls"
        handle.background = rounded(Color.argb(170, 22, 48, 122), 24)
        handle.setPadding(0, 0, 0, 0)
        fsHandle = handle
        val handleLp = FrameLayout.LayoutParams(dp(48), dp(48))
        handleLp.gravity = Gravity.CENTER_VERTICAL or Gravity.END
        handleLp.rightMargin = dp(6)
        frame.addView(handle, handleLp)

        // Keyboard overlay: type without leaving fullscreen.
        val kbBar = LinearLayout(this); kbBar.orientation = LinearLayout.HORIZONTAL
        kbBar.background = rounded(Color.argb(225, 7, 22, 51), 14)
        kbBar.setPadding(dp(8), dp(6), dp(8), dp(6))
        kbBar.visibility = View.GONE
        val typeField = field("Type text to send to PC…", "", InputType.TYPE_CLASS_TEXT)
        kbBar.addView(typeField, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        kbBar.addView(button("Send", GREEN) {
            val t = typeField.text.toString()
            if (t.isNotEmpty()) { send("/api/type", JSONObject().put("text", t), "Type"); typeField.setText("") }
        })
        kbBar.addView(button("Send + Enter", BLUE) {
            val t = typeField.text.toString()
            if (t.isNotEmpty()) send("/api/type", JSONObject().put("text", t), "Type")
            send("/api/key", JSONObject().put("key", "enter"), "Enter")
            typeField.setText("")
        })
        kbBar.addView(button("⌫", CARD2) { key("backspace") })
        kbBar.addView(button("✕", CARD2) {
            kbBar.visibility = View.GONE
            (getSystemService(INPUT_METHOD_SERVICE) as? InputMethodManager)
                ?.hideSoftInputFromWindow(typeField.windowToken, 0)
            collapseFsToolbar()
        })
        for (i in 1 until kbBar.childCount) {
            val lp = kbBar.getChildAt(i).layoutParams as? LinearLayout.LayoutParams
                ?: LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.leftMargin = dp(6)
            kbBar.getChildAt(i).layoutParams = lp
        }
        // Subtle frame-age pill: "● live" / "● 0.8s" / "🔄 Reconnecting…"
        // so a stall is visible immediately instead of a silent freeze.
        val age = text("● live", 11f, false, Color.argb(210, 255, 255, 255))
        age.background = rounded(Color.argb(110, 7, 22, 51), 12)
        age.setPadding(dp(8), dp(3), dp(8), dp(3))
        fsAgeView = age
        val ageLp = FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        ageLp.gravity = Gravity.BOTTOM or Gravity.START
        ageLp.leftMargin = dp(8); ageLp.bottomMargin = dp(8)
        frame.addView(age, ageLp)

        fsKbBar = kbBar
        val kbLp = FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        kbLp.gravity = Gravity.BOTTOM
        kbLp.leftMargin = dp(10); kbLp.rightMargin = dp(10); kbLp.bottomMargin = dp(10)
        frame.addView(kbBar, kbLp)

        setContentView(frame)
        toast(if (fsTrackpad)
            "Full screen 🖱 Trackpad · tap = click · double-tap = app open · drag = cursor · scroll = দুই আঙুল drag / ⬆⬇ · hold = right-click · ⏻ Close = app বন্ধ"
            else "Full screen 👆 Direct · tap = click · double-tap = app open · এক আঙুল drag = scroll · hold = right-click · pinch = zoom (zoom-এ drag = pan, 🔍 আবার চাপলে scroll ফিরবে) · ⏻ Close = app বন্ধ", true)
    }

    private fun closeFullscreen() {
        if (!fullscreenActive) return
        fullscreenActive = false
        fsHideRunnable?.let { ui.removeCallbacks(it) }
        fsView = null; fsToolbar = null; fsKbBar = null; fsOverlay = null; fsHandle = null; fsAgeView = null
        fsScale = 1f; fsPanX = 0f; fsPanY = 0f
        applyImmersive(false)
        requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        showControl()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        when {
            fullscreenActive && fsKbBar?.visibility == View.VISIBLE -> {
                fsKbBar?.visibility = View.GONE; collapseFsToolbar()
            }
            fullscreenActive -> closeFullscreen()
            else -> super.onBackPressed()
        }
    }

    // ---------- touch gestures on the live screen ----------
    /**
     * Card preview ([fullscreen] = false): quick tap opens the fullscreen
     * viewer; hold/drag/two-finger scroll still control the PC.
     * Fullscreen direct: tap = immediate click where touched, drag =
     * natural scroll with momentum (pan when zoomed), hold still 600 ms =
     * right-click, two fingers = scroll, pinch = zoom (toolbar too).
     * Fullscreen trackpad: drag moves the cursor, tap clicks at the cursor.
     */
    private fun attachTouch(touchView: View, iv: ImageView, fullscreen: Boolean) {
        var downX = 0f; var downY = 0f; var downAt = 0L
        var lastX = 0f; var lastY = 0f; var maxMoved = 0f
        var dragging = false; var longFired = false; var pressed = false; var multiTouch = false
        var cursorDragging = false; var scrolling = false
        var scrollVel = 0f; var lastMoveAt = 0L; var flingRunnable: Runnable? = null
        var lastMoveSent = 0L
        var twoFingerY = 0f; var scrollAccum = 0f
        var startSpan = 0f; var pinching = false; var panning = false
        var longRunnable: Runnable? = null
        // Double-tap (0.3.2): last tap's time + target position. Direct:
        // finger px; trackpad: cursor px. Cleared by any other gesture so
        // a scroll/pinch/hold between taps can never fake a double-tap.
        var lastTapAt = 0L; var lastTapX = 0f; var lastTapY = 0f
        var lastTapTrackpad = false
        val slop = dp(12).toFloat()
        // 0.3.4: a natural tap drifts well past 12dp on a real finger;
        // with tap slop = scroll threshold, that drift became a scroll
        // and the click/select was lost. Tap tolerance is 24dp and
        // drag-scroll starts only past the SAME 24dp, so small movement
        // neither scrolls nor loses the click. Trackpad/pan keep 12dp.
        val tapSlop = dp(24).toFloat()
        val doubleTapSlop = dp(48).toFloat()

        fun fracXY(px: Float, py: Float): Pair<Double, Double>? {
            val d = iv.drawable ?: return null
            // Fullscreen touch arrives on the untransformed overlay, so undo
            // zoom/pan + letterbox exactly once (touchFraction). The card
            // preview is untransformed too (scale 1, no pan).
            return if (fullscreen)
                FullscreenMath.touchFraction(px, py, iv.width, iv.height,
                    d.intrinsicWidth, d.intrinsicHeight, fsScale, fsPanX, fsPanY, fsMode)
            else
                FullscreenMath.fraction(px, py, iv.width, iv.height,
                    d.intrinsicWidth, d.intrinsicHeight)
        }

        fun frac(e: MotionEvent, index: Int = 0): Pair<Double, Double>? =
            fracXY(e.getX(index), e.getY(index))

        fun span(e: MotionEvent): Float {
            if (e.pointerCount < 2) return 0f
            val dx = e.getX(0) - e.getX(1); val dy = e.getY(0) - e.getY(1)
            return sqrt(dx * dx + dy * dy)
        }

        fun cancelLong() {
            longRunnable?.let { ui.removeCallbacks(it) }; longRunnable = null
        }

        touchView.setOnTouchListener { v, e ->
            v.parent?.requestDisallowInterceptTouchEvent(true)
            when (e.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downX = e.x; downY = e.y; lastX = e.x; lastY = e.y
                    downAt = System.currentTimeMillis(); pressed = true
                    dragging = false; longFired = false; multiTouch = false
                    pinching = false; panning = false; cursorDragging = false
                    scrollAccum = 0f; maxMoved = 0f; scrolling = false; scrollVel = 0f
                    flingRunnable?.let { ui.removeCallbacks(it) }; flingRunnable = null
                    val startedAt = downAt
                    // Right-click only on a deliberate still hold (600 ms).
                    // Any drift past the slop cancels it, so a normal tap —
                    // even a slow one — can never pop up a context menu.
                    val r = Runnable {
                        if (pressed && startedAt == downAt && !dragging && !panning &&
                                !cursorDragging && !multiTouch && !longFired &&
                                FullscreenMath.shouldLongPress(
                                    System.currentTimeMillis() - downAt, maxMoved, tapSlop)) {
                            longFired = true
                            lastTapAt = 0L
                            if (fullscreen) fsOverlay?.showRipple(downX, downY, RED)
                            if (fullscreen && fsTrackpad) {
                                clickAt(fsCursorX, fsCursorY, "right")
                            } else {
                                fracXY(downX, downY)?.let { (x, y) ->
                                    fsCursorX = x; fsCursorY = y
                                    clickAt(x, y, "right")
                                }
                            }
                            fsOverlay?.invalidate()
                        }
                    }
                    longRunnable = r
                    ui.postDelayed(r, FullscreenMath.LONG_PRESS_MS)
                    true
                }
                MotionEvent.ACTION_POINTER_DOWN -> {
                    if (e.pointerCount == 2) {
                        multiTouch = true
                        lastTapAt = 0L
                        cancelLong()
                        twoFingerY = (e.getY(0) + e.getY(1)) / 2f
                        startSpan = span(e); pinching = false; scrollAccum = 0f
                        if (dragging) { // cancel drag before scrolling/zooming
                            dragging = false
                            send("/api/mouse", JSONObject().put("action", "up").put("button", "left"), "Mouse")
                        }
                    }
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    if (e.pointerCount >= 2) {
                        val curSpan = span(e)
                        if (fullscreen && (pinching || FullscreenMath.isPinch(startSpan, curSpan))) {
                            if (!pinching) { pinching = true; startSpan = curSpan }
                            else if (startSpan > 0f) {
                                fsScale = FullscreenMath.clampScale(fsScale * curSpan / startSpan)
                                startSpan = curSpan
                                applyFsTransform()
                            }
                        } else {
                            val cy = (e.getY(0) + e.getY(1)) / 2f
                            scrollAccum += cy - twoFingerY
                            twoFingerY = cy
                            val step = dp(28).toFloat()
                            while (abs(scrollAccum) >= step) {
                                // fingers move down -> content scrolls up (d=1), and vice versa
                                val d = if (scrollAccum > 0) 1 else -1
                                // Trackpad: scroll at cursor; direct: at fingers.
                                if (fullscreen && fsTrackpad) scrollAtCursor(d, 2)
                                else fracXY((e.getX(0) + e.getX(1)) / 2f, cy)
                                    ?.let { (x, y) -> fsCursorX = x; fsCursorY = y; scrollAt(x, y, d, 2) }
                                scrollAccum -= step * d
                            }
                        }
                    } else if (!longFired) {
                        val dx = e.x - downX; val dy = e.y - downY
                        val moved = sqrt(dx * dx + dy * dy)
                        if (moved > maxMoved) maxMoved = moved
                        if (maxMoved > tapSlop) cancelLong()
                        if (fullscreen && fsTrackpad) {
                            // Trackpad: drag moves the PC cursor, tap clicks there.
                            if (!cursorDragging && moved > slop) { cursorDragging = true; lastTapAt = 0L }
                            if (cursorDragging) {
                                val d = iv.drawable
                                if (d != null) {
                                    val (nx, ny) = FullscreenMath.trackpadMove(
                                        fsCursorX, fsCursorY, e.x - lastX, e.y - lastY,
                                        iv.width, iv.height,
                                        d.intrinsicWidth, d.intrinsicHeight, fsScale, fsMode)
                                    fsCursorX = nx; fsCursorY = ny
                                    fsOverlay?.invalidate()
                                    val now = System.currentTimeMillis()
                                    if (now - lastMoveSent >= 40) {
                                        lastMoveSent = now
                                        send("/api/moveto",
                                            JSONObject().put("x", nx).put("y", ny), "Move")
                                    }
                                }
                            }
                        } else if (fullscreen && FullscreenMath.isZoomed(fsScale)) {
                            // Zoomed: one finger pans the view instead of dragging on the PC.
                            if (!panning && moved > slop) { panning = true; lastTapAt = 0L }
                            if (panning) {
                                fsPanX += e.x - lastX; fsPanY += e.y - lastY
                                applyFsTransform()
                            }
                        } else {
                            // Direct mode: one-finger drag scrolls the PC
                            // content naturally, like a phone — the page
                            // follows the finger. No click, no right-click.
                            if (!scrolling && moved > tapSlop) {
                                scrolling = true
                                lastTapAt = 0L
                                scrollAccum = 0f; lastMoveAt = System.currentTimeMillis()
                            }
                            if (scrolling) {
                                val now = System.currentTimeMillis()
                                val dt = (now - lastMoveAt).coerceAtLeast(1)
                                val dyStep = e.y - lastY
                                scrollVel = scrollVel * 0.7f + (dyStep / dt) * 0.3f
                                lastMoveAt = now
                                scrollAccum += dyStep
                                val (steps, rest) = FullscreenMath.scrollSteps(
                                    scrollAccum, dp(28).toFloat())
                                scrollAccum = rest
                                if (steps != 0) fracXY(e.x, e.y)?.let { (x, y) ->
                                    fsCursorX = x; fsCursorY = y
                                    scrollAt(x, y, if (steps > 0) 1 else -1, abs(steps) * 2) }
                            }
                        }
                    }
                    lastX = e.x; lastY = e.y
                    true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    pressed = false
                    cancelLong()
                    val held = System.currentTimeMillis() - downAt
                    when {
                        scrolling && e.actionMasked == MotionEvent.ACTION_UP &&
                                abs(scrollVel) > 0.3f -> {
                            // Momentum: keep scrolling with decaying speed.
                            var vel = scrollVel
                            var accum = scrollAccum
                            val flingPoint = fracXY(e.x, e.y)
                            val flingX = flingPoint?.first ?: fsCursorX
                            val flingY = flingPoint?.second ?: fsCursorY
                            lateinit var fling: Runnable
                            fling = Runnable {
                                vel = FullscreenMath.flingDecay(vel)
                                if (vel != 0f && !pressed) {
                                    accum += vel * 16f
                                    val (steps, rest) = FullscreenMath.scrollSteps(
                                        accum, dp(28).toFloat())
                                    accum = rest
                                    if (steps != 0) scrollAt(flingX, flingY,
                                        if (steps > 0) 1 else -1, abs(steps) * 2)
                                    flingRunnable = fling
                                    ui.postDelayed(fling, 16)
                                } else flingRunnable = null
                            }
                            flingRunnable = fling
                            ui.postDelayed(fling, 16)
                            scrolling = false
                        }
                        dragging -> {
                            frac(e)?.let { (x, y) ->
                                fsCursorX = x; fsCursorY = y
                                send("/api/moveto", JSONObject().put("x", x).put("y", y), "Move") }
                            send("/api/mouse", JSONObject().put("action", "up").put("button", "left"), "Mouse")
                            dragging = false
                        }
                        e.actionMasked == MotionEvent.ACTION_UP && !longFired && !multiTouch &&
                                !panning && !cursorDragging && !scrolling &&
                                FullscreenMath.isTap(held, maxMoved, tapSlop) -> {
                            if (!fullscreen) {
                                openFullscreen()
                            } else if (fsTrackpad) {
                                // Immediate click at the cursor — no delay.
                                // A second tap within 400 ms (cursor near
                                // the same place) is sent as ONE
                                // double=true click so Windows opens the
                                // app/icon; the first tap already went as
                                // a single click, so nothing is delayed.
                                fsOverlay?.showRipple(e.x, e.y)
                                val tx = (fsCursorX * iv.width).toFloat()
                                val ty = (fsCursorY * iv.height).toFloat()
                                val now = System.currentTimeMillis()
                                val dbl = lastTapTrackpad &&
                                    FullscreenMath.isDoubleTap(lastTapAt,
                                        lastTapX, lastTapY, now, tx, ty,
                                        doubleTapSlop)
                                clickAt(fsCursorX, fsCursorY, double = dbl)
                                if (dbl) lastTapAt = 0L else {
                                    lastTapAt = now; lastTapX = tx; lastTapY = ty
                                    lastTapTrackpad = true
                                }
                            } else {
                                // Immediate click exactly where the finger
                                // landed (down point, not lift drift) —
                                // small targets like a window's X stay
                                // accurate. Double-tap as in trackpad mode.
                                fsOverlay?.showRipple(downX, downY)
                                fracXY(downX, downY)?.let { (x, y) ->
                                    fsCursorX = x; fsCursorY = y
                                    val now = System.currentTimeMillis()
                                    val dbl = !lastTapTrackpad &&
                                        FullscreenMath.isDoubleTap(lastTapAt,
                                            lastTapX, lastTapY, now, downX, downY,
                                            doubleTapSlop)
                                    clickAt(x, y, double = dbl)
                                    if (dbl) lastTapAt = 0L else {
                                        lastTapAt = now; lastTapX = downX
                                        lastTapY = downY; lastTapTrackpad = false
                                    }
                                }
                                fsOverlay?.invalidate()
                            }
                        }
                    }
                    if (e.actionMasked == MotionEvent.ACTION_UP) {
                        pinching = false; panning = false; cursorDragging = false; scrolling = false
                    }
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                    true
                }
                MotionEvent.ACTION_POINTER_UP -> {
                    // One finger lifted after scroll/pinch: re-anchor so the
                    // remaining finger does not jump into a drag/pan.
                    downX = e.getX(if (e.actionIndex == 0) 1 else 0)
                    downY = e.getY(if (e.actionIndex == 0) 1 else 0)
                    lastX = downX; lastY = downY; maxMoved = 0f
                    downAt = System.currentTimeMillis()
                    pinching = false
                    true
                }
                else -> true
            }
        }
    }

    // ---------- live screen polling (anti-freeze, ~10 fps) ----------
    /**
     * Single in-flight request on one dedicated thread; decode happens
     * here (off the UI thread) into ARGB_8888 (RGB_565 banded), the
     * byte buffer is reused, and the last frame stays on screen during
     * any stall. Short timeouts + a watchdog (below) mean a dead
     * connection is detected and replaced within ~2 s instead of the
     * old 6 s read timeout + up-to-15 s backoff silent freeze. The
     * phone reports its last frame seq + fetch lag; the PC serves its
     * capture thread's latest frame (304 when unchanged) and adapts
     * quality/resolution to the reported lag.
     */
    private fun startPolling() {
        if (polling || !inControl) return
        polling = true
        val gen = ++screenGeneration
        lastAliveMs = System.currentTimeMillis()
        lastGoodFrameMs = lastAliveMs
        startWatchdog(gen)
        Thread {
            var lastStatusAt = 0L
            var failStreak = 0
            var lastLagMs = -1L
            var lastHealthProbeAt = 0L
            val buffer = ByteArrayOutputStream(256 * 1024)
            val chunk = ByteArray(64 * 1024)
            val decodeOpts = BitmapFactory.Options().apply {
                // ARGB_8888 (0.2.3): RGB_565 banded gradients and
                // softened text — part of the "blurry now" report.
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            while (polling && gen == screenGeneration) {
                if (transferActive) {   // file transfer gets all bandwidth
                    lastAliveMs = System.currentTimeMillis()
                    lastGoodFrameMs = lastAliveMs
                    try { Thread.sleep(500) } catch (e: InterruptedException) { break }
                    continue
                }
                val started = System.currentTimeMillis()
                var unchanged = false
                try {
                    val lagParam = if (lastLagMs >= 0) "&lag=$lastLagMs" else ""
                    val conn = URL("${base()}/screen.jpg?" +
                        QualityLogic.query(qualityMode) +
                        "&since=$lastSeq$lagParam")
                        .openConnection() as HttpURLConnection
                    activeScreenConn = conn
                    conn.connectTimeout = 2500; conn.readTimeout = 2500
                    conn.useCaches = false
                    conn.setRequestProperty("Authorization", "Bearer $token")
                    val code = conn.responseCode
                    noteInstallHeaders(conn)
                    when {
                        code == 401 -> {
                            val errBody = try {
                                conn.errorStream?.bufferedReader()?.readText()
                            } catch (e: Exception) { null }
                            conn.disconnect()
                            if (ReconnectLogic.isRevoked(code, errBody)) {
                                onUnauthorized(code, errBody); break
                            }
                            // Transient (PC restarting / old build): keep
                            // the pairing, retry soon, never freeze.
                            showReconnecting()
                            failStreak++
                            try { Thread.sleep(StreamLogic.backoffMs(failStreak)) }
                            catch (e: InterruptedException) { break }
                            continue
                        }
                        code == 503 -> {
                            // PC alive, screen temporarily cannot be
                            // captured (UAC permission prompt / busy
                            // installing). Keep the last frame, show
                            // why, retry patiently — never flash
                            // "Reconnecting…" during an install.
                            val errBody = try {
                                conn.errorStream?.bufferedReader()?.readText()
                            } catch (e: Exception) { null }
                            val reason = StreamLogic.reasonFromBody(errBody)
                                ?: conn.getHeaderField("X-Capture-State")
                            conn.disconnect()
                            failStreak = 0
                            lastAliveMs = System.currentTimeMillis()
                            lastHealthOkMs = lastAliveMs
                            val notice = StreamLogic.noticeForReason(reason)
                            showStreamNotice(
                                if (notice == StreamLogic.Notice.NONE)
                                    StreamLogic.Notice.PC_BUSY else notice)
                            try { Thread.sleep(StreamLogic.BUSY_RETRY_MS) }
                            catch (e: InterruptedException) { break }
                            continue
                        }
                        code == 304 -> {
                            // Screen unchanged: connection is alive, the
                            // frame on screen is current. No decode, no GC.
                            unchanged = true
                            failStreak = 0
                            lastAliveMs = System.currentTimeMillis()
                            lastGoodFrameMs = lastAliveMs
                            lastLagMs = lastAliveMs - started
                            conn.disconnect()
                            // Picture current: hide any notice at once,
                            // even if PC reports busy (frames flowing).
                            if (streamNotice != StreamLogic.Notice.NONE)
                                showStreamNotice(StreamLogic.Notice.NONE)
                        }
                        code == 200 -> {
                            buffer.reset()
                            BufferedInputStream(conn.inputStream).use { input ->
                                while (true) {
                                    val n = input.read(chunk)
                                    if (n < 0) break
                                    buffer.write(chunk, 0, n)
                                }
                            }
                            val seq = conn.getHeaderField("X-Frame-Seq")
                                ?.toLongOrNull() ?: 0L
                            conn.disconnect()
                            failStreak = 0
                            lastAliveMs = System.currentTimeMillis()
                            lastGoodFrameMs = lastAliveMs
                            lastLagMs = lastAliveMs - started
                            // Frames flowing: hide notice immediately,
                            // busy or not (0.1.8).
                            if (streamNotice != StreamLogic.Notice.NONE)
                                showStreamNotice(StreamLogic.Notice.NONE)
                            if (StreamLogic.acceptSeq(seq, lastSeq)) {
                                if (seq > 0) lastSeq = seq
                                val bytes = buffer.toByteArray()
                                val bmp = BitmapFactory.decodeByteArray(
                                    bytes, 0, bytes.size, decodeOpts)
                                if (bmp != null) {
                                    lastFrameMs = System.currentTimeMillis()
                                    ui.post {
                                        if (inControl && gen == screenGeneration) {
                                            screenView?.setImageBitmap(bmp)
                                            fsView?.setImageBitmap(bmp)
                                            val old = lastBitmap
                                            lastBitmap = bmp
                                            if (old != null && old !== bmp) old.recycle()
                                        } else {
                                            bmp.recycle()
                                        }
                                    }
                                }
                            }
                        }
                        else -> {
                            conn.disconnect()
                            // Unknown error: ask health whether the
                            // PC is alive-but-busy before declaring
                            // a reconnect (install saturation can
                            // surface as odd errors on a weak PC).
                            val nowMs = System.currentTimeMillis()
                            val notice = if (nowMs - lastHealthProbeAt > 2000) {
                                lastHealthProbeAt = nowMs; probeHealth()
                            } else null
                            if (notice != null) {
                                lastAliveMs = System.currentTimeMillis()
                                showStreamNotice(notice)
                                try { Thread.sleep(StreamLogic.BUSY_RETRY_MS) }
                                catch (e: InterruptedException) { break }
                            } else {
                                showReconnecting()
                                failStreak++
                                try { Thread.sleep(StreamLogic.backoffMs(failStreak)) }
                                catch (e: InterruptedException) { break }
                            }
                            continue
                        }
                    }
                } catch (e: Exception) {
                    // Network drop / PC asleep / watchdog forced the
                    // socket closed. First check health: if the PC
                    // answers, it is alive-but-busy (installing) —
                    // wait patiently. Only a dead health check is a
                    // real reconnect. Pairing untouched either way.
                    try { activeScreenConn?.disconnect() } catch (x: Exception) { }
                    if (polling && gen == screenGeneration) {
                        // IP may have changed (install/network reset):
                        // after a few failures, scan the subnet for
                        // our PC (identity + token proof) and follow
                        // it. Retries forever, cap 5 s — never gives
                        // up silently while this screen is open.
                        if (RediscoveryLogic.shouldScan(
                                failStreak + 1, System.currentTimeMillis(),
                                lastRediscoveryMs) && rediscoverPc()) {
                            failStreak = 0
                            continue
                        }
                        val nowMs = System.currentTimeMillis()
                        val notice = if (nowMs - lastHealthProbeAt > 2000) {
                            lastHealthProbeAt = nowMs; probeHealth()
                        } else null
                        if (notice != null) {
                            lastAliveMs = System.currentTimeMillis()
                            showStreamNotice(notice)
                            try { Thread.sleep(StreamLogic.BUSY_RETRY_MS) }
                            catch (ie: InterruptedException) { break }
                        } else {
                            showReconnecting()
                            failStreak++
                            try { Thread.sleep(StreamLogic.backoffMs(failStreak)) }
                            catch (ie: InterruptedException) { break }
                        }
                        continue
                    } else break
                } finally {
                    activeScreenConn = null
                }
                if (!installMode && started - lastStatusAt > 5000) { lastStatusAt = started; loadStatus() }
                val elapsed = System.currentTimeMillis() - started
                try { Thread.sleep(StreamLogic.pollDelayMs(elapsed, unchanged)) }
                catch (e: InterruptedException) { break }
            }
        }.apply { isDaemon = true; name = "wincare-screen" }.start()
    }

    /**
     * Watchdog: if no frame response for >2 s AND the PC health
     * check is also dead, say "Reconnecting…" and force the stuck
     * connection closed so the loop makes a fresh one. While health
     * answers (PC alive — UAC prompt open / busy installing) it
     * waits patiently and shows the busy/permission notice instead.
     * Also keeps the frame-age pill current. Never a silent freeze.
     */
    private fun startWatchdog(gen: Int) {
        val tick = object : Runnable {
            override fun run() {
                if (!polling || gen != screenGeneration) return
                val now = System.currentTimeMillis()
                fsAgeView?.text = StreamLogic.ageLabel(
                    now, lastFrameMs, lastAliveMs, streamNotice,
                    lastGoodFrameMs)
                if (StreamLogic.shouldForceReconnect(
                        now, lastAliveMs, lastHealthOkMs) &&
                    watchdogForcedFor != lastAliveMs) {
                    watchdogForcedFor = lastAliveMs
                    showStreamNotice(StreamLogic.Notice.RECONNECTING)
                    try { activeScreenConn?.disconnect() } catch (e: Exception) { }
                }
                ui.postDelayed(this, 500)
            }
        }
        ui.postDelayed(tick, 500)
    }


    // ---------- two-way file transfer (raw binary, 1 MiB buffers) ----------
    private fun fmtBytes(n: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB")
        var v = n.toDouble(); var i = 0
        while (v >= 1024 && i < units.size - 1) { v /= 1024; i++ }
        return if (i == 0) "$n B" else String.format(Locale.US, "%.1f %s", v, units[i])
    }

    // ---------- Install app (0.3.1): install fully from mobile ----------
    // The UAC approve screen is never shown/clicked on the phone.
    // Instead the PC server (Administrator mode = elevated)
    // launches the installer, so it opens with permission already
    // granted — no approve screen — and Next/Finish are ordinary
    // windows tappable here. Only .exe/.msi in Downloads, Desktop
    // and WinCare Received can launch, after a confirm dialog.
    private fun openInstallApp() {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(text("📦 Install app", 20f, true), lp(bottom = 8))
        if (token.isEmpty() || host.isEmpty()) {
            root.addView(text("আগে PC-র সাথে pair করুন (Mobile Control), " +
                "তারপর এখান থেকে PC-তে app install করতে পারবেন।",
                15f, false, MUTED), lp(bottom = 12))
            root.addView(button("📱 Pair with PC", GREEN) { openMobileControl() })
            openWindow("Install app", "📦", root)
            return
        }
        root.addView(text(
            "PC-র Downloads, Desktop আর WinCare Received folder-এর " +
            "সাম্প্রতিক installer (.exe/.msi) নিচে আসবে। একটা বেছে " +
            "confirm করলেই PC-তে installer খুলবে — approve screen " +
            "আসবে না, Next/Finish এখান থেকেই চাপুন।",
            14f, false, MUTED), lp(bottom = 8))
        root.addView(text(
            "📤 Phone থেকে installer পাঠাতে Send Files দিয়ে পাঠান — " +
            "WinCare Received-এ পড়বে, তারপর এই list-এ আসবে।",
            14f, false, MUTED), lp(bottom = 12))
        val status = text("Loading installers from PC…", 14f, false, MUTED)
        root.addView(status, lp(bottom = 10))
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL
        root.addView(box, lp(bottom = 12))
        root.addView(row(
            button("↻ Refresh", BLUE) { loadInstallers(box, status) },
            button("📤 Send Files", CARD2) { openSendFiles() }
        ), lp(bottom = 8))
        root.addView(button("← Back — Mobile Control-এ ফিরুন", CARD2) {
            showControl()
        })
        openWindow("Install app", "📦", root)
        loadInstallers(box, status)
    }

    private fun loadInstallers(box: LinearLayout, status: TextView) {
        if (token.isEmpty() || host.isEmpty()) return
        status.text = "Loading installers from PC…"
        ioExec.execute {
            try {
                val (code, resp) = api("GET", "/api/installers")
                if (code == 401) { onUnauthorized(code, resp); return@execute }
                if (code == 404) {
                    ui.post { status.text =
                        "⚠ PC-তে পুরনো WinCare চলছে — PC-তেও " +
                        "v$APP_VERSION install করুন, তাহলে Install " +
                        "app কাজ করবে।" }
                    return@execute
                }
                if (code != 200) {
                    ui.post { status.text = "Installer list আসেনি ($code) — Refresh চাপুন।" }
                    return@execute
                }
                val o = JSONObject(resp)
                rememberPcIdentity(o)
                val elevated = o.optBoolean("elevated")
                val arr = o.optJSONArray("installers") ?: JSONArray()
                val rows = (0 until arr.length()).mapNotNull {
                    arr.optJSONObject(it)
                }
                ui.post {
                    status.text = if (elevated)
                        "🟢 Administrator mode ON ✓ — installer " +
                            "approve screen ছাড়াই খুলবে, " +
                            "Next/Finish মোবাইলেই চাপুন।"
                    else
                        "⚠ Administrator mode ON নেই — PC-তে " +
                            "WinCare খুলে Administrator mode ON " +
                            "করুন, নাহলে approve screen PC-তেই " +
                            "আসবে আর মোবাইল থেকে Next/Finish " +
                            "চাপা যাবে না।"
                    box.removeAllViews()
                    if (rows.isEmpty()) {
                        box.addView(text(
                            "কোনো installer পাওয়া যায়নি। PC-র " +
                            "Downloads/Desktop-এ .exe/.msi রাখুন, " +
                            "অথবা Send Files দিয়ে phone থেকে " +
                            "পাঠান — তারপর Refresh চাপুন।",
                            14f, false, MUTED))
                    }
                    val fmt = SimpleDateFormat("d MMM, HH:mm",
                        Locale.getDefault())
                    rows.forEach { r ->
                        val name = r.optString("name", "?")
                        val folder = r.optString("folder", "")
                        val label = r.optString("folder_label", folder)
                        val size = fmtBytes(r.optLong("size", 0))
                        val date = fmt.format(
                            Date(r.optLong("mtime", 0) * 1000))
                        box.addView(bigButton(
                            "📦 $name\n$label · $size · $date", BLUE) {
                            confirmInstall(folder, name, label,
                                size, elevated)
                        }, lp(bottom = 8))
                    }
                }
            } catch (e: Exception) {
                ui.post { status.text =
                    "PC পাওয়া যাচ্ছে না — Wi-Fi/PC check করে Refresh চাপুন।" }
            }
        }
    }

    private fun confirmInstall(folder: String, name: String,
                               label: String, size: String,
                               elevated: Boolean) {
        val warn = if (elevated)
            "Installer approve screen ছাড়াই খুলবে। তারপর " +
                "Mobile Control screen-এ Next/Finish চাপুন।"
        else
            "⚠ Administrator mode ON নেই: approve screen " +
                "PC-তে আসতে পারে এবং মোবাইল থেকে Next/Finish " +
                "চাপা নাও যেতে পারে। আগে PC-তে Administrator " +
                "mode ON করা ভালো।"
        AlertDialog.Builder(this)
            .setTitle("📦 Install শুরু করবেন?")
            .setMessage("$name\n$label · $size\n\n$warn")
            .setPositiveButton("Install শুরু করুন") { _, _ ->
                launchInstaller(folder, name)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun launchInstaller(folder: String, name: String) {
        toast("⏳ $name PC-তে খুলছে…", true)
        ioExec.execute {
            try {
                val body = JSONObject()
                    .put("folder", folder)
                    .put("name", name)
                    .put("confirm", true)
                val (code, resp) = api("POST", "/api/install-launch",
                    body.toString())
                when {
                    code == 401 -> onUnauthorized(code, resp)
                    code in 200..299 -> ui.post {
                        toast("✅ Installer খুলেছে — Next/Finish " +
                            "এখান থেকে চাপুন", true)
                        showControl()
                    }
                    else -> {
                        val err = try {
                            JSONObject(resp).optString("error")
                        } catch (e: Exception) { "" }
                        toast("Install শুরু হয়নি ($code)" +
                            if (err.isNotEmpty()) ": $err" else "", true)
                    }
                }
            } catch (e: Exception) {
                toast("PC পাওয়া যাচ্ছে না: " +
                    (e.message ?: "network error"), true)
            }
        }
    }

    private fun openSendFiles() {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        if (token.isEmpty() || host.isEmpty()) {
            root.addView(text("Pair with your PC first (Mobile Control), then you can " +
                "send files both ways directly on your home Wi-Fi.", 15f, false, MUTED), lp(bottom = 12))
            root.addView(button("📱 Pair with PC", GREEN) { openMobileControl() })
            openWindow("Send Files", "📤", root)
            return
        }
        root.addView(text("Phone ⇄ PC, direct on your home Wi-Fi (no cloud). " +
            "Fastest on 5 GHz Wi-Fi. Files you send land in Downloads/WinCare Received " +
            "on the PC; files from the PC land in Downloads/WinCare on this phone. " +
            "Limit 10 GB per file.", 14f, false, MUTED), lp(bottom = 12))
        root.addView(button("📤 Send files to PC", GREEN) { pickFiles() }, lp(bottom = 8))
        root.addView(row(
            button("📥 Check for files from PC", BLUE) { checkPendingFiles(manual = true) },
            button("✕ Cancel transfer", RED) {
                transferCancel = true
                try { activeConn?.disconnect() } catch (e: Exception) { }
            }
        ), lp(bottom = 12))
        val status = text(if (transferActive) "Transferring…" else "No transfer running.",
            14f, false, MUTED)
        transferStatusView = status
        root.addView(status, lp(bottom = 8))
        val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
        bar.max = 100; bar.progress = 0
        transferBar = bar
        root.addView(bar, lp(bottom = 14))
        root.addView(text("History", 16f, true), lp(bottom = 6))
        val hist = LinearLayout(this); hist.orientation = LinearLayout.VERTICAL
        transferHistoryBox = hist
        root.addView(hist)
        refreshHistory()
        openWindow("Send Files", "📤", root)
    }

    private fun pickFiles() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }
        try { startActivityForResult(intent, 4101) }
        catch (e: Exception) { toast("No file picker available", true) }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != 4101 || resultCode != RESULT_OK || data == null) return
        val uris = mutableListOf<Uri>()
        val clip = data.clipData
        if (clip != null) for (i in 0 until clip.itemCount) uris.add(clip.getItemAt(i).uri)
        else data.data?.let { uris.add(it) }
        if (uris.isEmpty()) return
        ioExec.execute {
            for (uri in uris) {
                if (transferCancel) break
                uploadOne(uri)
            }
            transferCancel = false
        }
    }

    private fun queryNameSize(uri: Uri): Pair<String, Long> {
        var name = "file"; var size = -1L
        try {
            contentResolver.query(uri, null, null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (ni >= 0) c.getString(ni)?.let { name = it }
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
                }
            }
        } catch (e: Exception) { }
        return name to size
    }

    private fun reportProgress(label: String, done: Long, total: Long, startedAt: Long) {
        val secs = max(0.001, (System.currentTimeMillis() - startedAt) / 1000.0)
        val speed = done / secs / (1024.0 * 1024.0)
        val pct = if (total > 0) (100 * done / total).toInt() else 0
        val eta = if (total > done && speed > 0)
            " · ETA " + ((total - done) / (speed * 1024 * 1024)).toInt() + "s" else ""
        ui.post {
            transferStatusView?.text = "$label $pct% · ${fmtBytes(done)}" +
                (if (total > 0) " / ${fmtBytes(total)}" else "") +
                String.format(Locale.US, " · %.1f MB/s", speed) + eta
            transferBar?.progress = pct
        }
    }

    private fun uploadOne(uri: Uri) {
        val (name, size) = queryNameSize(uri)
        if (size > 10L * 1024 * 1024 * 1024) {
            toast("$name is larger than the 10 GB limit", true); return
        }
        transferActive = true; transferCancel = false
        val startedAt = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        try {
            val encoded = URLEncoder.encode(name, "UTF-8")
            conn = URL("${base()}/api/files/upload?name=$encoded")
                .openConnection() as HttpURLConnection
            activeConn = conn
            conn.requestMethod = "POST"
            conn.connectTimeout = 8000; conn.readTimeout = 0
            conn.doOutput = true
            conn.setRequestProperty("Authorization", "Bearer $token")
            conn.setRequestProperty("Content-Type", "application/octet-stream")
            if (size >= 0) conn.setFixedLengthStreamingMode(size)
            else conn.setChunkedStreamingMode(1024 * 1024)
            val input = contentResolver.openInputStream(uri)
                ?: throw Exception("cannot open file")
            BufferedInputStream(input, 1024 * 1024).use { inp ->
                BufferedOutputStream(conn.outputStream, 1024 * 1024).use { out ->
                    val buf = ByteArray(1024 * 1024)   // 1 MiB raw chunks
                    var done = 0L; var lastUi = 0L
                    while (true) {
                        if (transferCancel) throw Exception("cancelled")
                        val n = inp.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        done += n
                        val now = System.currentTimeMillis()
                        if (now - lastUi >= 250) {   // throttle UI updates
                            reportProgress("Sending $name to PC:", done, size, startedAt)
                            lastUi = now
                        }
                    }
                    out.flush()
                    reportProgress("Sending $name to PC:", done, size, startedAt)
                }
            }
            val code = conn.responseCode
            val body = try {
                (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.readText() ?: ""
            } catch (e: Exception) { "" }
            if (code == 401) { onUnauthorized(code, body); return }
            if (code !in 200..299) {
                val err = try { JSONObject(body).optString("error") } catch (e: Exception) { "" }
                throw Exception(err.ifEmpty { "PC refused upload ($code)" })
            }
            val saved = try { JSONObject(body).optString("name", name) } catch (e: Exception) { name }
            val secs = max(0.1, (System.currentTimeMillis() - startedAt) / 1000.0)
            val speed = if (size > 0) size / secs / (1024.0 * 1024.0) else 0.0
            addHistory("⬆ Sent $saved (${fmtBytes(size)}) to PC · " +
                String.format(Locale.US, "%.1f MB/s", speed))
            ui.post {
                transferStatusView?.text = "✅ Sent $saved to PC (Downloads/WinCare Received)"
                transferBar?.progress = 100
            }
            toast("Sent $saved to PC")
        } catch (e: Exception) {
            val cancelled = transferCancel || (e.message ?: "").contains("cancelled", true)
            addHistory(if (cancelled) "⬆ Cancelled sending $name"
                       else "⬆ Failed sending $name: ${e.message ?: "network error"}")
            ui.post {
                transferStatusView?.text = if (cancelled) "Transfer cancelled."
                    else "Send failed: ${e.message ?: "network error"}"
                transferBar?.progress = 0
            }
            if (!cancelled) toast("Send failed: ${e.message ?: "network error"}", true)
        } finally {
            transferActive = false; activeConn = null
            try { conn?.disconnect() } catch (e: Exception) { }
        }
    }

    /** Poll for PC -> phone files while the app is in the foreground. */
    private fun startFilePolling() {
        if (filePolling) return
        filePolling = true
        Thread {
            while (filePolling) {
                if (!installMode && token.isNotEmpty() && host.isNotEmpty() && !transferActive) {
                    checkPendingFiles(manual = false)
                }
                try { Thread.sleep(5000) } catch (e: InterruptedException) { break }
            }
        }.apply { isDaemon = true; name = "wincare-files" }.start()
    }

    private fun checkPendingFiles(manual: Boolean) {
        if (transferActive) return
        ioExec.execute {
            try {
                val (code, resp) = api("GET", "/api/files/pending")
                if (code == 401) { onUnauthorized(code, resp); return@execute }
                if (code != 200) {
                    if (manual) toast("Check failed ($code)", true)
                    return@execute
                }
                val arr = JSONArray(resp)
                if (arr.length() == 0) {
                    if (manual) ui.post {
                        transferStatusView?.text = "No files waiting from PC. " +
                            "On the PC: Mobile Control → Send file to phone."
                    }
                    return@execute
                }
                for (i in 0 until arr.length()) {
                    if (transferCancel) break
                    val item = arr.getJSONObject(i)
                    downloadOne(item.optString("id"), item.optString("name", "file"),
                        item.optLong("size", -1))
                }
                transferCancel = false
            } catch (e: Exception) {
                if (manual) toast("PC unreachable: ${e.message ?: "network error"}", true)
            }
        }
    }

    private fun sanitizeName(name: String): String {
        var n = name.replace("\\", "/").substringAfterLast("/")
            .replace(Regex("[\\u0000-\\u001f\\u007f<>:\"\\|?*]"), "_")
            .trim().trim('.')
        if (n.isEmpty()) n = "file"
        return if (n.length > 180) n.take(180) else n
    }

    private fun uniqueMediaName(name: String): String {
        if (Build.VERSION.SDK_INT < 29) return name
        fun exists(candidate: String): Boolean {
            val sel = MediaStore.Downloads.DISPLAY_NAME + "=? AND " +
                MediaStore.Downloads.RELATIVE_PATH + "=?"
            return try {
                contentResolver.query(MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    arrayOf(MediaStore.Downloads._ID), sel,
                    arrayOf(candidate, Environment.DIRECTORY_DOWNLOADS + "/WinCare/"),
                    null)?.use { it.count > 0 } ?: false
            } catch (e: Exception) { false }
        }
        if (!exists(name)) return name
        val dot = name.lastIndexOf('.')
        val stem = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var i = 1
        while (exists("$stem ($i)$ext")) i++
        return "$stem ($i)$ext"
    }

    private fun downloadOne(id: String, rawName: String, size: Long) {
        if (id.isEmpty()) return
        val name = sanitizeName(rawName)
        transferActive = true; transferCancel = false
        val startedAt = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        var mediaUri: Uri? = null
        var legacyFile: File? = null
        try {
            conn = URL("${base()}/api/files/download/$id")
                .openConnection() as HttpURLConnection
            activeConn = conn
            conn.connectTimeout = 8000; conn.readTimeout = 0
            conn.setRequestProperty("Authorization", "Bearer $token")
            val code = conn.responseCode
            if (code == 401) {
                val errBody = try { conn.errorStream?.bufferedReader()?.readText() }
                    catch (e: Exception) { null }
                onUnauthorized(code, errBody); return
            }
            if (code != 200) throw Exception("PC could not send $name ($code)")
            val total = if (size > 0) size else conn.contentLengthLong
            val outStream: java.io.OutputStream
            val finalName: String
            if (Build.VERSION.SDK_INT >= 29) {
                finalName = uniqueMediaName(name)
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, finalName)
                    put(MediaStore.Downloads.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/WinCare")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                mediaUri = contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw Exception("cannot create file in Downloads")
                outStream = contentResolver.openOutputStream(mediaUri)
                    ?: throw Exception("cannot open Downloads file")
            } else {
                val dir = File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "WinCare")
                dir.mkdirs()
                var f = File(dir, name); var i = 1
                val dot = name.lastIndexOf('.')
                val stem = if (dot > 0) name.substring(0, dot) else name
                val ext = if (dot > 0) name.substring(dot) else ""
                while (f.exists()) { f = File(dir, "$stem ($i)$ext"); i++ }
                legacyFile = f; finalName = f.name
                outStream = FileOutputStream(f)
            }
            BufferedInputStream(conn.inputStream, 1024 * 1024).use { inp ->
                BufferedOutputStream(outStream, 1024 * 1024).use { out ->
                    val buf = ByteArray(1024 * 1024)
                    var done = 0L; var lastUi = 0L
                    while (true) {
                        if (transferCancel) throw Exception("cancelled")
                        val n = inp.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        done += n
                        val now = System.currentTimeMillis()
                        if (now - lastUi >= 250) {
                            reportProgress("Receiving $finalName from PC:", done, total, startedAt)
                            lastUi = now
                        }
                    }
                    out.flush()
                    if (total > 0 && done != total) throw Exception("incomplete download")
                    reportProgress("Receiving $finalName from PC:", done, total, startedAt)
                }
            }
            if (mediaUri != null && Build.VERSION.SDK_INT >= 29) {
                val doneValues = ContentValues().apply {
                    put(MediaStore.Downloads.IS_PENDING, 0)
                }
                contentResolver.update(mediaUri, doneValues, null, null)
            }
            val secs = max(0.1, (System.currentTimeMillis() - startedAt) / 1000.0)
            val speed = if (total > 0) total / secs / (1024.0 * 1024.0) else 0.0
            addHistory("⬇ Received $finalName (${fmtBytes(total)}) from PC · " +
                String.format(Locale.US, "%.1f MB/s", speed))
            ui.post {
                transferStatusView?.text =
                    "✅ Received $finalName → Downloads/WinCare"
                transferBar?.progress = 100
            }
            toast("Received $finalName from PC")
        } catch (e: Exception) {
            // Remove the partial file; the PC keeps it queued for retry.
            try { mediaUri?.let { contentResolver.delete(it, null, null) } } catch (x: Exception) { }
            try { legacyFile?.delete() } catch (x: Exception) { }
            val cancelled = transferCancel || (e.message ?: "").contains("cancelled", true)
            addHistory(if (cancelled) "⬇ Cancelled receiving $name (still queued on PC)"
                       else "⬇ Failed receiving $name: ${e.message ?: "network error"}")
            ui.post {
                transferStatusView?.text = if (cancelled) "Transfer cancelled."
                    else "Receive failed: ${e.message ?: "network error"}"
                transferBar?.progress = 0
            }
            if (!cancelled) toast("Receive failed: ${e.message ?: "network error"}", true)
        } finally {
            transferActive = false; activeConn = null
            try { conn?.disconnect() } catch (e: Exception) { }
        }
    }

    private fun addHistory(entry: String) {
        val stamp = SimpleDateFormat("HH:mm", Locale.US).format(Date())
        val old = prefs.getString("transfer_history", "") ?: ""
        val lines = (listOf("$stamp  $entry") +
            old.split("\n").filter { it.isNotEmpty() }).take(20)
        prefs.edit().putString("transfer_history", lines.joinToString("\n")).apply()
        ui.post { refreshHistory() }
    }

    private fun refreshHistory() {
        val box = transferHistoryBox ?: return
        box.removeAllViews()
        val lines = (prefs.getString("transfer_history", "") ?: "")
            .split("\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) {
            box.addView(text("No transfers yet.", 14f, false, MUTED))
        } else {
            lines.forEach { box.addView(text(it, 13f, false, MUTED), lp(bottom = 4)) }
        }
    }

    /**
     * Connection log (0.3.1 rewrite).
     *
     * Root cause of "nothing shows, cannot click/copy": this used to
     * call openWindow(), which adds the panel to the desktop's
     * windowLayer — but showControl() had already replaced the whole
     * content view, so that layer was detached from the screen. The
     * log was built on an invisible view; the fetch even ran, but
     * the user saw and could tap nothing.
     *
     * Now it is a real full screen (setContentView, like About from
     * control): big Copy / Share / Refresh buttons that always
     * respond, selectable log text, auto-load on open, and every
     * failure (HTTP code, empty log, unreachable PC) is shown in
     * plain words AND put into the copyable text, so Copy/Share
     * work even when the fetch fails.
     */
    private fun showConnectionLog() {
        inControl = false
        desktopActive = false
        aboutOpen = false
        polling = false; screenGeneration++
        try { activeScreenConn?.disconnect() } catch (e: Exception) { }

        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(header("🧾 Connection log", "PC থেকে শেষ ঘটনাগুলো — $host:$port"))
        root.addView(bigButton("← Back — Mobile Control-এ ফিরুন", CARD2) {
            showControl()
        }, lp(top = 12))

        val status = text("⏳ Log লোড হচ্ছে…", 16f, true)
        root.addView(status, lp(top = 14))

        // Copyable text is never empty: before/without a fetch it
        // already holds a header (+ the error), so the buttons
        // below always have something real to copy/share.
        var logText = "WinCare Pro 0.3.6 connection log — $host:$port" +
            if (pcHostname.isNotEmpty()) " ($pcHostname)" else ""
        var loading = false

        val logView = text("⏳ Log লোড হচ্ছে… একটু অপেক্ষা করুন।", 13f, false, MUTED)
        logView.setTextIsSelectable(true)
        logView.isFocusable = true
        logView.isLongClickable = true
        logView.background = rounded(CARD, 14)
        logView.setPadding(dp(14), dp(14), dp(14), dp(14))
        logView.typeface = Typeface.MONOSPACE

        lateinit var loadLog: () -> Unit
        val copyBtn = bigButton("📋 Copy log", GREEN) {
            copyToClipboard("WinCare log", logText)
            status.text = "✅ Copy হয়েছে — এখন যেখানে পাঠাবেন সেখানে paste করুন।"
        }
        val shareBtn = bigButton("↗ Share log", BLUE) {
            try {
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "WinCare Pro connection log")
                    putExtra(Intent.EXTRA_TEXT, logText)
                }
                startActivity(Intent.createChooser(send, "Share connection log"))
            } catch (e: Exception) {
                status.text = "⚠ Share খোলা গেল না: ${e.message ?: "error"} — Copy log ব্যবহার করুন।"
            }
        }
        val refreshBtn = bigButton("↻ Refresh — আবার লোড করুন", CARD2) { loadLog() }
        root.addView(row(copyBtn, shareBtn), lp(top = 12))
        root.addView(refreshBtn, lp(top = 10))
        root.addView(text("নিচের log-এর লেখা long-press করেও select/copy করা যাবে।",
            13f, false, MUTED), lp(top = 12, bottom = 8))
        root.addView(logView)

        loadLog = {
            if (!loading) {
                loading = true
                status.text = "⏳ Log লোড হচ্ছে…"
                ioExec.execute {
                    val headerLine = "WinCare Pro 0.3.6 connection log — $host:$port" +
                        if (pcHostname.isNotEmpty()) " ($pcHostname)" else ""
                    var statusMsg: String
                    var bodyText: String
                    try {
                        val (code, resp) = api("GET", "/api/connlog")
                        if (code == 200) {
                            val arr = JSONObject(resp).optJSONArray("events")
                            val lines = mutableListOf<String>()
                            if (arr != null) for (i in 0 until arr.length()) {
                                val o = arr.optJSONObject(i) ?: continue
                                lines.add("${o.optString("time")}  " +
                                    "${o.optString("event")}  ${o.optString("detail")}".trim())
                            }
                            if (lines.isEmpty()) {
                                statusMsg = "⚠ PC সাড়া দিয়েছে, কিন্তু log খালি। " +
                                    "PC-তে WinCare 0.3.6 চালু করে আবার Refresh চাপুন।"
                                bodyText = headerLine + "\n(Log খালি — PC থেকে কোনো ঘটনা আসেনি।)"
                            } else {
                                // API is newest-first; read oldest-first.
                                statusMsg = "✅ ${lines.size}টি ঘটনা লোড হয়েছে — " +
                                    "Copy log বা Share log চাপুন।"
                                bodyText = (listOf(headerLine) +
                                    lines.reversed()).joinToString("\n")
                            }
                        } else {
                            val err = try {
                                JSONObject(resp).optString("error")
                            } catch (e: Exception) { "" }
                            statusMsg = "⚠ PC log দিল না (HTTP $code" +
                                (if (err.isNotEmpty()) ": $err" else "") +
                                ")। PC-তে WinCare আপডেট/চালু আছে কিনা দেখে Refresh চাপুন।"
                            bodyText = headerLine +
                                "\nLog fetch failed: HTTP $code" +
                                (if (err.isNotEmpty()) " $err" else "") +
                                "\n" + resp.take(500)
                        }
                    } catch (e: Exception) {
                        statusMsg = "⚠ PC পাওয়া যাচ্ছে না ($host:$port): " +
                            "${e.message ?: "network error"}। একই Wi-Fi আর " +
                            "PC-তে Mobile Control চালু আছে কিনা দেখে Refresh চাপুন।"
                        bodyText = headerLine +
                            "\nLog fetch failed: PC unreachable at $host:$port — " +
                            (e.message ?: "network error")
                    }
                    ui.post {
                        loading = false
                        logText = bodyText
                        status.text = statusMsg
                        logView.text = bodyText
                    }
                }
            }
        }

        setContentView(scrollRoot(root))
        loadLog()  // auto-load on open
    }

    // ---------- status / apps / launchers ----------
    private fun loadStatus() {
        if (installMode || token.isEmpty() || host.isEmpty()) return
        ioExec.execute {
            try {
                val (code, resp) = api("GET", "/api/status")
                if (code == 401) { onUnauthorized(code, resp); return@execute }
                if (code != 200) return@execute
                val o = JSONObject(resp)
                rememberPcIdentity(o)
                val hostName = o.optString("host", host)
                val battery = if (o.has("battery") && !o.isNull("battery"))
                    "🔋 ${o.optInt("battery")}%" + if (o.optBoolean("plugged")) " (plugged)" else "" else ""
                val ram = if (o.has("ram_free_gb")) "RAM free ${o.optDouble("ram_free_gb")} GB" else ""
                val cpu = if (o.has("cpu")) "CPU ${o.optDouble("cpu")}%" else ""
                val up = if (o.has("uptime_h")) "Up ${o.optDouble("uptime_h")} h" else ""
                val line = listOf("🟢 $hostName", battery, ram, cpu, up)
                    .filter { it.isNotEmpty() }.joinToString("  ·  ")
                ui.post { statusView?.text = line }
            } catch (e: Exception) { /* screen loop already reports reachability */ }
        }
    }

    private fun loadLaunchers() {
        if (token.isEmpty() || host.isEmpty()) return
        ioExec.execute {
            try {
                val (code, resp) = api("GET", "/api/launchers")
                if (code == 401) { onUnauthorized(code, resp); return@execute }
                if (code != 200) return@execute
                val arr = JSONArray(resp)
                val names = (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotEmpty() }
                ui.post {
                    val box = launchersBox ?: return@post
                    box.removeAllViews()
                    if (names.isEmpty()) box.addView(text("No launchers reported by PC.", 14f, false, MUTED))
                    names.forEach { name ->
                        val b = button(name, BLUE) {
                            send("/api/launch", JSONObject().put("name", name), "Launch $name")
                            toast("Launching $name…", true)
                        }
                        val p = LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                        p.rightMargin = dp(8)
                        box.addView(b, p)
                    }
                }
            } catch (e: Exception) { toast("Launchers failed: ${e.message ?: "network error"}") }
        }
    }

    private fun loadApps() {
        if (installMode) { toast("⏳ Install চলছে — শেষ হলে app list আসবে", true); return }
        if (token.isEmpty() || host.isEmpty()) return
        ioExec.execute {
            try {
                val (code, resp) = api("GET", "/api/apps")
                if (code == 401) { onUnauthorized(code, resp); return@execute }
                if (code != 200) { toast("Apps failed ($code)"); return@execute }
                val arr = JSONArray(resp)
                data class AppInfo(val name: String, val count: Int, val mb: Double, val prot: Boolean)
                val apps = (0 until arr.length()).map {
                    val o = arr.optJSONObject(it) ?: JSONObject()
                    AppInfo(o.optString("name", "?"), o.optInt("count", 1),
                        o.optDouble("mb", 0.0), o.optBoolean("protected", false))
                }.sortedByDescending { it.mb }
                ui.post {
                    val box = appsBox ?: return@post
                    box.removeAllViews()
                    if (apps.isEmpty()) box.addView(text("No running apps reported.", 14f, false, MUTED))
                    apps.forEach { app ->
                        val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL
                        r.gravity = Gravity.CENTER_VERTICAL
                        r.background = rounded(CARD2, 10)
                        r.setPadding(dp(12), dp(8), dp(8), dp(8))
                        val label = text(
                            "${app.name}" + if (app.count > 1) " ×${app.count}" else "" +
                                "\n${"%.0f".format(app.mb)} MB" + if (app.prot) " · protected" else "",
                            14f)
                        r.addView(label, lp(0, weight = 1f))
                        if (!app.prot) {
                            r.addView(button("Close", RED) {
                                AlertDialog.Builder(this)
                                    .setTitle("Close ${app.name}?")
                                    .setMessage("Close ${app.name} on the PC? Unsaved work in it may be lost.")
                                    .setPositiveButton("Close") { _, _ ->
                                        send("/api/close", JSONObject().put("name", app.name), "Close ${app.name}")
                                        ui.postDelayed({ loadApps() }, 1200)
                                    }
                                    .setNegativeButton("Cancel", null).show()
                            })
                        }
                        box.addView(r, lp(bottom = 6))
                    }
                }
            } catch (e: Exception) { toast("Apps failed: ${e.message ?: "network error"}") }
        }
    }

    // ---------- Windows-style desktop home (in-app launcher feel) ----------
    private fun startClock() {
        val tick = object : Runnable {
            override fun run() {
                val now = Date()
                clockView?.text = SimpleDateFormat("HH:mm", Locale.getDefault()).format(now) +
                    "\n" + SimpleDateFormat("EEE d MMM", Locale.getDefault()).format(now)
                trayView?.text = trayText()
                ui.postDelayed(this, 15000)
            }
        }
        ui.post(tick)
    }

    private fun trayText(): String {
        var wifi = "📡"
        try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) wifi = "📶"
        } catch (e: Exception) { /* tray is decorative */ }
        var batt = ""
        try {
            val i = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            val level = i?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
            val scale = i?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
            if (level >= 0 && scale > 0) batt = " 🔋${level * 100 / scale}%"
        } catch (e: Exception) { /* ignore */ }
        return wifi + batt
    }

    private fun wallpaper(): View = object : View(this) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        override fun onDraw(canvas: Canvas) {
            val w = width.toFloat(); val h = height.toFloat()
            // original WinCare artwork: deep-navy gradient + soft blue/green glow arcs
            val grad = android.graphics.LinearGradient(0f, 0f, w, h,
                Color.parseColor("#071633"), Color.parseColor("#0B2A6B"),
                android.graphics.Shader.TileMode.CLAMP)
            paint.shader = grad; paint.style = Paint.Style.FILL
            canvas.drawRect(0f, 0f, w, h, paint)
            paint.shader = null
            paint.color = Color.argb(46, 34, 197, 94)
            canvas.drawCircle(w * 0.92f, h * 0.18f, w * 0.55f, paint)
            paint.color = Color.argb(40, 37, 99, 235)
            canvas.drawCircle(w * 0.05f, h * 0.85f, w * 0.65f, paint)
            paint.style = Paint.Style.STROKE; paint.strokeWidth = dp(2).toFloat()
            paint.color = Color.argb(70, 125, 211, 252)
            canvas.drawCircle(w * 0.92f, h * 0.18f, w * 0.38f, paint)
            canvas.drawCircle(w * 0.92f, h * 0.18f, w * 0.24f, paint)
            paint.color = Color.argb(55, 34, 197, 94)
            canvas.drawCircle(w * 0.05f, h * 0.85f, w * 0.42f, paint)
        }
    }

    private data class DeskIcon(val icon: String, val label: String, val color: Int, val open: () -> Unit)

    private fun showDesktop() {
        desktopActive = true
        aboutOpen = false
        inControl = false
        polling = false; screenGeneration++
        val frame = FrameLayout(this)
        frame.addView(wallpaper(), FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        val content = LinearLayout(this); content.orientation = LinearLayout.VERTICAL
        content.setPadding(dp(16), dp(20), dp(16), dp(76))
        content.addView(header("🛡️ WinCare Pro", "Clean • Optimize • Control"))
        val widget = card()
        widget.background = rounded(Color.argb(215, 16, 38, 92), 16)
        val paired = token.isNotEmpty() && host.isNotEmpty()
        val status = text(
            if (paired) "🟢 Paired with $host:$port — loading PC status…"
            else "⚪ Not paired yet — tap Mobile Control to pair with your PC.",
            14f, false, MUTED)
        statusView = status
        widget.addView(status)
        widget.setOnClickListener { openMobileControl() }
        content.addView(widget, lp(top = 14, bottom = 18))

        val icons = listOf(
            DeskIcon("🖥️", "This PC", BLUE) { openThisPc() },
            DeskIcon("🧹", "PC Cleaner", GREEN) { openPcTool("PC Cleaner", "🧹",
                "Junk, cache and temp cleaning runs on the PC in WinCare Pro. " +
                "This phone shows live PC status below; start a scan from the PC app.") },
            DeskIcon("📦", "App Manager", Color.parseColor("#7C3AED")) { openAppManager() },
            DeskIcon("💾", "Drive Cleaner", Color.parseColor("#0891B2")) { openPcTool("Drive Cleaner", "💾",
                "Drive analysis and safe cleanup run on the PC in WinCare Pro, with preview before anything is removed. " +
                "Live PC status is below.") },
            DeskIcon("🩺", "PC Health", Color.parseColor("#DB2777")) { openPcTool("PC Health", "🩺",
                "Live health signals from your PC are below. The full health report is in WinCare Pro on the PC.") },
            DeskIcon("📱", "Mobile Control", GREEN) { openMobileControl() },
            DeskIcon("📤", "Send Files", Color.parseColor("#0EA5E9")) { openSendFiles() },
            DeskIcon("🗑️", "Recycle Bin", Color.parseColor("#64748B")) { openPcTool("Recycle Bin", "🗑️",
                "The Recycle Bin is managed on the PC. WinCare Pro never permanently deletes cleaned files without " +
                "preview/quarantine on the PC side.") },
            DeskIcon("⚙️", "Settings", Color.parseColor("#475569")) { openSettings() },
            DeskIcon("ℹ️", "About", Color.parseColor("#D97706")) { showAbout { showDesktop() } }
        )
        icons.chunked(4).forEach { chunk ->
            val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL
            chunk.forEach { d ->
                val cell = LinearLayout(this); cell.orientation = LinearLayout.VERTICAL
                cell.gravity = Gravity.CENTER_HORIZONTAL
                cell.setPadding(dp(4), dp(8), dp(4), dp(8))
                val tile = text(d.icon, 26f, false, Color.WHITE, Gravity.CENTER)
                tile.background = rounded(d.color, 16)
                tile.setPadding(0, dp(12), 0, dp(12))
                cell.addView(tile, LinearLayout.LayoutParams(dp(58), ViewGroup.LayoutParams.WRAP_CONTENT))
                val label = text(d.label, 12f, true, Color.WHITE, Gravity.CENTER)
                label.setShadowLayer(4f, 0f, 1f, Color.BLACK)
                cell.addView(label, lp(top = 5))
                cell.setOnClickListener { d.open() }
                r.addView(cell, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            }
            repeat(4 - chunk.size) {
                r.addView(View(this), LinearLayout.LayoutParams(0, 1, 1f))
            }
            content.addView(r, lp(bottom = 6))
        }
        val scroll = ScrollView(this); scroll.isFillViewport = true
        scroll.addView(content)
        frame.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        val winLayer = FrameLayout(this); winLayer.visibility = View.GONE
        windowLayer = winLayer
        frame.addView(winLayer, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        val sLayer = FrameLayout(this); sLayer.visibility = View.GONE
        startLayer = sLayer
        frame.addView(sLayer, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        frame.addView(taskbar(), FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(60), Gravity.BOTTOM))
        setContentView(frame)
        if (paired) loadStatus()
    }

    private fun taskbar(): LinearLayout {
        val bar = LinearLayout(this); bar.orientation = LinearLayout.HORIZONTAL
        bar.gravity = Gravity.CENTER_VERTICAL
        bar.setBackgroundColor(Color.argb(235, 7, 18, 44))
        bar.setPadding(dp(8), dp(6), dp(10), dp(6))
        val start = button("▦ Start", BLUE) { toggleStartMenu() }
        bar.addView(start)
        listOf("📱" to { openMobileControl() },
               "📤" to { openSendFiles() },
               "📦" to { openAppManager() },
               "ℹ️" to { showAbout { showDesktop() } }).forEach { (icon, act) ->
            val b = button(icon, CARD2, act)
            val p = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT)
            p.leftMargin = dp(6)
            bar.addView(b, p)
        }
        bar.addView(View(this), LinearLayout.LayoutParams(0, 1, 1f))
        val tray = text(trayText(), 13f, false, MUTED, Gravity.END)
        trayView = tray
        bar.addView(tray)
        val clock = text("", 12f, true, Color.WHITE, Gravity.END)
        clockView = clock
        val cp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT)
        cp.leftMargin = dp(10)
        bar.addView(clock, cp)
        return bar
    }

    private fun closeWindow() {
        windowLayer?.removeAllViews()
        windowLayer?.visibility = View.GONE
    }

    /** Windows-style window panel: title bar with minimize/close, scrollable body. */
    private fun openWindow(title: String, icon: String, body: LinearLayout) {
        val layer = windowLayer
        if (layer == null || !layer.isAttachedToWindow) {
            // 0.3.1: control/fullscreen replace the content view, so
            // the desktop window layer can be detached. Building on
            // it showed nothing and took no taps (the connection-log
            // bug) — fall back to a real full screen instead.
            setContentView(scrollRoot(body))
            return
        }
        startLayer?.visibility = View.GONE
        layer.removeAllViews()
        val panel = LinearLayout(this); panel.orientation = LinearLayout.VERTICAL
        panel.background = rounded(CARD, 14, BLUE)
        val titleBar = LinearLayout(this); titleBar.orientation = LinearLayout.HORIZONTAL
        titleBar.gravity = Gravity.CENTER_VERTICAL
        titleBar.background = rounded(CARD2, 14)
        titleBar.setPadding(dp(14), dp(6), dp(6), dp(6))
        titleBar.addView(text("$icon  $title", 16f, true), lp(0, weight = 1f))
        titleBar.addView(button("—", CARD) { closeWindow() })
        val x = button("✕", RED) { closeWindow() }
        val xp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT)
        xp.leftMargin = dp(6)
        titleBar.addView(x, xp)
        panel.addView(titleBar)
        body.setPadding(dp(16), dp(14), dp(16), dp(20))
        val sv = ScrollView(this); sv.addView(body)
        panel.addView(sv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        val pp = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT)
        pp.setMargins(dp(10), dp(14), dp(10), dp(70))
        layer.addView(panel, pp)
        layer.visibility = View.VISIBLE
    }

    private fun toggleStartMenu() {
        val layer = startLayer ?: return
        if (layer.visibility == View.VISIBLE) { layer.visibility = View.GONE; return }
        layer.removeAllViews()
        layer.setBackgroundColor(Color.argb(120, 0, 0, 0))
        layer.setOnClickListener { layer.visibility = View.GONE }
        val menu = LinearLayout(this); menu.orientation = LinearLayout.VERTICAL
        menu.background = rounded(CARD, 16, BLUE)
        menu.setPadding(dp(16), dp(14), dp(16), dp(14))
        menu.setOnClickListener { /* keep open */ }
        val prof = LinearLayout(this); prof.orientation = LinearLayout.HORIZONTAL
        prof.gravity = Gravity.CENTER_VERTICAL
        val photo = ImageView(this)
        photo.setImageResource(R.drawable.forkan)
        photo.scaleType = ImageView.ScaleType.CENTER_CROP
        prof.addView(photo, LinearLayout.LayoutParams(dp(52), dp(52)))
        val who = LinearLayout(this); who.orientation = LinearLayout.VERTICAL
        who.addView(text("Forkan Mahmud", 17f, true))
        who.addView(text("WinCare Pro · Free", 12f, false, MUTED))
        val wp = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        wp.leftMargin = dp(12)
        prof.addView(who, wp)
        menu.addView(prof, lp(bottom = 12))
        listOf(
            "🖥️  This PC" to { openThisPc() },
            "🧹  PC Cleaner" to { openPcTool("PC Cleaner", "🧹",
                "Cleaning runs on the PC in WinCare Pro. Live PC status is below.") },
            "📦  App Manager" to { openAppManager() },
            "💾  Drive Cleaner" to { openPcTool("Drive Cleaner", "💾",
                "Drive cleanup runs on the PC with preview first. Live PC status is below.") },
            "🩺  PC Health" to { openPcTool("PC Health", "🩺",
                "Live health signals from your PC are below.") },
            "📱  Mobile Control" to { openMobileControl() },
            "📦  Install app" to { openInstallApp() },
            "📤  Send Files" to { openSendFiles() },
            "⚙️  Settings" to { openSettings() },
            "ℹ️  About" to { showAbout { showDesktop() } }
        ).forEach { (label, act) ->
            menu.addView(button(label, CARD2) { layer.visibility = View.GONE; act() }, lp(bottom = 6))
        }
        menu.addView(text("PC power", 13f, true, MUTED), lp(top = 6, bottom = 6))
        if (token.isNotEmpty() && host.isNotEmpty()) {
            menu.addView(row(
                button("🔒 Lock", BLUE) { layer.visibility = View.GONE; powerAction("lock", "Lock") },
                button("🌙 Sleep", CARD2) { layer.visibility = View.GONE; confirmPower("sleep", "Sleep") }
            ), lp(bottom = 6))
            menu.addView(row(
                button("↻ Restart", Color.parseColor("#D97706")) {
                    layer.visibility = View.GONE; confirmPower("restart", "Restart") },
                button("⏻ Shut down", RED) {
                    layer.visibility = View.GONE; confirmPower("shutdown", "Shutdown") }
            ))
        } else {
            menu.addView(text("Pair with your PC first (Mobile Control) to use power options.",
                13f, false, MUTED))
        }
        val mp = FrameLayout.LayoutParams(
            (resources.displayMetrics.widthPixels * 0.86f).toInt(),
            ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM or Gravity.START)
        mp.setMargins(dp(8), 0, 0, dp(68))
        val menuScroll = ScrollView(this); menuScroll.addView(menu)
        layer.addView(menuScroll, mp)
        layer.visibility = View.VISIBLE
    }

    private fun openMobileControl() {
        if (token.isNotEmpty() && host.isNotEmpty()) showControl()
        else openWindow("Mobile Control", "📱", pairingView())
    }

    private fun statusCardInto(root: LinearLayout) {
        val c = card()
        c.addView(text("PC status", 16f, true), lp(bottom = 6))
        if (token.isEmpty() || host.isEmpty()) {
            c.addView(text("Not connected. Pair first from Mobile Control, then this shows live PC data.",
                14f, false, MUTED))
            c.addView(button("📱 Pair with PC", GREEN) { openMobileControl() }, lp(top = 10))
        } else {
            val st = text("Loading status from $host:$port …", 14f, false, MUTED)
            statusView = st
            c.addView(st)
            c.addView(button("↻ Refresh", CARD2) { loadStatus() }, lp(top = 10))
        }
        root.addView(c, lp(bottom = 12))
    }

    private fun openPcTool(title: String, icon: String, note: String) {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(text("$icon $title", 20f, true), lp(bottom = 8))
        root.addView(text(note, 14f, false, MUTED), lp(bottom = 12))
        statusCardInto(root)
        root.addView(button("📱 Open Mobile Control", BLUE) { openMobileControl() })
        openWindow(title, icon, root)
        loadStatus()
    }

    private fun openThisPc() {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(text("🖥️ This PC", 20f, true), lp(bottom = 8))
        statusCardInto(root)
        val c = card()
        c.addView(text("Connection", 16f, true), lp(bottom = 6))
        c.addView(text(
            if (token.isNotEmpty()) "Paired with $host:$port\nDevice: ${prefs.getString("device_name", "Android phone")}"
            else "Not paired yet.", 14f, false, MUTED))
        if (token.isNotEmpty()) {
            c.addView(button("📱 Mobile Control (full-screen)", GREEN) { showControl() }, lp(top = 10))
            c.addView(button("Disconnect / Unpair", RED) {
                AlertDialog.Builder(this)
                    .setTitle("Disconnect?")
                    .setMessage("Removes the pairing token from this phone. Other settings stay saved.")
                    .setPositiveButton("Disconnect") { _, _ ->
                        token = ""; prefs.edit().remove("token").apply(); showDesktop()
                    }
                    .setNegativeButton("Keep connected", null).show()
            }, lp(top = 8))
        } else {
            c.addView(button("📱 Pair with PC", GREEN) { openMobileControl() }, lp(top = 10))
        }
        root.addView(c)
        openWindow("This PC", "🖥️", root)
        loadStatus()
    }

    private fun openAppManager() {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(text("📦 App Manager", 20f, true), lp(bottom = 8))
        if (token.isEmpty() || host.isEmpty()) {
            root.addView(text("Connect first: pair with your PC from Mobile Control to see and manage its apps.",
                14f, false, MUTED), lp(bottom = 12))
            root.addView(button("📱 Pair with PC", GREEN) { openMobileControl() })
        } else {
            val launchCard = card()
            launchCard.addView(text("Launch apps", 16f, true), lp(bottom = 8))
            val hsv = HorizontalScrollView(this); hsv.isHorizontalScrollBarEnabled = false
            val launchBox = LinearLayout(this); launchBox.orientation = LinearLayout.HORIZONTAL
            launchBox.addView(text("Loading…", 14f, false, MUTED))
            hsv.addView(launchBox); launchersBox = launchBox
            launchCard.addView(hsv)
            root.addView(launchCard, lp(bottom = 12))
            val appsCard = card()
            val head = LinearLayout(this); head.orientation = LinearLayout.HORIZONTAL
            head.gravity = Gravity.CENTER_VERTICAL
            head.addView(text("Running apps on PC", 16f, true), lp(0, weight = 1f))
            head.addView(button("↻ Refresh", CARD2) { loadApps(); loadLaunchers() })
            appsCard.addView(head, lp(bottom = 8))
            val aBox = LinearLayout(this); aBox.orientation = LinearLayout.VERTICAL
            aBox.addView(text("Loading…", 14f, false, MUTED))
            appsBox = aBox
            appsCard.addView(aBox)
            root.addView(appsCard)
        }
        openWindow("App Manager", "📦", root)
        loadApps(); loadLaunchers()
    }

    private fun openSettings() {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(text("⚙️ Settings", 20f, true), lp(bottom = 12))
        val c = card()
        c.addView(text("Connection", 16f, true), lp(bottom = 6))
        c.addView(text("PC: ${if (host.isEmpty()) "—" else "$host:$port"}\n" +
            "Paired: ${if (token.isNotEmpty()) "yes" else "no"}\n" +
            "Device name: ${prefs.getString("device_name", Build.MODEL ?: "Android phone")}",
            14f, false, MUTED))
        c.addView(button("📱 Mobile Control / Pairing", BLUE) { openMobileControl() }, lp(top = 10))
        if (token.isNotEmpty()) c.addView(button("Disconnect / Unpair", RED) {
            token = ""; prefs.edit().remove("token").apply(); showDesktop()
            toast("Disconnected. Settings kept.", true)
        }, lp(top = 8))
        root.addView(c, lp(bottom = 12))
        val about = card()
        about.addView(text("WinCare Pro 0.3.6", 16f, true), lp(bottom = 6))
        about.addView(text("Free for everyone — no license, no activation, all features unlocked. " +
            "Updates install over the old version and keep your pairing and settings.",
            14f, false, MUTED))
        about.addView(button("ℹ️ About", CARD2) { showAbout { showDesktop() } }, lp(top = 10))
        root.addView(about)
        openWindow("Settings", "⚙️", root)
    }

    // ---------- About (same content as the desktop About page, WinCare subtitle) ----------
    private fun openLink(url: String) {
        try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
        catch (e: Exception) { toast("Could not open link", true) }
    }

    private fun showAbout(back: () -> Unit) {
        aboutOpen = true
        polling = false; screenGeneration++
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.addView(text("About", 26f, true))
        root.addView(text("WinCare Pro — Clean • Optimize • Control.", 14f, false, MUTED), lp(top = 2, bottom = 14))

        val prof = card()
        val photo = ImageView(this)
        photo.setImageResource(R.drawable.forkan)
        photo.scaleType = ImageView.ScaleType.CENTER_CROP
        photo.contentDescription = "Forkan Mahmud"
        val photoLp = LinearLayout.LayoutParams(dp(150), dp(190))
        photoLp.gravity = Gravity.CENTER_HORIZONTAL
        prof.addView(photo, photoLp)
        prof.addView(text("Forkan Mahmud 🇧🇩", 22f, true, Color.WHITE, Gravity.CENTER), lp(top = 10))
        prof.addView(text("Local SEO Service Provider · SEO Consultant · SaaS Tool Developer",
            14f, true, MUTED, Gravity.CENTER), lp(top = 4))
        prof.addView(text("📍 Currently working in Oman", 14f, false, MUTED, Gravity.CENTER), lp(top = 4, bottom = 12))
        prof.addView(row(
            button("Facebook", Color.parseColor("#1877F2")) { openLink("https://www.facebook.com/Forkan.Mahmud.SEO") },
            button("Instagram", Color.parseColor("#E1306C")) { openLink("https://www.instagram.com/forkan.mahmud.30/") },
            button("LinkedIn", Color.parseColor("#0A66C2")) { openLink("https://om.linkedin.com/in/forkan-mahmud-seo") }
        ), lp(bottom = 8))
        prof.addView(row(
            button("Email", Color.parseColor("#EA4335")) { openLink("mailto:info@forkanmahmud.com") },
            button("WhatsApp", Color.parseColor("#25D366")) { openLink("https://wa.me/96872899228") }
        ))
        root.addView(prof, lp(bottom = 14))

        val bd = LinearLayout(this); bd.orientation = LinearLayout.VERTICAL
        bd.background = rounded(GREEN_DARK, 16)
        bd.setPadding(dp(16), dp(14), dp(16), dp(14))
        bd.addView(text("🇧🇩 Bangladesh", 17f, true))
        bd.addView(text("Proudly from Feni District, Bangladesh.", 14f), lp(top = 4))
        root.addView(bd, lp(bottom = 14))

        val aboutMe = card()
        aboutMe.addView(text("About Me", 18f, true), lp(bottom = 8))
        aboutMe.addView(text("Hello! I’m Forkan Mahmud, a Local SEO Service Provider, SEO Consultant, " +
            "and SaaS Tool Developer. I help businesses improve their local search visibility, organic " +
            "search performance, and attract potential customers through strategic, data-driven SEO.", 14f))
        aboutMe.addView(text("I specialize in Local SEO, Google Business Profile optimization, Semantic SEO, " +
            "Entity SEO, Technical SEO, and SEO strategy. I also develop SaaS tools designed to simplify SEO " +
            "audits, improve workflows, and make website optimization more efficient.", 14f), lp(top = 8))
        root.addView(aboutMe, lp(bottom = 14))

        val what = card()
        what.addView(text("What I Do", 18f, true), lp(bottom = 8))
        listOf(
            "Local SEO Services" to "Google Business Profile optimization, local rankings, local search visibility, and business growth.",
            "SEO Consulting" to "SEO audits, technical analysis, Semantic SEO, Entity SEO, and strategic recommendations.",
            "SaaS Tool Development" to "Building practical SEO tools that make analysis and optimization easier."
        ).forEach { (title, desc) ->
            val inner = LinearLayout(this); inner.orientation = LinearLayout.VERTICAL
            inner.background = rounded(CARD2, 12)
            inner.setPadding(dp(14), dp(10), dp(14), dp(10))
            inner.addView(text(title, 15f, true))
            inner.addView(text(desc, 13f, false, MUTED), lp(top = 3))
            what.addView(inner, lp(bottom = 8))
        }
        root.addView(what, lp(bottom = 14))

        val roots = card()
        roots.addView(text("My Roots", 18f, true), lp(bottom = 8))
        roots.addView(text("Bangladesh is my home country, and I am proud of my Bangladeshi identity. " +
            "I am currently working in Oman, with my roots in Feni District, Bangladesh.", 14f))
        root.addView(roots, lp(bottom = 14))

        val touch = card()
        touch.addView(text("Get in Touch", 18f, true), lp(bottom = 8))
        listOf(
            Triple("Email", "info@forkanmahmud.com", "mailto:info@forkanmahmud.com"),
            Triple("WhatsApp", "+968 7289 9228", "https://wa.me/96872899228"),
            Triple("Location", "Bahla, Ad Dakhiliyah, Oman", "https://maps.app.goo.gl/whw5Y6YkjLGLQ8fN9"),
            Triple("Website", "https://www.forkanmahmud.com/", "https://www.forkanmahmud.com/")
        ).forEach { (label, value, url) ->
            val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL
            r.addView(text(label, 14f, true, MUTED), lp(0, weight = 0.9f))
            val v = text(value, 14f, false, Color.parseColor("#7DD3FC"))
            v.setOnClickListener { openLink(url) }
            r.addView(v, lp(0, weight = 1.6f))
            touch.addView(r, lp(bottom = 8))
        }
        root.addView(touch, lp(bottom = 14))

        root.addView(button("← Back", BLUE) { back() })
        root.addView(text("WinCare Pro 0.3.6 · Free for everyone — no license, no activation.",
            12f, false, MUTED, Gravity.CENTER), lp(top = 14))
        if (desktopActive) openWindow("About", "ℹ️", root) else setContentView(scrollRoot(root))
    }
}
