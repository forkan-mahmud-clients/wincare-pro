package com.dgrowth.wincarepro

/**
 * Pure anti-freeze stream decisions (no Android types, unit-testable).
 *
 * 0.1.6: the screen loop must never sit silently on a frozen picture.
 * A watchdog watches the last successful frame response (200 or 304
 * "unchanged"); past [STALL_MS] it shows "Reconnecting…" and forces
 * the stuck connection closed so a fresh one is made immediately,
 * instead of waiting out a long socket timeout + long backoff (the
 * old loop could look frozen for 6 s read-timeout + up to 15 s
 * backoff). Retry backoff for the screen loop is short and capped —
 * pairing/reconnect semantics stay in [ReconnectLogic].
 *
 * 0.1.7 install resilience: installing an app on the PC used to
 * leave the phone on "Reconnecting to PC…" over the last frame.
 * The PC now reports WHY the screen cannot be captured
 * (secure_desktop = UAC permission prompt on the PC — never
 * captured or clicked from the phone, by design; installers
 * launched via 📦 Install app open elevated so no prompt
 * appears at all; pc_busy = install/antivirus saturating the PC;
 * capture_failed) via 503 screen_busy + X-Capture-State, and
 * /api/health answers independently of capture. While health says
 * the PC is alive the phone waits patiently with a clear message
 * and never force-reconnects; only a dead health check means
 * "Reconnecting…".
 */
object StreamLogic {
    /** No frame response for this long => stalled, force reconnect. */
    const val STALL_MS = 2_000L

    /** Target frame period (~10 fps); server paces capture the same. */
    const val TARGET_PERIOD_MS = 100L

    fun isStalled(nowMs: Long, lastAliveMs: Long): Boolean =
        lastAliveMs > 0 && nowMs - lastAliveMs > STALL_MS

    /**
     * Screen-loop retry backoff: 200, 400, 800, 1500, then capped at
     * 3 s. Short on purpose — a LAN hiccup should recover in well
     * under the time a user would call "frozen".
     */
    fun backoffMs(attempt: Int): Long = when {
        attempt <= 0 -> 200L
        attempt == 1 -> 400L
        attempt == 2 -> 800L
        attempt == 3 -> 1_500L
        else -> 3_000L
    }

    /** Sleep between polls so fetch+decode+sleep ~= target period. */
    fun pollDelayMs(elapsedMs: Long, unchanged: Boolean): Long {
        val target = if (unchanged) 80L else TARGET_PERIOD_MS
        return maxOf(20L, target - elapsedMs)
    }

    /**
     * Accept a frame sequence number? Sequences increase within one
     * PC-server run; a lower seq means the PC app restarted (new
     * epoch) and must be accepted, an equal seq is a duplicate.
     * seq <= 0 means the header was absent (old PC build): accept.
     */
    fun acceptSeq(seq: Long, lastSeq: Long): Boolean =
        seq <= 0 || lastSeq <= 0 || seq != lastSeq

    // ---- 0.1.7 capture-state handling ----

    /** What the phone should show/do about the stream right now. */
    enum class Notice { NONE, SECURE_DESKTOP, PC_BUSY, RECONNECTING }

    /**
     * Map a PC capture-state reason (503 body / X-Capture-State /
     * health capture.state) to a notice. Unknown/absent = NONE
     * (old PC build: fall back to plain reconnect behaviour).
     */
    fun noticeForReason(reason: String?): Notice = when (reason) {
        "secure_desktop" -> Notice.SECURE_DESKTOP
        "pc_busy", "capture_failed", "starting" -> Notice.PC_BUSY
        else -> Notice.NONE
    }

    /** Extract "reason" from a 503 screen_busy JSON body, if present. */
    fun reasonFromBody(body: String?): String? {
        if (body.isNullOrEmpty()) return null
        val m = Regex("\"reason\"\\s*:\\s*\"([a-z_]+)\"").find(body)
        return m?.groupValues?.get(1)
    }

    /**
     * 0.1.8: notices are a SMALL bottom pill only — never a centre
     * banner covering the live screen (user screenshot: huge
     * "PC busy/installing" bar over a working picture). Short
     * Bengali text, same wording everywhere (pill/status/toast).
     */
    fun noticeMessage(notice: Notice): String = noticePill(notice)

    /** Short pill text for the fullscreen frame-age label. */
    fun noticePill(notice: Notice): String = when (notice) {
        Notice.SECURE_DESKTOP -> "🔐 PC-তে approve করুন — তারপর নিজে ফিরবে"
        Notice.PC_BUSY -> "⏳ PC busy — নিজে ফিরবে"
        Notice.RECONNECTING -> "🔄 Reconnecting…"
        Notice.NONE -> ""
    }

    /**
     * Show a busy/permission notice only when the picture is truly
     * stale: no good frame response (200/304) for >[NOTICE_STALE_MS].
     * A transient busy state while frames are still flowing (slow
     * install, frames arriving) shows nothing at all.
     */
    const val NOTICE_STALE_MS = 3_000L

    fun visibleNotice(notice: Notice, nowMs: Long,
                      lastGoodFrameMs: Long): Notice {
        if (notice != Notice.SECURE_DESKTOP &&
            notice != Notice.PC_BUSY) return notice
        if (lastGoodFrameMs > 0 &&
            nowMs - lastGoodFrameMs <= NOTICE_STALE_MS) return Notice.NONE
        return notice
    }

    /**
     * Watchdog force-reconnect decision: only when the stream is
     * stalled AND the PC health check is also dead. While health
     * answers (PC alive, screen busy / UAC prompt open) the phone
     * waits patiently — force-closing would just churn connections
     * against a busy PC and flash "Reconnecting…" during installs.
     * lastHealthOkMs <= 0 means health never answered: treat as
     * dead so a truly gone PC still recovers fast.
     */
    fun shouldForceReconnect(
        nowMs: Long, lastAliveMs: Long, lastHealthOkMs: Long
    ): Boolean {
        if (!isStalled(nowMs, lastAliveMs)) return false
        if (lastHealthOkMs <= 0L) return true
        return nowMs - lastHealthOkMs > HEALTH_FRESH_MS
    }

    /** Health answer younger than this = PC alive, wait patiently. */
    const val HEALTH_FRESH_MS = 5_000L

    /** Patient retry pace while PC alive but screen busy. */
    const val BUSY_RETRY_MS = 500L

    /** Subtle frame-age label, e.g. "● live", "● 0.8s", "🔄 …". */
    fun ageLabel(nowMs: Long, lastFrameMs: Long, lastAliveMs: Long,
                 notice: Notice = Notice.NONE,
                 lastGoodFrameMs: Long = 0L): String {
        // Busy/permission pill only once the picture is truly stale
        // (>3 s without a good frame); while frames flow, stay live.
        val shown = visibleNotice(notice, nowMs, lastGoodFrameMs)
        if (shown == Notice.SECURE_DESKTOP || shown == Notice.PC_BUSY) {
            return noticePill(shown)
        }
        if (lastAliveMs <= 0L) return "🔄 Connecting…"
        if (isStalled(nowMs, lastAliveMs)) return "🔄 Reconnecting…"
        val age = nowMs - lastFrameMs
        return when {
            lastFrameMs <= 0L -> "🔄 Connecting…"
            age < 600 -> "● live"
            age < 10_000 -> "● %.1fs".format(age / 1000.0)
            else -> "● still ${age / 1000}s"
        }
    }
}
