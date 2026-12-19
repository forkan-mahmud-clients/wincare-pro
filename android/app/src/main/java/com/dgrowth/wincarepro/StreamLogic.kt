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

    /** Subtle frame-age label, e.g. "● live", "● 0.8s", "🔄 …". */
    fun ageLabel(nowMs: Long, lastFrameMs: Long, lastAliveMs: Long): String {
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
