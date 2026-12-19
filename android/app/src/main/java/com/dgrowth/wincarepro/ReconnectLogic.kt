package com.dgrowth.wincarepro

/**
 * Pure pairing/reconnect decisions (no Android types, unit-testable).
 *
 * Pairing is permanent until revoked on the PC. The phone must NEVER
 * throw its token away for a transient failure: Wi-Fi drop, PC asleep
 * or restarting, IP hiccup, 5xx, or a generic 401 from an older PC
 * build (which answered "pairing required" for every auth failure,
 * including its own devices.json write race). The ONLY response that
 * asks for a new pairing code is the PC's definitive
 * 401 {"error":"pairing_revoked"} — token presented, store read fine,
 * hash absent (revoked on the PC). Everything else: keep the token,
 * show "Reconnecting…" and retry with backoff.
 */
object ReconnectLogic {
    enum class Decision { KEEP_AND_RECONNECT, PAIR_AGAIN }

    fun decide(httpCode: Int, responseBody: String?): Decision {
        if (httpCode == 401 && responseBody != null &&
            responseBody.contains("pairing_revoked")) {
            return Decision.PAIR_AGAIN
        }
        return Decision.KEEP_AND_RECONNECT
    }

    /** True only for the definitive revoked response. */
    fun isRevoked(httpCode: Int, responseBody: String?): Boolean =
        decide(httpCode, responseBody) == Decision.PAIR_AGAIN

    /**
     * Reconnect backoff: 1s, 2s, 4s, 8s, then capped at 15s.
     * [attempt] is the consecutive-failure count (0 = first failure).
     */
    fun backoffMs(attempt: Int): Long {
        if (attempt <= 0) return 1_000L
        val shifted = 1_000L shl minOf(attempt, 4)   // 2s..16s
        return minOf(shifted, 15_000L)
    }
}
