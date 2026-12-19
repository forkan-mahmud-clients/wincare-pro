package com.dgrowth.wincarepro

/**
 * Pure PC-rediscovery decisions (no Android types, unit-testable).
 *
 * 0.2.0: installing an app / a network reset can change the PC's LAN
 * IP (DHCP). The phone saved the old IP, so it reconnected forever
 * to an address where its PC no longer lives — "remote no longer
 * works at all" after an install. Rediscovery scans the saved
 * subnet on the saved port, but safely:
 *  1. Probe GET /api/identity WITHOUT the pairing token.
 *  2. Only a WinCare server whose pc_id matches the saved PC (or,
 *     for pairings made before pc_id existed, any WinCare server)
 *     is a candidate.
 *  3. Only then present the pairing token to /api/health; a 200
 *     proves it is this phone's own PC. The token is never sprayed
 *     at every address on the subnet.
 */
object RediscoveryLogic {

    /** How many consecutive failures before scanning the subnet. */
    const val FAILURES_BEFORE_SCAN = 3

    /** Minimum gap between subnet scans. */
    const val SCAN_THROTTLE_MS = 15_000L

    fun shouldScan(failStreak: Int, nowMs: Long,
                   lastScanMs: Long): Boolean =
        failStreak >= FAILURES_BEFORE_SCAN &&
            (lastScanMs <= 0L || nowMs - lastScanMs >= SCAN_THROTTLE_MS)

    /**
     * Candidate addresses in the saved /24, nearest to the saved
     * host first (DHCP usually reassigns nearby), excluding the
     * saved host itself and .0/.255. Non-IPv4 hosts (hostname,
     * IPv6) yield no candidates — DNS/name resolution handles
     * those, there is no subnet to scan.
     */
    fun candidates(savedHost: String): List<String> {
        val parts = savedHost.trim().split(".")
        if (parts.size != 4) return emptyList()
        val octets = parts.map { it.toIntOrNull() ?: return emptyList() }
        if (octets.any { it !in 0..255 }) return emptyList()
        val prefix = "${octets[0]}.${octets[1]}.${octets[2]}"
        val savedLast = octets[3]
        return (1..254)
            .filter { it != savedLast }
            .sortedBy { kotlin.math.abs(it - savedLast) }
            .map { "$prefix.$it" }
    }

    /**
     * Is this identity response our PC? Server must be WinCare;
     * when a pc_id was saved at pairing/health time it must match
     * exactly. Legacy pairings (no saved pc_id) accept any WinCare
     * server as a candidate — the token health check that follows
     * is the real proof.
     */
    fun isCandidate(identityServer: String?, identityPcId: String?,
                    savedPcId: String): Boolean {
        if (identityServer != "wincare") return false
        if (savedPcId.isEmpty()) return true
        return identityPcId == savedPcId
    }

    /** Clear status while searching — never a silent give-up. */
    fun searchingMessage(savedHost: String): String =
        "🔎 PC খুঁজছি… (IP বদলে গেছে কিনা দেখছি, $savedHost)"
}
