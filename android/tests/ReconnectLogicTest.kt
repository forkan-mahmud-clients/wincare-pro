package com.dgrowth.wincarepro

/**
 * Standalone unit tests for ReconnectLogic (no JUnit/Gradle here).
 * Run: kotlinc ReconnectLogic.kt ReconnectLogicTest.kt -include-runtime -d /tmp/t.jar
 *      java -jar /tmp/t.jar
 */
private var passed = 0

private fun expect(actual: Any, expected: Any, what: String) {
    check(actual == expected) { "$what = $actual, expected $expected" }
    passed++
}

fun main() {
    val keep = ReconnectLogic.Decision.KEEP_AND_RECONNECT
    val pair = ReconnectLogic.Decision.PAIR_AGAIN

    // The ONLY definitive revoke: 401 + pairing_revoked from the PC.
    expect(ReconnectLogic.decide(401, """{"error":"pairing_revoked"}"""), pair,
        "revoked asks for new code")
    expect(ReconnectLogic.decide(401, """{ "error" : "pairing_revoked" }"""), pair,
        "revoked with spaces")

    // Everything else keeps the pairing and reconnects — never clears.
    expect(ReconnectLogic.decide(401, """{"error":"pairing required"}"""), keep,
        "old PC generic 401 keeps token")
    expect(ReconnectLogic.decide(401, """{"error":"pairing_required"}"""), keep,
        "no-token 401 keeps token")
    expect(ReconnectLogic.decide(401, ""), keep, "empty 401 body keeps token")
    expect(ReconnectLogic.decide(401, null), keep, "null body keeps token")
    expect(ReconnectLogic.decide(403, """{"error":"invalid or expired code"}"""), keep,
        "403 (pair-code error) never clears session token")
    expect(ReconnectLogic.decide(503, """{"error":"pairing_store_unavailable"}"""), keep,
        "PC store hiccup reconnects")
    expect(ReconnectLogic.decide(503, """{"error":"screen unavailable"}"""), keep,
        "screen unavailable reconnects")
    expect(ReconnectLogic.decide(500, "boom"), keep, "500 reconnects")
    expect(ReconnectLogic.decide(404, """{"error":"not found"}"""), keep,
        "404 keeps token")
    expect(ReconnectLogic.decide(200, "ok"), keep, "200 keeps token")
    // Revoked string on a non-401 must not clear either.
    expect(ReconnectLogic.decide(200, "pairing_revoked"), keep,
        "revoked text on 200 ignored")

    check(ReconnectLogic.isRevoked(401, """{"error":"pairing_revoked"}""")) {
        "isRevoked true" }; passed++
    check(!ReconnectLogic.isRevoked(401, """{"error":"pairing required"}""")) {
        "isRevoked false for generic" }; passed++

    // Backoff (0.2.0): 1,2,4,5,5... seconds, capped at 5s, retries
    // forever — a PC installing/rebooting is rejoined by itself.
    expect(ReconnectLogic.backoffMs(0), 1_000L, "backoff 0")
    expect(ReconnectLogic.backoffMs(1), 2_000L, "backoff 1")
    expect(ReconnectLogic.backoffMs(2), 4_000L, "backoff 2")
    expect(ReconnectLogic.backoffMs(3), 5_000L, "backoff capped 5s")
    expect(ReconnectLogic.backoffMs(4), 5_000L, "backoff stays capped")
    expect(ReconnectLogic.backoffMs(50), 5_000L, "backoff forever capped")
    expect(ReconnectLogic.backoffMs(-3), 1_000L, "backoff negative safe")

    println("ReconnectLogicTest: $passed passed")
}
