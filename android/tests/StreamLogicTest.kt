package com.dgrowth.wincarepro

/**
 * Standalone unit tests for StreamLogic (no JUnit/Gradle here).
 * Run: kotlinc StreamLogic.kt StreamLogicTest.kt -include-runtime -d /tmp/t.jar
 *      java -jar /tmp/t.jar
 */
private var passed = 0

private fun expect(actual: Any, expected: Any, what: String) {
    check(actual == expected) { "$what = $actual, expected $expected" }
    passed++
}

fun main() {
    // Watchdog: stall only after >2 s without a frame response.
    expect(StreamLogic.isStalled(10_000, 9_000), false, "1s gap is fine")
    expect(StreamLogic.isStalled(10_000, 8_000), false, "exactly 2s not yet stall")
    expect(StreamLogic.isStalled(10_001, 8_000), true, ">2s is a stall")
    expect(StreamLogic.isStalled(10_000, 0), false, "never connected yet")

    // Screen-loop backoff is short and capped (never the old 15 s).
    expect(StreamLogic.backoffMs(0), 200L, "backoff 0")
    expect(StreamLogic.backoffMs(1), 400L, "backoff 1")
    expect(StreamLogic.backoffMs(2), 800L, "backoff 2")
    expect(StreamLogic.backoffMs(3), 1_500L, "backoff 3")
    expect(StreamLogic.backoffMs(4), 3_000L, "backoff capped")
    expect(StreamLogic.backoffMs(50), 3_000L, "backoff stays capped")
    expect(StreamLogic.backoffMs(-1), 200L, "backoff negative safe")

    // Poll pacing targets ~10 fps, never busy-loops.
    expect(StreamLogic.pollDelayMs(0, false), 100L, "instant fetch waits full period")
    expect(StreamLogic.pollDelayMs(60, false), 40L, "60ms fetch waits 40ms")
    expect(StreamLogic.pollDelayMs(500, false), 20L, "slow fetch still breathes")
    expect(StreamLogic.pollDelayMs(0, true), 80L, "unchanged polls a bit faster")

    // Sequence acceptance: newer ok, duplicate rejected, lower seq =
    // PC app restarted (new epoch) accepted, missing header accepted.
    expect(StreamLogic.acceptSeq(5, 4), true, "newer seq")
    expect(StreamLogic.acceptSeq(5, 5), false, "duplicate seq")
    expect(StreamLogic.acceptSeq(1, 99), true, "server restart resets seq")
    expect(StreamLogic.acceptSeq(0, 99), true, "old PC build, no header")
    expect(StreamLogic.acceptSeq(7, 0), true, "first frame")

    // Frame-age pill wording.
    expect(StreamLogic.ageLabel(10_000, 9_800, 9_900), "● live", "fresh frame")
    expect(StreamLogic.ageLabel(10_000, 9_200, 9_900), "● 0.8s", "ageing frame")
    expect(StreamLogic.ageLabel(40_000, 10_000, 39_900), "● still 30s",
        "unchanged screen is still, not frozen")
    expect(StreamLogic.ageLabel(10_000, 5_000, 5_000), "🔄 Reconnecting…",
        "stall shows reconnecting")
    expect(StreamLogic.ageLabel(10_000, 0, 0), "🔄 Connecting…", "not connected yet")

    // 0.1.7 install resilience: reason -> notice mapping.
    expect(StreamLogic.noticeForReason("secure_desktop"),
        StreamLogic.Notice.SECURE_DESKTOP, "UAC reason")
    expect(StreamLogic.noticeForReason("pc_busy"),
        StreamLogic.Notice.PC_BUSY, "busy reason")
    expect(StreamLogic.noticeForReason("capture_failed"),
        StreamLogic.Notice.PC_BUSY, "capture failed = patient busy")
    expect(StreamLogic.noticeForReason("starting"),
        StreamLogic.Notice.PC_BUSY, "starting = patient busy")
    expect(StreamLogic.noticeForReason("ok"),
        StreamLogic.Notice.NONE, "ok = no notice")
    expect(StreamLogic.noticeForReason(null),
        StreamLogic.Notice.NONE, "old PC build, no reason")
    expect(StreamLogic.noticeForReason("whatever"),
        StreamLogic.Notice.NONE, "unknown reason safe")

    // Reason extraction from the 503 screen_busy body.
    expect(StreamLogic.reasonFromBody(
        """{"error":"screen_busy","reason":"secure_desktop","retry_ms":500}""")
        ?: "", "secure_desktop", "parse secure reason")
    expect(StreamLogic.reasonFromBody("""{"error":"screen_busy"}""") ?: "",
        "", "no reason in body")
    expect(StreamLogic.reasonFromBody(null) ?: "", "", "null body safe")
    expect(StreamLogic.reasonFromBody("") ?: "", "", "empty body safe")

    // 0.1.8: short pill wording only, never a centre banner text.
    expect(StreamLogic.noticeMessage(StreamLogic.Notice.PC_BUSY),
        "⏳ PC busy — নিজে ফিরবে", "short busy pill")
    expect(StreamLogic.noticeMessage(StreamLogic.Notice.SECURE_DESKTOP),
        "🔐 PC-তে approve করুন — তারপর নিজে ফিরবে", "short permission pill")
    expect(StreamLogic.noticeMessage(StreamLogic.Notice.NONE), "",
        "no notice, no message")

    // Watchdog: force-reconnect ONLY when health is also dead.
    // Stalled stream + fresh health (installing / UAC open) = wait.
    expect(StreamLogic.shouldForceReconnect(20_000, 10_000, 19_000),
        false, "stalled but PC alive: patient")
    expect(StreamLogic.shouldForceReconnect(20_000, 10_000, 14_999),
        true, "stalled and health stale >5s: force")
    expect(StreamLogic.shouldForceReconnect(20_000, 10_000, 15_000),
        false, "health exactly 5s old: still patient")
    expect(StreamLogic.shouldForceReconnect(20_000, 10_000, 0),
        true, "health never answered: force (PC gone)")
    expect(StreamLogic.shouldForceReconnect(11_000, 10_000, 0),
        false, "not stalled yet: never force")

    // Pill: busy/permission wins once truly stale (>3s no good frame).
    expect(StreamLogic.ageLabel(20_000, 10_000, 10_000,
        StreamLogic.Notice.SECURE_DESKTOP, 10_000),
        "🔐 PC-তে approve করুন — তারপর নিজে ফিরবে", "secure pill beats reconnecting")
    expect(StreamLogic.ageLabel(20_000, 10_000, 10_000,
        StreamLogic.Notice.PC_BUSY, 10_000),
        "⏳ PC busy — নিজে ফিরবে", "busy pill beats reconnecting")
    // Transient busy while frames flowing: no notice at all.
    expect(StreamLogic.visibleNotice(StreamLogic.Notice.PC_BUSY,
        12_000, 10_000), StreamLogic.Notice.NONE,
        "busy but frame 2s old: hidden")
    expect(StreamLogic.visibleNotice(StreamLogic.Notice.PC_BUSY,
        13_000, 10_000), StreamLogic.Notice.NONE,
        "exactly 3s: still hidden")
    expect(StreamLogic.visibleNotice(StreamLogic.Notice.PC_BUSY,
        13_001, 10_000), StreamLogic.Notice.PC_BUSY,
        ">3s stale: pill shows")
    expect(StreamLogic.visibleNotice(StreamLogic.Notice.SECURE_DESKTOP,
        11_000, 10_000), StreamLogic.Notice.NONE,
        "permission transient: hidden")
    expect(StreamLogic.ageLabel(12_000, 11_800, 11_900,
        StreamLogic.Notice.PC_BUSY, 11_900), "● live",
        "frames flowing during install: live, no banner")
    expect(StreamLogic.ageLabel(20_000, 10_000, 10_000),
        "🔄 Reconnecting…", "no notice keeps old label")

    println("StreamLogicTest: $passed passed")
}
