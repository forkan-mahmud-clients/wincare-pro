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

    println("StreamLogicTest: $passed passed")
}
