package com.dgrowth.wincarepro

/**
 * Standalone unit tests for RediscoveryLogic (no JUnit/Gradle here).
 * Run: kotlinc RediscoveryLogic.kt RediscoveryLogicTest.kt -include-runtime -d /tmp/t.jar
 *      java -jar /tmp/t.jar
 */
private var passed = 0

private fun expect(actual: Any, expected: Any, what: String) {
    check(actual == expected) { "$what = $actual, expected $expected" }
    passed++
}

fun main() {
    // Candidates: whole /24 except saved host, nearest first.
    val cands = RediscoveryLogic.candidates("192.168.3.104")
    expect(cands.size, 253, "candidate count")
    check("192.168.3.104" !in cands) { "saved host excluded" }; passed++
    check("192.168.3.0" !in cands && "192.168.3.255" !in cands) {
        "network/broadcast excluded" }; passed++
    expect(cands.first(), "192.168.3.103", "nearest first (below)")
    expect(cands[1], "192.168.3.105", "nearest second (above)")
    check(cands.all { it.startsWith("192.168.3.") }) {
        "same subnet only" }; passed++

    // Non-IPv4 saved hosts: nothing to scan.
    expect(RediscoveryLogic.candidates("my-pc.local").size, 0, "hostname no scan")
    expect(RediscoveryLogic.candidates("::1").size, 0, "ipv6 no scan")
    expect(RediscoveryLogic.candidates("999.1.1.1").size, 0, "bad octet no scan")
    expect(RediscoveryLogic.candidates("").size, 0, "empty no scan")

    // Candidate identity: WinCare + pc_id match (token proof follows).
    check(RediscoveryLogic.isCandidate("wincare", "abc123", "abc123")) {
        "own PC matches" }; passed++
    check(!RediscoveryLogic.isCandidate("wincare", "other", "abc123")) {
        "another WinCare PC rejected when pc_id saved" }; passed++
    check(!RediscoveryLogic.isCandidate("something-else", "abc123", "abc123")) {
        "non-WinCare rejected" }; passed++
    check(!RediscoveryLogic.isCandidate(null, null, "abc123")) {
        "no identity rejected" }; passed++
    // Legacy pairing (no saved pc_id): any WinCare is a candidate,
    // the token health check is the proof.
    check(RediscoveryLogic.isCandidate("wincare", "anything", "")) {
        "legacy pairing candidate" }; passed++
    check(!RediscoveryLogic.isCandidate("printer", "x", "")) {
        "legacy still requires WinCare" }; passed++

    // Scan timing: after a few failures, throttled between scans.
    check(!RediscoveryLogic.shouldScan(1, 100_000, 0)) {
        "no scan on first failure" }; passed++
    check(RediscoveryLogic.shouldScan(3, 100_000, 0)) {
        "scan after 3 failures" }; passed++
    check(!RediscoveryLogic.shouldScan(9, 100_000, 95_000)) {
        "throttled within 15s" }; passed++
    check(RediscoveryLogic.shouldScan(9, 100_000, 80_000)) {
        "scan again after throttle" }; passed++

    println("RediscoveryLogicTest: $passed passed")
}
