package com.dgrowth.wincarepro

import kotlin.math.abs

/**
 * Standalone unit tests for FullscreenMath (no JUnit/Gradle in this project).
 * Run: kotlinc FullscreenMath.kt FullscreenMathTest.kt -include-runtime -d /tmp/t.jar
 *      java -jar /tmp/t.jar
 * Exits non-zero on the first failure.
 */
private var passed = 0

private fun near(actual: Float, expected: Float, what: String) {
    check(abs(actual - expected) < 0.01f) { "$what = $actual, expected $expected" }
    passed++
}

fun main() {
    // Scale clamping + double-tap toggle.
    near(FullscreenMath.clampScale(0.5f), 1f, "clamp low")
    near(FullscreenMath.clampScale(9f), 4f, "clamp high")
    near(FullscreenMath.clampScale(2f), 2f, "clamp mid")
    near(FullscreenMath.toggledScale(1f), 2.5f, "double-tap zoom in")
    near(FullscreenMath.toggledScale(2.5f), 1f, "double-tap zoom out")
    check(FullscreenMath.isZoomed(2f) && !FullscreenMath.isZoomed(1f)) { "isZoomed" }
    passed++

    // Pan clamping: none at 1x, half the overflow when zoomed.
    near(FullscreenMath.clampPan(500f, 1000, 1f), 0f, "pan at 1x")
    near(FullscreenMath.clampPan(500f, 1000, 2f), 500f, "pan at limit")
    near(FullscreenMath.clampPan(900f, 1000, 2f), 500f, "pan clamped")
    near(FullscreenMath.clampPan(-900f, 1000, 2f), -500f, "pan clamped negative")

    // Inverse transform round-trips the forward transform.
    // forward: centre + (local-centre)*scale + pan
    val local = 700f; val size = 1000; val scale = 2f; val pan = 100f
    val touch = size / 2f + (local - size / 2f) * scale + pan
    near(FullscreenMath.invertTouch(touch, size, scale, pan), local, "invert round-trip")
    near(FullscreenMath.invertTouch(300f, size, 1f, 0f), 300f, "invert identity")

    // Fraction mapping: 1920x1080 image in 1920x1080 view fills exactly.
    val centre = FullscreenMath.fraction(960f, 540f, 1920, 1080, 1920, 1080)
    check(centre != null && abs(centre.first - 0.5) < 0.001 &&
        abs(centre.second - 0.5) < 0.001) { "fraction centre = $centre" }
    passed++
    // Letterbox: 16:9 image in a square view is centred vertically.
    val top = FullscreenMath.fraction(500f, 218.75f, 1000, 1000, 1600, 900)
    check(top != null && abs(top.second - 0.0) < 0.01) { "fraction letterbox top = $top" }
    passed++
    // Out-of-image touches clamp to the edge, never outside 0..1.
    val clamped = FullscreenMath.fraction(-50f, 5000f, 1000, 1000, 1600, 900)
    check(clamped != null && clamped.first == 0.0 && clamped.second == 1.0) {
        "fraction clamp = $clamped" }
    passed++
    check(FullscreenMath.fraction(0f, 0f, 0, 100, 100, 100) == null) { "fraction unknown size" }
    passed++

    // Pinch vs two-finger scroll discrimination.
    check(FullscreenMath.isPinch(200f, 260f)) { "pinch out detected" }; passed++
    check(FullscreenMath.isPinch(200f, 150f)) { "pinch in detected" }; passed++
    check(!FullscreenMath.isPinch(200f, 205f)) { "steady span is scroll, not pinch" }; passed++
    check(!FullscreenMath.isPinch(0f, 200f)) { "zero span is not pinch" }; passed++

    // Double-tap pan keeps the tapped point toward centre, clamped.
    near(FullscreenMath.panForTap(500f, 1000, 2.5f), 0f, "pan centre tap")
    check(FullscreenMath.panForTap(900f, 1000, 2.5f) < 0f) { "pan right tap moves left" }
    passed++

    // ---- 0.1.4 touch accuracy: concrete phone/PC numbers ----
    // Phone landscape 2400x1080, streamed image 1280x720 (PC 1920x1080).
    // FIT_CENTER: scale 1.5, displayed 1920x1080, letterbox ox=240, oy=0.
    fun fracNear(actual: Pair<Double, Double>?, ex: Double, ey: Double, what: String) {
        check(actual != null && abs(actual.first - ex) < 0.001 &&
            abs(actual.second - ey) < 0.001) { "$what = $actual, expected ($ex,$ey)" }
        passed++
    }
    fracNear(FullscreenMath.touchFraction(1200f, 540f, 2400, 1080, 1280, 720, 1f, 0f, 0f),
        0.5, 0.5, "phone centre -> PC centre")
    fracNear(FullscreenMath.touchFraction(240f, 0f, 2400, 1080, 1280, 720, 1f, 0f, 0f),
        0.0, 0.0, "image top-left corner")
    fracNear(FullscreenMath.touchFraction(2160f, 1080f, 2400, 1080, 1280, 720, 1f, 0f, 0f),
        1.0, 1.0, "image bottom-right corner")
    // Browser tab-close X on a 1920x1080 PC at ~(1850, 25):
    // fraction (0.96354, 0.02315) -> touch (240+0.96354*1920, 25) = (2090, 25).
    val tab = FullscreenMath.touchFraction(2090f, 25f, 2400, 1080, 1280, 720, 1f, 0f, 0f)
    fracNear(tab, 1850.0 / 1920, 25.0 / 1080, "tab-close X touch -> PC fraction")
    check(tab != null && abs(tab.first * 1919 - 1849) < 2 &&
        abs(tab.second * 1079 - 25) < 2) { "tab-close X PC px = $tab" }
    passed++
    // Letterbox bar touch clamps to the edge, never outside.
    fracNear(FullscreenMath.touchFraction(60f, 540f, 2400, 1080, 1280, 720, 1f, 0f, 0f),
        0.0, 0.5, "left letterbox bar clamps")

    // Zoom 2.5 with pan: forward then inverse must round-trip exactly.
    // Centre point: local (1200,540), pan (-300,100) -> touch (900,640).
    fracNear(FullscreenMath.touchFraction(900f, 640f, 2400, 1080, 1280, 720, 2.5f, -300f, 100f),
        0.5, 0.5, "zoomed centre with pan")
    // Point (0.75, 0.25): local (1680,270), pan (-600,200) -> touch (1800,65).
    fracNear(FullscreenMath.touchFraction(1800f, 65f, 2400, 1080, 1280, 720, 2.5f, -600f, 200f),
        0.75, 0.25, "zoomed 3/4 point with pan")
    // Tab-close X zoomed: panForTap-style pan (-1500, 600) keeps it on screen.
    val tabTouch = FullscreenMath.forwardPoint(1850.0 / 1920, 25.0 / 1080,
        2400, 1080, 1280, 720, 2.5f, -1500f, 600f)
    check(tabTouch != null) { "tab forward null" }; passed++
    fracNear(FullscreenMath.touchFraction(tabTouch!!.first, tabTouch.second,
        2400, 1080, 1280, 720, 2.5f, -1500f, 600f),
        1850.0 / 1920, 25.0 / 1080, "zoomed tab-close X round-trip")
    // Corners round-trip at zoom 2.5, pan (400,-200).
    for ((fx, fy) in listOf(0.0 to 0.0, 1.0 to 1.0, 0.0 to 1.0, 1.0 to 0.0)) {
        val t = FullscreenMath.forwardPoint(fx, fy, 2400, 1080, 1280, 720, 2.5f, 400f, -200f)!!
        fracNear(FullscreenMath.touchFraction(t.first, t.second,
            2400, 1080, 1280, 720, 2.5f, 400f, -200f), fx, fy, "corner round-trip $fx,$fy")
    }
    // Different PC aspect (1366x768 image 1280x720 same aspect; 4:3 PC):
    // image 1024x768 in 2400x1080: s=1.40625, dw=1440, ox=480, dh=1080.
    fracNear(FullscreenMath.touchFraction(1200f, 540f, 2400, 1080, 1024, 768, 1f, 0f, 0f),
        0.5, 0.5, "4:3 PC centre")
    fracNear(FullscreenMath.touchFraction(480f, 0f, 2400, 1080, 1024, 768, 1f, 0f, 0f),
        0.0, 0.0, "4:3 PC top-left")

    // Gesture rules: normal tap never right-clicks; drift cancels hold.
    check(FullscreenMath.isTap(120, 5f, 36f)) { "quick tap" }; passed++
    check(FullscreenMath.isTap(550, 5f, 36f)) { "slow tap still a tap, not right-click" }; passed++
    check(!FullscreenMath.isTap(650, 5f, 36f)) { "held 650ms is not a tap" }; passed++
    check(!FullscreenMath.isTap(120, 80f, 36f)) { "moved finger is not a tap" }; passed++
    check(FullscreenMath.shouldLongPress(600, 5f, 36f)) { "still hold = right-click" }; passed++
    check(!FullscreenMath.shouldLongPress(599, 5f, 36f)) { "599ms no right-click" }; passed++
    check(!FullscreenMath.shouldLongPress(900, 80f, 36f)) { "drift cancels right-click" }; passed++
    // 0.3.4 one-tap: tapSlop dp(24) = 72px at density 3. Normal finger
    // drift (20dp=60px) still selects; a real drag (30dp=90px) does not.
    val tapSlop = 72f
    check(FullscreenMath.isTap(150, 60f, tapSlop)) { "drift 20dp still a tap" }; passed++
    check(FullscreenMath.isTap(150, 72f, tapSlop)) { "drift at slop still a tap" }; passed++
    check(!FullscreenMath.isTap(150, 90f, tapSlop)) { "drag 30dp not a tap" }; passed++
    check(FullscreenMath.shouldLongPress(650, 60f, tapSlop)) { "hold with drift right-clicks" }; passed++

    // Trackpad: 192px finger move at 1x on 1920px-wide image, gain 1.6
    // -> +0.16 fraction; clamped at edges; slower (finer) when zoomed.
    val tp = FullscreenMath.trackpadMove(0.5, 0.5, 192f, -108f, 2400, 1080, 1280, 720, 1f)
    check(abs(tp.first - 0.66) < 0.001 && abs(tp.second - 0.34) < 0.001) {
        "trackpad move = $tp" }; passed++
    val tpEdge = FullscreenMath.trackpadMove(0.99, 0.01, 500f, -500f, 2400, 1080, 1280, 720, 1f)
    check(tpEdge.first == 1.0 && tpEdge.second == 0.0) { "trackpad clamp = $tpEdge" }; passed++
    val tpZoom = FullscreenMath.trackpadMove(0.5, 0.5, 192f, 0f, 2400, 1080, 1280, 720, 2.5f)
    check(abs(tpZoom.first - (0.5 + 0.16 / 2.5)) < 0.001) { "trackpad zoom fine = $tpZoom" }
    passed++

    // Natural scroll steps + fling momentum.
    val ss1 = FullscreenMath.scrollSteps(90f, 28f)
    check(ss1.first == 3 && abs(ss1.second - 6f) < 0.01f) { "scroll steps down = $ss1" }; passed++
    val ss2 = FullscreenMath.scrollSteps(-60f, 28f)
    check(ss2.first == -2 && abs(ss2.second + 4f) < 0.01f) { "scroll steps up = $ss2" }; passed++
    check(FullscreenMath.scrollSteps(10f, 28f).first == 0) { "small drag no scroll yet" }; passed++
    var v = 2f; var frames = 0
    while (v != 0f && frames < 500) { v = FullscreenMath.flingDecay(v); frames++ }
    check(v == 0f && frames in 20..80) { "fling decays to stop in $frames frames" }; passed++
    check(FullscreenMath.flingDecay(0.04f) == 0f) { "tiny fling stops" }; passed++

    // Crop-fill (edge-to-edge, no black bars): phone 2400x1080, image
    // 1280x720 -> s=max(1.875,1.5)=1.875, displayed 2400x1350, oy=-135.
    fracNear(FullscreenMath.touchFraction(1200f, 540f, 2400, 1080, 1280, 720, 1f, 0f, 0f, true),
        0.5, 0.5, "fill centre")
    fracNear(FullscreenMath.touchFraction(0f, 540f, 2400, 1080, 1280, 720, 1f, 0f, 0f, true),
        0.0, 0.5, "fill left edge = PC left edge")
    fracNear(FullscreenMath.touchFraction(2400f, 540f, 2400, 1080, 1280, 720, 1f, 0f, 0f, true),
        1.0, 0.5, "fill right edge = PC right edge")
    fracNear(FullscreenMath.touchFraction(1200f, 0f, 2400, 1080, 1280, 720, 1f, 0f, 0f, true),
        0.5, 0.1, "fill top edge = PC y 0.1 (cropped)")
    fracNear(FullscreenMath.touchFraction(1200f, 1080f, 2400, 1080, 1280, 720, 1f, 0f, 0f, true),
        0.5, 0.9, "fill bottom edge = PC y 0.9 (cropped)")
    // Fill + zoom 2.5 + pan round-trip.
    for ((fx, fy) in listOf(0.5 to 0.5, 0.9 to 0.15, 0.1 to 0.85)) {
        val t = FullscreenMath.forwardPoint(fx, fy, 2400, 1080, 1280, 720, 2.5f, -400f, 150f, true)!!
        fracNear(FullscreenMath.touchFraction(t.first, t.second,
            2400, 1080, 1280, 720, 2.5f, -400f, 150f, true), fx, fy, "fill zoom round-trip $fx,$fy")
    }
    // Fill trackpad uses cropped displayed width (2400): 240px -> +0.16.
    val tpFill = FullscreenMath.trackpadMove(0.5, 0.5, 240f, 0f, 2400, 1080, 1280, 720, 1f, true)
    check(abs(tpFill.first - 0.66) < 0.001) { "trackpad fill = $tpFill" }; passed++

    // ---- 0.1.5 stretch-to-fill (default): whole PC + full phone ----
    // Phone 2400x1080, image 1280x720. Stretch: x=px/2400, y=py/1080
    // independently, so title bar (top) and taskbar/Start (bottom) show.
    val ST = FullscreenMath.MODE_STRETCH
    check(ST == 0 && FullscreenMath.MODE_FIT == 1 &&
        FullscreenMath.MODE_CROP == 2) { "mode constants" }; passed++
    fracNear(FullscreenMath.touchFraction(0f, 0f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        0.0, 0.0, "stretch top-left = PC top-left (title bar)")
    fracNear(FullscreenMath.touchFraction(2400f, 1080f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        1.0, 1.0, "stretch bottom-right = PC bottom-right (taskbar)")
    fracNear(FullscreenMath.touchFraction(1200f, 0f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        0.5, 0.0, "stretch top edge = PC y 0 (not cropped)")
    fracNear(FullscreenMath.touchFraction(1200f, 1080f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        0.5, 1.0, "stretch bottom edge = PC y 1 (taskbar visible)")
    // Independent x/y scale: quarter across + three-quarter down.
    fracNear(FullscreenMath.touchFraction(600f, 810f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        0.25, 0.75, "stretch independent x/y")
    // Windows Start button ~ PC (28,1060)/1920x1080 -> phone (35,1060).
    fracNear(FullscreenMath.touchFraction(35f, 1060f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        28.0 / 1920, 1060.0 / 1080, "stretch Start button reachable")
    // Minimize button ~ PC (1820,20) -> phone (2275,20).
    fracNear(FullscreenMath.touchFraction(2275f, 20f, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST),
        1820.0 / 1920, 20.0 / 1080, "stretch minimize reachable")
    // Forward map (cursor indicator) in stretch: corners pin to phone edges.
    val f00 = FullscreenMath.forwardPoint(0.0, 1.0, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST)!!
    check(abs(f00.first) < 0.01f && abs(f00.second - 1080f) < 0.01f) {
        "stretch forward Start corner = $f00" }; passed++
    val f11 = FullscreenMath.forwardPoint(1.0, 0.0, 2400, 1080, 1280, 720, 1f, 0f, 0f, ST)!!
    check(abs(f11.first - 2400f) < 0.01f && abs(f11.second) < 0.01f) {
        "stretch forward top-right = $f11" }; passed++
    // Stretch + zoom 2.5 + pan round-trips.
    for ((fx, fy) in listOf(0.5 to 0.5, 0.02 to 0.98, 0.95 to 0.02, 0.25 to 0.75)) {
        val t = FullscreenMath.forwardPoint(fx, fy, 2400, 1080, 1280, 720, 2.5f, -400f, 150f, ST)!!
        fracNear(FullscreenMath.touchFraction(t.first, t.second,
            2400, 1080, 1280, 720, 2.5f, -400f, 150f, ST), fx, fy,
            "stretch zoom round-trip $fx,$fy")
    }
    // Trackpad stretch: x normalised by 2400, y by 1080 (independent).
    val tpS = FullscreenMath.trackpadMove(0.5, 0.5, 240f, 108f, 2400, 1080, 1280, 720, 1f, ST)
    check(abs(tpS.first - 0.66) < 0.001 && abs(tpS.second - 0.66) < 0.001) {
        "trackpad stretch = $tpS" }; passed++
    // 4:3 PC image stretched: corners still exact.
    fracNear(FullscreenMath.touchFraction(2400f, 1080f, 2400, 1080, 1024, 768, 1f, 0f, 0f, ST),
        1.0, 1.0, "stretch 4:3 bottom-right")
    // Fit/Crop mode overloads agree with legacy boolean forms.
    fracNear(FullscreenMath.touchFraction(1200f, 0f, 2400, 1080, 1280, 720, 1f, 0f, 0f,
        FullscreenMath.MODE_CROP), 0.5, 0.1, "crop mode = legacy fill")
    fracNear(FullscreenMath.touchFraction(1200f, 540f, 2400, 1080, 1280, 720, 1f, 0f, 0f,
        FullscreenMath.MODE_FIT), 0.5, 0.5, "fit mode centre")


    // ---- 0.3.2 double-tap detection (double-tap = app open) ----
    val slop48 = 144f  // dp(48) at density 3
    check(FullscreenMath.isDoubleTap(1000L, 500f, 500f, 1300L, 510f, 495f, slop48)) {
        "second tap 300ms later near first = double-tap" }; passed++
    check(FullscreenMath.isDoubleTap(1000L, 500f, 500f, 1400L, 500f, 500f, slop48)) {
        "exactly 400ms = double-tap" }; passed++
    check(!FullscreenMath.isDoubleTap(1000L, 500f, 500f, 1401L, 500f, 500f, slop48)) {
        "401ms later = two single taps" }; passed++
    check(!FullscreenMath.isDoubleTap(1000L, 500f, 500f, 1200L, 900f, 500f, slop48)) {
        "far second tap = single" }; passed++
    check(!FullscreenMath.isDoubleTap(0L, 500f, 500f, 1200L, 500f, 500f, slop48)) {
        "no previous tap = single" }; passed++
    check(!FullscreenMath.isDoubleTap(1000L, 500f, 500f, 900L, 500f, 500f, slop48)) {
        "time going backwards = single" }; passed++
    check(FullscreenMath.DOUBLE_TAP_MS == 400L) { "double-tap window 400ms" }; passed++

    println("FullscreenMathTest: $passed passed")
}
