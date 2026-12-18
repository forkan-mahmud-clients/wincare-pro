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

    println("FullscreenMathTest: $passed passed")
}
