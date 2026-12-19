package com.dgrowth.wincarepro

import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Pure zoom/pan math for the fullscreen PC-screen viewer (no Android types,
 * so it is unit-testable standalone like HostParser).
 *
 * The viewer ImageView uses FIT_CENTER and is then transformed with
 * scaleX/scaleY = [scale] and translationX/translationY = pan, around the
 * view centre. Touch points must be inverse-transformed before mapping to
 * PC-screen fractions.
 */
object FullscreenMath {
    const val MIN_SCALE = 1f
    const val MAX_SCALE = 4f
    const val DOUBLE_TAP_SCALE = 2.5f

    /** Hold this long (without moving) for a right-click. A normal tap
     *  released before this can never become a right-click. */
    const val LONG_PRESS_MS = 600L

    /** Trackpad cursor speed multiplier (finger px -> cursor px at 1x). */
    const val TRACKPAD_GAIN = 1.6f

    /** A release is a tap when it was quick and the finger stayed put. */
    fun isTap(heldMs: Long, maxMovedPx: Float, slopPx: Float): Boolean =
        heldMs < LONG_PRESS_MS && maxMovedPx <= slopPx

    /** Right-click only on a deliberate still hold; any drift cancels it. */
    fun shouldLongPress(heldMs: Long, maxMovedPx: Float, slopPx: Float): Boolean =
        heldMs >= LONG_PRESS_MS && maxMovedPx <= slopPx

    fun clampScale(scale: Float): Float = scale.coerceIn(MIN_SCALE, MAX_SCALE)

    /** Double-tap toggles between fit (1x) and zoomed. */
    fun toggledScale(scale: Float): Float =
        if (scale > 1.05f) MIN_SCALE else DOUBLE_TAP_SCALE

    fun isZoomed(scale: Float): Boolean = scale > 1.05f

    /**
     * Clamp pan so the zoomed image cannot be dragged completely off-screen:
     * at most half the overflow on each axis (0 when not zoomed).
     */
    fun clampPan(pan: Float, viewSize: Int, scale: Float): Float {
        if (viewSize <= 0 || scale <= MIN_SCALE) return 0f
        val limit = (scale - 1f) * viewSize / 2f
        return pan.coerceIn(-limit, limit)
    }

    /** Inverse of the view transform: screen touch -> untransformed view coords. */
    fun invertTouch(touch: Float, viewSize: Int, scale: Float, pan: Float): Float {
        val centre = viewSize / 2f
        return centre + (touch - centre - pan) / max(scale, 0.01f)
    }

    /**
     * Map an untransformed view point to a PC-screen fraction (0..1) for a
     * FIT_CENTER image of [imgW]x[imgH] inside a [viewW]x[viewH] view.
     * Returns null when sizes are unknown.
     */
    fun fraction(px: Float, py: Float, viewW: Int, viewH: Int,
                 imgW: Int, imgH: Int, fill: Boolean = false): Pair<Double, Double>? {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return null
        // fill = centre-crop (covers the whole display, offsets go
        // negative); otherwise FIT_CENTER letterbox.
        val s = if (fill) max(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
            else min(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
        val dw = imgW * s; val dh = imgH * s
        val ox = (viewW - dw) / 2f; val oy = (viewH - dh) / 2f
        val x = ((px - ox) / dw).toDouble().coerceIn(0.0, 1.0)
        val y = ((py - oy) / dh).toDouble().coerceIn(0.0, 1.0)
        return x to y
    }

    /**
     * Decide whether a two-finger gesture is a pinch (span changed clearly)
     * rather than a two-finger scroll (fingers moved together, span steady).
     */
    fun isPinch(startSpan: Float, currentSpan: Float): Boolean {
        if (startSpan <= 0f || currentSpan <= 0f) return false
        return abs(currentSpan / startSpan - 1f) > 0.08f
    }

    /**
     * Full touch -> PC fraction pipeline for the fullscreen viewer.
     * [px]/[py] are in the *untransformed overlay* coordinate space (the
     * touch layer sits above the scaled ImageView, so Android does not
     * pre-inverse-transform the event): undo zoom/pan once, then undo the
     * FIT_CENTER letterbox. Applying the inverse twice (the 0.1.3 bug,
     * when the listener was on the scaled ImageView itself and Android had
     * already inverse-transformed the event) lands clicks in the wrong
     * place whenever zoomed.
     */
    fun touchFraction(px: Float, py: Float, viewW: Int, viewH: Int,
                      imgW: Int, imgH: Int, scale: Float,
                      panX: Float, panY: Float,
                      fill: Boolean = false): Pair<Double, Double>? =
        fraction(invertTouch(px, viewW, scale, panX),
            invertTouch(py, viewH, scale, panY), viewW, viewH, imgW, imgH, fill)

    /**
     * Forward map: PC fraction -> overlay px (for the cursor indicator).
     * Exact inverse of [touchFraction].
     */
    fun forwardPoint(fx: Double, fy: Double, viewW: Int, viewH: Int,
                     imgW: Int, imgH: Int, scale: Float,
                     panX: Float, panY: Float,
                     fill: Boolean = false): Pair<Float, Float>? {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return null
        val s = if (fill) max(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
            else min(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
        val dw = imgW * s; val dh = imgH * s
        val ox = (viewW - dw) / 2f; val oy = (viewH - dh) / 2f
        val lx = ox + fx.toFloat() * dw
        val ly = oy + fy.toFloat() * dh
        return (viewW / 2f + (lx - viewW / 2f) * scale + panX) to
            (viewH / 2f + (ly - viewH / 2f) * scale + panY)
    }

    /**
     * Trackpad mode: move the PC cursor fraction by a finger delta.
     * Delta is normalised by the *displayed* image size (letterboxed and
     * zoomed), so cursor speed feels the same at any zoom.
     */
    fun trackpadMove(fx: Double, fy: Double, dxPx: Float, dyPx: Float,
                     viewW: Int, viewH: Int, imgW: Int, imgH: Int,
                     scale: Float, fill: Boolean = false): Pair<Double, Double> {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return fx to fy
        val s = if (fill) max(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
            else min(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
        val dw = imgW * s * max(scale, 0.01f)
        val dh = imgH * s * max(scale, 0.01f)
        val nx = (fx + dxPx * TRACKPAD_GAIN / dw).coerceIn(0.0, 1.0)
        val ny = (fy + dyPx * TRACKPAD_GAIN / dh).coerceIn(0.0, 1.0)
        return nx to ny
    }

    /**
     * One-finger natural scroll: finger drags content with it, like a phone.
     * Finger moves down (dy > 0) -> wheel up (+1, view moves up, content
     * follows the finger down); finger moves up -> wheel down (-1).
     * Returns (wheelDirection, remainingAccumPx) after emitting whole steps.
     */
    fun scrollSteps(accumPx: Float, stepPx: Float): Pair<Int, Float> {
        if (stepPx <= 0f || abs(accumPx) < stepPx) return 0 to accumPx
        val steps = (accumPx / stepPx).toInt()
        return steps to (accumPx - steps * stepPx)
    }

    /** Fling momentum: velocity (px/ms) decays each frame until it stops. */
    fun flingDecay(velocityPxPerMs: Float): Float {
        val v = velocityPxPerMs * 0.92f
        return if (abs(v) < 0.05f) 0f else v
    }

    /** Pan that keeps the tapped point roughly centred after double-tap zoom. */
    fun panForTap(tap: Float, viewSize: Int, scale: Float): Float =
        clampPan((viewSize / 2f - tap) * (scale - 1f), viewSize, scale)
}
