package com.dgrowth.wincarepro

import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Pure zoom/pan math for the fullscreen PC-screen viewer (no Android types,
 * so it is unit-testable standalone like HostParser).
 *
 * The viewer ImageView is transformed with scaleX/scaleY = [scale] and
 * translationX/translationY = pan, around the view centre. Touch points
 * must be inverse-transformed before mapping to PC-screen fractions.
 *
 * Display modes:
 *  - [MODE_STRETCH] (default): FIT_XY — the ENTIRE PC screen stretched to
 *    fill the whole phone edge-to-edge. No black bars, nothing cropped:
 *    Windows taskbar/Start (bottom) and title bar (top) always visible.
 *    X and Y scale independently (slight aspect distortion).
 *  - [MODE_FIT]: FIT_CENTER — true aspect, whole PC screen, black bars.
 *  - [MODE_CROP]: CENTER_CROP — fills phone, edges cropped off.
 */
object FullscreenMath {
    const val MODE_STRETCH = 0
    const val MODE_FIT = 1
    const val MODE_CROP = 2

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

    /** Second tap within this window (and near the first) = double-tap.
     *  Windows' own double-click time is 500 ms by default; 400 ms on the
     *  phone leaves margin, and the second tap is sent as ONE server-side
     *  double=true click so network jitter cannot split it. */
    const val DOUBLE_TAP_MS = 400L

    /**
     * Is this tap the second half of a double-tap? [prevAtMs] <= 0 means no
     * previous tap. Positions are in the same space for both taps (direct:
     * finger px; trackpad: cursor px). The first tap is always sent
     * immediately as a single click (no delay, per the user's rule); when
     * this returns true the second tap is sent as double=true, so Windows
     * receives a true double-click and opens the icon/app.
     */
    fun isDoubleTap(prevAtMs: Long, prevX: Float, prevY: Float,
                    nowMs: Long, x: Float, y: Float, slopPx: Float): Boolean {
        if (prevAtMs <= 0L) return false
        val dt = nowMs - prevAtMs
        if (dt < 0L || dt > DOUBLE_TAP_MS) return false
        val dx = x - prevX; val dy = y - prevY
        return dx * dx + dy * dy <= slopPx * slopPx
    }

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

    /** Displayed image size + top-left offset for [mode] in the view. */
    private fun displayed(viewW: Int, viewH: Int, imgW: Int, imgH: Int,
                          mode: Int): FloatArray {
        if (mode == MODE_STRETCH) {
            // Independent x/y scale: whole image == whole view.
            return floatArrayOf(viewW.toFloat(), viewH.toFloat(), 0f, 0f)
        }
        val s = if (mode == MODE_CROP)
            max(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
        else min(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
        val dw = imgW * s; val dh = imgH * s
        return floatArrayOf(dw, dh, (viewW - dw) / 2f, (viewH - dh) / 2f)
    }

    /**
     * Map an untransformed view point to a PC-screen fraction (0..1) for an
     * [imgW]x[imgH] image inside a [viewW]x[viewH] view under [mode].
     * In stretch mode x = px/viewW and y = py/viewH exactly, so every PC
     * pixel (taskbar, title bar) is reachable. Null when sizes unknown.
     */
    fun fraction(px: Float, py: Float, viewW: Int, viewH: Int,
                 imgW: Int, imgH: Int, mode: Int): Pair<Double, Double>? {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return null
        val (dw, dh, ox, oy) = displayed(viewW, viewH, imgW, imgH, mode)
        val x = ((px - ox) / dw).toDouble().coerceIn(0.0, 1.0)
        val y = ((py - oy) / dh).toDouble().coerceIn(0.0, 1.0)
        return x to y
    }

    /** Legacy boolean form: fill = crop, otherwise fit. */
    fun fraction(px: Float, py: Float, viewW: Int, viewH: Int,
                 imgW: Int, imgH: Int, fill: Boolean = false): Pair<Double, Double>? =
        fraction(px, py, viewW, viewH, imgW, imgH,
            if (fill) MODE_CROP else MODE_FIT)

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
                      mode: Int): Pair<Double, Double>? =
        fraction(invertTouch(px, viewW, scale, panX),
            invertTouch(py, viewH, scale, panY), viewW, viewH, imgW, imgH, mode)

    fun touchFraction(px: Float, py: Float, viewW: Int, viewH: Int,
                      imgW: Int, imgH: Int, scale: Float,
                      panX: Float, panY: Float,
                      fill: Boolean = false): Pair<Double, Double>? =
        touchFraction(px, py, viewW, viewH, imgW, imgH, scale, panX, panY,
            if (fill) MODE_CROP else MODE_FIT)

    /**
     * Forward map: PC fraction -> overlay px (for the cursor indicator).
     * Exact inverse of [touchFraction].
     */
    fun forwardPoint(fx: Double, fy: Double, viewW: Int, viewH: Int,
                     imgW: Int, imgH: Int, scale: Float,
                     panX: Float, panY: Float,
                     mode: Int): Pair<Float, Float>? {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return null
        val (dw, dh, ox, oy) = displayed(viewW, viewH, imgW, imgH, mode)
        val lx = ox + fx.toFloat() * dw
        val ly = oy + fy.toFloat() * dh
        return (viewW / 2f + (lx - viewW / 2f) * scale + panX) to
            (viewH / 2f + (ly - viewH / 2f) * scale + panY)
    }

    fun forwardPoint(fx: Double, fy: Double, viewW: Int, viewH: Int,
                     imgW: Int, imgH: Int, scale: Float,
                     panX: Float, panY: Float,
                     fill: Boolean = false): Pair<Float, Float>? =
        forwardPoint(fx, fy, viewW, viewH, imgW, imgH, scale, panX, panY,
            if (fill) MODE_CROP else MODE_FIT)

    /**
     * Trackpad mode: move the PC cursor fraction by a finger delta.
     * Delta is normalised by the *displayed* image size (letterboxed and
     * zoomed), so cursor speed feels the same at any zoom.
     */
    fun trackpadMove(fx: Double, fy: Double, dxPx: Float, dyPx: Float,
                     viewW: Int, viewH: Int, imgW: Int, imgH: Int,
                     scale: Float, mode: Int): Pair<Double, Double> {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return fx to fy
        val (dw0, dh0) = displayed(viewW, viewH, imgW, imgH, mode)
        val dw = dw0 * max(scale, 0.01f)
        val dh = dh0 * max(scale, 0.01f)
        val nx = (fx + dxPx * TRACKPAD_GAIN / dw).coerceIn(0.0, 1.0)
        val ny = (fy + dyPx * TRACKPAD_GAIN / dh).coerceIn(0.0, 1.0)
        return nx to ny
    }

    fun trackpadMove(fx: Double, fy: Double, dxPx: Float, dyPx: Float,
                     viewW: Int, viewH: Int, imgW: Int, imgH: Int,
                     scale: Float, fill: Boolean = false): Pair<Double, Double> =
        trackpadMove(fx, fy, dxPx, dyPx, viewW, viewH, imgW, imgH, scale,
            if (fill) MODE_CROP else MODE_FIT)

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
