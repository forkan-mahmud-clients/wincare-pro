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
                 imgW: Int, imgH: Int): Pair<Double, Double>? {
        if (imgW <= 0 || imgH <= 0 || viewW <= 0 || viewH <= 0) return null
        val s = min(viewW.toFloat() / imgW, viewH.toFloat() / imgH)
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

    /** Pan that keeps the tapped point roughly centred after double-tap zoom. */
    fun panForTap(tap: Float, viewSize: Int, scale: Float): Float =
        clampPan((viewSize / 2f - tap) * (scale - 1f), viewSize, scale)
}
