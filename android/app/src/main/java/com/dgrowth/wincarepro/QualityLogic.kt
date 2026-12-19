package com.dgrowth.wincarepro

/**
 * Stream quality mode (0.2.3). User: screen was clear before, now
 * blurry — adaptive profile had fallen to 640/q40 and stayed there.
 * HD is the default: server floor 1152/q65, never 640. Auto is for
 * weak Wi-Fi (lower floor, 640 only in a true emergency).
 */
object QualityLogic {
    const val MODE_HD = "hd"
    const val MODE_AUTO = "auto"

    /** Persisted preference; HD unless the user explicitly chose Auto. */
    fun modeFromPref(saved: String?): String =
        if (saved == MODE_AUTO) MODE_AUTO else MODE_HD

    fun toggled(mode: String): String =
        if (mode == MODE_HD) MODE_AUTO else MODE_HD

    /** Width asked from the PC for this mode. */
    fun requestWidth(mode: String): Int = if (mode == MODE_HD) 1600 else 1280

    fun label(mode: String): String = if (mode == MODE_HD) "HD" else "Auto"

    fun toast(mode: String): String = if (mode == MODE_HD)
        "HD quality: clear screen (1152+ always)"
    else
        "Auto quality: smoother on weak Wi-Fi"

    /** Query fragment appended to /screen.jpg. */
    fun query(mode: String): String =
        "w=${requestWidth(mode)}&mode=${modeFromPref(mode)}"
}
