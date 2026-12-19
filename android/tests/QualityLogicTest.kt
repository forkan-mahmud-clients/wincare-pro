package com.dgrowth.wincarepro

private var passed = 0
private fun expect(actual: Any, expected: Any, what: String) {
    check(actual == expected) { "$what = $actual, expected $expected" }
    passed++
}

fun main() {
    // HD is the default; only an explicit Auto choice sticks.
    expect(QualityLogic.modeFromPref(null), "hd", "default HD")
    expect(QualityLogic.modeFromPref(""), "hd", "empty -> HD")
    expect(QualityLogic.modeFromPref("junk"), "hd", "junk -> HD")
    expect(QualityLogic.modeFromPref("auto"), "auto", "saved Auto")
    expect(QualityLogic.toggled("hd"), "auto", "toggle to Auto")
    expect(QualityLogic.toggled("auto"), "hd", "toggle to HD")
    expect(QualityLogic.requestWidth("hd"), 1600, "HD width")
    expect(QualityLogic.requestWidth("auto"), 1280, "Auto width")
    expect(QualityLogic.query("hd"), "w=1600&mode=hd", "HD query")
    expect(QualityLogic.query("auto"), "w=1280&mode=auto", "Auto query")
    expect(QualityLogic.label("hd"), "HD", "HD label")
    expect(QualityLogic.label("auto"), "Auto", "Auto label")
    println("QualityLogicTest: $passed passed")
}
