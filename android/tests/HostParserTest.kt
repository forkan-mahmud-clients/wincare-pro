package com.dgrowth.wincarepro

/**
 * Standalone unit tests for HostParser (no JUnit/Gradle in this project).
 * Run: kotlinc HostParser.kt HostParserTest.kt -include-runtime -d /tmp/t.jar
 *      java -jar /tmp/t.jar
 * Exits non-zero on the first failure.
 */
private var passed = 0

private fun ok(rawHost: String, rawPort: String, host: String, port: Int) {
    when (val r = HostParser.parse(rawHost, rawPort)) {
        is HostParser.Result.Ok -> {
            check(r.parsed.host == host && r.parsed.port == port) {
                "parse('$rawHost','$rawPort') = ${r.parsed}, expected $host:$port"
            }
            passed++
        }
        is HostParser.Result.Error ->
            error("parse('$rawHost','$rawPort') errored: ${r.message}, expected $host:$port")
    }
}

private fun bad(rawHost: String, rawPort: String) {
    val r = HostParser.parse(rawHost, rawPort)
    check(r is HostParser.Result.Error) {
        "parse('$rawHost','$rawPort') = $r, expected friendly error"
    }
    // Friendly message only — never a raw exception / "For input string".
    check(!(r as HostParser.Result.Error).message.contains("input string", true)) {
        "error message leaks raw exception text: ${r.message}"
    }
    passed++
}

fun main() {
    // Plain host, port from Port field / default.
    ok("192.168.1.10", "8765", "192.168.1.10", 8765)
    ok("192.168.1.10", "", "192.168.1.10", 8765)
    ok("192.168.1.10", "9000", "192.168.1.10", 9000)
    ok("my-pc.local", "8765", "my-pc.local", 8765)

    // Regression: user pasted "192.168.3.104:8765" with Port also 8765,
    // which used to build port "8765:8765" and crash the parse.
    ok("192.168.3.104:8765", "8765", "192.168.3.104", 8765)
    // Host :port wins over a different Port field value.
    ok("192.168.1.10:9000", "8765", "192.168.1.10", 9000)
    ok("192.168.1.10:9000", "", "192.168.1.10", 9000)

    // Scheme, trailing slash/path, spaces.
    ok("http://192.168.1.10:8765/", "8765", "192.168.1.10", 8765)
    ok("http://192.168.1.10/", "", "192.168.1.10", 8765)
    ok("HTTPS://192.168.1.10:8765", "", "192.168.1.10", 8765)
    ok("  192.168.1.10:8765  ", " 8765 ", "192.168.1.10", 8765)
    ok("192.168.1.10 : 8765", "", "192.168.1.10", 8765)
    ok("http://192.168.1.10:8765/api/pair", "", "192.168.1.10", 8765)
    ok("[fe80::1]:8765", "", "fe80::1", 8765)

    // Bad input -> friendly error, no crash.
    bad("", "8765")
    bad("   ", "8765")
    bad("http://", "8765")
    bad("192.168.1.999", "8765")
    bad("192.168.1", "8765")
    bad("192.168.1.10:abc", "8765")
    bad("192.168.1.10:0", "8765")
    bad("192.168.1.10:99999", "8765")
    bad("192.168.1.10:8765:8765", "8765")
    bad("not a host!!", "8765")
    bad("192.168.1.10", "abc")
    bad("192.168.1.10", "0")
    bad("192.168.1.10", "70000")

    println("HostParserTest: $passed/$passed passed")
}
