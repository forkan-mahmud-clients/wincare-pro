package com.dgrowth.wincarepro

/**
 * Parses the PC address typed/pasted into the pairing form.
 *
 * Users copy whatever the PC shows, so all of these must work:
 *   192.168.1.10            192.168.1.10:8765
 *   http://192.168.1.10:8765/    " 192.168.1.10 : 8765 "
 * If the host field carries its own :port it wins over the Port field
 * (the form syncs the Port field to it). Bad input returns a friendly
 * message — never a raw exception string.
 */
object HostParser {

    data class Parsed(val host: String, val port: Int)

    sealed class Result {
        data class Ok(val parsed: Parsed) : Result()
        data class Error(val message: String) : Result()
    }

    const val ADDRESS_ERROR =
        "PC address ঠিকমতো লিখুন — যেমন 192.168.1.10 অথবা 192.168.1.10:8765. " +
            "(Please enter the PC address like 192.168.1.10 or 192.168.1.10:8765.)"
    const val PORT_ERROR =
        "Port ঠিকমতো লিখুন — 1 থেকে 65535 এর মধ্যে সংখ্যা, যেমন 8765. " +
            "(Please enter a port number between 1 and 65535, e.g. 8765.)"

    fun parse(rawHost: String, rawPort: String, defaultPort: Int = 8765): Result {
        var s = rawHost.trim()
        if (s.isEmpty()) return Result.Error(ADDRESS_ERROR)

        // Strip scheme (any case) and any path/query/fragment after the host.
        val lower = s.lowercase()
        s = when {
            lower.startsWith("http://") -> s.substring(7)
            lower.startsWith("https://") -> s.substring(8)
            else -> s
        }
        s = s.substringBefore('/').substringBefore('?').substringBefore('#').trim()
        // Tolerate spaces around the colon: "192.168.1.10 : 8765".
        s = s.replace(Regex("\\s*:\\s*"), ":").replace(" ", "")
        if (s.isEmpty() || s.contains('@')) return Result.Error(ADDRESS_ERROR)

        var host: String
        var hostPort: Int? = null
        if (s.startsWith("[")) {
            // Bracketed IPv6, optionally with :port — [fe80::1]:8765
            val close = s.indexOf(']')
            if (close <= 1) return Result.Error(ADDRESS_ERROR)
            host = s.substring(1, close)
            val rest = s.substring(close + 1)
            if (rest.isNotEmpty()) {
                if (!rest.startsWith(":")) return Result.Error(ADDRESS_ERROR)
                hostPort = parsePort(rest.substring(1)) ?: return Result.Error(PORT_ERROR)
            }
            if (!host.contains(':')) return Result.Error(ADDRESS_ERROR)
        } else {
            val parts = s.split(":")
            when (parts.size) {
                1 -> host = parts[0]
                2 -> {
                    host = parts[0]
                    hostPort = parsePort(parts[1]) ?: return Result.Error(PORT_ERROR)
                }
                else -> return Result.Error(ADDRESS_ERROR)
            }
            if (!isValidHost(host)) return Result.Error(ADDRESS_ERROR)
        }

        val port: Int = when {
            hostPort != null -> hostPort  // host field wins; form syncs Port field
            rawPort.trim().isEmpty() -> defaultPort
            else -> parsePort(rawPort.trim()) ?: return Result.Error(PORT_ERROR)
        }
        return Result.Ok(Parsed(host, port))
    }

    private fun parsePort(s: String): Int? {
        if (s.isEmpty() || !s.all { it.isDigit() }) return null
        val p = s.toIntOrNull() ?: return null
        return if (p in 1..65535) p else null
    }

    private fun isValidHost(host: String): Boolean {
        if (host.isEmpty() || host.length > 253) return false
        if (host.all { it.isDigit() || it == '.' }) {
            // Looks like an IPv4 address — every octet must be 0-255.
            val octets = host.split(".")
            if (octets.size != 4) return false
            return octets.all { it.isNotEmpty() && it.length <= 3 &&
                (it.toIntOrNull() ?: -1) in 0..255 }
        }
        // Hostname: letters/digits/hyphen labels separated by dots.
        return host.split(".").all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                !label.startsWith("-") && !label.endsWith("-") &&
                label.all { it.isLetterOrDigit() || it == '-' || it == '_' }
        }
    }
}
