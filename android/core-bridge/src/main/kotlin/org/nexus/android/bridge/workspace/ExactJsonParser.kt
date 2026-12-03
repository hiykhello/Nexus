package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.math.BigInteger

/**
 * Strict RFC 8259 JSON parser populating `org.json.JSONObject`/`JSONArray` while preserving
 * exact integer precision (`Int`/`Long`/`BigInteger`) so unsigned 64-bit integers above
 * `Long.MAX_VALUE` never degrade to lossy `Double` values on Android AOSP `org.json`,
 * paired with strict `uint64_t` (`ULong`) JSON encode/decode helpers.
 */
internal object ExactJsonParser {
    private const val MAX_DEPTH = 128
    private const val MAX_NUMBER_CHARS = 512
    private val MAX_UINT64_BIGINT = BigInteger("18446744073709551615")
    private val LONG_MAX_ULONG = Long.MAX_VALUE.toULong()

    fun parseObject(rawJson: String): JSONObject {
        val parser = Parser(rawJson)
        parser.skipWhitespace()
        val value = parser.parseValue(depth = 0)
        parser.skipWhitespace()
        if (!parser.isAtEnd()) {
            throw JSONException("Unexpected trailing JSON content at index ${parser.pos}")
        }
        return value as? JSONObject
            ?: throw JSONException("Expected JSON object at root")
    }

    fun toJsonNumber(value: ULong): Number =
        if (value <= LONG_MAX_ULONG) value.toLong() else BigInteger(value.toString())

    fun decodeUint64(obj: JSONObject, key: String, default: ULong = 0uL): ULong {
        if (!obj.has(key) || obj.isNull(key)) return default
        val raw = obj.opt(key) ?: return default
        return when (raw) {
            is Int -> {
                require(raw >= 0) { "$key must be an unsigned 64-bit integer (got $raw)" }
                raw.toULong()
            }
            is Long -> {
                require(raw >= 0L) { "$key must be an unsigned 64-bit integer (got $raw)" }
                raw.toULong()
            }
            is BigInteger -> {
                require(raw >= BigInteger.ZERO && raw <= MAX_UINT64_BIGINT) {
                    "$key out of uint64 range (0..18446744073709551615): $raw"
                }
                raw.toString().toULong()
            }
            else -> throw IllegalArgumentException(
                "$key must be an exact unsigned 64-bit JSON integer (got ${raw.javaClass.simpleName}: $raw)",
            )
        }
    }

    private class Parser(private val src: String) {
        var pos: Int = 0
        private val len: Int = src.length

        fun isAtEnd(): Boolean = pos >= len

        fun skipWhitespace() {
            while (pos < len) {
                when (src[pos]) {
                    ' ', '\t', '\n', '\r' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(depth: Int): Any {
            if (depth > MAX_DEPTH) throw JSONException("JSON nesting exceeds max depth $MAX_DEPTH")
            skipWhitespace()
            if (pos >= len) throw JSONException("Unexpected end of JSON input")
            return when (src[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> parseString()
                't' -> parseLiteral("true", java.lang.Boolean.TRUE)
                'f' -> parseLiteral("false", java.lang.Boolean.FALSE)
                'n' -> parseLiteral("null", JSONObject.NULL)
                '-', in '0'..'9' -> parseNumber()
                else -> throw JSONException("Unexpected JSON token '${src[pos]}' at index $pos")
            }
        }

        private fun parseObject(depth: Int): JSONObject {
            val obj = JSONObject()
            pos++ // '{'
            skipWhitespace()
            if (pos < len && src[pos] == '}') {
                pos++
                return obj
            }
            while (true) {
                skipWhitespace()
                if (pos >= len || src[pos] != '"') {
                    throw JSONException("Expected JSON object key string at index $pos")
                }
                val key = parseString()
                skipWhitespace()
                if (pos >= len || src[pos] != ':') {
                    throw JSONException("Expected ':' after JSON object key at index $pos")
                }
                pos++ // ':'
                obj.put(key, parseValue(depth))
                skipWhitespace()
                if (pos >= len) throw JSONException("Unterminated JSON object")
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return obj
                    }
                    else -> throw JSONException("Expected ',' or '}' in JSON object at index $pos")
                }
            }
        }

        private fun parseArray(depth: Int): JSONArray {
            val arr = JSONArray()
            pos++ // '['
            skipWhitespace()
            if (pos < len && src[pos] == ']') {
                pos++
                return arr
            }
            while (true) {
                arr.put(parseValue(depth))
                skipWhitespace()
                if (pos >= len) throw JSONException("Unterminated JSON array")
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return arr
                    }
                    else -> throw JSONException("Expected ',' or ']' in JSON array at index $pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < len) {
                val c = src[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (pos >= len) throw JSONException("Unterminated JSON escape sequence")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > len) throw JSONException("Truncated \\uXXXX escape at index $pos")
                                var code = 0
                                for (i in 0 until 4) {
                                    val ch = src[pos++]
                                    val digit = when (ch) {
                                        in '0'..'9' -> ch - '0'
                                        in 'a'..'f' -> ch - 'a' + 10
                                        in 'A'..'F' -> ch - 'A' + 10
                                        else -> throw JSONException("Invalid hex digit '$ch' in \\u escape")
                                    }
                                    code = (code shl 4) or digit
                                }
                                sb.append(code.toChar())
                            }
                            else -> throw JSONException("Invalid JSON escape '\\$esc'")
                        }
                    }
                    c.code < 0x20 -> throw JSONException("Unescaped control character 0x${c.code.toString(16)} in JSON string")
                    else -> sb.append(c)
                }
            }
            throw JSONException("Unterminated JSON string")
        }

        private fun parseLiteral(expected: String, result: Any): Any {
            if (pos + expected.length > len || !src.regionMatches(pos, expected, 0, expected.length)) {
                throw JSONException("Invalid JSON literal at index $pos")
            }
            pos += expected.length
            return result
        }

        private fun parseNumber(): Number {
            val start = pos
            if (src[pos] == '-') pos++
            if (pos >= len) throw JSONException("Invalid JSON number at index $start")
            if (src[pos] == '0') {
                pos++
                if (pos < len && src[pos] in '0'..'9') {
                    throw JSONException("Leading zero in JSON number at index $start")
                }
            } else if (src[pos] in '1'..'9') {
                while (pos < len && src[pos] in '0'..'9') pos++
            } else {
                throw JSONException("Invalid JSON number at index $start")
            }
            var isFloat = false
            if (pos < len && src[pos] == '.') {
                isFloat = true
                pos++
                val fracStart = pos
                while (pos < len && src[pos] in '0'..'9') pos++
                if (pos == fracStart) throw JSONException("Missing fractional digits in JSON number at index $start")
            }
            if (pos < len && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < len && (src[pos] == '+' || src[pos] == '-')) pos++
                val expStart = pos
                while (pos < len && src[pos] in '0'..'9') pos++
                if (pos == expStart) throw JSONException("Missing exponent digits in JSON number at index $start")
            }
            if (pos - start > MAX_NUMBER_CHARS) {
                throw JSONException("JSON number literal too long at index $start")
            }
            val token = src.substring(start, pos)
            if (!isFloat) {
                if (token == "-0") return -0.0
                token.toIntOrNull()?.let { return it }
                token.toLongOrNull()?.let { return it }
                return BigInteger(token)
            }
            val parsedDouble = token.toDoubleOrNull()
                ?: throw JSONException("Invalid JSON floating-point number '$token'")
            if (!parsedDouble.isFinite()) throw JSONException("Non-finite JSON number '$token'")
            return parsedDouble
        }
    }
}
