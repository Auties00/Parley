package com.github.auties00.parley.harness.watchdog;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/// A reader of the JSON the JDK writes for a thread dump (RFC 8259): objects become [Map]s in document order, arrays
/// [List]s, strings [String]s, numbers [Double]s, and `true`, `false` and `null` their Java values.
final class Json {
    private final String text;
    private int position;

    private Json(String text) {
        this.text = text;
    }

    /// {@return the value `text` holds}
    ///
    /// @throws IllegalArgumentException if `text` is not one JSON value
    static Object parse(String text) {
        var reader = new Json(text);
        var value = reader.value();
        reader.whitespace();
        if (reader.position != text.length()) {
            throw reader.error("trailing characters");
        }
        return value;
    }

    private Object value() {
        whitespace();
        if (position >= text.length()) {
            throw error("end of input");
        }
        return switch (text.charAt(position)) {
            case '{' -> object();
            case '[' -> array();
            case '"' -> string();
            case 't' -> literal("true", Boolean.TRUE);
            case 'f' -> literal("false", Boolean.FALSE);
            case 'n' -> literal("null", null);
            default -> number();
        };
    }

    private Map<String, Object> object() {
        var result = new LinkedHashMap<String, Object>();
        position++;
        whitespace();
        if (peek() == '}') {
            position++;
            return result;
        }
        while (true) {
            whitespace();
            if (peek() != '"') {
                throw error("a member name");
            }
            var name = string();
            whitespace();
            expect(':');
            result.put(name, value());
            whitespace();
            if (peek() == ',') {
                position++;
            } else {
                expect('}');
                return result;
            }
        }
    }

    private List<Object> array() {
        var result = new ArrayList<>();
        position++;
        whitespace();
        if (peek() == ']') {
            position++;
            return result;
        }
        while (true) {
            result.add(value());
            whitespace();
            if (peek() == ',') {
                position++;
            } else {
                expect(']');
                return result;
            }
        }
    }

    private String string() {
        position++;
        var result = new StringBuilder();
        while (true) {
            if (position >= text.length()) {
                throw error("an unterminated string");
            }
            var c = text.charAt(position++);
            if (c == '"') {
                return result.toString();
            }
            if (c != '\\') {
                result.append(c);
                continue;
            }
            if (position >= text.length()) {
                throw error("an unterminated escape");
            }
            var escape = text.charAt(position++);
            switch (escape) {
                case '"', '\\', '/' -> result.append(escape);
                case 'b' -> result.append('\b');
                case 'f' -> result.append('\f');
                case 'n' -> result.append('\n');
                case 'r' -> result.append('\r');
                case 't' -> result.append('\t');
                case 'u' -> {
                    if (position + 4 > text.length()) {
                        throw error("a short unicode escape");
                    }
                    result.append((char) Integer.parseInt(text.substring(position, position + 4), 16));
                    position += 4;
                }
                default -> throw error("an unknown escape");
            }
        }
    }

    private Double number() {
        var start = position;
        while (position < text.length() && "+-0123456789.eE".indexOf(text.charAt(position)) >= 0) {
            position++;
        }
        if (start == position) {
            throw error("a value");
        }
        return Double.valueOf(text.substring(start, position));
    }

    private Object literal(String word, Object value) {
        if (!text.startsWith(word, position)) {
            throw error("'" + word + "'");
        }
        position += word.length();
        return value;
    }

    private void whitespace() {
        while (position < text.length() && Character.isWhitespace(text.charAt(position))) {
            position++;
        }
    }

    private char peek() {
        return position < text.length() ? text.charAt(position) : '\0';
    }

    private void expect(char c) {
        if (peek() != c) {
            throw error("'" + c + "'");
        }
        position++;
    }

    private IllegalArgumentException error(String expected) {
        return new IllegalArgumentException("expected " + expected + " at offset " + position);
    }
}
