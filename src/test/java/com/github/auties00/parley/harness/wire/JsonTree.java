package com.github.auties00.parley.harness.wire;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/// A reader of the JSON tshark writes (`-T json`, RFC 8259) that keeps an object's members in order and keeps its
/// repeated names: tshark repeats a layer's name for every occurrence (`sctp`, then `rtcdc`, then `sctp` again), and
/// that order is what ties a payload to the chunk it came in.
///
/// An object is a [Members] list, an array a [List], a string a [String]; numbers, `true`, `false` and `null`, which
/// tshark does not write for field values, are kept as their text.
final class JsonTree {
    /// An object's members, in document order, repeated names included.
    static final class Members extends ArrayList<Map.Entry<String, Object>> {
        /// {@return the value of the first member of a name, or `null`}
        Object first(String name) {
            for (var entry : this) {
                if (entry.getKey().equals(name)) {
                    return entry.getValue();
                }
            }
            return null;
        }
    }

    private final String text;
    private int position;

    private JsonTree(String text) {
        this.text = text;
    }

    /// {@return the value `text` holds}
    ///
    /// @throws IllegalArgumentException if `text` is not one JSON value
    static Object parse(String text) {
        var reader = new JsonTree(text);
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
            default -> bare();
        };
    }

    private Members object() {
        position++;
        var members = new Members();
        whitespace();
        if (peek() == '}') {
            position++;
            return members;
        }
        while (true) {
            whitespace();
            var name = string();
            whitespace();
            expect(':');
            var value = value();
            members.add(Map.entry(name, value));
            whitespace();
            var next = text.charAt(position++);
            if (next == '}') {
                return members;
            }
            if (next != ',') {
                throw error("expected , or }");
            }
        }
    }

    private List<Object> array() {
        position++;
        var values = new ArrayList<Object>();
        whitespace();
        if (peek() == ']') {
            position++;
            return values;
        }
        while (true) {
            values.add(value());
            whitespace();
            var next = text.charAt(position++);
            if (next == ']') {
                return values;
            }
            if (next != ',') {
                throw error("expected , or ]");
            }
        }
    }

    private String string() {
        expect('"');
        var out = new StringBuilder();
        while (true) {
            if (position >= text.length()) {
                throw error("unterminated string");
            }
            var c = text.charAt(position++);
            if (c == '"') {
                return out.toString();
            }
            if (c != '\\') {
                out.append(c);
                continue;
            }
            var escaped = text.charAt(position++);
            switch (escaped) {
                case '"', '\\', '/' -> out.append(escaped);
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    out.append((char) Integer.parseInt(text, position, position + 4, 16));
                    position += 4;
                }
                default -> throw error("bad escape");
            }
        }
    }

    private String bare() {
        var start = position;
        while (position < text.length() && ",}] \t\r\n".indexOf(text.charAt(position)) < 0) {
            position++;
        }
        if (start == position) {
            throw error("unexpected character");
        }
        return text.substring(start, position);
    }

    private char peek() {
        if (position >= text.length()) {
            throw error("end of input");
        }
        return text.charAt(position);
    }

    private void expect(char c) {
        if (peek() != c) {
            throw error("expected " + c);
        }
        position++;
    }

    private void whitespace() {
        while (position < text.length() && Character.isWhitespace(text.charAt(position))) {
            position++;
        }
    }

    private IllegalArgumentException error(String what) {
        return new IllegalArgumentException("tshark JSON: " + what + " at " + position);
    }
}
