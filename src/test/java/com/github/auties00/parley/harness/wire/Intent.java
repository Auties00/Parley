package com.github.auties00.parley.harness.wire;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/// An intended value on the wire: which decoded units it is about, and what tshark must read in them, derived from
/// the API inputs that produced them (a `DataChannelInit`, the credentials an agent was given, a configured id) and
/// the RFC that maps those inputs to the wire, never from Parley's own encoding or decoding.
///
/// A unit is one decoded message of a frame, as [WireDecode] splits a capture: `stun` (one STUN message), `sctp.data`
/// (one SCTP DATA chunk, with the fields of the payload dissected after it, such as `rtcdc.*` or `data.data`). Every
/// unit also carries `frame.number`, `ip.src`, `ip.dst` and, over UDP, `udp.srcport` and `udp.dstport`.
///
/// `where` selects units by field: every listed field must equal its value. `expect` states what each selected unit
/// must hold. A value is compared as a number when both sides read as one (`0x` for hexadecimal), as bytes when both
/// are hexadecimal pairs separated by colons, and as text otherwise; `has:V` holds when one of a field's occurrences
/// equals `V`, and `absent` when the unit has no such field. A name may end in `#` and a tag, which is ignored, so one
/// field can carry several expectations (`stun.att.type#role`, `stun.att.type#integrity`). Repeated units (a retransmitted chunk, a retransmitted
/// request) count once, by the unit's key ([WireDecode#key]).
///
/// @param id     the intent's name in reports
/// @param unit   the kind of unit, `stun` or `sctp.data`
/// @param mode   how many units the selection must find
/// @param count  the number of distinct units for [Mode#COUNT]
/// @param where  the selection
/// @param expect what every selected unit must hold
/// @param source where the expected values come from: the RFC section, and the API input
public record Intent(String id, String unit, Mode mode, int count, Map<String, String> where,
                     Map<String, String> expect, String source) {
    /// The first line of a sidecar.
    static final String HEADER = "# intent\tunit\tmode\tcount\twhere\texpect\tsource\n";

    /// How many distinct units the selection must find.
    public enum Mode {
        /// Exactly one.
        ONE,
        /// At least one; each must hold the expectations.
        EVERY,
        /// Exactly [Intent#count()]; each must hold the expectations.
        COUNT
    }

    /// Copies the maps, keeping their order.
    public Intent {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(unit, "unit");
        Objects.requireNonNull(mode, "mode");
        where = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(where));
        expect = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(expect));
        Objects.requireNonNull(source, "source");
    }

    /// {@return an intent about exactly one unit}
    ///
    /// @param id     the name
    /// @param unit   the kind of unit
    /// @param where  the selection
    /// @param expect what it must hold
    /// @param source the source of the values
    public static Intent one(String id, String unit, Map<String, String> where, Map<String, String> expect,
                             String source) {
        return new Intent(id, unit, Mode.ONE, 1, where, expect, source);
    }

    /// {@return an intent about every unit of a selection, which must not be empty}
    ///
    /// @param id     the name
    /// @param unit   the kind of unit
    /// @param where  the selection
    /// @param expect what each must hold
    /// @param source the source of the values
    public static Intent every(String id, String unit, Map<String, String> where, Map<String, String> expect,
                               String source) {
        return new Intent(id, unit, Mode.EVERY, 0, where, expect, source);
    }

    /// {@return an intent that a selection holds exactly `count` distinct units, each holding `expect`}
    ///
    /// @param id     the name
    /// @param unit   the kind of unit
    /// @param where  the selection
    /// @param count  the number of units
    /// @param expect what each must hold
    /// @param source the source of the values
    public static Intent count(String id, String unit, Map<String, String> where, int count,
                               Map<String, String> expect, String source) {
        return new Intent(id, unit, Mode.COUNT, count, where, expect, source);
    }

    /// {@return the sidecar line of this intent}
    String toLine() {
        return String.join("\t", escape(id), escape(unit), mode.name(), Integer.toString(count), map(where),
                map(expect), escape(source));
    }

    /// {@return the intent of a sidecar line}
    ///
    /// @throws IllegalArgumentException if the line is malformed
    static Intent parse(String line) {
        var fields = line.split("\t", -1);
        if (fields.length != 7) {
            throw new IllegalArgumentException("an intent line has 7 fields: " + line);
        }
        return new Intent(unescape(fields[0]), unescape(fields[1]), Mode.valueOf(fields[2]),
                Integer.parseInt(fields[3]), unmap(fields[4]), unmap(fields[5]), unescape(fields[6]));
    }

    private static String map(Map<String, String> map) {
        var text = new StringBuilder();
        for (var entry : map.entrySet()) {
            if (!text.isEmpty()) {
                text.append(';');
            }
            text.append(escape(entry.getKey())).append('=').append(escape(entry.getValue()));
        }
        return text.toString();
    }

    private static Map<String, String> unmap(String text) {
        var map = new LinkedHashMap<String, String>();
        if (text.isEmpty()) {
            return map;
        }
        var parts = new java.util.ArrayList<String>();
        var current = new StringBuilder();
        for (var index = 0; index < text.length(); index++) {
            var c = text.charAt(index);
            if (c == '\\' && index + 1 < text.length()) {
                current.append(c).append(text.charAt(++index));
            } else if (c == ';') {
                parts.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        parts.add(current.toString());
        for (var part : parts) {
            var equals = -1;
            for (var index = 0; index < part.length(); index++) {
                if (part.charAt(index) == '\\') {
                    index++;
                } else if (part.charAt(index) == '=') {
                    equals = index;
                    break;
                }
            }
            if (equals < 0) {
                throw new IllegalArgumentException("not field=value: " + part);
            }
            map.put(unescape(part.substring(0, equals)), unescape(part.substring(equals + 1)));
        }
        return map;
    }

    private static String escape(String text) {
        var out = new StringBuilder();
        for (var index = 0; index < text.length(); index++) {
            var c = text.charAt(index);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '\t' -> out.append("\\t");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case ';' -> out.append("\\;");
                case '=' -> out.append("\\=");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    private static String unescape(String text) {
        var out = new StringBuilder();
        for (var index = 0; index < text.length(); index++) {
            var c = text.charAt(index);
            if (c == '\\' && index + 1 < text.length()) {
                var next = text.charAt(++index);
                out.append(switch (next) {
                    case 't' -> '\t';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    default -> next;
                });
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
