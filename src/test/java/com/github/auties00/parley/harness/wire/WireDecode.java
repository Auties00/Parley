package com.github.auties00.parley.harness.wire;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/// The units of a capture as tshark dissected it: the messages the intents and the rules are about.
///
/// | Unit | One per | Fields |
/// |---|---|---|
/// | `stun` | STUN message | every `stun.*` field of its layer |
/// | `sctp.data` | SCTP DATA chunk, or I-DATA chunk (RFC 8260) | the common header (`sctp.srcport`, ...), the chunk's fields (`sctp.data_tsn_raw`, `sctp.data_sid`, `sctp.data_u_bit`, `sctp.data_payload_proto_id`, ...), and the fields of the payload layer tshark dissected right after the chunk (`rtcdc.*` for DCEP, `data.data` and `data.len` otherwise) |
/// | `sctp.chunk` | SCTP chunk of any type | the common header and the chunk's fields |
///
/// Every unit also has its frame's `frame.number`, `frame.time_epoch` (the record's time stamp, in seconds), `ip.src`
/// and `ip.dst` (the IPv6 addresses too, under the same names) and, over UDP, `udp.srcport` and `udp.dstport`. A field that occurs several times in a unit keeps every
/// value, in order. tshark writes a payload's layer right after the chunk that carried it, repeating the `sctp`
/// layer's name for the chunks after it, which is how a payload is tied to its chunk.
///
/// A dissection made with tshark's `-x` also carries the bytes of every field: a field's bytes are kept under its
/// name behind `@`, as Wireshark's display filters name a field's bytes, in colon-separated hexadecimal
/// (`@rtcdc.label`), which is how a text field whose bytes tshark does not print as they are (a non-ASCII DCEP label)
/// is compared. The byte dumps of whole layers (`frame_raw`, `sctp_raw`, ...) are not layers and are skipped.
public final class WireDecode {
    /// The prefix of the name under which a field's bytes are kept.
    public static final String BYTES = "@";

    /// `PI_WARN`, the severity from which tshark's expert information is a problem.
    static final int EXPERT_WARNING = 0x00600000;

    private static final Set<String> FRAMING = Set.of("frame", "raw", "ip", "ipv6", "udp", "sctp", "eth");

    private WireDecode() {
        throw new AssertionError("WireDecode cannot be instantiated");
    }

    /// One decoded unit.
    ///
    /// @param kind   the kind, `stun`, `sctp.data` or `sctp.chunk`
    /// @param fields every field, with each of its values in order
    public record Unit(String kind, Map<String, List<String>> fields) {
        /// {@return the first value of a field, if the unit has it}
        ///
        /// @param name the field
        public Optional<String> first(String name) {
            var values = fields.get(name);
            return values == null || values.isEmpty() ? Optional.empty() : Optional.of(values.getFirst());
        }

        /// {@return every value of a field, empty when the unit has none}
        ///
        /// @param name the field
        public List<String> all(String name) {
            return fields.getOrDefault(name, List.of());
        }

        /// {@return the number a field holds, decimal or `0x` hexadecimal}
        ///
        /// @param name the field
        /// @throws IllegalStateException if the unit has no such field
        public long number(String name) {
            return WireDecode.number(first(name).orElseThrow(() -> new IllegalStateException(kind + " in frame "
                    + first("frame.number").orElse("?") + " has no " + name))).orElseThrow();
        }

        @Override
        public String toString() {
            return kind + " of frame " + first("frame.number").orElse("?");
        }
    }

    /// {@return the units of the frames, in frame order}
    ///
    /// @param frames the frames, as [Tshark#dissect] returns them
    public static List<Unit> units(List<JsonTree.Members> frames) {
        var units = new ArrayList<Unit>();
        for (var layers : frames) {
            var context = new LinkedHashMap<String, List<String>>();
            for (var layer : layers) {
                switch (layer.getKey()) {
                    case "frame" -> copy(layer.getValue(), Set.of("frame.number", "frame.time_epoch"), context);
                    case "ip" -> copy(layer.getValue(), Set.of("ip.src", "ip.dst"), context);
                    case "ipv6" -> {
                        var v6 = new LinkedHashMap<String, List<String>>();
                        copy(layer.getValue(), Set.of("ipv6.src", "ipv6.dst"), v6);
                        context.put("ip.src", v6.getOrDefault("ipv6.src", List.of()));
                        context.put("ip.dst", v6.getOrDefault("ipv6.dst", List.of()));
                    }
                    case "udp" -> copy(layer.getValue(), Set.of("udp.srcport", "udp.dstport"), context);
                    default -> {
                    }
                }
            }
            var header = new LinkedHashMap<String, List<String>>();
            Map<String, List<String>> lastData = null;
            var lastHasPayload = false;
            for (var layer : layers) {
                var name = layer.getKey();
                if (name.endsWith("_raw")) {
                    // the byte dump of a layer, which -x writes before the layer itself
                    continue;
                }
                if (name.equals("sctp") && layer.getValue() instanceof JsonTree.Members sctp) {
                    for (var member : sctp) {
                        if (member.getValue() instanceof JsonTree.Members chunk && chunk.first("sctp.chunk_type") != null) {
                            var fields = new LinkedHashMap<>(context);
                            fields.putAll(header);
                            flatten(chunk, fields);
                            units.add(new Unit("sctp.chunk", fields));
                            // DATA, or I-DATA where the association negotiated interleaving (RFC 8260 section 2.1)
                            if ("0".equals(chunk.first("sctp.chunk_type")) || "64".equals(chunk.first("sctp.chunk_type"))) {
                                var data = new LinkedHashMap<>(fields);
                                units.add(new Unit("sctp.data", data));
                                lastData = data;
                                lastHasPayload = false;
                            }
                        } else if (member.getValue() instanceof String value && member.getKey().startsWith("sctp.")) {
                            header.computeIfAbsent(member.getKey(), _ -> new ArrayList<>()).add(value);
                        }
                    }
                } else if (name.equals("stun")) {
                    var fields = new LinkedHashMap<>(context);
                    flatten(layer.getValue(), fields);
                    units.add(new Unit("stun", fields));
                } else if (!FRAMING.contains(name) && !name.startsWith("_ws") && lastData != null && !lastHasPayload) {
                    flatten(layer.getValue(), lastData);
                    lastHasPayload = true;
                }
            }
        }
        return units;
    }

    /// {@return the problems tshark reports in the frames: malformed packets and expert information of warning
    /// severity or above, each with its frame, except the expert messages `allowed`}
    ///
    /// @param frames  the frames
    /// @param allowed the expert messages that are legitimate here, each with a reason the caller keeps
    public static List<String> problems(List<JsonTree.Members> frames, Set<String> allowed) {
        var problems = new ArrayList<String>();
        for (var layers : frames) {
            var number = "?";
            if (layers.first("frame") instanceof JsonTree.Members frame && frame.first("frame.number") instanceof String n) {
                number = n;
            }
            scan(layers, "frame " + number, allowed, problems);
        }
        return problems;
    }

    private static void scan(Object node, String frame, Set<String> allowed, List<String> problems) {
        // an object is a list of members too, so it is told apart first
        if (!(node instanceof JsonTree.Members) && node instanceof List<?> list) {
            list.forEach(element -> scan(element, frame, allowed, problems));
            return;
        }
        if (!(node instanceof JsonTree.Members members)) {
            return;
        }
        for (var member : members) {
            if (member.getKey().startsWith("_ws.malformed")) {
                problems.add(frame + ": malformed (" + member.getKey() + " " + render(member.getValue()) + ")");
            } else if (member.getKey().equals("_ws.expert") && member.getValue() instanceof JsonTree.Members expert) {
                var severity = expert.first("_ws.expert.severity") instanceof String s ? number(s).orElse(0L) : 0L;
                var message = expert.first("_ws.expert.message") instanceof String m ? m : render(expert);
                if (severity >= EXPERT_WARNING && !allowed.contains(message)) {
                    problems.add(frame + ": expert " + Long.toHexString(severity) + " " + message);
                }
            }
            scan(member.getValue(), frame, allowed, problems);
        }
    }

    private static String render(Object value) {
        return value instanceof String text ? text : String.valueOf(value);
    }

    private static void copy(Object layer, Set<String> names, Map<String, List<String>> into) {
        if (layer instanceof JsonTree.Members members) {
            for (var member : members) {
                if (names.contains(member.getKey()) && member.getValue() instanceof String value) {
                    into.computeIfAbsent(member.getKey(), _ -> new ArrayList<>()).add(value);
                }
            }
        }
    }

    /// Adds every leaf field under `node` to `into`, keeping repeated values in order.
    static void flatten(Object node, Map<String, List<String>> into) {
        // an object is a list of members too, so it is told apart first
        if (!(node instanceof JsonTree.Members) && node instanceof List<?> list) {
            list.forEach(element -> flatten(element, into));
            return;
        }
        if (!(node instanceof JsonTree.Members members)) {
            return;
        }
        for (var member : members) {
            if (member.getValue() instanceof String value) {
                into.computeIfAbsent(member.getKey(), _ -> new ArrayList<>()).add(value);
            } else if (!(member.getValue() instanceof JsonTree.Members) && member.getValue() instanceof List<?> values
                    && values.stream().allMatch(String.class::isInstance)) {
                var bytes = fieldBytes(member.getKey(), values);
                if (bytes.isPresent()) {
                    into.computeIfAbsent(BYTES + member.getKey().substring(0, member.getKey().length()
                            - "_raw".length()), _ -> new ArrayList<>()).add(bytes.get());
                    continue;
                }
                for (var value : values) {
                    into.computeIfAbsent(member.getKey(), _ -> new ArrayList<>()).add((String) value);
                }
            } else {
                flatten(member.getValue(), into);
            }
        }
    }

    /// {@return the bytes of a field as `-x` writes them, colon-separated, or empty when the member is no such entry}:
    /// a member named after the field and `_raw` whose value is the field's bytes in hexadecimal, then its offset,
    /// length, bit mask and type
    private static Optional<String> fieldBytes(String name, List<?> values) {
        if (!name.endsWith("_raw") || values.size() != 5 || !(values.getFirst() instanceof String hex)
                || !hex.matches("([0-9a-fA-F]{2})*")) {
            return Optional.empty();
        }
        for (var index = 1; index < values.size(); index++) {
            if (!((String) values.get(index)).matches("-?[0-9]+")) {
                return Optional.empty();
            }
        }
        var text = new StringBuilder();
        for (var index = 0; index < hex.length(); index += 2) {
            if (index > 0) {
                text.append(':');
            }
            text.append(hex, index, index + 2);
        }
        return Optional.of(text.toString().toLowerCase(java.util.Locale.ROOT));
    }

    /// {@return a unit's key, which its repetitions share: the sender and the STUN transaction id, the sender and the
    /// TSN of a DATA chunk, or the frame for anything else}
    ///
    /// @param unit the unit
    public static String key(Unit unit) {
        var sender = unit.first("ip.src").orElse("") + ":" + unit.first("udp.srcport")
                .or(() -> unit.first("sctp.srcport")).orElse("");
        return switch (unit.kind()) {
            case "stun" -> sender + "/" + unit.first("stun.id").orElse(unit.first("frame.number").orElse(""));
            case "sctp.data" -> sender + "/" + unit.first("sctp.data_tsn_raw").orElse(unit.first("frame.number")
                    .orElse(""));
            default -> unit.first("frame.number").orElse("") + "/" + unit.fields().hashCode();
        };
    }

    /// {@return a number in decimal or `0x` hexadecimal, empty when the text is neither}
    static Optional<Long> number(String text) {
        try {
            if (text.startsWith("0x") || text.startsWith("0X")) {
                return Optional.of(Long.parseUnsignedLong(text.substring(2), 16));
            }
            return Optional.of(Long.parseLong(text));
        } catch (NumberFormatException notANumber) {
            return Optional.empty();
        }
    }
}
