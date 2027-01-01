package com.github.auties00.parley.peer;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/// A reading of an SDP text written for the JSEP sequence rules from RFC 8866 alone, independent of Parley's own
/// parser (`com.github.auties00.parley.sdp`), so that a rule never judges a description through the code that wrote
/// it.
///
/// The reading keeps every line as written. A line is `<type>=<value>` (RFC 8866 section 5); a media section starts
/// at its `m=` line, whose fields are `<media> <port>[/<count>] <proto> <fmt> ...` (RFC 8866 section 5.14). Attributes
/// are `a=<name>[:<value>]` (RFC 8866 section 5.13). What the rules need beyond the lines is read here too: the
/// direction (RFC 3264 section 5.1, `sendrecv` when none is written), `a=rtpmap` (RFC 8866 section 6.6), `a=mid`
/// (RFC 5888 section 4), `a=group` (RFC 5888 section 5), `a=extmap` (RFC 8285 section 7), `a=msid` (RFC 8830
/// section 2) and the ICE credentials (RFC 8839 section 5.4).
///
/// @param text     the text as given
/// @param lines    every line, without its terminator
/// @param crlf     whether every line ends in CRLF, as the ABNF of RFC 8866 section 9 writes it
/// @param session  the session-level lines, before the first `m=` line
/// @param sections the media sections, in order
record JsepSdp(String text, List<Line> lines, boolean crlf, List<Line> session, List<Section> sections) {
    /// One line.
    ///
    /// @param type  the type character
    /// @param value what follows the `=`
    record Line(char type, String value) {
        /// {@return the attribute name of an `a=` line, or an empty string for another line}
        String attributeName() {
            if (type != 'a') {
                return "";
            }
            var colon = value.indexOf(':');
            return colon < 0 ? value : value.substring(0, colon);
        }

        /// {@return the attribute value of an `a=` line, empty for a property attribute or another line}
        Optional<String> attributeValue() {
            if (type != 'a') {
                return Optional.empty();
            }
            var colon = value.indexOf(':');
            return colon < 0 ? Optional.empty() : Optional.of(value.substring(colon + 1));
        }

        @Override
        public String toString() {
            return type + "=" + value;
        }
    }

    /// A codec as `a=rtpmap` names it: what RFC 3264 section 8.3.2 and RFC 9143 section 9.1.1 compare.
    ///
    /// @param name     the encoding name, lowercased (encoding names are case-insensitive, RFC 8866 section 6.6)
    /// @param clock    the clock rate
    /// @param channels the encoding parameters (channels for audio), `1` when absent (RFC 8866 section 6.6)
    record CodecId(String name, int clock, int channels) {
        @Override
        public String toString() {
            return name + "/" + clock + (channels == 1 ? "" : "/" + channels);
        }
    }

    /// One media section.
    ///
    /// @param media   the media type of the `m=` line
    /// @param port    its port
    /// @param proto   its protocol
    /// @param formats its formats, in order
    /// @param lines   the section's lines after the `m=` line
    record Section(String media, int port, String proto, List<String> formats, List<Line> lines) {
        /// {@return the values of the section's `a=<name>` lines, in order}
        List<String> attributes(String name) {
            var values = new ArrayList<String>();
            for (var line : lines) {
                if (line.type() == 'a' && line.attributeName().equals(name)) {
                    values.add(line.attributeValue().orElse(""));
                }
            }
            return values;
        }

        /// {@return the value of the section's first `a=<name>` line}
        Optional<String> attribute(String name) {
            var values = attributes(name);
            return values.isEmpty() ? Optional.empty() : Optional.of(values.getFirst());
        }

        /// {@return whether the section has an `a=<name>` line}
        boolean has(String name) {
            return !attributes(name).isEmpty();
        }

        /// {@return the section's `a=mid`, empty when it has none}
        Optional<String> mid() {
            return attribute("mid");
        }

        /// {@return whether the section carries `a=bundle-only` (RFC 9143 section 6)}
        boolean bundleOnly() {
            return has("bundle-only");
        }

        /// {@return whether the section is rejected or disabled: a zero port without `a=bundle-only`, since a
        /// bundle-only section has a zero port and is not rejected (RFC 3264 section 6, RFC 9143 sections 6, 7.3.3
        /// and 7.5.3)}
        boolean rejected() {
            return port == 0 && !bundleOnly();
        }

        /// {@return whether the section carries RTP: an audio or video section}
        boolean rtp() {
            return media.equals("audio") || media.equals("video");
        }

        /// {@return the codec of every format with an `a=rtpmap` line, by payload type, in the order of the lines}
        Map<String, CodecId> rtpmaps() {
            var map = new LinkedHashMap<String, CodecId>();
            for (var value : attributes("rtpmap")) {
                var space = value.indexOf(' ');
                if (space < 0) {
                    continue;
                }
                var parts = value.substring(space + 1).strip().split("/");
                if (parts.length < 2) {
                    continue;
                }
                try {
                    var channels = parts.length > 2 ? Integer.parseInt(parts[2].strip()) : 1;
                    map.putIfAbsent(value.substring(0, space),
                            new CodecId(parts[0].strip().toLowerCase(Locale.ROOT),
                                    Integer.parseInt(parts[1].strip()), channels));
                } catch (NumberFormatException ignored) {
                    // a line the grammar rule reports; the codec rules skip it
                }
            }
            return map;
        }

        /// {@return the `a=fmtp` parameters of every format that has them, by payload type}
        Map<String, String> fmtps() {
            var map = new LinkedHashMap<String, String>();
            for (var value : attributes("fmtp")) {
                var space = value.indexOf(' ');
                if (space > 0) {
                    map.putIfAbsent(value.substring(0, space), value.substring(space + 1).strip());
                }
            }
            return map;
        }

        /// {@return the `a=extmap` lines: id, direction (`sendrecv` when none is written) and the URI with its
        /// extension attributes, RFC 8285 section 7}
        List<Extmap> extmaps() {
            var result = new ArrayList<Extmap>();
            for (var value : attributes("extmap")) {
                var space = value.indexOf(' ');
                if (space < 0) {
                    continue;
                }
                var head = value.substring(0, space);
                var slash = head.indexOf('/');
                try {
                    var id = Integer.parseInt(slash < 0 ? head : head.substring(0, slash));
                    var direction = slash < 0 ? "sendrecv" : head.substring(slash + 1);
                    result.add(new Extmap(id, direction, value.substring(space + 1).strip()));
                } catch (NumberFormatException ignored) {
                    // a line the grammar rule reports
                }
            }
            return result;
        }
    }

    /// An `a=extmap` line.
    ///
    /// @param id        the local identifier
    /// @param direction the direction qualifier, `sendrecv` when none is written
    /// @param extension the URI and its extension attributes, as written
    record Extmap(int id, String direction, String extension) {
        /// {@return the URI alone}
        String uri() {
            var space = extension.indexOf(' ');
            return space < 0 ? extension : extension.substring(0, space);
        }
    }

    /// {@return the reading of an SDP text}
    ///
    /// @param text the text
    static JsepSdp parse(String text) {
        var lines = new ArrayList<Line>();
        var crlf = true;
        var start = 0;
        while (start < text.length()) {
            var end = text.indexOf('\n', start);
            String raw;
            if (end < 0) {
                raw = text.substring(start);
                crlf = false;
                start = text.length();
            } else {
                raw = text.substring(start, end);
                start = end + 1;
                if (raw.endsWith("\r")) {
                    raw = raw.substring(0, raw.length() - 1);
                } else {
                    crlf = false;
                }
            }
            lines.add(raw.length() >= 2 && raw.charAt(1) == '=' ? new Line(raw.charAt(0), raw.substring(2))
                    : new Line('?', raw));
        }
        var session = new ArrayList<Line>();
        var sections = new ArrayList<Section>();
        String media = null;
        var port = 0;
        String proto = null;
        List<String> formats = null;
        List<Line> current = null;
        for (var line : lines) {
            if (line.type() == 'm') {
                if (media != null) {
                    sections.add(new Section(media, port, proto, formats, List.copyOf(current)));
                }
                var fields = line.value().split(" ");
                media = fields[0];
                port = fields.length > 1 ? port(fields[1]) : -1;
                proto = fields.length > 2 ? fields[2] : "";
                formats = fields.length > 3 ? List.of(fields).subList(3, fields.length) : List.of();
                current = new ArrayList<>();
            } else if (media == null) {
                session.add(line);
            } else {
                current.add(line);
            }
        }
        if (media != null) {
            sections.add(new Section(media, port, proto, formats, List.copyOf(current)));
        }
        return new JsepSdp(text, List.copyOf(lines), crlf, List.copyOf(session), List.copyOf(sections));
    }

    private static int port(String field) {
        var slash = field.indexOf('/');
        try {
            return Integer.parseInt(slash < 0 ? field : field.substring(0, slash));
        } catch (NumberFormatException exception) {
            return -1;
        }
    }

    /// {@return the value of the first session-level line of a type}
    Optional<String> sessionLine(char type) {
        for (var line : session) {
            if (line.type() == type) {
                return Optional.of(line.value());
            }
        }
        return Optional.empty();
    }

    /// {@return the values of the session-level `a=<name>` lines, in order}
    List<String> sessionAttributes(String name) {
        var values = new ArrayList<String>();
        for (var line : session) {
            if (line.type() == 'a' && line.attributeName().equals(name)) {
                values.add(line.attributeValue().orElse(""));
            }
        }
        return values;
    }

    /// {@return the `o=` fields: username, sess-id, sess-version, nettype, addrtype, unicast-address (RFC 8866
    /// section 5.2), or an empty list when the line is missing or short}
    List<String> origin() {
        var value = sessionLine('o');
        if (value.isEmpty()) {
            return List.of();
        }
        var fields = value.get().split(" ");
        return fields.length == 6 ? List.of(fields) : List.of();
    }

    /// {@return the `<sess-version>` of the `o=` line, or `-1` when it cannot be read}
    long sessionVersion() {
        var origin = origin();
        if (origin.isEmpty()) {
            return -1;
        }
        try {
            return Long.parseLong(origin.get(2));
        } catch (NumberFormatException exception) {
            return -1;
        }
    }

    /// {@return the identification-tag lists of the session's `a=group:BUNDLE` lines (RFC 5888 section 5)}
    List<List<String>> bundleGroups() {
        var groups = new ArrayList<List<String>>();
        for (var value : sessionAttributes("group")) {
            var fields = value.strip().split(" ");
            if (fields.length > 0 && fields[0].equals("BUNDLE")) {
                groups.add(List.of(fields).subList(1, fields.length));
            }
        }
        return groups;
    }

    /// {@return the BUNDLE group holding `mid`, empty when none does}
    Optional<List<String>> groupOf(String mid) {
        for (var group : bundleGroups()) {
            if (group.contains(mid)) {
                return Optional.of(group);
            }
        }
        return Optional.empty();
    }

    /// {@return the section of `mid`, empty when none has it}
    Optional<Section> section(String mid) {
        for (var section : sections) {
            if (section.mid().filter(mid::equals).isPresent()) {
                return Optional.of(section);
            }
        }
        return Optional.empty();
    }

    /// {@return the direction of a section: its own direction attribute, else the session's, else `sendrecv`
    /// (RFC 3264 section 5.1)}
    String direction(Section section) {
        for (var name : List.of("sendrecv", "sendonly", "recvonly", "inactive")) {
            if (section.has(name)) {
                return name;
            }
        }
        for (var name : List.of("sendrecv", "sendonly", "recvonly", "inactive")) {
            if (!sessionAttributes(name).isEmpty()) {
                return name;
            }
        }
        return "sendrecv";
    }

    /// {@return the ICE username fragment that applies to a section: its own `a=ice-ufrag`, else the session's,
    /// else that of the first section of its BUNDLE group that has one (RFC 8839 section 5.4, RFC 9143 section
    /// 7.1.3), or an empty string}
    String ufrag(Section section) {
        return inherited(section, "ice-ufrag");
    }

    /// {@return the ICE password that applies to a section, read as [#ufrag(Section)] reads the fragment}
    String pwd(Section section) {
        return inherited(section, "ice-pwd");
    }

    /// {@return the value of the first `a=<name>` line that applies to a section, read as [#ufrag(Section)] reads the
    /// fragment, or an empty string}
    String inherited(Section section, String name) {
        var all = inheritedAll(section, name);
        return all.isEmpty() ? "" : all.getFirst();
    }

    /// {@return the values of the `a=<name>` lines that apply to a section: its own, else the session's, else those
    /// of the first section of its BUNDLE group that has any (RFC 8866 section 5.13, RFC 9143 section 7.1.3)}
    List<String> inheritedAll(Section section, String name) {
        var own = section.attributes(name);
        if (!own.isEmpty()) {
            return own;
        }
        var shared = sessionAttributes(name);
        if (!shared.isEmpty()) {
            return shared;
        }
        var mid = section.mid();
        if (mid.isPresent()) {
            for (var group : bundleGroups()) {
                if (group.contains(mid.get())) {
                    for (var tag : group) {
                        var other = section(tag);
                        if (other.isPresent() && other.get().has(name)) {
                            return other.get().attributes(name);
                        }
                    }
                }
            }
        }
        return List.of();
    }

    /// {@return the stream ids of a section's `a=msid` lines, without the `-` of a track in no stream (RFC 8830
    /// section 2, W3C `createOffer`)}
    java.util.Set<String> msidStreams(Section section) {
        var streams = new java.util.HashSet<String>();
        for (var value : section.attributes("msid")) {
            var stream = value.strip().split(" ")[0];
            if (!stream.equals("-")) {
                streams.add(stream);
            }
        }
        return streams;
    }

    /// {@return the reverse of an SDP direction, what the other side does (RFC 3264 section 6.1)}
    static String reverse(String direction) {
        return switch (direction) {
            case "sendonly" -> "recvonly";
            case "recvonly" -> "sendonly";
            default -> direction;
        };
    }

    /// {@return the SDP direction that sends when both `a` and `b` send and receives when both receive}
    static String intersect(String a, String b) {
        return of(sends(a) && sends(b), receives(a) && receives(b));
    }

    /// {@return whether a direction sends}
    static boolean sends(String direction) {
        return direction.equals("sendrecv") || direction.equals("sendonly");
    }

    /// {@return whether a direction receives}
    static boolean receives(String direction) {
        return direction.equals("sendrecv") || direction.equals("recvonly");
    }

    /// {@return the direction that sends and receives as told}
    static String of(boolean send, boolean receive) {
        if (send) {
            return receive ? "sendrecv" : "sendonly";
        }
        return receive ? "recvonly" : "inactive";
    }

    /// {@return the problems of the text under the line grammar and order of RFC 8866 sections 5 and 9: lines of
    /// `<type>=<value>` with a lowercase type letter, each ended by CRLF, the session-level lines in the order
    /// `v o s i? u? e* p* c? b* (t r* z?)+ k? a*`, then media sections of `m i? c* b* k? a*`}
    List<String> grammarProblems() {
        var problems = new ArrayList<String>();
        if (!crlf) {
            problems.add("a line does not end in CRLF");
        }
        for (var line : lines) {
            if (line.type() < 'a' || line.type() > 'z') {
                problems.add("not a <type>=<value> line: \"" + line.value() + "\"");
            }
        }
        checkOrder(session, "vosiuepcbtrzka", "session", problems);
        if (session.isEmpty() || session.getFirst().type() != 'v') {
            problems.add("the description does not start with v=");
        }
        for (var required : "ost".toCharArray()) {
            if (session.stream().noneMatch(line -> line.type() == required)) {
                problems.add("the session has no " + required + "= line");
            }
        }
        for (var index = 0; index < sections.size(); index++) {
            checkOrder(sections.get(index).lines(), "icbka", "media section " + index, problems);
        }
        return problems;
    }

    /// Checks that the lines' types follow an order, a type of the order repeating only where RFC 8866 lets it;
    /// the time description (`t r z`) may repeat as a whole.
    private static void checkOrder(List<Line> lines, String order, String where, List<String> problems) {
        var position = 0;
        for (var line : lines) {
            var at = order.indexOf(line.type());
            if (at < 0) {
                problems.add(where + ": a " + line.type() + "= line, which RFC 8866 does not place there");
                continue;
            }
            var repeatsTime = line.type() == 't' && position <= order.indexOf('z') && position >= order.indexOf('t');
            if (at < position && !repeatsTime) {
                problems.add(where + ": " + line + " after a line RFC 8866 places after it");
            }
            position = Math.max(position, at);
        }
    }
}
