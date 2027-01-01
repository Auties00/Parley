package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.sdp.abnf.AbnfNode;
import com.github.auties00.parley.harness.sdp.abnf.UnboundRuleException;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/// A second reader of session description lines, independent of Parley's: it reads each value from the derivation of
/// the line under the RFC's own ABNF ([SdpGrammar]), taking each field from the node of the rule that defines it
/// (`payload-type`, `encoding-name`, `rel-addr`, ...).
///
/// A reading is a map of named fields, every value text: numbers in canonical decimal (`007` reads `7`), a token the
/// RFC grammar matches without regard to case (a candidate's transport and type, a hash function, a setup role) in
/// lower case, a fingerprint in upper case, a key in hexadecimal, a list joined by the separator its key names. Field
/// names are the harness's own, shared with [ParleySdpReading], which reads the same fields from Parley's records.
public final class SecondSdpReader {
    /// The property attributes: no value, so their reading is the attribute name alone (`name`), which tells a
    /// direction attribute from another.
    static final Set<String> FLAGS = Set.of("extmap-allow-mixed", "ice-lite", "end-of-candidates", "rtcp-mux",
            "rtcp-mux-only", "rtcp-rsize", "cryptex", "bundle-only", "sendrecv", "sendonly", "recvonly", "inactive");

    /// The attributes Parley types, the ones this reader reads; any other is outside the comparison.
    static final Set<String> TYPED = Set.of("rtpmap", "fmtp", "rtcp-fb", "extmap", "extmap-allow-mixed", "ssrc",
            "ssrc-group", "msid", "mid", "group", "rid", "simulcast", "ice-ufrag", "ice-pwd", "ice-options", "ice-lite",
            "candidate", "end-of-candidates", "fingerprint", "setup", "tls-id", "rtcp-mux", "rtcp-mux-only",
            "rtcp-rsize", "rtcp", "sctp-port", "max-message-size", "crypto", "cryptex", "sendrecv", "sendonly",
            "recvonly", "inactive", "bundle-only", "ptime", "maxptime", "ice-pacing", "remote-candidates");

    private final SdpGrammar grammar;

    /// Creates a reader over `grammar`.
    public SecondSdpReader(SdpGrammar grammar) {
        this.grammar = grammar;
    }

    /// What the reader made of a line.
    public sealed interface Reading {
        /// The grammar accepts the line; `fields` are its values.
        record Accepted(Map<String, String> fields) implements Reading {
        }

        /// The grammar rejects the line.
        record Rejected(String why) implements Reading {
        }

        /// The grammar cannot decide.
        record Undecided(String why) implements Reading {
        }
    }

    /// {@return the reading of an `a=` line, given without its line end; for an attribute outside [#TYPED], an
    /// accepted reading has no fields, and for a property attribute ([#FLAGS]) it has its name}
    ///
    /// @param line the line, such as `a=rtpmap:111 opus/48000/2`
    public Reading readAttribute(String line) {
        try {
            var findings = grammar.checkLine(line);
            if (!findings.isEmpty()) {
                var undecided = findings.stream().filter(finding -> finding.kind() == SdpGrammar.Kind.UNDECIDED)
                        .findFirst();
                if (undecided.isPresent()) {
                    return new Reading.Undecided(undecided.get().reason());
                }
                return new Reading.Rejected(findings.getFirst().rule() + ": " + findings.getFirst().reason());
            }
            var text = line.substring(2);
            var colon = text.indexOf(':');
            var name = colon < 0 ? text : text.substring(0, colon);
            var value = colon < 0 ? "" : text.substring(colon + 1);
            return new Reading.Accepted(fields(name, text, value, line));
        } catch (UnboundRuleException exception) {
            return new Reading.Undecided(exception.getMessage());
        }
    }

    /// {@return the reading of a non-attribute line (`o=`, `b=`, `c=`, `m=`), given without its line end; an
    /// accepted reading of another type has no fields}
    ///
    /// @param line the line
    public Reading readField(String line) {
        try {
            var findings = grammar.checkLine(line);
            if (!findings.isEmpty()) {
                return findings.getFirst().kind() == SdpGrammar.Kind.UNDECIDED
                        ? new Reading.Undecided(findings.getFirst().reason())
                        : new Reading.Rejected(findings.getFirst().rule() + ": " + findings.getFirst().reason());
            }
            var fields = new LinkedHashMap<String, String>();
            var rule = switch (line.charAt(0)) {
                case 'o' -> "origin-field";
                case 'b' -> "bandwidth-field";
                case 'c' -> "connection-field";
                case 'm' -> "media-field";
                default -> null;
            };
            if (rule != null) {
                var tree = tree("rfc8866", rule, line + "\r\n");
                switch (line.charAt(0)) {
                    case 'o' -> {
                        fields.put("username", text(tree, "username"));
                        fields.put("sessionId", text(tree, "sess-id"));
                        fields.put("sessionVersion", text(tree, "sess-version"));
                        fields.put("networkType", text(tree, "nettype"));
                        fields.put("addressType", text(tree, "addrtype"));
                        fields.put("address", text(tree, "unicast-address"));
                    }
                    case 'b' -> {
                        fields.put("type", text(tree, "bwtype"));
                        fields.put("value", number(text(tree, "bandwidth")));
                    }
                    case 'c' -> fields.put("address", text(tree, "connection-address"));
                    case 'm' -> {
                        fields.put("media", text(tree, "media"));
                        fields.put("port", number(text(tree, "port")));
                        fields.put("protocol", text(tree, "proto"));
                        fields.put("formats", join(tree.findAll("fmt"), " "));
                    }
                    default -> {
                    }
                }
            }
            return new Reading.Accepted(fields);
        } catch (UnboundRuleException exception) {
            return new Reading.Undecided(exception.getMessage());
        }
    }

    /// {@return the fields of an attribute the grammar accepts}
    private Map<String, String> fields(String name, String text, String value, String line) {
        var fields = new LinkedHashMap<String, String>();
        if (!TYPED.contains(name)) {
            return fields;
        }
        if (FLAGS.contains(name)) {
            fields.put("name", name);
            return fields;
        }
        switch (name) {
            case "rtpmap" -> {
                var tree = tree("rfc8866", "rtpmap-value", value);
                fields.put("pt", number(text(tree, "payload-type")));
                fields.put("encoding", text(tree, "encoding-name"));
                fields.put("clock", number(text(tree, "clock-rate")));
                fields.put("channels", tree.find("encoding-params").map(node -> number(node.text())).orElse(""));
            }
            case "fmtp" -> {
                var tree = tree("rfc8866", "fmtp-value", value);
                fields.put("pt", number(text(tree, "fmt")));
                fields.put("parameters", text(tree, "format-specific-params"));
            }
            case "rtcp-fb" -> {
                var tree = tree("rfc4585", "rtcp-fb-syntax", line + "\r\n");
                var pt = text(tree, "rtcp-fb-pt");
                fields.put("pt", pt.equals("*") ? "*" : number(pt));
                var feedback = text(tree, "rtcp-fb-val");
                var space = feedback.indexOf(' ');
                fields.put("type", space < 0 ? feedback : feedback.substring(0, space));
                fields.put("parameter", space < 0 ? "" : feedback.substring(space + 1));
            }
            case "extmap" -> {
                var tree = tree("rfc8285", "extmap-value", text);
                var entry = text(tree, "mapentry").substring("extmap:".length());
                var slash = entry.indexOf('/');
                fields.put("id", number(slash < 0 ? entry : entry.substring(0, slash)));
                fields.put("direction", slash < 0 ? "" : entry.substring(slash + 1).toLowerCase(Locale.ROOT));
                fields.put("uri", text(tree, "extensionname"));
                fields.put("attributes", tree.find("extensionattributes").map(AbnfNode::text).orElse(""));
            }
            case "ssrc" -> {
                var tree = tree("rfc5576", "ssrc-attr", text);
                fields.put("ssrc", number(text(tree, "ssrc-id")));
                var attribute = tree.childrenNamed("attribute").getFirst();
                fields.put("attribute", text(attribute, "attribute-name"));
                fields.put("value", attribute.find("attribute-value").map(AbnfNode::text).orElse(""));
            }
            case "ssrc-group" -> {
                var tree = tree("rfc5576", "ssrc-group-attr", text);
                fields.put("semantics", text(tree, "semantics"));
                fields.put("ssrcs", tree.findAll("ssrc-id").stream().map(node -> number(node.text()))
                        .reduce((a, b) -> a + " " + b).orElse(""));
            }
            case "msid" -> {
                var tree = tree("rfc8830", "msid-value", value);
                fields.put("stream", text(tree, "msid-id"));
                fields.put("track", tree.find("msid-appdata").map(AbnfNode::text).orElse(""));
            }
            case "mid" -> fields.put("id", text(tree("rfc5888", "mid-attribute", line), "identification-tag"));
            case "group" -> {
                var tree = tree("rfc5888", "group-attribute", line);
                fields.put("semantics", text(tree, "semantics"));
                fields.put("mids", join(tree.findAll("identification-tag"), " "));
            }
            case "rid" -> {
                var tree = tree("rfc8851", "rid-syntax", line);
                fields.put("id", text(tree, "rid-id"));
                fields.put("direction", text(tree, "rid-dir"));
                var formats = new ArrayList<String>();
                tree.find("rid-fmt-list").ifPresent(list -> list.findAll("fmt")
                        .forEach(node -> formats.add(number(node.text()))));
                fields.put("pts", String.join(",", formats));
                var restrictions = new ArrayList<String>();
                for (var parameter : tree.findAll("rid-param")) {
                    var restriction = parameter.text();
                    restrictions.add(restriction.indexOf('=') < 0 ? restriction + "=" : restriction);
                }
                fields.put("restrictions", String.join(";", restrictions));
            }
            case "simulcast" -> {
                var tree = tree("rfc8853", "sc-value", value);
                fields.put("send", tree.find("sc-send").map(SecondSdpReader::streams).orElse(""));
                fields.put("receive", tree.find("sc-recv").map(SecondSdpReader::streams).orElse(""));
            }
            case "ice-ufrag" -> fields.put("ufrag", text(tree("rfc8839", "ice-ufrag-att", text), "ufrag"));
            case "ice-pwd" -> fields.put("password", text(tree("rfc8839", "ice-pwd-att", text), "password"));
            case "ice-options" -> fields.put("options", join(tree("rfc8839", "ice-options", text)
                    .findAll("ice-option-tag"), " "));
            case "ice-pacing" -> fields.put("milliseconds",
                    number(text(tree("rfc8839", "ice-pacing-att", text), "pacing-value")));
            case "candidate" -> fields.putAll(candidate(text));
            case "remote-candidates" -> {
                var tree = tree("rfc8839", "remote-candidate-att", text);
                var candidates = new ArrayList<String>();
                for (var candidate : tree.findAll("remote-candidate")) {
                    candidates.add(number(text(candidate, "component-id")) + " "
                            + text(candidate, "connection-address") + " " + number(text(candidate, "port")));
                }
                fields.put("candidates", String.join(",", candidates));
            }
            case "fingerprint" -> {
                var tree = tree("rfc8122", "fingerprint-attribute", text);
                fields.put("hash", text(tree, "hash-func").toLowerCase(Locale.ROOT));
                fields.put("fingerprint", text(tree, "fingerprint").toUpperCase(Locale.ROOT));
            }
            case "setup" -> fields.put("role", text(tree("rfc4145", "setup-attr", line), "role")
                    .toLowerCase(Locale.ROOT));
            case "tls-id" -> fields.put("id", text(tree("rfc8842", "tls-id-value", value), "tls-id-value"));
            case "rtcp" -> {
                var tree = tree("rfc3605", "rtcp-attribute", line + "\r\n");
                var port = text(tree, "port");
                fields.put("port", number(port));
                var rest = value.substring(value.indexOf(port) + port.length());
                fields.put("connection", rest.strip());
            }
            case "sctp-port" -> fields.put("port", number(text(tree("rfc8841", "sctp-port-value", value),
                    "sctp-port-value")));
            case "max-message-size" -> fields.put("size", number(text(tree("rfc8841", "max-message-size-value",
                    value), "max-message-size-value")));
            case "crypto" -> fields.putAll(crypto(line));
            case "ptime", "maxptime" -> fields.put("milliseconds", value.contains(".") ? value : number(value));
            default -> throw new IllegalStateException("no reading of " + name);
        }
        return fields;
    }

    /// {@return the fields of a candidate value, `candidate:...`, read by RFC 8839, or RFC 6544 for TCP}
    Map<String, String> candidate(String text) {
        var module = SdpGrammar.candidateModule(text);
        var tree = tree(module, "candidate-attribute", text);
        var fields = new LinkedHashMap<String, String>();
        fields.put("foundation", text(tree, "foundation"));
        fields.put("component", number(text(tree, "component-id")));
        fields.put("transport", module.equals("rfc6544") ? "tcp" : text(tree, "transport").toLowerCase(Locale.ROOT));
        fields.put("priority", number(text(tree, "priority")));
        fields.put("address", tree.childrenNamed("connection-address").getFirst().text());
        fields.put("port", number(tree.childrenNamed("port").getFirst().text()));
        fields.put("type", text(tree, "candidate-types").toLowerCase(Locale.ROOT));
        fields.put("raddr", tree.find("rel-addr").map(node -> text(node, "connection-address")).orElse(""));
        fields.put("rport", tree.find("rel-port").map(node -> number(text(node, "port"))).orElse(""));
        var tcpType = tree.find("tcp-type").map(node -> node.text().toLowerCase(Locale.ROOT));
        var ufrag = "";
        // RFC 8839 writes an extension as a name and a value; the extensions after the type are pairs in order
        var names = tree.findAll("extension-att-name");
        var values = tree.findAll("extension-att-value");
        for (var i = 0; i < names.size() && i < values.size(); i++) {
            if (names.get(i).text().equals("ufrag") && ufrag.isEmpty()) {
                ufrag = values.get(i).text();
            }
            if (tcpType.isEmpty() && names.get(i).text().equalsIgnoreCase("tcptype")) {
                tcpType = Optional.of(values.get(i).text().toLowerCase(Locale.ROOT));
            }
        }
        fields.put("tcptype", tcpType.orElse(""));
        fields.put("ufrag", ufrag);
        return fields;
    }

    /// {@return the fields of an `a=crypto` line read by RFC 4568's SRTP grammar}
    private Map<String, String> crypto(String line) {
        var tree = tree("rfc4568srtp", "crypto-attribute", line);
        var fields = new LinkedHashMap<String, String>();
        fields.put("tag", number(text(tree, "tag")));
        fields.put("suite", text(tree, "crypto-suite"));
        var keys = tree.findAll("key-param");
        fields.put("keys", Integer.toString(keys.size()));
        var key = keys.getFirst();
        fields.put("method", text(key, "key-method").toLowerCase(Locale.ROOT));
        var salt = text(key, "key-salt");
        String material;
        try {
            material = HexFormat.of().formatHex(Base64.getDecoder().decode(salt));
        } catch (IllegalArgumentException exception) {
            material = "undecodable:" + salt;
        }
        fields.put("key", material);
        fields.put("lifetime", key.find("lifetime").map(node -> {
            var lifetime = node.text();
            return lifetime.startsWith("2^") ? BigInteger.TWO.pow(Integer.parseInt(lifetime.substring(2))).toString()
                    : number(lifetime);
        }).orElse(""));
        fields.put("mki", key.find("mki").map(node -> number(text(node, "mki-value")) + ":"
                + number(text(node, "mki-length"))).orElse(""));
        fields.put("parameters", join(tree.findAll("session-param"), " "));
        return fields;
    }

    /// {@return the streams of `sc-send` or `sc-recv`: alternatives joined by `,`, streams by `;`, paused as `~`}
    private static String streams(AbnfNode direction) {
        var streams = new ArrayList<String>();
        for (var alternatives : direction.findAll("sc-alt-list")) {
            streams.add(join(alternatives.findAll("sc-id"), ","));
        }
        return String.join(";", streams);
    }

    private AbnfNode tree(String module, String rule, String input) {
        return grammar.parse(module, rule, input).orElseThrow(() -> new IllegalStateException(
                "the grammar accepted the line but has no derivation of " + module + ":" + rule + ": " + input));
    }

    private static String text(AbnfNode tree, String rule) {
        return tree.textOf(rule).orElseThrow(() -> new IllegalStateException("no " + rule + " in " + tree));
    }

    private static String join(List<AbnfNode> nodes, String separator) {
        return String.join(separator, nodes.stream().map(AbnfNode::text).toList());
    }

    /// {@return a run of digits in canonical decimal}
    static String number(String digits) {
        return digits.chars().allMatch(Character::isDigit) && !digits.isEmpty()
                ? new BigInteger(digits).toString() : digits;
    }
}
