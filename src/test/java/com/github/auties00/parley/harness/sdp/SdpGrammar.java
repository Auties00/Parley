package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.sdp.abnf.Abnf;
import com.github.auties00.parley.harness.sdp.abnf.AbnfNode;
import com.github.auties00.parley.harness.sdp.abnf.UnboundRuleException;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/// The grammar oracle of session descriptions: whether a description, a line, a candidate or a STUN or TURN URI is
/// what the RFCs' ABNF allows, judged by [Abnf] over the grammars copied from the RFC texts.
///
/// A description is checked whole against RFC 8866's `session-description` (line order, CRLF line ends, the fields of
/// every line), and each of its lines on its own, so a finding names the line. A line is checked against the RFC 8866
/// rule of its type and, for an `a=` line, the rule the defining RFC gives its attribute (`sdp-attributes.tsv`). Two
/// MUSTs of RFC 8839 section 5.1 that the ABNF leaves to prose are checked on candidates too: `raddr` and `rport` in
/// their place for a reflexive or relayed candidate, and neither for a host candidate.
///
/// A finding is [Kind#REJECTED] when the grammar decides against the text and [Kind#UNDECIDED] when deciding needs a
/// rule the grammar does not hold (the RFC 5322 address of an `e=` line); an undecided line is never a pass.
public final class SdpGrammar {
    /// The RFC 8866 rule of each line type.
    private static final Map<Character, String> FIELDS = Map.ofEntries(Map.entry('v', "version-field"),
            Map.entry('o', "origin-field"), Map.entry('s', "session-name-field"),
            Map.entry('i', "information-field"), Map.entry('u', "uri-field"), Map.entry('e', "email-field"),
            Map.entry('p', "phone-field"), Map.entry('c', "connection-field"), Map.entry('b', "bandwidth-field"),
            Map.entry('t', "time-field"), Map.entry('r', "repeat-field"), Map.entry('z', "zone-field"),
            Map.entry('k', "key-field"), Map.entry('a', "attribute-field"), Map.entry('m', "media-field"));

    /// The candidate types RFC 8839 section 5.1 requires `raddr` and `rport` for.
    private static final Set<String> RELATED = Set.of("srflx", "prflx", "relay");

    /// The text of RFC 8839 section 5.1 the two prose checks come from.
    static final String RELATED_RULE = "RFC 8839 section 5.1: <rel-addr> and <rel-port> MUST be present for server-"
            + "reflexive, peer-reflexive, and relayed candidates; for a host candidate they MUST be omitted";

    private static volatile SdpGrammar shared;

    private final Abnf abnf;
    private final Map<String, AttributeRule> attributes;

    private SdpGrammar(Abnf abnf, Map<String, AttributeRule> attributes) {
        this.abnf = abnf;
        this.attributes = attributes;
    }

    /// {@return the oracle, built once per JVM}
    public static SdpGrammar load() {
        var current = shared;
        if (current == null) {
            synchronized (SdpGrammar.class) {
                current = shared;
                if (current == null) {
                    current = new SdpGrammar(Abnf.load(), readAttributes());
                    shared = current;
                }
            }
        }
        return current;
    }

    /// {@return the grammars}
    public Abnf abnf() {
        return abnf;
    }

    /// {@return the attribute rules by name}
    public Map<String, AttributeRule> attributeRules() {
        return attributes;
    }

    /// What a finding says.
    public enum Kind {
        /// The grammar rejects the text.
        REJECTED,
        /// The grammar cannot decide: a rule it needs is not held.
        UNDECIDED
    }

    /// One problem.
    ///
    /// @param line   the line number in the description, from 1, or 0 for the description as a whole
    /// @param text   the line or the text checked
    /// @param rule   the rule that rejected it, as `<module>:<rule>`, or the prose rule
    /// @param kind   rejected or undecided
    /// @param reason a short description
    public record Finding(int line, String text, String rule, Kind kind, String reason) {
        @Override
        public String toString() {
            return (line > 0 ? "line " + line + ": " : "") + kind.name().toLowerCase(Locale.ROOT) + " by " + rule
                    + " (" + reason + "): " + text;
        }
    }

    /// The grammar of one attribute.
    ///
    /// @param name   the attribute name
    /// @param form   what the rule matches
    /// @param module the module of the rule, or `-` for a flag
    /// @param rule   the rule, or `-` for a flag
    /// @param source where the rule comes from
    public record AttributeRule(String name, Form form, String module, String rule, String source) {
    }

    /// What an attribute rule matches.
    public enum Form {
        /// The text after `a=`.
        FULL,
        /// The text after `<name>:`.
        VALUE,
        /// The whole line, `a=` included.
        LINE,
        /// The whole line with its CRLF.
        LINE_CRLF,
        /// Nothing: a property attribute has no colon and no value.
        FLAG
    }

    /// {@return the findings of a whole description; empty when the grammar accepts it}
    ///
    /// @param sdp the description as it would be sent
    public List<Finding> checkDescription(String sdp) {
        var findings = new ArrayList<Finding>();
        try {
            if (!abnf.matches("rfc8866", "session-description", sdp)) {
                findings.add(new Finding(0, firstLines(sdp), "rfc8866:session-description", Kind.REJECTED,
                        wholeReason(sdp)));
            }
        } catch (UnboundRuleException exception) {
            findings.add(new Finding(0, firstLines(sdp), "rfc8866:session-description", Kind.UNDECIDED,
                    exception.getMessage()));
        }
        var number = 0;
        for (var line : sdp.split("\r?\n", -1)) {
            number++;
            if (line.isEmpty()) {
                continue;
            }
            for (var finding : checkLine(line)) {
                findings.add(new Finding(number, finding.text(), finding.rule(), finding.kind(), finding.reason()));
            }
        }
        return findings;
    }

    /// The line each type stands for in a skeleton: a line its RFC 8866 field rule accepts.
    private static final Map<Character, String> SKELETON = Map.ofEntries(Map.entry('v', "v=0"),
            Map.entry('o', "o=- 0 0 IN IP4 0.0.0.0"), Map.entry('s', "s=-"), Map.entry('i', "i=-"),
            Map.entry('u', "u=x"), Map.entry('p', "p=+1 2"), Map.entry('c', "c=IN IP4 0.0.0.0"),
            Map.entry('b', "b=AS:1"), Map.entry('t', "t=0 0"), Map.entry('r', "r=1 1 1"),
            Map.entry('z', "z=1111111111 1"), Map.entry('k', "k=prompt"), Map.entry('a', "a=x"),
            Map.entry('m', "m=audio 9 RTP/AVP 0"));

    private final Map<String, List<Finding>> lineCache = new java.util.concurrent.ConcurrentHashMap<>();
    private final Map<String, Boolean> skeletonCache = new java.util.concurrent.ConcurrentHashMap<>();

    /// {@return the findings of [#checkDescription(String)], computed from cached checks of its lines and of its
    /// skeleton}
    ///
    /// The description grammar is a sequence of fields, each the rule of its line type from the type letter to the
    /// CRLF, and no field can hold a line break, so a description is accepted exactly when each line is accepted by
    /// the field rule of its type and the sequence of types is: the skeleton, each line replaced by a line its type's
    /// rule accepts, decides the latter. A description with an `e=` line, which needs RFC 5322, is checked whole.
    ///
    /// @param sdp the description
    public List<Finding> checkDescriptionCached(String sdp) {
        var lines = sdp.split("\r?\n", -1);
        var skeleton = new StringBuilder();
        var exact = !sdp.endsWith("\r\n") || sdp.replace("\r\n", "").indexOf('\n') >= 0;
        for (var line : lines) {
            if (line.isEmpty()) {
                continue;
            }
            var stand = line.length() >= 2 && line.charAt(1) == '=' ? SKELETON.get(line.charAt(0)) : null;
            if (stand == null) {
                exact = true;
                break;
            }
            skeleton.append(stand).append("\r\n");
        }
        if (exact) {
            return checkDescription(sdp);
        }
        var findings = new ArrayList<Finding>();
        var accepted = skeletonCache.computeIfAbsent(skeleton.toString(),
                text -> abnf.matches("rfc8866", "session-description", text));
        if (!accepted) {
            findings.add(new Finding(0, firstLines(sdp), "rfc8866:session-description", Kind.REJECTED,
                    "the lines are not in the order the description grammar allows"));
        }
        var number = 0;
        for (var line : lines) {
            number++;
            if (line.isEmpty()) {
                continue;
            }
            for (var finding : checkLineCached(line)) {
                findings.add(new Finding(number, finding.text(), finding.rule(), finding.kind(), finding.reason()));
            }
        }
        return findings;
    }

    /// {@return the findings of [#checkLine(String)], cached by line}
    public List<Finding> checkLineCached(String line) {
        return lineCache.computeIfAbsent(line, text -> List.copyOf(checkLine(text)));
    }

    /// {@return why a description that fails as a whole fails, as far as the line ends tell}
    private static String wholeReason(String sdp) {
        if (!sdp.endsWith("\r\n")) {
            return "it does not end with CRLF";
        }
        if (sdp.replace("\r\n", "").indexOf('\n') >= 0) {
            return "a line ends with LF alone";
        }
        return "the lines are not in the order or form the description grammar allows";
    }

    private static String firstLines(String sdp) {
        var shown = sdp.length() > 80 ? sdp.substring(0, 80) + "..." : sdp;
        return shown.replace("\r", "\\r").replace("\n", "\\n");
    }

    /// {@return the findings of one line, given without its line end; empty when the grammar accepts it}
    ///
    /// @param line the line, such as `a=mid:0`
    public List<Finding> checkLine(String line) {
        var findings = new ArrayList<Finding>();
        if (line.length() < 2 || line.charAt(1) != '=') {
            findings.add(new Finding(0, line, "rfc8866:session-description", Kind.REJECTED,
                    "not of the form <type>=<value>"));
            return findings;
        }
        var field = FIELDS.get(line.charAt(0));
        if (field == null) {
            findings.add(new Finding(0, line, "rfc8866:session-description", Kind.REJECTED,
                    "the line type " + line.charAt(0) + " is not one RFC 8866 defines"));
            return findings;
        }
        check(findings, line, "rfc8866", field, line + "\r\n", "the " + field + " rule");
        if (line.charAt(0) == 'a') {
            checkAttribute(findings, line);
        }
        return findings;
    }

    /// The attributes Parley writes that no row of `sdp-attributes.tsv` gives a rule, each with the document that
    /// defines it: names a peer reads as text, which only their presence in this list lets a writer check pass.
    static final Map<String, String> UNTYPED_EMITTED = Map.of(
            "msid-semantic", "draft-ietf-mmusic-msid-16 section 4 (WMS, dropped by RFC 8830; written for peers that "
                    + "still read it)",
            "sctpmap", "draft-ietf-mmusic-sctp-sdp-05 section 6 (the SCTP port of the older data channel offers)");

    /// The rule a written attribute name breaks when it is neither in the table nor in [#UNTYPED_EMITTED].
    public static final String UNLISTED_RULE = "harness:sdp-attributes.tsv";

    /// {@return the findings of [#checkLine(String)] for a line Parley wrote, with one more: an attribute whose name
    /// the table holds no rule for and [#UNTYPED_EMITTED] does not list, which the generic RFC 8866 attribute rule
    /// would pass, so a misspelt name would go unseen}
    ///
    /// @param line the line, such as `a=mid:0`
    public List<Finding> checkEmittedLine(String line) {
        var findings = checkLine(line);
        unlisted(line).ifPresent(findings::add);
        return findings;
    }

    /// {@return the findings of [#checkEmittedLine(String)], the grammar's part cached by line}
    ///
    /// @param line the line, such as `a=mid:0`
    public List<Finding> checkEmittedLineCached(String line) {
        var unlisted = unlisted(line);
        if (unlisted.isEmpty()) {
            return checkLineCached(line);
        }
        var findings = new ArrayList<>(checkLineCached(line));
        findings.add(unlisted.get());
        return findings;
    }

    /// {@return the findings of [#checkEmittedDescription(String)], computed as [#checkDescriptionCached(String)]
    /// computes the grammar's}
    ///
    /// @param sdp the description as it would be sent
    public List<Finding> checkEmittedDescriptionCached(String sdp) {
        var findings = new ArrayList<>(checkDescriptionCached(sdp));
        addUnlisted(sdp, findings);
        return findings;
    }

    /// {@return the finding of an attribute line whose name the table holds no rule for and [#UNTYPED_EMITTED] does
    /// not list, if the line is one}
    private Optional<Finding> unlisted(String line) {
        if (!line.startsWith("a=")) {
            return Optional.empty();
        }
        var text = line.substring(2);
        var colon = text.indexOf(':');
        var name = colon < 0 ? text : text.substring(0, colon);
        if (attributes.containsKey(name) || UNTYPED_EMITTED.containsKey(name)) {
            return Optional.empty();
        }
        return Optional.of(new Finding(0, line, UNLISTED_RULE, Kind.REJECTED, "the attribute " + name
                + " is neither one the table holds a rule for nor one listed as written untyped"));
    }

    /// Adds the finding of every attribute line of `sdp` that [#unlisted(String)] reports, with its line number.
    private void addUnlisted(String sdp, List<Finding> findings) {
        var number = 0;
        for (var line : sdp.split("\r?\n", -1)) {
            number++;
            var finding = unlisted(line);
            if (finding.isPresent()) {
                findings.add(new Finding(number, line, UNLISTED_RULE, Kind.REJECTED, finding.get().reason()));
            }
        }
    }

    /// {@return the findings of [#checkDescription(String)] for a description Parley wrote, each line judged by
    /// [#checkEmittedLine(String)]}
    ///
    /// @param sdp the description as it would be sent
    public List<Finding> checkEmittedDescription(String sdp) {
        var findings = new ArrayList<>(checkDescription(sdp));
        addUnlisted(sdp, findings);
        return findings;
    }

    /// {@return the findings of a candidate in the W3C form, `candidate:...`, as the `a=` line it becomes}
    ///
    /// @param candidate the candidate, with or without `a=`
    public List<Finding> checkCandidate(String candidate) {
        var line = candidate.startsWith("a=") ? candidate : "a=" + candidate;
        return checkLine(line);
    }

    /// {@return the findings of a STUN or TURN URI against RFC 7064 or RFC 7065}
    ///
    /// @param uri the URI, such as `turn:192.0.2.1:3478?transport=udp`
    public List<Finding> checkIceUri(String uri) {
        var findings = new ArrayList<Finding>();
        var scheme = uri.indexOf(':') < 0 ? "" : uri.substring(0, uri.indexOf(':')).toLowerCase(Locale.ROOT);
        switch (scheme) {
            case "stun", "stuns" -> check(findings, uri, "rfc7064", "stunURI", uri, "RFC 7064 section 3.1");
            case "turn", "turns" -> check(findings, uri, "rfc7065", "turnURI", uri, "RFC 7065 section 3.1");
            default -> findings.add(new Finding(0, uri, "rfc7064:stunURI", Kind.REJECTED,
                    "the scheme is neither stun, stuns, turn nor turns"));
        }
        return findings;
    }

    /// {@return the derivation of `input` as `rule` of `module`, if the grammar accepts it}
    ///
    /// @throws UnboundRuleException if the grammar cannot decide
    public Optional<AbnfNode> parse(String module, String rule, String input) {
        return abnf.parse(module, rule, input);
    }

    /// {@return the rule a candidate is read with: RFC 6544's for a TCP candidate, RFC 8839's for any other}
    static String candidateModule(String candidateValue) {
        var tokens = candidateValue.split(" ");
        return tokens.length > 2 && tokens[2].equalsIgnoreCase("TCP") ? "rfc6544" : "rfc8839";
    }

    /// Checks an attribute against the rule of its defining RFC.
    private void checkAttribute(List<Finding> findings, String line) {
        var text = line.substring(2);
        var colon = text.indexOf(':');
        var name = colon < 0 ? text : text.substring(0, colon);
        var rule = attributes.get(name);
        if (rule == null) {
            return;
        }
        switch (rule.form()) {
            case FLAG -> {
                if (colon >= 0) {
                    findings.add(new Finding(0, line, rule.source(), Kind.REJECTED,
                            "a property attribute takes no value"));
                }
            }
            case FULL -> {
                var module = name.equals("candidate") ? candidateModule(text) : rule.module();
                check(findings, line, module, rule.rule(), text, rule.source());
                if (name.equals("candidate")) {
                    checkRelated(findings, line, module, text);
                }
            }
            case VALUE -> {
                if (colon < 0) {
                    findings.add(new Finding(0, line, rule.module() + ":" + rule.rule(), Kind.REJECTED,
                            "the attribute needs a value"));
                } else {
                    check(findings, line, rule.module(), rule.rule(), text.substring(colon + 1), rule.source());
                }
            }
            case LINE -> check(findings, line, rule.module(), rule.rule(), line, rule.source());
            case LINE_CRLF -> check(findings, line, rule.module(), rule.rule(), line + "\r\n", rule.source());
        }
    }

    /// Checks the two prose MUSTs on `raddr` and `rport`, on a candidate the grammar accepts.
    private void checkRelated(List<Finding> findings, String line, String module, String text) {
        Optional<AbnfNode> parsed;
        try {
            parsed = abnf.parse(module, "candidate-attribute", text);
        } catch (UnboundRuleException exception) {
            return;
        }
        if (parsed.isEmpty()) {
            return;
        }
        var tree = parsed.get();
        var type = tree.find("candidate-types").map(AbnfNode::text).orElse("").toLowerCase(Locale.ROOT);
        var related = tree.find("rel-addr").isPresent() && tree.find("rel-port").isPresent();
        var any = tree.find("rel-addr").isPresent() || tree.find("rel-port").isPresent();
        if (RELATED.contains(type) && !related) {
            findings.add(new Finding(0, line, RELATED_RULE, Kind.REJECTED,
                    "a " + type + " candidate without raddr and rport in their place"));
        } else if (type.equals("host") && any) {
            findings.add(new Finding(0, line, RELATED_RULE, Kind.REJECTED, "a host candidate with raddr or rport"));
        }
    }

    private void check(List<Finding> findings, String line, String module, String rule, String input, String source) {
        try {
            if (!abnf.matches(module, rule, input)) {
                findings.add(new Finding(0, line, module + ":" + rule, Kind.REJECTED, source));
            }
        } catch (UnboundRuleException exception) {
            findings.add(new Finding(0, line, module + ":" + rule, Kind.UNDECIDED, exception.getMessage()));
        }
    }

    private static Map<String, AttributeRule> readAttributes() {
        var path = "/com/github/auties00/parley/harness/sdp/sdp-attributes.tsv";
        String text;
        try (InputStream input = SdpGrammar.class.getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("missing " + path);
            }
            text = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
        var rules = new LinkedHashMap<String, AttributeRule>();
        for (var line : text.split("\n")) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            var columns = line.strip().split("\t");
            if (columns.length != 5) {
                throw new IllegalStateException("malformed attribute rule: " + line);
            }
            var form = Form.valueOf(columns[1].toUpperCase(Locale.ROOT).replace('-', '_'));
            if (rules.put(columns[0], new AttributeRule(columns[0], form, columns[2], columns[3], columns[4])) != null) {
                throw new IllegalStateException("attribute " + columns[0] + " listed twice");
            }
        }
        return Map.copyOf(rules);
    }
}
