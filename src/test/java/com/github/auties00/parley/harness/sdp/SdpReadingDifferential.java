package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.sdp.Bandwidth;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SdpFormatException;
import com.github.auties00.parley.sdp.SdpLine;
import com.github.auties00.parley.sdp.SessionDescription;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/// Compares Parley's reading of a session description with the [SecondSdpReader]'s.
///
/// A description is compared as Parley's `SessionDescription.parse` holds it, never line by line through a fresh
/// parse:
///
/// - its structure: the text's session part and each of its media sections (RFC 8866 section 5: a section runs from
///   its `m=` line to the next) must hold exactly the lines, in the order, that Parley's session-level lines and
///   each `MediaDescription` hold, so a reader that loses, repeats, reorders or moves a line is seen;
/// - each line, paired with the line at the same place in Parley's description: an `a=` attribute of
///   [SecondSdpReader#TYPED] against the typed record of that place (`typedAttributes()`), the `m=` line against the
///   `MediaDescription`, the first `o=` line against `origin()`; an `o=` or `b=` line through `Origin.tryParse` and
///   `Bandwidth.tryParse`, the line codecs the description uses;
/// - what the description derives from its lines: each section's connection address (RFC 8866 section 5.7: the
///   section's own `c=` line, else the session's), its direction (section 6.7: the section's direction attribute,
///   else the session's, else `sendrecv`), the bandwidths of each level, and the typed lookups (`attributes(Class)`)
///   of each level, which must return the attributes of that class in the order of their lines.
///
/// For each comparison the outcome is one of [Outcome]. Two IP literals are equal when they name the same address,
/// since RFC 8866's `IP6-address` has several spellings of one address. Leading whitespace and blank lines are no
/// part of a line in the structure comparison: the line grammar judges them.
///
/// The cost of reading is not judged here: the description workloads of the cost harness
/// (`harness.cost.SdpCostWorkloads`, run by `CostLimitsTest`) bound the work and allocation of
/// `SessionDescription.parse` as sections and attribute lines grow.
public final class SdpReadingDifferential {
    /// The fields that hold an address.
    private static final Set<String> ADDRESSES = Set.of("address", "raddr");

    /// The direction attributes of RFC 8866 section 6.7.
    private static final Set<String> DIRECTIONS = Set.of("sendrecv", "sendonly", "recvonly", "inactive");

    /// The record class each typed attribute name is read as, for the typed lookups, in a fixed order, so the
    /// comparisons and the messages they make are the same on every run.
    private static final Map<String, Class<? extends SdpAttribute>> CLASSES = classes();

    private final SecondSdpReader second;

    /// Creates the differential over the shared grammar.
    public SdpReadingDifferential() {
        this.second = new SecondSdpReader(SdpGrammar.load());
    }

    /// The outcome of one comparison.
    public enum Outcome {
        /// Both accept it and read the same fields.
        AGREE,
        /// Both reject it.
        BOTH_REJECT,
        /// Both accept it and read a field differently.
        VALUE,
        /// The RFC grammar accepts it and Parley refuses it.
        PARLEY_REJECTS_VALID,
        /// The RFC grammar rejects it and Parley reads it.
        PARLEY_ACCEPTS_INVALID,
        /// Parley's description holds other lines in a level than the text: a line lost, repeated, reordered or put
        /// in another section.
        STRUCTURE,
        /// The grammar cannot decide.
        UNDECIDED;

        /// {@return whether the outcome is a difference}
        public boolean isDifference() {
            return this != AGREE && this != BOTH_REJECT;
        }
    }

    /// The comparison of one line, or of what a level derives.
    ///
    /// @param line    the line number, from 1, or 0 for the description as a whole
    /// @param text    the line
    /// @param subject the attribute name or line type the line is compared as, or what is derived (`lines`,
    ///                `direction`, `bandwidths`, `lookup <Record>`)
    /// @param outcome what the comparison found
    /// @param detail  the fields that differ, or why a reader refused the line
    public record Comparison(int line, String text, String subject, Outcome outcome, String detail) {
        @Override
        public String toString() {
            return "line " + line + " " + subject + " " + outcome + " (" + detail + "): " + text;
        }
    }

    /// One line of the text, with its number.
    private record Numbered(int number, String text) {
    }

    /// The session part (`m` is null) or one media section of the text.
    private record Level(Numbered m, List<Numbered> lines) {
    }

    /// {@return the comparison of the description as a whole, of its structure, of every line Parley types, and of
    /// what each level derives}
    ///
    /// @param sdp the description
    public List<Comparison> compare(String sdp) {
        var comparisons = new ArrayList<Comparison>();
        SessionDescription parsed = null;
        String refusal = null;
        try {
            parsed = SessionDescription.parse(sdp);
        } catch (SdpFormatException exception) {
            refusal = exception.getMessage();
        }
        var grammar = SdpGrammar.load().checkDescription(sdp);
        var wholeRejected = grammar.stream().anyMatch(finding -> finding.line() == 0
                && finding.kind() == SdpGrammar.Kind.REJECTED);
        var wholeUndecided = grammar.stream().anyMatch(finding -> finding.line() == 0
                && finding.kind() == SdpGrammar.Kind.UNDECIDED);
        Outcome whole;
        if (wholeUndecided) {
            whole = Outcome.UNDECIDED;
        } else if (parsed == null) {
            whole = wholeRejected ? Outcome.BOTH_REJECT : Outcome.PARLEY_REJECTS_VALID;
        } else {
            whole = Outcome.AGREE;
        }
        comparisons.add(new Comparison(0, "", "description", whole, refusal == null ? "" : refusal));
        if (parsed == null) {
            return comparisons;
        }
        var levels = levels(sdp);
        var sections = levels.size() - 1;
        if (sections != parsed.media().size()) {
            comparisons.add(new Comparison(0, "", "sections", Outcome.STRUCTURE, "the text has " + sections
                    + " media sections, Parley's description " + parsed.media().size()));
        }
        var structured = new boolean[levels.size()];
        for (var index = 0; index < levels.size() && index <= parsed.media().size(); index++) {
            var level = levels.get(index);
            var section = index == 0 ? null : parsed.media().get(index - 1);
            if (section != null) {
                comparisons.add(compareField(level.m().number(), level.m().text(), parsed.media(), index - 1));
            }
            var held = section == null ? parsed.lines() : section.lines();
            var structure = structure(level, held);
            comparisons.add(structure);
            if (structure.outcome() != Outcome.AGREE) {
                continue;
            }
            structured[index] = true;
            var typed = section == null ? parsed.typedAttributes() : section.typedAttributes();
            comparisons.addAll(compareLines(level, typed, section == null ? parsed : null));
            comparisons.addAll(compareLookups(level, typed, parsed, section));
            comparisons.addAll(compareBandwidths(level, section == null ? parsed.bandwidths() : section.bandwidths()));
        }
        if (structured[0]) {
            for (var index = 1; index < levels.size() && index <= parsed.media().size(); index++) {
                if (structured[index]) {
                    var section = parsed.media().get(index - 1);
                    comparisons.add(compareConnection(levels.get(0), levels.get(index), parsed, section));
                    comparisons.add(compareDirection(levels.get(0), levels.get(index), parsed, section));
                }
            }
        }
        return comparisons;
    }

    /// {@return the text split into its session part and media sections, as RFC 8866 section 5 delimits them}
    private static List<Level> levels(String sdp) {
        var levels = new ArrayList<Level>();
        var lines = new ArrayList<Numbered>();
        Numbered m = null;
        var raw = sdp.split("\r?\n", -1);
        for (var i = 0; i < raw.length; i++) {
            var end = raw[i].length();
            while (end > 0 && raw[i].charAt(end - 1) == '\r') {
                end--;
            }
            var line = raw[i].substring(0, end).stripLeading();
            if (line.isBlank()) {
                continue;
            }
            var numbered = new Numbered(i + 1, line);
            if (line.startsWith("m=")) {
                levels.add(new Level(m, lines));
                lines = new ArrayList<>();
                m = numbered;
            } else {
                lines.add(numbered);
            }
        }
        levels.add(new Level(m, lines));
        return levels;
    }

    /// {@return whether a level of Parley's description holds the lines of the text's level, in order}
    private static Comparison structure(Level level, List<SdpLine> held) {
        var expected = level.lines().stream().map(Numbered::text).toList();
        var actual = held.stream().map(line -> line.type() + "=" + line.value()).toList();
        var number = level.m() == null ? 0 : level.m().number();
        var text = level.m() == null ? "<session>" : level.m().text();
        if (expected.equals(actual)) {
            return new Comparison(number, text, "lines", Outcome.AGREE, "");
        }
        var first = 0;
        while (first < expected.size() && first < actual.size() && expected.get(first).equals(actual.get(first))) {
            first++;
        }
        var missing = new ArrayList<>(expected);
        actual.forEach(missing::remove);
        var extra = new ArrayList<>(actual);
        expected.forEach(extra::remove);
        var detail = "the text holds " + expected.size() + " lines, Parley's description " + actual.size()
                + "; first difference at line " + (first + 1) + " of the level: text "
                + (first < expected.size() ? "'" + expected.get(first) + "'" : "none") + ", Parley "
                + (first < actual.size() ? "'" + actual.get(first) + "'" : "none") + "; missing " + head(missing)
                + ", extra " + head(extra);
        return new Comparison(number, text, "lines", Outcome.STRUCTURE, detail);
    }

    private static String head(List<String> lines) {
        return lines.size() <= 3 ? lines.toString() : lines.subList(0, 3) + " and " + (lines.size() - 3) + " more";
    }

    /// {@return the comparisons of a level's lines with what Parley holds at their places}
    ///
    /// @param session the description, for the session part, whose first `o=` line is compared with `origin()`;
    ///                `null` for a media section
    private List<Comparison> compareLines(Level level, List<SdpAttribute> typed, SessionDescription session) {
        var comparisons = new ArrayList<Comparison>();
        var attribute = 0;
        var originSeen = false;
        for (var numbered : level.lines()) {
            var line = numbered.text();
            switch (line.charAt(0)) {
                case 'a' -> {
                    var held = typed.get(attribute++);
                    var name = attributeName(line);
                    if (SecondSdpReader.TYPED.contains(name)) {
                        comparisons.add(outcome(numbered.number(), line, name, second.readAttribute(line),
                                ParleySdpReading.attribute(held)));
                    }
                }
                case 'o' -> {
                    if (session != null && !originSeen) {
                        originSeen = true;
                        comparisons.add(outcome(numbered.number(), line, "o", second.readField(line),
                                ParleySdpReading.origin(session.origin())));
                    } else {
                        comparisons.add(compareField(numbered.number(), line, List.of(), -1));
                    }
                }
                case 'b' -> comparisons.add(compareField(numbered.number(), line, List.of(), -1));
                default -> {
                }
            }
        }
        return comparisons;
    }

    /// {@return the comparison of each typed lookup of a level with the attributes of its class, in line order}
    private List<Comparison> compareLookups(Level level, List<SdpAttribute> typed, SessionDescription parsed,
                                            MediaDescription section) {
        var expected = new LinkedHashMap<Class<? extends SdpAttribute>, List<Map<String, String>>>();
        var undecidable = new HashSet<Class<? extends SdpAttribute>>();
        var attribute = 0;
        for (var numbered : level.lines()) {
            if (numbered.text().charAt(0) != 'a') {
                continue;
            }
            var held = typed.get(attribute++);
            var type = CLASSES.get(attributeName(numbered.text()));
            if (type == null) {
                continue;
            }
            var reading = second.readAttribute(numbered.text());
            var parley = ParleySdpReading.attribute(held);
            // a line the readers do not agree on is reported by its own comparison; its lookup has no reading
            if (!(reading instanceof SecondSdpReader.Reading.Accepted(var fields))
                    || !(parley instanceof ParleySdpReading.Reading.Typed(var parleyFields))
                    || !differences(fields, parleyFields).isEmpty()) {
                undecidable.add(type);
                continue;
            }
            expected.computeIfAbsent(type, _ -> new ArrayList<>()).add(fields);
        }
        var comparisons = new ArrayList<Comparison>();
        var number = level.m() == null ? 0 : level.m().number();
        var text = level.m() == null ? "<session>" : level.m().text();
        for (var type : new LinkedHashSet<>(CLASSES.values())) {
            if (undecidable.contains(type)) {
                continue;
            }
            var lines = expected.getOrDefault(type, List.of());
            var found = section == null ? parsed.attributes(type) : section.attributes(type);
            if (lines.isEmpty() && found.isEmpty()) {
                continue;
            }
            var actual = new ArrayList<Map<String, String>>();
            for (var held : found) {
                if (ParleySdpReading.attribute(held) instanceof ParleySdpReading.Reading.Typed(var fields)) {
                    actual.add(fields);
                }
            }
            var subject = "lookup " + type.getSimpleName();
            var detail = lookupDifference(lines, actual, found.size());
            comparisons.add(new Comparison(number, text, subject, detail.isEmpty() ? Outcome.AGREE : Outcome.VALUE,
                    detail));
        }
        return comparisons;
    }

    private static String lookupDifference(List<Map<String, String>> expected, List<Map<String, String>> actual,
                                           int found) {
        if (actual.size() != found) {
            return "the lookup returned " + (found - actual.size()) + " records without a typed reading";
        }
        if (expected.size() != actual.size()) {
            return "the level holds " + expected.size() + " lines of the class, the lookup returned " + actual.size();
        }
        for (var i = 0; i < expected.size(); i++) {
            var difference = differences(expected.get(i), actual.get(i));
            if (!difference.isEmpty()) {
                return "record " + (i + 1) + " of the lookup is not the line at its place: " + difference;
            }
        }
        return "";
    }

    /// {@return the comparison of a level's bandwidths with its `b=` lines, when the second reader accepts them all}
    private List<Comparison> compareBandwidths(Level level, List<Bandwidth> held) {
        var expected = new ArrayList<String>();
        for (var numbered : level.lines()) {
            if (numbered.text().charAt(0) != 'b') {
                continue;
            }
            if (!(second.readField(numbered.text()) instanceof SecondSdpReader.Reading.Accepted(var fields))) {
                // the line's own comparison reports how the readers differ on it
                return List.of();
            }
            expected.add(fields.get("type") + ":" + fields.get("value"));
        }
        var actual = held.stream().map(bandwidth -> bandwidth.type() + ":" + bandwidth.value()).toList();
        if (expected.isEmpty() && actual.isEmpty()) {
            return List.of();
        }
        var number = level.m() == null ? 0 : level.m().number();
        var text = level.m() == null ? "<session>" : level.m().text();
        return List.of(expected.equals(actual)
                ? new Comparison(number, text, "bandwidths", Outcome.AGREE, "")
                : new Comparison(number, text, "bandwidths", Outcome.VALUE, "lines " + expected + " Parley "
                + actual));
    }

    /// {@return the comparison of a section's connection address with its own first `c=` line, else the session's
    /// (RFC 8866 section 5.7)}
    private Comparison compareConnection(Level session, Level level, SessionDescription parsed,
                                         MediaDescription section) {
        var own = first(level, 'c');
        var line = own != null ? own : first(session, 'c');
        var parley = parsed.connectionAddress(section)
                .<ParleySdpReading.Reading>map(address -> new ParleySdpReading.Reading.Typed(Map.of("address", address)))
                .orElse(new ParleySdpReading.Reading.Refused("no connection address"));
        if (line == null) {
            return parley instanceof ParleySdpReading.Reading.Refused
                    ? new Comparison(level.m().number(), level.m().text(), "c", Outcome.AGREE, "no c= line")
                    : new Comparison(level.m().number(), level.m().text(), "c", Outcome.VALUE,
                    "no c= line in the section or the session, Parley " + parley);
        }
        var reading = second.readField(line.text());
        if (reading instanceof SecondSdpReader.Reading.Accepted(var fields)) {
            // the address of a multicast connection is the text before its TTL and count (RFC 8866 IP4-multicast)
            var address = fields.get("address");
            var slash = address.indexOf('/');
            reading = new SecondSdpReader.Reading.Accepted(Map.of("address",
                    slash < 0 ? address : address.substring(0, slash)));
        }
        return outcome(line.number(), line.text(), "c", reading, parley);
    }

    /// {@return the comparison of a section's direction with RFC 8866 section 6.7: its own direction attribute, else
    /// the session's, else `sendrecv`}
    private static Comparison compareDirection(Level session, Level level, SessionDescription parsed,
                                               MediaDescription section) {
        var own = directions(level);
        var shared = directions(session);
        var actual = ParleySdpReading.keyword(parsed.direction(section));
        var deciding = !own.isEmpty() ? own : shared;
        if (deciding.size() > 1) {
            return new Comparison(level.m().number(), level.m().text(), "direction", Outcome.UNDECIDED,
                    "RFC 8866 section 6.7 gives no direction to a level with several direction attributes: "
                            + deciding);
        }
        var expected = deciding.isEmpty() ? "sendrecv" : deciding.getFirst();
        return expected.equals(actual)
                ? new Comparison(level.m().number(), level.m().text(), "direction", Outcome.AGREE, "")
                : new Comparison(level.m().number(), level.m().text(), "direction", Outcome.VALUE,
                "direction: rfc=" + expected + " parley=" + actual);
    }

    private static List<String> directions(Level level) {
        var result = new ArrayList<String>();
        for (var numbered : level.lines()) {
            if (numbered.text().startsWith("a=")) {
                var name = attributeName(numbered.text());
                if (DIRECTIONS.contains(name)) {
                    result.add(name);
                }
            }
        }
        return result;
    }

    private static Numbered first(Level level, char type) {
        for (var numbered : level.lines()) {
            if (numbered.text().charAt(0) == type) {
                return numbered;
            }
        }
        return null;
    }

    /// {@return the comparison of one `a=` line of an attribute Parley types, read on its own through
    /// `SdpAttribute.parse`: the line codec, which the mutations of browser lines exercise}
    public Comparison compareAttribute(int number, String line, String name) {
        return outcome(number, line, name, second.readAttribute(line), ParleySdpReading.attribute(line));
    }

    private Comparison compareField(int number, String line, List<MediaDescription> sections, int section) {
        return outcome(number, line, line.substring(0, 1), second.readField(line),
                ParleySdpReading.field(line, sections, section));
    }

    private static Comparison outcome(int number, String line, String subject, SecondSdpReader.Reading reading,
                                      ParleySdpReading.Reading parley) {
        return switch (reading) {
            case SecondSdpReader.Reading.Undecided(var why) -> new Comparison(number, line, subject,
                    Outcome.UNDECIDED, why);
            case SecondSdpReader.Reading.Rejected(var why) -> switch (parley) {
                case ParleySdpReading.Reading.Typed _ -> new Comparison(number, line, subject,
                        Outcome.PARLEY_ACCEPTS_INVALID, "the RFC grammar rejects it: " + why);
                case ParleySdpReading.Reading.Refused _ -> new Comparison(number, line, subject,
                        Outcome.BOTH_REJECT, why);
                case ParleySdpReading.Reading.Untyped _ -> new Comparison(number, line, subject,
                        Outcome.BOTH_REJECT, "Parley keeps it as text: " + why);
            };
            case SecondSdpReader.Reading.Accepted(var fields) -> switch (parley) {
                case ParleySdpReading.Reading.Refused(var why) -> new Comparison(number, line, subject,
                        Outcome.PARLEY_REJECTS_VALID, why);
                case ParleySdpReading.Reading.Untyped _ -> new Comparison(number, line, subject,
                        Outcome.PARLEY_REJECTS_VALID, "Parley keeps an attribute it types as Other");
                case ParleySdpReading.Reading.Typed(var parleyFields) -> {
                    var differences = differences(fields, parleyFields);
                    yield differences.isEmpty()
                            ? new Comparison(number, line, subject, Outcome.AGREE, "")
                            : new Comparison(number, line, subject, Outcome.VALUE, differences);
                }
            };
        };
    }

    /// {@return the fields that differ, as `name: rfc=<second> parley=<parley>`, or an empty string}
    static String differences(Map<String, String> expected, Map<String, String> actual) {
        var names = new TreeSet<>(expected.keySet());
        names.addAll(actual.keySet());
        var result = new ArrayList<String>();
        for (var name : names) {
            var rfc = expected.get(name);
            var parley = actual.get(name);
            if (!same(name, rfc, parley)) {
                result.add(name + ": rfc=" + rfc + " parley=" + parley);
            }
        }
        return String.join("; ", result);
    }

    private static boolean same(String name, String rfc, String parley) {
        if (Objects.equals(rfc, parley)) {
            return true;
        }
        if (rfc == null || parley == null || !ADDRESSES.contains(name)) {
            return false;
        }
        try {
            return InetAddress.ofLiteral(strip(rfc)).equals(InetAddress.ofLiteral(strip(parley)));
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    private static String strip(String address) {
        return address.startsWith("[") && address.endsWith("]") ? address.substring(1, address.length() - 1) : address;
    }

    /// {@return the attribute name of an `a=` line}
    static String attributeName(String line) {
        var text = line.substring(2);
        var colon = text.indexOf(':');
        return colon < 0 ? text : text.substring(0, colon);
    }

    /// {@return the record class of each typed attribute name, by the meaning RFC and record document alike}
    private static Map<String, Class<? extends SdpAttribute>> classes() {
        var classes = new LinkedHashMap<String, Class<? extends SdpAttribute>>();
        classes.put("rtpmap", SdpAttribute.Rtpmap.class);
        classes.put("fmtp", SdpAttribute.Fmtp.class);
        classes.put("rtcp-fb", SdpAttribute.RtcpFb.class);
        classes.put("extmap", SdpAttribute.Extmap.class);
        classes.put("extmap-allow-mixed", SdpAttribute.ExtmapAllowMixed.class);
        classes.put("ssrc", SdpAttribute.Ssrc.class);
        classes.put("ssrc-group", SdpAttribute.SsrcGroup.class);
        classes.put("msid", SdpAttribute.Msid.class);
        classes.put("mid", SdpAttribute.Mid.class);
        classes.put("group", SdpAttribute.Group.class);
        classes.put("rid", SdpAttribute.Rid.class);
        classes.put("simulcast", SdpAttribute.Simulcast.class);
        classes.put("ice-ufrag", SdpAttribute.IceUfrag.class);
        classes.put("ice-pwd", SdpAttribute.IcePwd.class);
        classes.put("ice-options", SdpAttribute.IceOptions.class);
        classes.put("ice-lite", SdpAttribute.IceLite.class);
        classes.put("ice-pacing", SdpAttribute.IcePacing.class);
        classes.put("candidate", SdpAttribute.Candidate.class);
        classes.put("remote-candidates", SdpAttribute.RemoteCandidates.class);
        classes.put("end-of-candidates", SdpAttribute.EndOfCandidates.class);
        classes.put("fingerprint", SdpAttribute.Fingerprint.class);
        classes.put("setup", SdpAttribute.Setup.class);
        classes.put("tls-id", SdpAttribute.TlsId.class);
        classes.put("rtcp-mux", SdpAttribute.RtcpMux.class);
        classes.put("rtcp-mux-only", SdpAttribute.RtcpMuxOnly.class);
        classes.put("rtcp-rsize", SdpAttribute.RtcpRsize.class);
        classes.put("rtcp", SdpAttribute.Rtcp.class);
        classes.put("sctp-port", SdpAttribute.SctpPort.class);
        classes.put("max-message-size", SdpAttribute.MaxMessageSize.class);
        classes.put("crypto", SdpAttribute.Crypto.class);
        classes.put("cryptex", SdpAttribute.Cryptex.class);
        classes.put("bundle-only", SdpAttribute.BundleOnly.class);
        classes.put("ptime", SdpAttribute.Ptime.class);
        classes.put("maxptime", SdpAttribute.MaxPtime.class);
        for (var direction : List.of("sendrecv", "sendonly", "recvonly", "inactive")) {
            classes.put(direction, SdpAttribute.Direction.class);
        }
        if (!classes.keySet().equals(SecondSdpReader.TYPED)) {
            throw new IllegalStateException("the typed names and their classes differ: " + classes.keySet());
        }
        return Collections.unmodifiableMap(classes);
    }
}
