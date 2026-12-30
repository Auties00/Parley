package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpFormatException;
import com.github.auties00.parley.sdp.SessionDescription;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/// Compares Parley's reading of a session description with the [SecondSdpReader]'s, line by line, for every line
/// Parley types: the `a=` attributes of [SecondSdpReader#TYPED], and the `o=`, `b=` and `m=` lines and a media
/// section's first `c=` line.
///
/// For each line the outcome is one of [Outcome]: both readers accept it and agree on every field, they disagree on
/// a value, Parley refuses what the RFC grammar accepts, Parley reads what the RFC grammar rejects, both reject it,
/// or the grammar cannot decide. Two IP literals are equal when they name the same address, since RFC 8866's
/// `IP6-address` has several spellings of one address.
public final class SdpReadingDifferential {
    /// The fields that hold an address.
    private static final Set<String> ADDRESSES = Set.of("address", "raddr");

    private final SecondSdpReader second;

    /// Creates the differential over the shared grammar.
    public SdpReadingDifferential() {
        this.second = new SecondSdpReader(SdpGrammar.load());
    }

    /// The outcome of one line.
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
        /// The grammar cannot decide.
        UNDECIDED;

        /// {@return whether the outcome is a difference}
        public boolean isDifference() {
            return this != AGREE && this != BOTH_REJECT;
        }
    }

    /// The comparison of one line.
    ///
    /// @param line    the line number, from 1, or 0 for the description as a whole
    /// @param text    the line
    /// @param subject the attribute name or line type the line is compared as
    /// @param outcome what the comparison found
    /// @param detail  the fields that differ, or why a reader refused the line
    public record Comparison(int line, String text, String subject, Outcome outcome, String detail) {
        @Override
        public String toString() {
            return "line " + line + " " + subject + " " + outcome + " (" + detail + "): " + text;
        }
    }

    /// {@return the comparison of every line Parley types, and of the description as a whole}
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
        var lines = sdp.split("\r?\n", -1);
        var section = -1;
        var connectionSeen = false;
        for (var i = 0; i < lines.length; i++) {
            var line = lines[i].stripLeading();
            if (line.length() < 2 || line.charAt(1) != '=') {
                continue;
            }
            switch (line.charAt(0)) {
                case 'm' -> {
                    section++;
                    connectionSeen = false;
                    comparisons.add(compareField(i + 1, line, parsed.media(), section));
                }
                case 'o', 'b' -> comparisons.add(compareField(i + 1, line, parsed.media(), section));
                case 'c' -> {
                    if (section >= 0 && !connectionSeen) {
                        connectionSeen = true;
                        comparisons.add(compareConnection(i + 1, line, parsed.media().get(section)));
                    }
                }
                case 'a' -> {
                    var name = attributeName(line);
                    if (SecondSdpReader.TYPED.contains(name)) {
                        comparisons.add(compareAttribute(i + 1, line, name));
                    }
                }
                default -> {
                }
            }
        }
        return comparisons;
    }

    /// {@return the comparison of one `a=` line of an attribute Parley types}
    public Comparison compareAttribute(int number, String line, String name) {
        return outcome(number, line, name, second.readAttribute(line), ParleySdpReading.attribute(line));
    }

    private Comparison compareField(int number, String line, List<MediaDescription> sections, int section) {
        return outcome(number, line, line.substring(0, 1), second.readField(line),
                ParleySdpReading.field(line, sections, section));
    }

    private Comparison compareConnection(int number, String line, MediaDescription section) {
        var reading = second.readField(line);
        var parley = section.connectionAddress()
                .<ParleySdpReading.Reading>map(address -> new ParleySdpReading.Reading.Typed(Map.of("address", address)))
                .orElse(new ParleySdpReading.Reading.Refused("no connection address"));
        if (reading instanceof SecondSdpReader.Reading.Accepted(var fields)) {
            // the address of a multicast connection is the text before its TTL and count (RFC 8866 IP4-multicast)
            var address = fields.get("address");
            var slash = address.indexOf('/');
            reading = new SecondSdpReader.Reading.Accepted(Map.of("address",
                    slash < 0 ? address : address.substring(0, slash)));
        }
        return outcome(number, line, "c", reading, parley);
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
}
