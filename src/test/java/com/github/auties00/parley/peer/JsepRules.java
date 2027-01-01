package com.github.auties00.parley.peer;

import com.github.auties00.parley.harness.trace.TraceViolation;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/// The rules a description of the JSEP sequence fuzzer must keep, each taken from an RFC MUST and read on the
/// independent [JsepSdp] reading, never on Parley's own parser or constants.
///
/// Each rule throws a [TraceViolation] named by its check, with the clause it comes from. The rules are pure
/// functions of the descriptions and of the facts the subject observed through the API (a transceiver's direction,
/// its codec preferences), so [JsepRulesTest] can feed them hand-written descriptions that break each one.
///
/// Sources: RFC 3264 (offer/answer), RFC 8866 (SDP), RFC 5888 (grouping), RFC 9143 (BUNDLE, which obsoletes RFC
/// 8843 and keeps its offer/answer rules; its section numbers are those of RFC 8843 for the rules used here), RFC
/// 8285 (header extensions) and RFC 9429 (JSEP).
final class JsepRules {
    /// The extension URI of the MID header extension (RFC 9143 section 15.1).
    static final String MID_EXTENSION = "urn:ietf:params:rtp-hdrext:sdes:mid";

    /// The encoding names that carry no media of their own: retransmission (RFC 4588), redundancy (RFC 2198), FEC
    /// (RFC 5109, RFC 8627), telephone events (RFC 4733) and comfort noise (RFC 3389). Codec preferences order the
    /// other codecs; these follow the media codecs they serve.
    static final Set<String> NON_MEDIA = Set.of("rtx", "red", "ulpfec", "flexfec-03", "flexfec", "telephone-event",
            "cn");

    /// Where the current thread counts what the rules judge: set by a run of [JsepSequenceSubject] for its thread.
    private static final ThreadLocal<Map<String, java.util.concurrent.atomic.LongAdder>> JUDGED = new ThreadLocal<>();

    /// What the current run judged so far, so that each check and situation counts once more under `runs:` the first
    /// time a run judges it.
    private static final ThreadLocal<Set<String>> JUDGED_IN_RUN = new ThreadLocal<>();

    /// The prefix of the counts of runs: `runs:<check>` is the number of runs that judged the check at least once.
    static final String RUNS = "runs:";

    /// Counts every rule the current thread judges into `sink`, or stops counting when it is `null`; a run calls it
    /// as it starts, which starts its own count of what it judged.
    ///
    /// @param sink the counts by check
    static void countInto(Map<String, java.util.concurrent.atomic.LongAdder> sink) {
        if (sink == null) {
            JUDGED.remove();
            JUDGED_IN_RUN.remove();
        } else {
            JUDGED.set(sink);
            JUDGED_IN_RUN.set(new HashSet<>());
        }
    }

    /// Counts one judgement of `check` on the current thread, if it counts, and the run under `runs:` the first time
    /// it judges `check`.
    static void judged(String check) {
        var sink = JUDGED.get();
        if (sink != null) {
            sink.computeIfAbsent(check, _ -> new java.util.concurrent.atomic.LongAdder()).increment();
            var run = JUDGED_IN_RUN.get();
            if (run != null && run.add(check)) {
                sink.computeIfAbsent(RUNS + check, _ -> new java.util.concurrent.atomic.LongAdder()).increment();
            }
        }
    }

    /// Judges one thing: counts it under its check, and fails unless `condition` holds. A check may carry its symptom
    /// after a `/` (`jsep.answer-formats/audio/red`): it counts under the part before, and fails under the whole, so
    /// that shrinking keeps the symptom and a second bug of one rule is not shrunk into a known one.
    private static void require(boolean condition, String check, java.util.function.Supplier<String> message) {
        var slash = check.indexOf('/');
        judged(slash < 0 ? check : check.substring(0, slash));
        TraceViolation.require(condition, check, message);
    }

    /// {@return the symptom of a format rule: the section's media and the encoding name of the format where its
    /// order breaks}
    private static String symptom(String check, JsepSdp.Section section, String format) {
        var codec = section.rtpmaps().get(format);
        return check + "/" + section.media() + "/" + (codec == null ? format : codec.name());
    }

    private JsepRules() {
        throw new AssertionError("JsepRules cannot be instantiated");
    }

    /// Checks the line grammar and order of RFC 8866 sections 5 and 9 (`sdp.grammar`).
    ///
    /// @param what the description, for the message
    /// @param sdp  its reading
    static void grammar(String what, JsepSdp sdp) {
        var problems = sdp.grammarProblems();
        require(problems.isEmpty(), "sdp.grammar", () -> what + " breaks the SDP grammar (RFC 8866 "
                + "sections 5 and 9: \"when present, they must appear in exactly the order given here\"; lines end "
                + "in CRLF): " + problems);
    }

    /// Checks that no two sections share a `a=mid` (`jsep.mid-unique`, RFC 5888 section 4: "The
    /// identification-tag MUST be unique within an SDP session description").
    static void midsUnique(String what, JsepSdp sdp) {
        var seen = new HashSet<String>();
        for (var section : sdp.sections()) {
            var mid = section.mid();
            if (mid.isPresent()) {
                require(seen.add(mid.get()), "jsep.mid-unique", () -> what + " has two sections "
                        + "with a=mid:" + mid.get() + " (RFC 5888 section 4)");
            }
        }
    }

    /// Checks the header extension identifiers of one description (`rtp.extmap-ids`): each id at most once per
    /// section (RFC 8285 section 5: "each ID in this range MUST be used only once for each media section"), and in
    /// a BUNDLE group, which is one identifier space, one id per extension and one extension per id (RFC 8285
    /// section 7: "it MUST use the same ID in all of these m= lines").
    static void extmapIds(String what, JsepSdp sdp) {
        for (var index = 0; index < sdp.sections().size(); index++) {
            var section = sdp.sections().get(index);
            if (section.rejected()) {
                continue;
            }
            var ids = new HashSet<Integer>();
            for (var extmap : section.extmaps()) {
                var where = index;
                require(ids.add(extmap.id()), "rtp.extmap-ids", () -> what + " section " + where
                        + " uses extmap id " + extmap.id() + " twice (RFC 8285 section 5)");
            }
        }
        for (var group : sdp.bundleGroups()) {
            var idOf = new HashMap<String, Integer>();
            var extensionOf = new HashMap<Integer, String>();
            for (var mid : group) {
                var section = sdp.section(mid);
                if (section.isEmpty() || section.get().rejected()) {
                    continue;
                }
                for (var extmap : section.get().extmaps()) {
                    var id = idOf.putIfAbsent(extmap.extension(), extmap.id());
                    require(id == null || id == extmap.id(), "rtp.extmap-ids", () -> what + " gives "
                            + extmap.extension() + " the ids " + id + " and " + extmap.id() + " in one BUNDLE group "
                            + "(RFC 8285 section 7)");
                    var extension = extensionOf.putIfAbsent(extmap.id(), extmap.extension());
                    require(extension == null || extension.equals(extmap.extension()),
                            "rtp.extmap-ids", () -> what + " gives the id " + extmap.id() + " to " + extension
                                    + " and " + extmap.extension() + " in one BUNDLE group (RFC 8285 section 7)");
                }
            }
        }
    }

    /// Checks the BUNDLE rules of one description (`bundle.single-session`, RFC 9143 section 9.1): a payload type
    /// used in several bundled sections names one codec configuration there ("all codecs associated with the
    /// payload type number MUST share an identical codec configuration", section 9.1.1: encoding name, clock rate,
    /// channels and format parameters), and each bundled RTP section enables the MID header extension ("MUST be
    /// enabled ... in each bundled RTP-based m= section in every offer and answer").
    static void bundleSingleSession(String what, JsepSdp sdp) {
        for (var group : sdp.bundleGroups()) {
            var codecs = new HashMap<String, JsepSdp.CodecId>();
            var parameters = new HashMap<String, String>();
            for (var mid : group) {
                var found = sdp.section(mid);
                if (found.isEmpty() || found.get().rejected() || !found.get().rtp()) {
                    continue;
                }
                var section = found.get();
                require(section.extmaps().stream().anyMatch(extmap -> extmap.uri().equals(MID_EXTENSION)),
                        "bundle.single-session", () -> what + " bundles section " + mid + " without the MID header "
                                + "extension (RFC 9143 section 9.1)");
                var fmtps = section.fmtps();
                for (var entry : section.rtpmaps().entrySet()) {
                    var pt = entry.getKey();
                    var codec = codecs.putIfAbsent(pt, entry.getValue());
                    require(codec == null || codec.equals(entry.getValue()), "bundle.single-session",
                            () -> what + " maps payload type " + pt + " to " + codec + " and " + entry.getValue()
                                    + " in one BUNDLE group (RFC 9143 section 9.1.1)");
                    var fmtp = fmtps.getOrDefault(pt, "");
                    var other = parameters.putIfAbsent(pt, fmtp);
                    require(other == null || other.equals(fmtp), "bundle.single-session",
                            () -> what + " gives payload type " + pt + " the format parameters \"" + other + "\" and \""
                                    + fmtp + "\" in one BUNDLE group (RFC 9143 section 9.1.1)");
                }
            }
        }
    }

    /// Checks every `a=ice-ufrag` and `a=ice-pwd` line, at session and media level, against the grammar of RFC 8839
    /// section 5.4 (`ice.credentials-grammar`): `ufrag = 4*256ice-char`, `password = 22*256ice-char`, with `ice-char =
    /// ALPHA / DIGIT / "+" / "/"` (section 5.1).
    static void iceCredentialsGrammar(String what, JsepSdp sdp) {
        for (var line : sdp.lines()) {
            var name = line.attributeName();
            var minimum = switch (name) {
                case "ice-ufrag" -> 4;
                case "ice-pwd" -> 22;
                default -> -1;
            };
            if (minimum < 0) {
                continue;
            }
            var value = line.attributeValue().orElse("");
            var valid = value.length() >= minimum && value.length() <= 256
                    && value.chars().allMatch(JsepRules::iceChar);
            require(valid, "ice.credentials-grammar", () -> what + " has a=" + name + ":" + value + ", "
                    + value.length() + " characters, which is no " + (name.equals("ice-ufrag") ? "ufrag = 4*256ice-char"
                    : "password = 22*256ice-char") + " (RFC 8839 sections 5.1 and 5.4)");
        }
    }

    /// {@return whether a character is an `ice-char` of RFC 8839 section 5.1: `ALPHA / DIGIT / "+" / "/"`}
    private static boolean iceChar(int character) {
        return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
                || (character >= '0' && character <= '9') || character == '+' || character == '/';
    }

    /// Checks that no attribute line appears twice, identically, at session level or in one media section
    /// (`sdp.no-duplicate-lines`). This is an invariant rather than a clause: an identical second line says nothing
    /// the first did not, every attribute JSEP writes (RFC 9429 sections 5.2.1 and 5.3.1: one `a=rtcp-fb` line "for
    /// each RTCP feedback mechanism", one `a=extmap` line "for each RTP header extension") is written once for what it
    /// describes, and a description that repeats lines can grow without bound.
    static void noDuplicateLines(String what, JsepSdp sdp) {
        var scopes = new ArrayList<List<JsepSdp.Line>>();
        scopes.add(sdp.session());
        for (var section : sdp.sections()) {
            scopes.add(section.lines());
        }
        for (var index = 0; index < scopes.size(); index++) {
            var seen = new HashSet<String>();
            var where = index == 0 ? "at session level" : "in media section " + (index - 1);
            for (var line : scopes.get(index)) {
                if (line.type() != 'a') {
                    continue;
                }
                require(seen.add(line.value()), "sdp.no-duplicate-lines", () -> what + " has the line " + line
                        + " twice " + where);
            }
        }
    }

    /// The rules of one description, whatever its type.
    static void description(String what, JsepSdp sdp) {
        grammar(what, sdp);
        midsUnique(what, sdp);
        extmapIds(what, sdp);
        bundleSingleSession(what, sdp);
        iceCredentialsGrammar(what, sdp);
        noDuplicateLines(what, sdp);
    }

    /// Checks two offers a side created one after the other with nothing changed in between (`sdp.offer-growth`):
    /// the second has no more lines than the first, candidates and the `o=` line aside. This is an invariant: offers
    /// of one unchanged state describe one session (RFC 9429 section 5.2.2 increments the version only "if the offer
    /// might differ"), so the size of a description is bounded by what the API asked for, not by how often it was
    /// created.
    static void offerGrowth(String what, JsepSdp first, JsepSdp second) {
        var before = significantLines(first);
        var after = significantLines(second);
        require(after <= before, "sdp.offer-growth", () -> what + " has " + after + " lines where the offer created "
                + "just before it, with nothing changed in between, has " + before);
    }

    /// {@return the number of lines of a description other than its `o=` line and its candidates}
    private static long significantLines(JsepSdp sdp) {
        return sdp.lines().stream().filter(line -> line.type() != 'o'
                && !line.attributeName().equals("candidate") && !line.attributeName().equals("end-of-candidates"))
                .count();
    }

    /// Checks the shape of an answer against its offer (`jsep.answer-shape`): the same number of `m=` lines with the
    /// same media types (RFC 3264 section 6: "The answer MUST contain exactly the same number of m= lines as the
    /// offer", section 6.1: "The media type of the stream in the answer MUST match that of the offer"), the same
    /// `t=` line (section 6), port zero for a stream the offer disables (section 8.2: "A stream that is offered with a
    /// port of zero MUST be marked with port zero in the answer"; a bundle-only section is not disabled, RFC 9143
    /// section 6), an `a=mid` exactly where the offer has one, with its value, the offer's `<proto>`, and no
    /// `a=bundle-only` (RFC 9429 section 5.3.1).
    static void answerShape(String what, JsepSdp offer, JsepSdp answer) {
        require(offer.sections().size() == answer.sections().size(), "jsep.answer-shape",
                () -> what + " has " + answer.sections().size() + " m= lines for an offer of "
                        + offer.sections().size() + " (RFC 3264 section 6)");
        require(offer.sessionLine('t').equals(answer.sessionLine('t')), "jsep.answer-shape",
                () -> what + " has t=" + answer.sessionLine('t').orElse("(none)") + " for an offer with t="
                        + offer.sessionLine('t').orElse("(none)") + " (RFC 3264 section 6)");
        for (var index = 0; index < offer.sections().size(); index++) {
            var offered = offer.sections().get(index);
            var answered = answer.sections().get(index);
            var at = index;
            require(offered.media().equals(answered.media()), "jsep.answer-shape", () -> what
                    + " section " + at + " is " + answered.media() + " for an offered " + offered.media()
                    + " (RFC 3264 section 6.1)");
            require(offered.mid().equals(answered.mid()), "jsep.answer-shape", () -> what + " section "
                    + at + " has a=mid " + answered.mid() + " for an offered " + offered.mid()
                    + " (RFC 9429 section 5.3.1: \"If and only if present in the offer, an a=mid line ... The MID "
                    + "value MUST match that specified in the offer\")");
            require(!offered.rejected() || answered.port() == 0, "jsep.answer-shape", () -> what
                    + " section " + at + " answers a stream offered with port 0 with port " + answered.port()
                    + " (RFC 3264 section 8.2)");
            require(!answered.bundleOnly(), "jsep.answer-shape", () -> what + " section " + at
                    + " has a=bundle-only (RFC 9429 section 5.3.1: \"all m= sections in the answer MUST NOT have an "
                    + "a=bundle-only line\")");
            require(answered.rejected() || offered.proto().equals(answered.proto()),
                    "jsep.answer-shape", () -> what + " section " + at + " has proto " + answered.proto()
                            + " for an offered " + offered.proto() + " (RFC 9429 section 5.3.1)");
        }
    }

    /// Checks the BUNDLE groups of an answer against its offer (`bundle.answer-group`): every group of the answer
    /// lies within one group of the offer (RFC 9143 section 7.3: "The answerer is only allowed to include a bundled
    /// m= section in the same BUNDLE group as the bundled m= line in the corresponding offer"), a rejected section is
    /// in no group (section 7.3.3: "MUST NOT place the identification-tag ... in the SDP group:BUNDLE attribute"), the
    /// accepted members of an offered group form one group of the answer (RFC 9429 section 5.3.1: "MUST include all
    /// MID identifiers from the offered bundle groups that have not been rejected"), and, once a group has been
    /// negotiated, the offerer-tagged section (the first identification-tag of the offered group) is rejected only
    /// with every other member (RFC 9143 section 7.3: "the offerer-tagged m= section is indicated in the
    /// corresponding subsequent offer and MUST NOT be changed by the answerer", section 7.3.3; RFC 9429 section
    /// 5.3.1, the last reason for rejecting a section).
    ///
    /// @param negotiated whether the answerer's current descriptions already hold a BUNDLE group
    static void answerBundle(String what, JsepSdp offer, JsepSdp answer, boolean negotiated) {
        var offeredGroups = offer.bundleGroups();
        for (var group : answer.bundleGroups()) {
            require(offeredGroups.stream().anyMatch(offered -> offered.containsAll(group)),
                    "bundle.answer-group", () -> what + " has the BUNDLE group " + group + ", which no group of the "
                            + "offer " + offeredGroups + " holds (RFC 9143 section 7.3)");
            for (var mid : group) {
                var section = answer.section(mid);
                require(section.isEmpty() || !section.get().rejected(), "bundle.answer-group",
                        () -> what + " keeps the rejected section " + mid + " in its BUNDLE group (RFC 9143 section "
                                + "7.3.3)");
            }
        }
        for (var offered : offeredGroups) {
            var accepted = new ArrayList<String>();
            for (var mid : offered) {
                answer.section(mid).filter(section -> !section.rejected()).ifPresent(_ -> accepted.add(mid));
            }
            if (accepted.isEmpty()) {
                continue;
            }
            var answered = answer.groupOf(accepted.getFirst());
            require(answered.isPresent() && Set.copyOf(answered.get()).equals(Set.copyOf(accepted)),
                    "bundle.answer-group", () -> what + " answers the offered group " + offered + ", whose accepted "
                            + "members are " + accepted + ", with the group " + answered.orElse(List.of())
                            + " (RFC 9429 section 5.3.1)");
            if (negotiated) {
                var tag = offered.getFirst();
                var tagRejected = answer.section(tag).map(JsepSdp.Section::rejected).orElse(false);
                require(!tagRejected, "bundle.answer-group", () -> what + " rejects the "
                        + "offerer-tagged section " + tag + " of the negotiated group " + offered + " and accepts "
                        + accepted + " (RFC 9143 sections 7.3 and 7.3.3; RFC 9429 section 5.3.1)");
            }
        }
    }

    /// Checks the directions of an answer (`jsep.answer-direction`): a section whose transceiver is stopped is
    /// rejected (RFC 9429 section 5.3.1: "The associated RtpTransceiver has been stopped"), and an accepted media
    /// section carries the offered direction reversed (RFC 3264 section 6.1) intersected with its transceiver's
    /// direction (RFC 9429 section 5.3.1: "determined by applying the rules regarding the offered direction ... and
    /// then intersecting with the direction of the associated RtpTransceiver").
    ///
    /// @param directions the direction of each answering transceiver by mid when the answer was created, in SDP
    ///                   terms, or `stopped` for a stopped one; a stopping one is `inactive`, since W3C `stop()` sets
    ///                   its [[Direction]] to inactive and a stopping transceiver "will not affect createAnswer"
    static void answerDirection(String what, JsepSdp offer, JsepSdp answer, Map<String, String> directions) {
        for (var index = 0; index < Math.min(offer.sections().size(), answer.sections().size()); index++) {
            var offered = offer.sections().get(index);
            var answered = answer.sections().get(index);
            var mid = offered.mid();
            if (!offered.rtp() || mid.isEmpty() || !directions.containsKey(mid.get())) {
                continue;
            }
            var own = directions.get(mid.get());
            if (own.equals("stopped")) {
                require(answered.rejected(), "jsep.answer-direction", () -> what + " accepts section "
                        + mid.get() + " whose transceiver is stopped (RFC 9429 section 5.3.1)");
                continue;
            }
            if (answered.rejected() || offered.rejected()) {
                continue;
            }
            judged("situation:answer-direction/" + offer.direction(offered) + "/" + own);
            var expected = JsepSdp.intersect(own, JsepSdp.reverse(offer.direction(offered)));
            var actual = answer.direction(answered);
            require(expected.equals(actual), "jsep.answer-direction", () -> what + " section "
                    + mid.get() + " is " + actual + " for an offered " + offer.direction(offered)
                    + " and a transceiver that is " + own + ": expected " + expected
                    + " (RFC 3264 section 6.1, RFC 9429 section 5.3.1)");
        }
    }

    /// Checks the header extensions of an answer against its offer (`rtp.extmap-answer`): every answered extension
    /// is one the offer has in that section (RFC 9429 section 5.3.1: "For each RTP header extension supported by the
    /// application and present in the offer, an "a=extmap" line"; RFC 8285 section 7 lets an answerer remove an
    /// offered extension, never add one), an answered extension keeps the offered id (RFC 8285 section 7: "the same
    /// identifier MUST be used for the same offered extension in the answer"), one offered `sendonly` is answered
    /// `recvonly` or `inactive`, and one offered `recvonly` is answered `sendonly` or `inactive` ("the extension MUST
    /// be marked as "recvonly"", "MUST be marked as "sendonly"").
    static void answerExtmaps(String what, JsepSdp offer, JsepSdp answer) {
        for (var index = 0; index < Math.min(offer.sections().size(), answer.sections().size()); index++) {
            var offered = offer.sections().get(index);
            var answered = answer.sections().get(index);
            if (offered.rejected() || answered.rejected() || !answered.rtp()) {
                continue;
            }
            var at = index;
            for (var extmap : answered.extmaps()) {
                require(offered.extmaps().stream().anyMatch(candidate -> candidate.uri().equals(extmap.uri())),
                        "rtp.extmap-answer", () -> what + " section " + at + " answers the extension " + extmap.uri()
                                + " with id " + extmap.id() + ", which the offered section does not have (RFC 9429 "
                                + "section 5.3.1, RFC 8285 section 7)");
                var match = offered.extmaps().stream()
                        .filter(candidate -> candidate.extension().equals(extmap.extension())).findFirst();
                if (match.isEmpty()) {
                    continue;
                }
                require(match.get().id() == extmap.id(), "rtp.extmap-answer", () -> what + " section "
                        + at + " answers " + extmap.extension() + ", offered with id " + match.get().id()
                        + ", with id " + extmap.id() + " (RFC 8285 section 7)");
                var allowed = switch (match.get().direction()) {
                    case "sendonly" -> Set.of("recvonly", "inactive");
                    case "recvonly" -> Set.of("sendonly", "inactive");
                    default -> Set.of("sendrecv", "sendonly", "recvonly", "inactive");
                };
                require(allowed.contains(extmap.direction()), "rtp.extmap-answer", () -> what
                        + " section " + at + " answers " + extmap.extension() + ", offered "
                        + match.get().direction() + ", as " + extmap.direction() + " (RFC 8285 section 7)");
            }
        }
    }

    /// Checks the formats of one answered or offered section against codec preferences
    /// (`jsep.codec-preferences`, RFC 9429 section 5.3.1 for answers and 5.2.1 and 5.2.2 for offers: "media formats
    /// MUST be generated in the corresponding order ... and MUST exclude any codecs not present in the codec
    /// preferences"): every codec of the section is one of the preferences, and the media codecs follow the
    /// preferences' order.
    ///
    /// @param preferences the preferred codecs, in order; empty for none
    static void codecPreferences(String what, JsepSdp.Section section, List<JsepSdp.CodecId> preferences) {
        if (preferences.isEmpty() || section.rejected()) {
            return;
        }
        judged("situation:codec-preferences");
        var rtpmaps = section.rtpmaps();
        var last = -1;
        for (var format : section.formats()) {
            var codec = rtpmaps.get(format);
            if (codec == null) {
                continue;
            }
            var position = preferences.indexOf(codec);
            require(position >= 0, symptom("jsep.codec-preferences", section, format), () -> what + " carries " + codec
                    + " (payload type " + format + "), which the codec preferences " + preferences + " exclude "
                    + "(RFC 9429 sections 5.2.1 and 5.3.1)");
            if (NON_MEDIA.contains(codec.name())) {
                continue;
            }
            var previous = last;
            require(position >= previous, symptom("jsep.codec-preferences", section, format), () -> what + " lists "
                    + codec + " after a codec the preferences " + preferences + " place after it, in "
                    + section.formats() + " (RFC 9429 sections 5.2.1 and 5.3.1)");
            last = position;
        }
    }

    /// Checks the order of an answered section's formats without codec preferences (`jsep.answer-formats`, RFC
    /// 9429 section 5.3.1: "generated in the same order as those offered ... Any currently available media formats
    /// that are not present in the current remote description MUST be added after all existing formats", and "MUST
    /// include at least one format that is present in the offer").
    static void answerFormats(String what, JsepSdp.Section offered, JsepSdp.Section answered) {
        if (offered.rejected() || answered.rejected() || !answered.rtp()) {
            return;
        }
        require(answered.formats().stream().anyMatch(offered.formats()::contains),
                "jsep.answer-formats/" + answered.media() + "/none-offered", () -> what + " answers the formats " + offered.formats() + " with "
                        + answered.formats() + ", none of them offered (RFC 9429 section 5.3.1, RFC 3264 section 6.1)");
        var last = -1;
        var added = false;
        for (var format : answered.formats()) {
            var position = offered.formats().indexOf(format);
            if (position < 0) {
                added = true;
                continue;
            }
            var previous = last;
            var after = added;
            require(!after && position > previous, symptom("jsep.answer-formats", answered, format), () -> what
                    + " orders "
                    + answered.formats() + " against the offered " + offered.formats() + " (RFC 9429 section 5.3.1)");
            last = position;
        }
    }

    /// Checks the order of a subsequent offer's formats without codec preferences (`jsep.offer-formats`, RFC 9429
    /// section 5.2.2: "the media formats on the m= line MUST be generated in the same order as in the most recent
    /// answer. Any media formats that were not present in the most recent answer MUST be added after all existing
    /// formats").
    static void offerFormats(String what, JsepSdp.Section answered, JsepSdp.Section offered) {
        if (answered.rejected() || offered.rejected() || !offered.rtp()) {
            return;
        }
        var kept = answered.formats().stream().filter(offered.formats()::contains).toList();
        var head = offered.formats().subList(0, Math.min(kept.size(), offered.formats().size()));
        var at = 0;
        while (at < head.size() && head.get(at).equals(kept.get(at))) {
            at++;
        }
        var check = at < head.size() ? symptom("jsep.offer-formats", offered, head.get(at)) : "jsep.offer-formats";
        require(head.equals(kept), check, () -> what + " offers " + offered.formats()
                + " after an answer of " + answered.formats() + ": the answered formats come first, in the answer's "
                + "order (RFC 9429 section 5.2.2)");
    }

    /// Checks a subsequent offer against the current descriptions (`jsep.offer-sections`): at least as many `m=`
    /// lines (RFC 3264 section 8: "the new SDP MUST have at least N m= lines"); every section of the current
    /// descriptions keeps its place, media type and `a=mid` (RFC 9429 section 5.2.2: "Each a=mid line MUST stay the
    /// same") unless it was rejected and is recycled, which gives it a MID never used before (section 5.2.2:
    /// "including a new MID value"); a rejected section that keeps its MID is offered again as itself, rejected and
    /// of its media type, since a section that carries media again is a recycled one and takes a new MID (section
    /// 5.2.2: a stopped transceiver's section is generated "with the port set to zero", a recycled one "as if the m=
    /// section were being added to the session description (including a new MID value)"); and no rejected slot is
    /// left unused while a new media section is appended (section 5.2.2: "If any RtpTransceiver has been added and
    /// there exists an m= section with a zero port in the current local description or the current remote
    /// description, that m= section MUST be recycled").
    ///
    /// @param current  the current local description
    /// @param remote   the current remote description
    /// @param usedMids every MID of a description that was current on either side so far: an offer replaced or
    ///                 rolled back before its answer negotiated none of its MIDs
    static void offerSections(String what, JsepSdp offer, JsepSdp current, JsepSdp remote, Set<String> usedMids) {
        require(offer.sections().size() >= current.sections().size(), "jsep.offer-sections",
                () -> what + " has " + offer.sections().size() + " m= lines after a session of "
                        + current.sections().size() + " (RFC 3264 section 8)");
        var unused = new ArrayList<Integer>();
        for (var index = 0; index < Math.min(current.sections().size(), offer.sections().size()); index++) {
            var before = current.sections().get(index);
            var now = offer.sections().get(index);
            var recyclable = before.rejected()
                    || (index < remote.sections().size() && remote.sections().get(index).rejected());
            var at = index;
            if (!recyclable) {
                require(before.media().equals(now.media()) && before.mid().equals(now.mid()),
                        "jsep.offer-sections", () -> what + " section " + at + " is " + now.media() + " "
                                + now.mid() + " where the session has " + before.media() + " " + before.mid()
                                + " (RFC 3264 section 8, RFC 9429 section 5.2.2)");
            } else if (!now.mid().equals(before.mid())) {
                require(now.mid().isEmpty() || !usedMids.contains(now.mid().get()),
                        "jsep.offer-sections", () -> what + " recycles section " + at + " with the MID "
                                + now.mid().orElse("") + ", used before in the session (RFC 9429 section 5.2.2)");
            } else {
                require(now.rejected() && now.media().equals(before.media()), "jsep.offer-sections", () -> what
                        + " section " + at + " keeps the MID " + before.mid().orElse("(none)") + " of a rejected "
                        + before.media() + " section and offers it as " + (now.rejected() ? "a rejected " : "a live ")
                        + now.media() + " section: a recycled section takes a new MID, and one not recycled stays "
                        + "rejected (RFC 9429 section 5.2.2)");
                if (now.rejected()) {
                    unused.add(index);
                }
            }
        }
        var appended = 0;
        for (var index = current.sections().size(); index < offer.sections().size(); index++) {
            if (offer.sections().get(index).rtp()) {
                appended++;
            }
        }
        var added = appended;
        require(added == 0 || unused.isEmpty(), "jsep.offer-sections", () -> what + " appends "
                + added + " media sections and leaves the rejected sections " + unused + " unrecycled (RFC 9429 "
                + "section 5.2.2)");
        require(offer.sessionLine('s').equals(current.sessionLine('s'))
                && offer.sessionLine('t').equals(current.sessionLine('t')), "jsep.offer-sections", () -> what
                + " changes the s= or t= line (RFC 9429 section 5.2.2: \"The s= and t= lines MUST stay the same\")");
    }

    /// A transceiver as `jsep.sides-agree` reads it through the API: its kind and its current direction, empty when
    /// it has none.
    ///
    /// @param kind             `audio` or `video`
    /// @param currentDirection the current direction, such as `sendonly`
    record Endpoint(String kind, Optional<String> currentDirection) {
    }

    /// Checks one accepted RTP section of the current answer once both sides are stable and the channel is empty
    /// (`jsep.sides-agree`): each side has a transceiver associated with it (RFC 9429 section 5.10: applying an
    /// answer associates every accepted section with a transceiver), both of its kind, with current directions that
    /// are each other's reverse (RFC 3264 section 6.1). A section with a transceiver on one side only is judged on
    /// that alone, since the other side has nothing to compare.
    ///
    /// @param mid the section's MID
    /// @param atA the transceiver of side A associated with it, empty for none
    /// @param atB the transceiver of side B associated with it, empty for none
    static void sectionAgrees(String mid, Optional<Endpoint> atA, Optional<Endpoint> atB) {
        require(atA.isPresent() && atB.isPresent(), "jsep.sides-agree", () -> "the accepted section " + mid
                + " has a transceiver on " + (atA.isPresent() ? "A only" : atB.isPresent() ? "B only" : "neither side")
                + " (RFC 9429 section 5.10)");
        var directionA = atA.get().currentDirection();
        var directionB = atB.get().currentDirection();
        require(directionA.isPresent() && directionB.isPresent()
                        && directionA.get().equals(JsepSdp.reverse(directionB.get()))
                        && atA.get().kind().equals(atB.get().kind()), "jsep.sides-agree",
                () -> "section " + mid + " is " + atA.get().kind() + " " + directionA.orElse("(no direction)")
                        + " on A and " + atB.get().kind() + " " + directionB.orElse("(no direction)")
                        + " on B, which are not each other's reverse (RFC 3264 section 6.1)");
    }

    /// Checks the section of a stopped transceiver in a subsequent offer (`jsep.offer-stopped`, RFC 9429 section
    /// 5.2.2: "an m= section MUST be generated for it with the port set to zero and all a=msid lines removed", and,
    /// as a disabled section, out of every BUNDLE group and without `a=bundle-only`, RFC 9143 section 7.5.3).
    static void offerStopped(String what, JsepSdp offer, String mid) {
        var section = offer.section(mid);
        if (section.isEmpty()) {
            return;
        }
        require(section.get().port() == 0 && !section.get().bundleOnly()
                        && section.get().attributes("msid").isEmpty() && offer.groupOf(mid).isEmpty(),
                "jsep.offer-stopped", () -> what + " offers the section " + mid + " of a stopped transceiver with port "
                        + section.get().port() + (section.get().bundleOnly() ? ", a=bundle-only" : "")
                        + ", " + section.get().attributes("msid").size() + " a=msid lines and the group "
                        + offer.groupOf(mid).orElse(List.of()) + " (RFC 9429 section 5.2.2, RFC 9143 section 7.5.3)");
    }

    /// Checks that a subsequent offer keeps a section's `a=msid` lines (`jsep.msid-stable`, RFC 9429 section 5.2.2:
    /// "the a=msid line or lines MUST stay the same if they are present in the current description, regardless of
    /// changes to the transceiver's direction or track").
    static void msidStable(String what, JsepSdp.Section current, JsepSdp.Section offered, String mid) {
        var before = current.attributes("msid");
        if (before.isEmpty() || offered.rejected()) {
            return;
        }
        require(before.equals(offered.attributes("msid")), "jsep.msid-stable", () -> what
                + " changes the a=msid lines of section " + mid + " from " + before + " to "
                + offered.attributes("msid") + " (RFC 9429 section 5.2.2)");
    }

    /// {@return the ICE username fragment and password of the transport a section of a current description uses:
    /// those of the tagged section of its BUNDLE group when the current answer bundles it (RFC 9143 section 7.1.3: a
    /// bundled section shares the transport of the tagged one), else its own}
    ///
    /// @param own    the side's own current description, local or remote
    /// @param answer the current answer, which decides what is bundled
    static List<String> transport(JsepSdp own, JsepSdp answer, JsepSdp.Section section) {
        var mid = section.mid();
        if (mid.isPresent()) {
            var group = answer.groupOf(mid.get());
            if (group.isPresent()) {
                var tag = own.section(group.get().getFirst());
                if (tag.isPresent() && !own.ufrag(tag.get()).isEmpty()) {
                    return List.of(own.ufrag(tag.get()), own.pwd(tag.get()));
                }
            }
        }
        return List.of(own.ufrag(section), own.pwd(section));
    }

    /// Checks the ICE credentials of a subsequent offer (`jsep.ice-credentials`): each live section keeps the
    /// credentials of the transport it uses in the current descriptions unless ICE restarts (RFC 9429 section
    /// 5.2.2: "Each a=ice-ufrag and a=ice-pwd line MUST stay the same, unless the ICE configuration has changed ...
    /// or the IceRestart option ... was specified"), and gets others when it does (section 5.2.3.1, and the W3C
    /// `iceRestart` member: "the generated description will have ICE credentials that are different from the
    /// current credentials").
    ///
    /// @param current the current local description
    /// @param answer  the current answer, local or remote
    /// @param restart whether the offer restarts ICE: the option, or a `restartIce()` not yet answered
    static void offerCredentials(String what, JsepSdp offer, JsepSdp current, JsepSdp answer, boolean restart) {
        for (var section : offer.sections()) {
            var mid = section.mid();
            if (mid.isEmpty() || section.rejected()) {
                continue;
            }
            var before = current.section(mid.get());
            var answered = answer.section(mid.get());
            if (before.isEmpty() || before.get().rejected() || answered.isEmpty() || answered.get().rejected()) {
                continue;
            }
            var old = transport(current, answer, before.get());
            var now = List.of(offer.ufrag(section), offer.pwd(section));
            if (old.getFirst().isEmpty() || now.getFirst().isEmpty()) {
                continue;
            }
            if (restart) {
                require(!old.get(0).equals(now.get(0)) && !old.get(1).equals(now.get(1)), "jsep.ice-credentials",
                        () -> what + " restarts ICE but keeps the credentials of section " + mid.get()
                                + " (RFC 9429 section 5.2.3.1)");
            } else {
                require(old.equals(now), "jsep.ice-credentials", () -> what + " changes the ICE credentials of "
                        + "section " + mid.get() + " from ufrag " + old.getFirst() + " to " + now.getFirst()
                        + " without an ICE restart (RFC 9429 section 5.2.2)");
            }
        }
    }

    /// Checks the ICE credentials of a subsequent answer (`jsep.ice-credentials`, RFC 9429 section 5.3.2: "Each
    /// a=ice-ufrag and a=ice-pwd line MUST stay the same, unless the m= section is restarting, in which case new ICE
    /// credentials MUST be created"); a section restarts when the offer gives it other credentials than the
    /// offerer's transport of it in the current descriptions.
    ///
    /// @param answer the current answer, local or remote
    static void answerCredentials(String what, JsepSdp offer, JsepSdp created, JsepSdp currentLocal,
                                  JsepSdp currentRemote, JsepSdp answer) {
        for (var index = 0; index < Math.min(offer.sections().size(), created.sections().size()); index++) {
            var answered = created.sections().get(index);
            var mid = answered.mid();
            if (mid.isEmpty() || answered.rejected()) {
                continue;
            }
            var local = currentLocal.section(mid.get());
            var remote = currentRemote.section(mid.get());
            if (local.isEmpty() || remote.isEmpty() || local.get().rejected() || remote.get().rejected()) {
                continue;
            }
            var offered = offer.ufrag(offer.sections().get(index));
            var previous = transport(currentRemote, answer, remote.get()).getFirst();
            var old = transport(currentLocal, answer, local.get());
            var now = List.of(created.ufrag(answered), created.pwd(answered));
            if (offered.isEmpty() || previous.isEmpty() || old.getFirst().isEmpty() || now.getFirst().isEmpty()) {
                continue;
            }
            var restarting = !offered.equals(previous);
            var same = old.equals(now);
            require(restarting != same, "jsep.ice-credentials", () -> what + " section " + mid.get()
                    + (restarting ? " keeps its ICE credentials for an offer that restarts ICE"
                    : " changes its ICE credentials from ufrag " + old.getFirst() + " to " + now.getFirst()
                    + " for an offer that does not restart ICE") + " (RFC 9429 section 5.3.2)");
        }
    }

    /// {@return the identification-tag of the transport a section uses in a description: the first tag of the BUNDLE
    /// group that holds it in `answer`, which decides what is bundled (RFC 9143 section 7.3.1: the answerer-tagged
    /// section), else its own}
    private static String transportTag(JsepSdp answer, String mid) {
        return answer.groupOf(mid).map(List::getFirst).orElse(mid);
    }

    /// Checks the DTLS association of a subsequent answer against the current descriptions (`jsep.dtls-role`, RFC
    /// 8842 sections 5.3 and 5.5). An offer requires a new association when its `a=tls-id` or its `a=fingerprint` set
    /// differs from the offerer's in the current descriptions (sections 3.1 and 5.5). For an offer that does not, an
    /// answer that keeps its `a=tls-id`, and so the association, keeps the role and the fingerprints (section 5.3:
    /// "the answerer MUST insert an SDP "setup" attribute with an attribute value that does not change the previously
    /// negotiated DTLS roles, as well as one or more SDP "fingerprint" attributes values that do not change the
    /// previously sent fingerprint set"); an accepted section of an offer with a new `a=tls-id` gets a new one in the
    /// answer too (section 5.3: "the answerer MUST insert in the associated answer an SDP "tls-id" attribute with a
    /// new unique attribute value"). A section whose transport changed (moved into or out of a BUNDLE group, or
    /// under another tag) is another association and is not judged, nor one without an `a=tls-id` in the current
    /// descriptions.
    ///
    /// @param created        the answer
    /// @param currentLocal   the answerer's current local description
    /// @param currentRemote  the answerer's current remote description
    /// @param answeredBefore whether the current local description is an answer, so the answerer answered before
    static void dtlsRole(String what, JsepSdp offer, JsepSdp created, JsepSdp currentLocal, JsepSdp currentRemote,
                         boolean answeredBefore) {
        var previousAnswer = answeredBefore ? currentLocal : currentRemote;
        for (var index = 0; index < Math.min(offer.sections().size(), created.sections().size()); index++) {
            var answered = created.sections().get(index);
            var offered = offer.sections().get(index);
            var mid = answered.mid();
            if (mid.isEmpty() || answered.rejected() || offered.rejected()) {
                continue;
            }
            var tag = transportTag(created, mid.get());
            if (!tag.equals(transportTag(previousAnswer, mid.get()))) {
                continue;
            }
            var own = currentLocal.section(tag);
            var peer = currentRemote.section(tag);
            var offeredTransport = offer.section(tag);
            var answeredTransport = created.section(tag);
            if (own.isEmpty() || peer.isEmpty() || offeredTransport.isEmpty() || answeredTransport.isEmpty()
                    || own.get().rejected() || peer.get().rejected()) {
                continue;
            }
            var ownTls = currentLocal.inherited(own.get(), "tls-id");
            var peerTls = currentRemote.inherited(peer.get(), "tls-id");
            var negotiatedSetup = previousAnswer.inherited(answeredBefore ? own.get() : peer.get(), "setup");
            if (ownTls.isEmpty() || peerTls.isEmpty()
                    || !(negotiatedSetup.equals("active") || negotiatedSetup.equals("passive"))) {
                continue;
            }
            var role = answeredBefore ? negotiatedSetup : negotiatedSetup.equals("active") ? "passive" : "active";
            var offerTls = offer.inherited(offeredTransport.get(), "tls-id");
            var newTls = !offerTls.equals(peerTls);
            var newFingerprints = !Set.copyOf(offer.inheritedAll(offeredTransport.get(), "fingerprint"))
                    .equals(Set.copyOf(currentRemote.inheritedAll(peer.get(), "fingerprint")));
            var answerTls = created.inherited(answeredTransport.get(), "tls-id");
            var answerSetup = created.inherited(answeredTransport.get(), "setup");
            var ownFingerprints = Set.copyOf(currentLocal.inheritedAll(own.get(), "fingerprint"));
            var answerFingerprints = Set.copyOf(created.inheritedAll(answeredTransport.get(), "fingerprint"));
            if (newTls) {
                require(!answerTls.equals(ownTls), "jsep.dtls-role", () -> what + " section " + mid.get()
                        + " accepts an offer with the new a=tls-id:" + offerTls + " and keeps its a=tls-id:" + ownTls
                        + " (RFC 8842 section 5.3)");
            } else if (!newFingerprints && answerTls.equals(ownTls)) {
                require(answerSetup.equals(role) && answerFingerprints.equals(ownFingerprints), "jsep.dtls-role",
                        () -> what + " section " + mid.get() + " keeps a=tls-id:" + ownTls + " for an offer that keeps "
                                + "the association, and answers a=setup:" + answerSetup + (answerSetup.equals(role)
                                ? "" : " where its negotiated role is " + role)
                                + (answerFingerprints.equals(ownFingerprints) ? "" : " with the fingerprints "
                                + answerFingerprints + " where it sent " + ownFingerprints) + " (RFC 8842 section 5.3)");
            }
        }
    }

    /// Checks the `o=` line of the descriptions one side created, in order (`jsep.origin`): every field but
    /// `<sess-version>` stays the same (RFC 9429 sections 5.2.2 and 5.3.2: "The fields of the o= line MUST stay the
    /// same except for the <session-version> field"); two calls of `createOffer` in a row give the same version only
    /// for the same text and otherwise the next one (section 5.2.2: "MUST increment by one on each call to
    /// createOffer if the offer might differ from the output of the previous call"); and among the descriptions the
    /// side applied, the version never decreases and a repeated version carries the same text (RFC 3264 section 8:
    /// "If the version in the origin line does not increment, the SDP MUST be identical to the SDP with that version
    /// number").
    ///
    /// @param created the created descriptions, each with whether it is an offer, oldest first
    /// @param applied the descriptions the side applied locally, oldest first
    static void origin(String who, List<Map.Entry<Boolean, JsepSdp>> created, List<JsepSdp> applied) {
        if (created.isEmpty()) {
            return;
        }
        var first = created.getFirst().getValue().origin();
        require(first.size() == 6, "jsep.origin", () -> who + " wrote an o= line of "
                + first.size() + " fields (RFC 8866 section 5.2)");
        for (var entry : created) {
            var origin = entry.getValue().origin();
            require(origin.size() == 6 && origin.get(0).equals(first.get(0))
                    && origin.get(1).equals(first.get(1)) && origin.subList(3, 6).equals(first.subList(3, 6)),
                    "jsep.origin", () -> who + " changed its o= line from " + first + " to " + origin
                            + " beyond the version (RFC 9429 sections 5.2.2 and 5.3.2)");
        }
        var last = created.getLast();
        if (created.size() >= 2 && last.getKey() && created.get(created.size() - 2).getKey()) {
            var previous = created.get(created.size() - 2).getValue();
            var now = last.getValue();
            var step = now.sessionVersion() - previous.sessionVersion();
            require(step == 1 || (step == 0 && now.text().equals(previous.text())), "jsep.origin",
                    () -> who + " created two offers in a row with the versions " + previous.sessionVersion()
                            + " and " + now.sessionVersion() + (step == 0 ? " and different texts" : "")
                            + " (RFC 9429 section 5.2.2)");
        }
        var byVersion = new HashMap<Long, String>();
        var highest = Long.MIN_VALUE;
        for (var description : applied) {
            var version = description.sessionVersion();
            var floor = highest;
            require(version >= floor, "jsep.origin", () -> who + " applied version " + version
                    + " after version " + floor + " (RFC 3264 section 8)");
            highest = version;
            var text = byVersion.putIfAbsent(version, description.text());
            require(text == null || sameExceptCandidates(text, description.text()), "jsep.origin",
                    () -> who + " applied two different descriptions with version " + version
                            + " (RFC 3264 section 8)");
        }
    }

    /// {@return whether two texts are equal: candidates gathered later are not part of the comparison, as RFC 9429
    /// section 5.2.2 notes for `currentLocalDescription`}
    private static boolean sameExceptCandidates(String a, String b) {
        return strip(a).equals(strip(b));
    }

    private static String strip(String text) {
        return text.lines().filter(line -> !line.startsWith("a=candidate:") && !line.equals("a=end-of-candidates"))
                .reduce("", (x, y) -> x + y + "\n");
    }

    /// Records the payload types and header extension ids of a current description, failing when one changes
    /// meaning within a media stream (`jsep.mapping-stable`): RFC 3264 section 8.3.2 ("the mapping from a
    /// particular dynamic payload type number to a particular codec within that media stream MUST NOT change for
    /// the duration of a session ... in any offers or answers") and RFC 8285 section 7 ("Identifier values in the
    /// valid range MUST NOT be altered (remapped)").
    ///
    /// @param payloadTypes the session's payload type mappings, by MID, updated
    /// @param extensions   the session's header extension ids, by MID and extension, updated
    static void mappingStable(String what, JsepSdp sdp, Map<String, Map<String, JsepSdp.CodecId>> payloadTypes,
                              Map<String, Map<String, Integer>> extensions) {
        for (var section : sdp.sections()) {
            var mid = section.mid();
            if (mid.isEmpty() || section.rejected() || !section.rtp()) {
                continue;
            }
            var codecs = payloadTypes.computeIfAbsent(mid.get(), _ -> new HashMap<>());
            for (var entry : section.rtpmaps().entrySet()) {
                var before = codecs.putIfAbsent(entry.getKey(), entry.getValue());
                require(before == null || before.equals(entry.getValue()), "jsep.mapping-stable",
                        () -> what + " maps payload type " + entry.getKey() + " of section " + mid.get() + " to "
                                + entry.getValue() + ", which the session mapped to " + before
                                + " (RFC 3264 section 8.3.2)");
            }
            var ids = extensions.computeIfAbsent(mid.get(), _ -> new HashMap<>());
            for (var extmap : section.extmaps()) {
                var before = ids.putIfAbsent(extmap.extension(), extmap.id());
                require(before == null || before == extmap.id(), "jsep.mapping-stable",
                        () -> what + " gives " + extmap.extension() + " the id " + extmap.id() + " in section "
                                + mid.get() + ", which the session gave the id " + before + " (RFC 8285 section 7)");
                for (var other : ids.entrySet()) {
                    require(other.getKey().equals(extmap.extension()) || other.getValue() != extmap.id(),
                            "jsep.mapping-stable", () -> what + " gives the id " + extmap.id() + " of "
                                    + other.getKey() + " to " + extmap.extension() + " in section " + mid.get()
                                    + " (RFC 8285 section 7)");
                }
            }
        }
    }

    /// {@return the codec a preference names, as an `a=rtpmap` line names it}
    static JsepSdp.CodecId codecId(com.github.auties00.parley.media.Codec codec) {
        var slash = codec.mimeType().indexOf('/');
        return new JsepSdp.CodecId(codec.mimeType().substring(slash + 1).toLowerCase(java.util.Locale.ROOT),
                codec.clockRate(), codec.channels().orElse(1));
    }

    /// {@return the section of `mid` in a description, empty when either is absent}
    static Optional<JsepSdp.Section> section(JsepSdp sdp, Optional<String> mid) {
        return sdp == null || mid.isEmpty() ? Optional.empty() : sdp.section(mid.get());
    }
}
