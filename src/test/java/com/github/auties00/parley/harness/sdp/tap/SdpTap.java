package com.github.auties00.parley.harness.sdp.tap;

import com.github.auties00.parley.harness.sdp.SdpDifferences;
import com.github.auties00.parley.harness.sdp.SdpGrammar;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.sdp.SdpAttribute;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;

/// What the SDP tap saw: every distinct text Parley's SDP writers returned while a test class ran ([SdpTapAgent] puts
/// the calls in), queued until that class ends, then checked against the RFC grammar ([SdpGrammar]) and against the
/// names a writer may use ([SdpGrammar#checkEmittedLine(String)]). A text the same class writes again is not checked
/// again; one another class wrote too is checked again for this class (the grammar caches its verdicts), so what a
/// class is charged with depends on that class alone, never on which classes ran before it in the same JVM.
///
/// The tap never throws into the code it is called from: a failure of its own is kept and reported when the class
/// ends.
public final class SdpTap {
    /// The texts the running class wrote so far, each with the first writer that wrote it; cleared when a class
    /// begins.
    private static final Map<String, String> SEEN = new ConcurrentHashMap<>();

    /// The texts written since the last check, in order: the kind (`description` or `line`) and the text.
    private static final ConcurrentLinkedQueue<String[]> PENDING = new ConcurrentLinkedQueue<>();

    /// The failures of the tap itself.
    private static final ConcurrentLinkedQueue<String> ERRORS = new ConcurrentLinkedQueue<>();

    /// The class whose tests are running, for the record of the first writer.
    private static volatile String current = "";

    private SdpTap() {
    }

    /// {@return whether the tap is asked for: true unless `-Dparley.sdptap=false`}
    static boolean enabled() {
        return Boolean.parseBoolean(System.getProperty("parley.sdptap", "true"));
    }

    /// Records what a writer returned; called by the rewritten writers, never throws.
    ///
    /// @param result what the writer returns
    /// @param self   the record or connection that wrote it, or `null`
    /// @param source the writer
    public static void emitted(Object result, Object self, String source) {
        try {
            switch (result) {
                case null -> {
                }
                case JsepDescription description -> {
                    if (description.sdp() != null && !description.sdp().isEmpty()) {
                        add("description", description.sdp(), source);
                    }
                }
                case String candidate when source.equals("IceCandidate.toSdp") ->
                        add("line", candidate.startsWith("a=") ? candidate : "a=" + candidate, source);
                default -> {
                    if (self instanceof SdpAttribute.Other || self instanceof SdpAttribute.Invalid) {
                        // these keep the text they were read from; they write nothing of their own
                        return;
                    }
                    add("line", result.toString(), source);
                }
            }
        } catch (Throwable throwable) {
            ERRORS.add(source + ": " + throwable);
        }
    }

    private static void add(String kind, String text, String source) {
        if (SEEN.putIfAbsent(text, source + " in " + current) == null) {
            PENDING.add(new String[]{kind, text, source});
        }
    }

    /// Starts the account of a class: what earlier classes wrote is forgotten.
    static void begin(String testClass) {
        current = testClass;
        SEEN.clear();
    }

    /// {@return the writer and class that first wrote `text` since the running class began, if one did}
    static java.util.Optional<String> writerOf(String text) {
        return java.util.Optional.ofNullable(SEEN.get(text));
    }

    /// The result of a check.
    ///
    /// @param checked    the distinct texts checked
    /// @param rejected   the rejected texts by rule, with how many each
    /// @param unapproved the rejected texts covered only by unapproved rows, by row
    /// @param examples   one rejected text per rule
    /// @param errors     the tap's own failures
    record Result(int checked, Map<String, Integer> rejected, Map<String, Integer> unapproved,
                  Map<String, String> examples, List<String> errors) {
    }

    /// Checks every text written since the last check.
    ///
    /// @param judge whether the texts are judged: false for the classes that judge what they write themselves
    static Result check(boolean judge) {
        var rejected = new TreeMap<String, Integer>();
        var unapproved = new TreeMap<String, Integer>();
        var examples = new TreeMap<String, String>();
        var checked = 0;
        String[] entry;
        while ((entry = PENDING.poll()) != null) {
            if (!judge) {
                continue;
            }
            checked++;
            var findings = entry[0].equals("description") ? SdpGrammar.load().checkEmittedDescriptionCached(entry[1])
                    : SdpGrammar.load().checkEmittedLineCached(entry[1]);
            for (var finding : findings) {
                var line = finding.line() == 0 && entry[0].equals("description") ? "<description>" : finding.text();
                var subject = line.startsWith("a=") ? subjectOf(line) : line.equals("<description>") ? "description"
                        : line.substring(0, 1);
                var row = SdpDifferences.match("EMITTED", subject, line);
                var key = finding.rule() + " (" + entry[2] + ")";
                if (row.isPresent() && row.get().approved()) {
                    continue;
                }
                if (row.isPresent()) {
                    unapproved.merge(row.get().id(), 1, Integer::sum);
                    continue;
                }
                rejected.merge(key, 1, Integer::sum);
                examples.putIfAbsent(key, line);
            }
        }
        var errors = new ArrayList<String>();
        String error;
        while ((error = ERRORS.poll()) != null) {
            errors.add(error);
        }
        return new Result(checked, rejected, unapproved, examples, errors);
    }

    private static String subjectOf(String line) {
        var text = line.substring(2);
        var colon = text.indexOf(':');
        return colon < 0 ? text : text.substring(0, colon);
    }

    /// {@return how many distinct texts the running class wrote}
    static int seen() {
        return SEEN.size();
    }

    /// The classes whose tests judge what they write against the grammar themselves.
    static final Set<String> SELF_JUDGING = Set.of("com.github.auties00.parley.harness.sdp.");
}
