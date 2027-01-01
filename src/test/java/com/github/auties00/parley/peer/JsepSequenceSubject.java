package com.github.auties00.parley.peer;

import com.github.auties00.parley.harness.trace.Impairment;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.TraceContext;
import com.github.auties00.parley.harness.trace.TraceSubject;
import com.github.auties00.parley.harness.trace.TraceViolation;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/// Two peer connections over [FakeBackend]s negotiating through a signaling channel the trace drives: the subject
/// of the JSEP sequence fuzzer (PLAN item 8). Its steps change the connections through the API, send offers, deliver
/// the messages of the channel one at a time, answer, provisionally answer and roll back, so that glare, replaced
/// offers, rejected sections, ICE restarts and transceiver changes interleave in any order; every description is
/// judged by [JsepRules], read through [JsepSdp], and every call by the W3C state rules below.
///
/// # The signaling channel
///
/// Each direction is a reliable, ordered queue of messages, as a signaling channel is. The application on each side
/// follows the W3C "perfect negotiation" pattern (webrtc-pc section 10.7): one side, chosen by the trace's seed, is
/// polite; an offer that reaches a side with a local offer of its own is ignored by the impolite side and accepted by
/// the polite one, by an implicit rollback (a remote offer over a local one) or an explicit one, as the step's
/// argument chooses. A side rolls back its own offer only while the offer is still in the queue, and rejects a remote
/// offer by rolling it back and sending a rejection, on which the offerer rolls back too (RFC 9429 section
/// 4.1.10.2). Rollbacks of a stable or provisional state are tried too, and must be refused.
///
/// # Failures
///
/// A run goes on after a broken rule, so that one broken rule does not hide another: its failure names every check
/// the run broke, sorted and joined by `+`, with the first message of each, and shrinking keeps that set. The format
/// rules name their symptom too (`jsep.answer-formats/audio/red`, the media and the codec where the order breaks), so
/// that a second bug of one rule is not shrunk into a known one. A call the
/// algorithms allow that Parley refuses ends the run (`jsep.valid-call-refused`, `jsep.accepts-peer`), as does a
/// message the signaling model would never deliver in the state it meets (`harness.signaling`, a defect of the
/// harness).
///
/// # Operations
///
/// `wait`; per side (`-a`, `-b`): `add` (a transceiver of either kind and direction, or a track, with or without a
/// stream), `direction`, `stop`, `codecs` (codec preferences from the kind's capabilities: reset, reversed, rotated or
/// thinned), `extensions` (one header extension's direction), `channel` (a data channel), `restart` (`restartIce`),
/// `streams` (`setStreams`, or `removeTrack`), `offer` (bit 0 of the argument: the `iceRestart` option; bit 1: first
/// apply copies with a security line changed or removed, which must be refused; bit 2: call `createOffer` twice and
/// send the second), `deliver` (the next message to the side;
/// bit 0: an explicit rollback in glare; bit 1: leave the answer for a later `answer`; bits 2 and up: the argument
/// of that answer), `answer` (bit 0: provisional first; bit 1: the security line check) and `rollback` (bit 0:
/// through `setRemoteDescription`).
///
/// # Rules
///
/// Besides the description rules of [JsepRules]:
///
/// - `jsep.valid-call-refused`, `jsep.accepts-peer`: a call the W3C algorithms and RFC 9429 sections 5.5 and 5.6
///   allow in the current state succeeds, and an unmodified description of the other side is accepted (RFC 9429
///   section 5.4: "any implementation of this specification will be able to process, as a remote offer or answer,
///   unmodified SDP coming from any other implementation");
/// - `jsep.munging-refused`: a description in which one `a=fingerprint`, `a=setup`, `a=ice-ufrag`, `a=ice-pwd` or
///   `a=crypto` line was changed, every line of one of these kinds was removed, an `a=crypto` or a second
///   `a=fingerprint` line was added, or the hash function of an `a=fingerprint` was swapped, is refused by
///   `setLocalDescription` with an `InvalidModificationException`, and nothing changes (RFC 9429 section 5.5: "its
///   contents are identical to those generated in the last call ... otherwise, processing MUST stop and an error
///   MUST be returned"; W3C `InvalidModificationError`); every variant is tried on each description the step munges;
/// - `sdp.offer-growth`: of two offers created back to back, the second has no more lines than the first (see
///   [JsepRules#offerGrowth(String, JsepSdp, JsepSdp)]);
/// - `jsep.rollback-refused`: a rollback in `stable` or a provisional state is refused with an
///   `InvalidStateException` and changes nothing (RFC 9429 section 5.7, W3C "set a session description" step 3);
/// - `jsep.rollback-restores`: after a rollback, the state is the one before the rolled-back offer: `stable`, no
///   pending description, the same current descriptions, the same MIDs and current directions, the transceivers the
///   remote offer created removed unless `addTrack` took one, and no MID on a transceiver the rolled-back
///   description associated (RFC 9429 section 5.7);
/// - `jsep.signaling-events`: a call that changes the signaling state raises one `SignalingStateChanged` naming the
///   new state, an implicit rollback two (`stable`, then `have-remote-offer`), and any other call none (W3C "set a
///   session description": "If connection.[[SignalingState]] changed above, fire an event named
///   signalingstatechange");
/// - `jsep.negotiationneeded`: no `NegotiationNeeded` outside `stable` (W3C 4.7.3: "If
///   connection.[[SignalingState]] is not stable, abort these steps") or from a call that does not update the flag
///   (`createOffer`, `createAnswer`, `setCodecPreferences`, `setHeaderExtensionsToNegotiate`); on every return to
///   `stable`, exactly one when the W3C "check if negotiation is needed", computed here from the API and the current
///   descriptions, is true and none when it is false; and on a change made in `stable`, exactly one when the check is
///   true and the flag was clear, none otherwise (webrtc-pc 4.7.3 "update the negotiation-needed flag"). Parley
///   documents no implementation-specific negotiation, so no event the check does not explain is allowed;
/// - `jsep.current-direction`: once an answer (provisional included) is applied, a transceiver of an accepted
///   section has the answer's direction, reversed for a remote answer (RFC 9429 section 4.2.5);
/// - `jsep.offer-direction`: an offered section carries its transceiver's direction (RFC 9429 section 4.2.3: "When
///   creating offers, the transceiver direction is directly reflected in the output, even for re-offers"), and a
///   stopped transceiver without a MID gets none (section 5.2.2: "an m= section MUST NOT be generated for it");
/// - at the end, once every message is delivered and every answer sent, and after at most six exchanges started by
///   the sides that raised `NegotiationNeeded`: `jsep.negotiation-settles`, no side still raises it and the W3C check
///   is false on both (webrtc-pc 4.7.2); `jsep.sides-agree`, each side's current local description is the other's
///   current remote description, and the current directions of each accepted section are each other's reverse
///   (RFC 3264 section 6.1); `jsep.close`, a closed connection is in the `closed` signaling state.
///
/// An exception out of a step or the end of a run, other than a call the rules judge, is recorded as
/// `harness.exception/<class>` beside the violations already recorded (see [Violations]).
///
/// # Cost
///
/// The rules judge what a description says, not what it cost: a `createOffer` that does the same work many times over
/// keeps every rule. Cost is the cost check's (`CostLimitsTest`, check 5 of the harness design), whose `local-offer`
/// and `negotiation` cases count the work and allocation of `createOffer`, `createAnswer` and `setLocalDescription`
/// against the input's growth and against their per-unit baselines, which hold once the owner approves them.
public final class JsepSequenceSubject implements TraceSubject {
    private static final List<String> OPERATIONS = List.of("wait",
            "add-a", "add-b", "direction-a", "direction-b", "stop-a", "stop-b", "codecs-a", "codecs-b",
            "extensions-a", "extensions-b", "channel-a", "channel-b", "restart-a", "restart-b",
            "streams-a", "streams-b", "offer-a", "offer-b", "deliver-a", "deliver-b",
            "answer-a", "answer-b", "rollback-a", "rollback-b");

    /// The most exchanges the end of a run starts for the sides that need one before it is a failure.
    private static final int SETTLE_EXCHANGES = 6;

    /// The most deliveries and answers the end of a run makes to empty the channel.
    private static final int QUIESCE_STEPS = 64;

    private static final List<TransceiverDirection> DIRECTIONS = List.of(TransceiverDirection.SENDRECV,
            TransceiverDirection.SENDONLY, TransceiverDirection.RECVONLY, TransceiverDirection.INACTIVE);

    @Override
    public String name() {
        return "jsep-pair";
    }

    @Override
    public List<String> operations() {
        return OPERATIONS;
    }

    /// Where the runs count what the rules judged and which situations they reached, or `null`.
    private final Map<String, java.util.concurrent.atomic.LongAdder> judged;

    /// Creates the subject without counting.
    public JsepSequenceSubject() {
        this(null);
    }

    /// Creates the subject whose runs count, by check, every rule they judge, and, by `situation:` and a name, the
    /// situations of [#SITUATIONS] they reach.
    ///
    /// @param judged the counts, shared by the runs; `null` for none
    public JsepSequenceSubject(Map<String, java.util.concurrent.atomic.LongAdder> judged) {
        this.judged = judged;
    }

    /// The situations a campaign must reach for its rules to have judged what they are for.
    ///
    /// `answer-direction/<offered>/<own>` is an answer judged by `jsep.answer-direction` for a section offered
    /// `<offered>` whose transceiver is `<own>`; the pairs listed are those where the transceiver narrows a `sendrecv`
    /// offer. `munged-edit/<kind>` and `munged-removal/<kind>` are a description refused with one line of that kind
    /// changed or every line of it removed (`a=crypto` is left out of both, since DTLS descriptions carry none);
    /// `munged-add/<kind>` a description refused with a line of that kind added, and `munged-hash/fingerprint` one
    /// refused with the hash function of its `a=fingerprint` swapped.
    public static final List<String> SITUATIONS = List.of("glare-ignored", "glare-implicit-rollback",
            "glare-explicit-rollback", "local-rollback", "rejected-offer", "refused-rollback", "provisional-answer",
            "replaced-queued-offer", "replaced-remote-offer", "ice-restart-offer", "munged-description",
            "munged-edit/fingerprint", "munged-edit/setup", "munged-edit/ice-ufrag", "munged-edit/ice-pwd",
            "munged-removal/fingerprint", "munged-removal/setup", "munged-removal/ice-ufrag",
            "munged-removal/ice-pwd", "munged-add/crypto", "munged-add/fingerprint", "munged-hash/fingerprint",
            "stopped-section", "recycled-section", "codec-preferences", "data-channel",
            "settle-exchange", "repeated-offer", "answer-direction/sendrecv/sendonly",
            "answer-direction/sendrecv/recvonly", "answer-direction/sendrecv/inactive");

    /// The checks a campaign must have judged at least once.
    public static final List<String> CHECKS = List.of("sdp.grammar", "jsep.mid-unique", "rtp.extmap-ids",
            "bundle.single-session", "jsep.answer-shape", "bundle.answer-group", "jsep.answer-direction",
            "rtp.extmap-answer", "jsep.codec-preferences", "jsep.answer-formats", "jsep.offer-formats",
            "jsep.offer-sections", "jsep.offer-stopped", "jsep.msid-stable", "jsep.ice-credentials", "jsep.origin",
            "jsep.mapping-stable", "jsep.munging-refused", "jsep.rollback-refused", "jsep.rollback-restores",
            "jsep.signaling-events", "jsep.negotiationneeded", "jsep.current-direction", "jsep.offer-direction",
            "jsep.negotiation-settles", "jsep.sides-agree", "jsep.close", "ice.credentials-grammar",
            "sdp.no-duplicate-lines", "sdp.offer-growth", "jsep.dtls-role");

    /// {@inheritDoc}
    ///
    /// One pick in three is a uniform step ([Scenario#random]); the others are sequences that reach what uniform
    /// steps reach rarely, each on a side the source picks: a whole exchange, then a transceiver stopped or added and
    /// another exchange (a stopped and a recycled section); a track in a stream, exchanged twice and given other
    /// streams (the `a=msid` of a re-offer); a provisional answer; glare, rolled back either way; a replaced remote
    /// offer; codec preferences, header extensions, an ICE restart, a munged offer and answer, a repeated offer, a
    /// data channel and directions the answerer narrows, each followed by an exchange; an offer of a transceiver or a
    /// data channel that is rejected, or rolled back before it is delivered; a refused rollback. Added media is video
    /// three times in four, so that the known reordering of audio RED in answers (NEW-jsep-1) fails fewer scenarios.
    /// A calm scenario makes the same draws and keeps the same steps, every operation being calm, with neither
    /// direction impaired; the negotiation sends nothing over the trace's network.
    @Override
    public Scenario randomScenario(java.util.Random random, int maxSteps, boolean calm) {
        var base = Scenario.random(random, this, maxSteps);
        var limit = Math.min(Scenario.MAX_STEPS, maxSteps);
        var target = Math.max(1, limit / 2 + random.nextInt(limit - limit / 2 + 1));
        var steps = new ArrayList<Scenario.Step>();
        var uniform = base.steps().iterator();
        while (steps.size() < target) {
            List<Scenario.Step> next;
            if (random.nextInt(3) == 0 && uniform.hasNext()) {
                next = List.of(uniform.next());
            } else {
                next = sequence(random);
            }
            if (steps.size() + next.size() > limit) {
                break;
            }
            steps.addAll(next);
        }
        if (steps.isEmpty()) {
            steps.addAll(base.steps().subList(0, 1));
        }
        return new Scenario(base.seed(), base.delivery(), calm ? Impairment.NONE : base.forward(),
                calm ? Impairment.NONE : base.backward(), steps);
    }

    /// {@return one of the sequences of [#randomScenario], on a side the source picks}
    private static List<Scenario.Step> sequence(java.util.Random random) {
        var x = random.nextBoolean() ? "a" : "b";
        var y = x.equals("a") ? "b" : "a";
        var steps = new ArrayList<Scenario.Step>();
        // an added transceiver: video three times in four, any direction, method and streams
        java.util.function.IntSupplier media = () -> (random.nextInt(256) & ~1) | (random.nextInt(4) == 0 ? 0 : 1);
        // what an offer that is then rolled back carries: a transceiver, or a data channel the rollback must not forget
        java.util.function.Consumer<String> addition = side -> {
            if (random.nextBoolean()) {
                step(steps, "add-" + side, media.getAsInt());
            } else {
                step(steps, "channel-" + side, 0);
            }
        };
        java.util.function.Consumer<String> exchange = side -> {
            var other = side.equals("a") ? "b" : "a";
            step(steps, "offer-" + side, 0);
            step(steps, "deliver-" + other, 0);
            step(steps, "deliver-" + side, 0);
        };
        switch (random.nextInt(18)) {
            case 0 -> {
                // a stopped section: an exchange, a stop, another exchange from either side
                step(steps, "add-" + x, media.getAsInt());
                exchange.accept(x);
                step(steps, "stop-" + x, random.nextInt(256));
                exchange.accept(random.nextBoolean() ? x : y);
            }
            case 1 -> {
                // a recycled section: the same, then a transceiver added and offered into the rejected slot
                var kind = media.getAsInt();
                step(steps, "add-" + x, kind);
                exchange.accept(x);
                step(steps, "stop-" + x, random.nextInt(256));
                exchange.accept(x);
                step(steps, "add-" + x, random.nextBoolean() ? kind : media.getAsInt());
                exchange.accept(random.nextBoolean() ? x : y);
            }
            case 2 -> {
                // a sending track in a stream (addTrack, sendrecv or sendonly), exchanged twice, then other streams
                var stream = random.nextInt(4);
                step(steps, "add-" + x, (random.nextInt(4) == 0 ? 0 : 1) | (2 << 1) | 0x20 | (stream << 6));
                exchange.accept(x);
                exchange.accept(random.nextBoolean() ? x : y);
                step(steps, "streams-" + x, random.nextInt(256) & ~0x10 | 0x20);
                exchange.accept(x);
                exchange.accept(random.nextBoolean() ? x : y);
            }
            case 3 -> {
                // a provisional answer, then the final one
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "offer-" + x, 0);
                step(steps, "deliver-" + y, 1 << 2);
                step(steps, "deliver-" + x, 0);
                step(steps, "answer-" + y, 0);
                step(steps, "deliver-" + x, 0);
            }
            case 4, 16 -> {
                // glare: both offer; the polite side rolls back explicitly (case 4) or implicitly (case 16)
                var explicit = random.nextBoolean() ? 1 : 0;
                step(steps, "add-a", media.getAsInt());
                step(steps, "add-b", media.getAsInt());
                step(steps, "offer-a", 0);
                step(steps, "offer-b", 0);
                step(steps, "deliver-a", explicit);
                step(steps, "deliver-b", explicit);
                step(steps, "deliver-a", 0);
                step(steps, "deliver-b", 0);
            }
            case 5 -> {
                // a replaced remote offer: the answer deferred, then another offer reaches the answerer
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "offer-" + x, 0);
                step(steps, "deliver-" + y, 2);
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "offer-" + x, 0);
                step(steps, "deliver-" + y, 0);
                step(steps, "deliver-" + x, 0);
            }
            case 6 -> {
                // a rejected offer
                addition.accept(x);
                step(steps, "offer-" + x, 0);
                step(steps, "deliver-" + y, 2);
                step(steps, "rollback-" + y, random.nextInt(2));
                step(steps, "deliver-" + x, random.nextInt(2));
            }
            case 7 -> {
                // codec preferences, then an exchange from either side
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "codecs-" + x, random.nextInt(256));
                exchange.accept(random.nextBoolean() ? x : y);
            }
            case 8 -> {
                // an ICE restart, by restartIce or by the offer option
                if (random.nextBoolean()) {
                    step(steps, "restart-" + x, 0);
                    exchange.accept(random.nextBoolean() ? x : y);
                } else {
                    step(steps, "offer-" + x, 1);
                    step(steps, "deliver-" + y, 0);
                    step(steps, "deliver-" + x, 0);
                }
            }
            case 9 -> {
                // a munged offer and a munged answer
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "offer-" + x, 2);
                step(steps, "deliver-" + y, 2 << 2);
                step(steps, "deliver-" + x, 0);
            }
            case 10 -> {
                // an offer created twice
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "offer-" + x, 4 | (random.nextInt(2) << 1));
                step(steps, "deliver-" + y, 0);
                step(steps, "deliver-" + x, 0);
            }
            case 11 -> {
                // a data channel, then an exchange
                step(steps, "channel-" + x, 0);
                exchange.accept(random.nextBoolean() ? x : y);
            }
            case 12, 17 -> {
                // a sendrecv transceiver offered; the answerer's transceivers turn sendonly, then inactive, and the
                // answers to the next sendrecv offers must narrow them
                step(steps, "add-" + x, (random.nextInt(4) == 0 ? 0 : 1) | (1 << 1));
                exchange.accept(x);
                step(steps, "direction-" + y, 1 << 4 | random.nextInt(16));
                exchange.accept(x);
                step(steps, "direction-" + y, 3 << 4 | random.nextInt(16));
                exchange.accept(x);
            }
            case 13 -> {
                // a local rollback of a queued offer
                addition.accept(x);
                step(steps, "offer-" + x, 0);
                step(steps, "rollback-" + x, random.nextInt(2));
            }
            case 14 -> {
                // header extensions to negotiate, then an exchange
                step(steps, "add-" + x, media.getAsInt());
                step(steps, "extensions-" + x, random.nextInt(256));
                exchange.accept(random.nextBoolean() ? x : y);
            }
            default -> {
                // a rollback in stable, refused, then a plain exchange
                step(steps, "rollback-" + x, random.nextInt(2));
                exchange.accept(x);
            }
        }
        return steps;
    }

    /// Adds a step that runs `operation` with `argument` and does not move the clock.
    private static void step(List<Scenario.Step> steps, String operation, int argument) {
        steps.add(new Scenario.Step(OPERATIONS.indexOf(operation), argument & 0xFF, 0));
    }

    @Override
    public Run start(TraceContext context) {
        JsepRules.countInto(judged);
        return new PairRun(context);
    }

    /// The kind of a call, which decides what it may raise.
    private enum Kind {
        /// Updates the negotiation-needed flag: an API change W3C follows with "update the negotiation-needed flag".
        CHANGE,
        /// Raises nothing: a create call or an API change W3C does not follow with an update.
        QUIET,
        /// Sets a description.
        DESCRIPTION
    }

    /// A message of the signaling channel: an offer, an answer, a provisional answer, or, as `ROLLBACK`, the
    /// rejection of an offer.
    private record Message(JsepType type, JsepDescription description) {
    }

    /// What a side looked like before the description that left `stable`, for `jsep.rollback-restores`.
    private record Snapshot(Optional<String> currentLocal, Optional<String> currentRemote,
                            List<RtpTransceiver> transceivers, Map<RtpTransceiver, Optional<String>> mids,
                            Map<RtpTransceiver, Optional<TransceiverDirection>> currentDirections) {
    }

    /// One side: its connection, its queue of incoming messages, and what the rules track about it.
    private static final class Side {
        final String name;
        final Peers.Peer peer;
        final ArrayDeque<Message> inbox = new ArrayDeque<>();
        final List<Map.Entry<Boolean, JsepSdp>> created = new ArrayList<>();
        final List<JsepSdp> applied = new ArrayList<>();
        final Map<RtpTransceiver, List<JsepSdp.CodecId>> preferences = new IdentityHashMap<>();
        final Set<String> restartCredentials = new HashSet<>();
        Side other;
        boolean polite;
        boolean flag;
        boolean dataCreated;
        Snapshot snapshot;
        int descriptionsSinceSnapshot;
        Set<RtpTransceiver> touched = identitySet();
        int counter;

        Side(String name, Peers.Peer peer) {
            this.name = name;
            this.peer = peer;
        }

        PeerConnection pc() {
            return peer.pc();
        }

        SignalingState state() {
            return pc().signalingState();
        }

        Optional<JsepSdp> currentLocal() {
            return pc().currentLocalDescription().map(description -> JsepSdp.parse(description.sdp()));
        }

        Optional<JsepSdp> currentRemote() {
            return pc().currentRemoteDescription().map(description -> JsepSdp.parse(description.sdp()));
        }

        boolean hasOwnOfferQueued() {
            return other.inbox.stream().anyMatch(message -> message.type() == JsepType.OFFER);
        }
    }

    private static <T> Set<T> identitySet() {
        return Collections.newSetFromMap(new IdentityHashMap<>());
    }

    /// The violations one run recorded, and the failure they make together.
    static final class Violations {
        /// The check of a run that threw an exception other than a [TraceViolation]: a defect of the harness, or an
        /// exception of Parley outside the calls the rules judge; followed by `/` and the exception's class.
        static final String CRASH = "harness.exception";

        /// The first violation of each check, in the order recorded.
        private final List<TraceViolation> first = new ArrayList<>();

        /// Records a violation, unless one of its check is recorded already.
        void record(TraceViolation violation) {
            if (first.stream().noneMatch(known -> known.check().equals(violation.check()))) {
                first.add(violation);
            }
        }

        /// {@return whether nothing was recorded}
        boolean isEmpty() {
            return first.isEmpty();
        }

        /// {@return the violation that stands for an exception a run threw: of the check `harness.exception/` and
        /// the exception's class, caused by the exception, so that it joins the recorded violations instead of
        /// replacing them}
        ///
        /// @param where  the step, or the end of the run, that threw
        /// @param thrown the exception
        static TraceViolation crashed(String where, RuntimeException thrown) {
            var violation = new TraceViolation(CRASH + "/" + thrown.getClass().getName(), where + " threw " + thrown);
            violation.initCause(thrown);
            return violation;
        }

        /// {@return one violation for every check the run broke, recorded ones and the fatal one: its check is the
        /// sorted checks joined by `+`, so that shrinking keeps the same set and a new broken rule beside a known one
        /// is a failure of its own; its message has the first message of each check}
        ///
        /// @param fatal the violation that ended the run, or `null` when it ran to its end
        TraceViolation composite(TraceViolation fatal) {
            var all = new ArrayList<>(first);
            if (fatal != null && all.stream().noneMatch(known -> known.check().equals(fatal.check()))) {
                all.add(fatal);
            }
            all.sort(java.util.Comparator.comparing(TraceViolation::check));
            if (all.size() == 1) {
                return all.getFirst();
            }
            var check = String.join("+", all.stream().map(TraceViolation::check).toList());
            var message = String.join("\n", all.stream().map(TraceViolation::getMessage).toList());
            var violation = new TraceViolation(check, message);
            if (fatal != null) {
                violation.initCause(fatal.getCause() != null ? fatal.getCause() : fatal);
            }
            return violation;
        }
    }

    /// One run.
    private static final class PairRun implements Run {
        private final TraceContext context;
        private final Side a;
        private final Side b;
        /// Every MID of a description that was current on either side, for the recycling rule.
        private final Set<String> usedMids = new HashSet<>();
        private final Map<String, Map<String, JsepSdp.CodecId>> payloadTypes = new HashMap<>();
        private final Map<String, Map<String, Integer>> extensionIds = new HashMap<>();
        private final Violations violations = new Violations();

        PairRun(TraceContext context) {
            this.context = context;
            var random = context.random();
            var policies = BundlePolicy.values();
            var policyA = policies[random.nextInt(policies.length)];
            var policyB = policies[random.nextInt(policies.length)];
            a = new Side("A", Peers.peer(builder -> builder.bundlePolicy(policyA)));
            b = new Side("B", Peers.peer(builder -> builder.bundlePolicy(policyB)));
            a.other = b;
            b.other = a;
            var politeA = random.nextBoolean();
            a.polite = politeA;
            b.polite = !politeA;
            context.note("A bundle " + policyA + ", B bundle " + policyB + ", polite " + (politeA ? "A" : "B"));
        }

        @Override
        public void apply(int operation, int argument) throws Exception {
            var name = OPERATIONS.get(operation);
            if (name.equals("wait")) {
                return;
            }
            var side = name.endsWith("-a") ? a : b;
            try {
                run(side, name.substring(0, name.length() - 2), argument);
            } catch (TraceViolation fatal) {
                throw composite(fatal);
            } catch (RuntimeException thrown) {
                throw composite(Violations.crashed(name + " " + argument, thrown));
            }
        }

        private void run(Side side, String operation, int argument) {
            switch (operation) {
                case "add" -> add(side, argument);
                case "direction" -> direction(side, argument);
                case "stop" -> stop(side, argument);
                case "codecs" -> codecs(side, argument);
                case "extensions" -> extensions(side, argument);
                case "channel" -> channel(side);
                case "restart" -> restart(side);
                case "streams" -> streams(side, argument);
                case "offer" -> offer(side, argument);
                case "deliver" -> deliver(side, argument);
                case "answer" -> answer(side, argument);
                case "rollback" -> rollback(side, argument);
                default -> throw new IllegalArgumentException("operation " + operation);
            }
        }

        /// Runs a rule of [JsepRules], recording its violation and going on, so that one broken rule does not hide
        /// the others of the run.
        private void rule(Runnable rule) {
            try {
                rule.run();
            } catch (TraceViolation violation) {
                record(violation);
            }
        }

        /// Records a violation of `check` unless `condition` holds, and goes on.
        private void require(boolean condition, String check, Supplier<String> message) {
            JsepRules.judged(check);
            if (!condition) {
                record(new TraceViolation(check, message.get()));
            }
        }

        /// Records the first violation of each check.
        private void record(TraceViolation violation) {
            context.note("violation " + violation.getMessage());
            violations.record(violation);
        }

        /// {@return the failure of the run: see [Violations#composite(TraceViolation)]}
        private TraceViolation composite(TraceViolation fatal) {
            return violations.composite(fatal);
        }


        /// Runs an API call that the W3C algorithms allow now, and applies the event rules to it.
        private <T> T call(Side side, String what, Kind kind, Supplier<T> action) {
            return call(side, what, kind, action, () -> {
            });
        }

        /// Runs an API call that the W3C algorithms allow now, then `applied`, which updates what the rules track
        /// as the algorithm does before it updates the negotiation-needed flag, then the event rules.
        private <T> T call(Side side, String what, Kind kind, Supplier<T> action, Runnable applied) {
            side.peer.drain();
            var before = side.state();
            T result;
            try {
                result = action.get();
            } catch (RuntimeException refused) {
                var violation = new TraceViolation("jsep.valid-call-refused", side.name + " " + what + " in "
                        + before.value() + " was refused, which the W3C algorithms and RFC 9429 sections 5.5 and 5.6 "
                        + "allow there: " + refused);
                violation.initCause(refused);
                throw violation;
            }
            applied.run();
            events(side, what, kind, before);
            return result;
        }

        /// Applies the event rules to what a call raised.
        private void events(Side side, String what, Kind kind, SignalingState before) {
            var after = side.state();
            var events = side.peer.drain();
            var signaling = new ArrayList<SignalingState>();
            var negotiationNeeded = 0;
            for (var event : events) {
                if (event instanceof PeerConnectionEvent.SignalingStateChanged changed) {
                    signaling.add(changed.state());
                } else if (event instanceof PeerConnectionEvent.NegotiationNeeded) {
                    negotiationNeeded++;
                }
            }
            var expected = before == after ? List.<SignalingState>of()
                    : before == SignalingState.HAVE_LOCAL_OFFER && after == SignalingState.HAVE_REMOTE_OFFER
                    ? List.of(SignalingState.STABLE, SignalingState.HAVE_REMOTE_OFFER) : List.of(after);
            require(signaling.equals(expected), "jsep.signaling-events", () -> side.name + " " + what
                    + " went from " + before.value() + " to " + after.value() + " and raised the signaling changes "
                    + signaling + ", expected " + expected + " (W3C: \"If connection.[[SignalingState]] changed "
                    + "above, fire an event named signalingstatechange\")");
            var raised = negotiationNeeded;
            if (kind == Kind.QUIET || after != SignalingState.STABLE) {
                require(raised == 0, "jsep.negotiationneeded", () -> side.name + " " + what + " raised "
                        + raised + " NegotiationNeeded events " + (kind == Kind.QUIET ? "from a call that does not "
                        + "update the negotiation-needed flag" : "and left the state " + after.value()
                        + " (W3C 4.7.3: \"If connection.[[SignalingState]] is not stable, abort these steps\")"));
                if (kind == Kind.DESCRIPTION) {
                    side.flag = false;
                }
                return;
            }
            var needed = needed(side);
            if (kind == Kind.DESCRIPTION) {
                // W3C "set a session description": on a return to stable the flag is updated, and the event fires
                // again when it was set before and after; so one event exactly when the check is true
                var expectedEvents = needed.isPresent() ? 1 : 0;
                require(raised == expectedEvents, "jsep.negotiationneeded", () -> side.name + " " + what
                        + " returned to stable and raised " + raised + " NegotiationNeeded events, expected "
                        + expectedEvents + ": the W3C check is " + needed.map(reason -> "true: " + reason)
                        .orElse("false") + " (W3C: \"update the negotiation-needed flag. If "
                        + "connection.[[NegotiationNeeded]] was true both before and after this update, ... fire an "
                        + "event named negotiationneeded\"; webrtc-pc 4.7.3)");
            } else {
                // W3C 4.7.3 "update the negotiation-needed flag": a false check clears the flag and aborts, a set
                // flag aborts, and only a true check with the flag clear sets it and fires the event
                var expectedEvents = needed.isPresent() && !side.flag ? 1 : 0;
                var flagged = side.flag;
                require(raised == expectedEvents, "jsep.negotiationneeded", () -> side.name + " " + what
                        + " raised " + raised + " NegotiationNeeded events in stable, expected " + expectedEvents
                        + ": the W3C check is " + needed.map(reason -> "true: " + reason).orElse("false")
                        + " and the flag was " + (flagged ? "set" : "clear") + " (webrtc-pc 4.7.3: \"If the result "
                        + "of checking if negotiation is needed is false, clear the negotiation-needed flag ... and "
                        + "abort these steps. If connection.[[NegotiationNeeded]] is already true, abort these "
                        + "steps.\")");
            }
            side.flag = needed.isPresent();
        }

        /// {@return why the W3C "check if negotiation is needed" (webrtc-pc 4.7.3) is true for a side in `stable`,
        /// empty when it is false}
        ///
        /// It reads the API and the SDP of the current descriptions through [JsepSdp]. Two steps can be read two
        /// ways, and each is read as the one under which fewer negotiations are needed: a stopped transceiver whose
        /// section is "not yet rejected in [[CurrentLocalDescription]] or [[CurrentRemoteDescription]]" needs one
        /// only while the section is rejected in neither, and a sending section that "doesn't contain a single
        /// a=msid line" needs one only when it has none. An event raised under the other reading fails
        /// `jsep.negotiationneeded`, a difference to judge against the W3C text, never one allowed here.
        private Optional<String> needed(Side side) {
            if (!side.restartCredentials.isEmpty()) {
                return Optional.of("[[LocalIceCredentialsToReplace]] is not empty: restartIce() is not answered");
            }
            var localDescription = side.pc().currentLocalDescription();
            var local = side.currentLocal().orElse(null);
            var remote = side.currentRemote().orElse(null);
            if (side.dataCreated && (local == null
                    || local.sections().stream().noneMatch(section -> section.media().equals("application")))) {
                return Optional.of("a data channel was created and the current local description has no data section");
            }
            for (var transceiver : side.pc().getTransceivers()) {
                var stopped = transceiver.currentDirection().filter(TransceiverDirection.STOPPED::equals).isPresent();
                var stopping = !stopped && transceiver.direction() == TransceiverDirection.STOPPED;
                var section = JsepRules.section(local, transceiver.mid());
                var remoteSection = JsepRules.section(remote, transceiver.mid());
                var label = transceiver.kind() + " transceiver " + transceiver.mid().orElse("(no mid)");
                if (stopping) {
                    if (section.isPresent() && !section.get().rejected()) {
                        return Optional.of(label + " is stopping and its section is live");
                    }
                    continue;
                }
                if (stopped) {
                    if (section.isPresent() && !section.get().rejected() && remoteSection.isPresent()
                            && !remoteSection.get().rejected()) {
                        return Optional.of(label + " is stopped and its section is rejected in neither description");
                    }
                    continue;
                }
                if (section.isEmpty()) {
                    return Optional.of(label + " is not associated with a section of the current local description");
                }
                var wanted = transceiver.direction().value();
                if (JsepSdp.sends(wanted)) {
                    if (section.get().attributes("msid").isEmpty()) {
                        return Optional.of(label + " sends and its section has no a=msid");
                    }
                    var streams = Set.copyOf(transceiver.sender().streams());
                    if (!local.msidStreams(section.get()).equals(streams)) {
                        return Optional.of(label + " announces the streams " + local.msidStreams(section.get())
                                + " and is associated with " + streams);
                    }
                }
                var localDirection = local.direction(section.get());
                if (localDescription.orElseThrow().type() == JsepType.OFFER) {
                    var remoteDirection = remoteSection.map(found -> JsepSdp.reverse(remote.direction(found)));
                    if (!localDirection.equals(wanted) && !remoteDirection.filter(wanted::equals).isPresent()) {
                        return Optional.of(label + " is " + wanted + ", the offered section " + localDirection
                                + " and the answer, reversed, " + remoteDirection.orElse("(none)"));
                    }
                } else if (remoteSection.isPresent()) {
                    var offered = JsepSdp.reverse(remote.direction(remoteSection.get()));
                    if (!localDirection.equals(JsepSdp.intersect(wanted, offered))) {
                        return Optional.of(label + " is " + wanted + " and answered " + localDirection
                                + " an offer that allows it " + offered);
                    }
                }
            }
            return Optional.empty();
        }


        private void add(Side side, int argument) {
            var kind = (argument & 1) == 0 ? MediaKind.AUDIO : MediaKind.VIDEO;
            var direction = DIRECTIONS.get((argument >> 3) & 3);
            var streams = (argument & 0x20) == 0 ? List.<String>of() : List.of("s" + side.name + (argument >> 6));
            var method = (argument >> 1) & 3;
            RtpTransceiver transceiver;
            switch (method) {
                case 0 -> transceiver = call(side, "addTransceiver(" + kind + ")", Kind.CHANGE,
                        () -> side.pc().addTransceiver(kind));
                case 1 -> transceiver = call(side, "addTransceiver(" + kind + ", " + direction.value() + ")",
                        Kind.CHANGE, () -> side.pc().addTransceiver(kind, TransceiverInit.of(direction)));
                case 2 -> {
                    var track = track(side, kind);
                    var sender = call(side, "addTrack(" + kind + ", " + streams + ")", Kind.CHANGE,
                            () -> side.pc().addTrack(track, streams));
                    transceiver = side.pc().getTransceivers().stream().filter(candidate -> candidate.sender() == sender)
                            .findFirst().orElseThrow(() -> new TraceViolation("jsep.valid-call-refused", side.name
                                    + " addTrack returned a sender of no transceiver"));
                }
                default -> {
                    var track = track(side, kind);
                    var init = TransceiverInit.builder().direction(direction).streams(streams).build();
                    transceiver = call(side, "addTransceiver(track " + kind + ", " + direction.value() + ", "
                            + streams + ")", Kind.CHANGE, () -> side.pc().addTransceiver(track, init));
                }
            }
            side.touched.add(transceiver);
        }

        private LocalTrack track(Side side, MediaKind kind) {
            var id = side.name.toLowerCase(java.util.Locale.ROOT) + "-" + kind + "-" + (++side.counter);
            return kind == MediaKind.AUDIO ? LocalTrack.audio(id) : LocalTrack.video(id);
        }

        /// {@return the transceivers that are neither stopping nor stopped}
        private static List<RtpTransceiver> live(Side side) {
            return side.pc().getTransceivers().stream()
                    .filter(transceiver -> transceiver.direction() != TransceiverDirection.STOPPED
                            && transceiver.currentDirection().filter(TransceiverDirection.STOPPED::equals).isEmpty())
                    .toList();
        }

        private Optional<RtpTransceiver> pick(Side side, int argument) {
            var live = live(side);
            if (live.isEmpty()) {
                context.note(side.name + " has no live transceiver");
                return Optional.empty();
            }
            return Optional.of(live.get(argument % live.size()));
        }

        private void direction(Side side, int argument) {
            var picked = pick(side, argument);
            if (picked.isEmpty()) {
                return;
            }
            var direction = DIRECTIONS.get((argument >> 4) & 3);
            var transceiver = picked.get();
            call(side, "setDirection(" + direction.value() + ") on " + transceiver.mid().orElse("(no mid)"),
                    Kind.CHANGE, () -> {
                        transceiver.setDirection(direction);
                        return null;
                    });
        }

        private void stop(Side side, int argument) {
            var picked = pick(side, argument);
            if (picked.isEmpty()) {
                return;
            }
            var transceiver = picked.get();
            call(side, "stop() on " + transceiver.mid().orElse("(no mid)"), Kind.CHANGE, () -> {
                transceiver.stop();
                return null;
            });
        }

        private void codecs(Side side, int argument) {
            var picked = pick(side, argument);
            if (picked.isEmpty()) {
                return;
            }
            var transceiver = picked.get();
            var unique = new LinkedHashMap<JsepSdp.CodecId, Codec>();
            for (var codec : side.pc().getCapabilities(transceiver.kind()).codecs()) {
                unique.putIfAbsent(JsepRules.codecId(codec), codec);
            }
            var capabilities = new ArrayList<>(unique.values());
            var chosen = new ArrayList<Codec>();
            switch ((argument >> 4) & 3) {
                case 0 -> {
                }
                case 1 -> {
                    chosen.addAll(capabilities);
                    Collections.reverse(chosen);
                }
                case 2 -> {
                    chosen.addAll(capabilities);
                    Collections.rotate(chosen, argument % Math.max(1, chosen.size()));
                }
                default -> {
                    for (var index = 0; index < capabilities.size(); index++) {
                        if (((argument >> (index % 4)) & 1) == 1 || index == argument % capabilities.size()) {
                            chosen.add(capabilities.get(index));
                        }
                    }
                }
            }
            if (!chosen.isEmpty() && chosen.stream().allMatch(codec -> JsepRules.NON_MEDIA
                    .contains(JsepRules.codecId(codec).name()))) {
                context.note(side.name + " skips codec preferences without a media codec");
                return;
            }
            call(side, "setCodecPreferences(" + chosen.stream().map(JsepRules::codecId).toList() + ") on "
                    + transceiver.mid().orElse("(no mid)"), Kind.QUIET, () -> {
                transceiver.setCodecPreferences(chosen);
                return null;
            });
            if (chosen.isEmpty()) {
                side.preferences.remove(transceiver);
            } else {
                side.preferences.put(transceiver, chosen.stream().map(JsepRules::codecId).toList());
            }
        }

        private void extensions(Side side, int argument) {
            var picked = pick(side, argument);
            if (picked.isEmpty()) {
                return;
            }
            var transceiver = picked.get();
            var extensions = new ArrayList<>(transceiver.headerExtensionsToNegotiate());
            if (extensions.isEmpty()) {
                return;
            }
            var index = (argument >> 2) % extensions.size();
            var extension = extensions.get(index);
            var direction = List.of(TransceiverDirection.SENDRECV, TransceiverDirection.SENDONLY,
                    TransceiverDirection.RECVONLY, TransceiverDirection.STOPPED).get((argument >> 6) & 3);
            if (extension.uri().toString().equals(JsepRules.MID_EXTENSION) && direction == TransceiverDirection.STOPPED) {
                context.note(side.name + " keeps sdes:mid, which BUNDLE needs");
                return;
            }
            extensions.set(index, extension.withDirection(direction));
            call(side, "setHeaderExtensionsToNegotiate(" + extension.uri() + " " + direction.value() + ") on "
                    + transceiver.mid().orElse("(no mid)"), Kind.QUIET, () -> {
                transceiver.setHeaderExtensionsToNegotiate(extensions);
                return null;
            });
        }

        private void channel(Side side) {
            var label = "c" + (++side.counter);
            // the channel exists before W3C updates the negotiation-needed flag, so the model knows of it first
            call(side, "createDataChannel(" + label + ")", Kind.CHANGE, () -> side.pc().createDataChannel(label),
                    () -> side.dataCreated = true);
            reached("data-channel");
        }

        private void restart(Side side) {
            var credentials = new HashSet<String>();
            for (var description : List.of(side.pc().currentLocalDescription(), side.pc().pendingLocalDescription())) {
                description.ifPresent(found -> credentials.addAll(ufrags(JsepSdp.parse(found.sdp()))));
            }
            // W3C restartIce sets [[LocalIceCredentialsToReplace]] before it updates the negotiation-needed flag
            call(side, "restartIce()", Kind.CHANGE, () -> {
                side.pc().restartIce();
                return null;
            }, () -> {
                side.restartCredentials.clear();
                side.restartCredentials.addAll(credentials);
            });
        }

        private static Set<String> ufrags(JsepSdp sdp) {
            var result = new HashSet<>(sdp.sessionAttributes("ice-ufrag"));
            for (var section : sdp.sections()) {
                result.addAll(section.attributes("ice-ufrag"));
            }
            return result;
        }

        private void streams(Side side, int argument) {
            var picked = pick(side, argument);
            if (picked.isEmpty()) {
                return;
            }
            var transceiver = picked.get();
            if ((argument & 0x10) != 0 && transceiver.sender().track().isPresent()) {
                call(side, "removeTrack on " + transceiver.mid().orElse("(no mid)"), Kind.CHANGE, () -> {
                    side.pc().removeTrack(transceiver.sender());
                    return null;
                });
                return;
            }
            var streams = (argument & 0x20) == 0 ? List.<String>of() : List.of("s" + side.name + (argument >> 6));
            call(side, "setStreams(" + streams + ") on " + transceiver.mid().orElse("(no mid)"), Kind.CHANGE, () -> {
                transceiver.sender().setStreams(streams);
                return null;
            });
        }


        private void offer(Side side, int argument) {
            var state = side.state();
            var replacesQueued = false;
            if (state == SignalingState.HAVE_LOCAL_OFFER) {
                if (side.hasOwnOfferQueued()) {
                    replacesQueued = true;
                } else if (!(side.other.state() == SignalingState.HAVE_REMOTE_OFFER && side.inbox.isEmpty())) {
                    context.note(side.name + " keeps its offer, which the other side has answered or ignored");
                    return;
                }
            } else if (state != SignalingState.STABLE) {
                context.note(side.name + " cannot offer in " + state.value());
                return;
            }
            var restart = (argument & 1) != 0;
            JsepSdp first = null;
            if ((argument & 4) != 0) {
                var earlier = call(side, "createOffer(iceRestart " + restart + ")", Kind.QUIET,
                        () -> side.pc().createOffer(new OfferOptions(restart)));
                first = JsepSdp.parse(earlier.sdp());
                side.created.add(Map.entry(true, first));
                rule(() -> JsepRules.origin(side.name, side.created, side.applied));
            }
            var offer = call(side, "createOffer(iceRestart " + restart + ")", Kind.QUIET,
                    () -> side.pc().createOffer(new OfferOptions(restart)));
            var sdp = JsepSdp.parse(offer.sdp());
            context.note(side.name + " created the offer\n" + offer.sdp().strip());
            side.created.add(Map.entry(true, sdp));
            var what = side.name + "'s offer";
            rule(() -> JsepRules.description(what, sdp));
            rule(() -> JsepRules.origin(side.name, side.created, side.applied));
            if (first != null) {
                reached("repeated-offer");
                var earlier = first;
                rule(() -> JsepRules.offerGrowth(what, earlier, sdp));
            }
            checkOffer(side, what, sdp, restart || !side.restartCredentials.isEmpty(), state);
            if ((argument & 2) != 0) {
                munge(side, offer);
            }
            if (state == SignalingState.STABLE) {
                snapshot(side);
            }
            var stoppedWithoutMid = side.pc().getTransceivers().stream()
                    .filter(transceiver -> transceiver.direction() == TransceiverDirection.STOPPED
                            && transceiver.mid().isEmpty()).toList();
            call(side, "setLocalDescription(offer)", Kind.DESCRIPTION, () -> {
                side.pc().setLocalDescription(offer);
                return null;
            });
            side.descriptionsSinceSnapshot++;
            appliedLocally(side, sdp);
            for (var transceiver : stoppedWithoutMid) {
                require(transceiver.mid().isEmpty(), "jsep.offer-direction", () -> what
                        + " gave the stopped transceiver without a MID the section " + transceiver.mid().orElseThrow()
                        + " (RFC 9429 section 5.2.2)");
            }
            for (var transceiver : live(side)) {
                var section = JsepRules.section(sdp, transceiver.mid());
                if (section.isPresent() && !section.get().rejected()) {
                    require(sdp.direction(section.get()).equals(transceiver.direction().value()),
                            "jsep.offer-direction", () -> what + " section " + transceiver.mid().orElseThrow()
                                    + " is " + sdp.direction(section.get()) + " for a transceiver that is "
                                    + transceiver.direction().value() + " (RFC 9429 section 4.2.3)");
                }
            }
            if (replacesQueued) {
                reached("replaced-queued-offer");
                side.other.inbox.removeIf(message -> message.type() == JsepType.OFFER);
            }
            side.other.inbox.add(new Message(JsepType.OFFER, offer));
            context.note(side.name + " sent an offer of " + sdp.sections().size() + " sections"
                    + (replacesQueued ? ", replacing its queued one" : ""));
        }

        /// Applies the rules of a subsequent offer that need the side's current descriptions and transceivers.
        private void checkOffer(Side side, String what, JsepSdp offer, boolean restart, SignalingState state) {
            var local = side.currentLocal();
            var remote = side.currentRemote();
            for (var transceiver : side.pc().getTransceivers()) {
                var section = JsepRules.section(offer, transceiver.mid());
                var preferences = side.preferences.get(transceiver);
                if (section.isPresent() && preferences != null) {
                    rule(() -> JsepRules.codecPreferences(what + " section " + transceiver.mid().orElseThrow(), section.get(),
                            preferences));
                }
            }
            if (local.isEmpty() || remote.isEmpty()) {
                return;
            }
            if (restart) {
                reached("ice-restart-offer");
            }
            for (var index = 0; index < Math.min(local.get().sections().size(), offer.sections().size()); index++) {
                if (!local.get().sections().get(index).mid().equals(offer.sections().get(index).mid())) {
                    reached("recycled-section");
                }
            }
            rule(() -> JsepRules.offerSections(what, offer, local.get(), remote.get(), usedMids));
            var currentAnswer = side.pc().currentLocalDescription().orElseThrow().type() == JsepType.ANSWER
                    ? local.get() : remote.get();
            rule(() -> JsepRules.offerCredentials(what, offer, local.get(), currentAnswer, restart));
            var answer = currentAnswer;
            for (var transceiver : side.pc().getTransceivers()) {
                var mid = transceiver.mid();
                var offered = JsepRules.section(offer, mid);
                if (offered.isEmpty()) {
                    continue;
                }
                var stopped = transceiver.direction() == TransceiverDirection.STOPPED
                        || transceiver.currentDirection().filter(TransceiverDirection.STOPPED::equals).isPresent();
                if (stopped) {
                    reached("stopped-section");
                    rule(() -> JsepRules.offerStopped(what, offer, mid.orElseThrow()));
                    continue;
                }
                var current = JsepRules.section(local.get(), mid);
                if (current.isPresent() && transceiver.direction().sends()
                        && local.get().msidStreams(current.get()).equals(Set.copyOf(transceiver.sender().streams()))) {
                    rule(() -> JsepRules.msidStable(what, current.get(), offered.get(), mid.orElseThrow()));
                }
                var answered = JsepRules.section(answer, mid);
                // the order rule of RFC 9429 section 5.2.2 applies to offers made in stable
                if (state == SignalingState.STABLE && answered.isPresent()
                        && !side.preferences.containsKey(transceiver)) {
                    rule(() -> JsepRules.offerFormats(what + " section " + mid.orElseThrow(), answered.get(), offered.get()));
                }
            }
        }

        /// An `a=crypto` line in the shape of RFC 4568 section 9.1's example, which a DTLS description never carries.
        private static final String CRYPTO_LINE = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 "
                + "inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:32";

        /// Applies copies of a created description with its security lines munged, each of which must be refused
        /// without a change: for each kind (`a=fingerprint`, `a=setup`, `a=ice-ufrag`, `a=ice-pwd`, `a=crypto`) the
        /// first line changed and every line removed; then an `a=crypto` line added to the first media section, a
        /// second `a=fingerprint` line added beside the first, and the hash function of the first `a=fingerprint`
        /// swapped with its value kept.
        private void munge(Side side, JsepDescription description) {
            var lines = List.of(description.sdp().split("\r\n", -1));
            for (var kind : List.of("fingerprint", "setup", "ice-ufrag", "ice-pwd", "crypto")) {
                var prefix = "a=" + kind + ":";
                var index = first(lines, prefix);
                if (index < 0) {
                    continue;
                }
                var line = lines.get(index);
                var edited = new ArrayList<>(lines);
                edited.set(index, kind.equals("setup")
                        ? line.endsWith("passive") ? "a=setup:active" : "a=setup:passive"
                        : line.substring(0, line.length() - 1) + (line.charAt(line.length() - 1) == 'A' ? 'B' : 'A'));
                refuseMunged(side, description, edited, "a changed a=" + kind + " line", "munged-edit/" + kind);
                var removed = new ArrayList<>(lines);
                removed.removeIf(candidate -> candidate.startsWith(prefix));
                refuseMunged(side, description, removed, "every a=" + kind + " line removed",
                        "munged-removal/" + kind);
            }
            var media = first(lines, "m=");
            if (media >= 0) {
                var added = new ArrayList<>(lines);
                added.add(media + 1 + (media + 1 < lines.size() && lines.get(media + 1).startsWith("c=") ? 1 : 0),
                        CRYPTO_LINE);
                refuseMunged(side, description, added, "an a=crypto line added", "munged-add/crypto");
            }
            var fingerprint = first(lines, "a=fingerprint:");
            var space = fingerprint < 0 ? -1 : lines.get(fingerprint).indexOf(' ');
            if (space > 0) {
                var line = lines.get(fingerprint);
                var hash = line.substring("a=fingerprint:".length(), space);
                var bytes = List.of(line.substring(space + 1).strip().split(":"));
                var second = new ArrayList<>(lines);
                second.add(fingerprint + 1, "a=fingerprint:" + hash + " " + fingerprintValue(bytes, bytes.size(), 1));
                refuseMunged(side, description, second, "a second a=fingerprint line added",
                        "munged-add/fingerprint");
                var other = hash.equalsIgnoreCase("sha-384") ? "sha-512" : "sha-384";
                var swapped = new ArrayList<>(lines);
                swapped.set(fingerprint, "a=fingerprint:" + other + " "
                        + fingerprintValue(bytes, other.equals("sha-384") ? 48 : 64, 0));
                refuseMunged(side, description, swapped, "the a=fingerprint hash function swapped to " + other,
                        "munged-hash/fingerprint");
            }
        }

        /// {@return a well-formed fingerprint value of `length` bytes (RFC 8122 section 5: upper-case hexadecimal
        /// pairs joined by colons) made of the bytes of `bytes` in turn, its last byte changed when `flip` is `1`}
        private static String fingerprintValue(List<String> bytes, int length, int flip) {
            var value = new ArrayList<String>();
            for (var index = 0; index < length; index++) {
                value.add(bytes.get(index % bytes.size()));
            }
            var last = Integer.parseInt(value.getLast(), 16) ^ flip;
            value.set(length - 1, String.format(java.util.Locale.ROOT, "%02X", last));
            return String.join(":", value);
        }

        /// {@return the index of the first line that starts with `prefix`, or `-1`}
        private static int first(List<String> lines, String prefix) {
            for (var index = 0; index < lines.size(); index++) {
                if (lines.get(index).startsWith(prefix)) {
                    return index;
                }
            }
            return -1;
        }

        /// Applies one munged copy of a created description, which must be refused with an
        /// `InvalidModificationException` and change nothing.
        private void refuseMunged(Side side, JsepDescription description, List<String> lines, String change,
                                  String situation) {
            reached("munged-description");
            reached(situation);
            var munged = new JsepDescription(description.type(), String.join("\r\n", lines));
            var before = side.state();
            var local = side.pc().localDescription().map(JsepDescription::sdp);
            side.peer.drain();
            RuntimeException refusal = null;
            try {
                side.pc().setLocalDescription(munged);
            } catch (RuntimeException exception) {
                refusal = exception;
            }
            var thrown = refusal;
            require(thrown instanceof InvalidModificationException, "jsep.munging-refused", () -> side.name
                    + " applied its " + description.type().value() + " with " + change + ": "
                    + (thrown == null ? "accepted" : "refused with " + thrown) + " (RFC 9429 section 5.5, W3C "
                    + "InvalidModificationError)");
            var events = side.peer.drain();
            require(side.state() == before && side.pc().localDescription().map(JsepDescription::sdp)
                            .equals(local) && events.isEmpty(), "jsep.munging-refused", () -> side.name
                    + " changed state on a refused description with " + change + ": " + before.value() + " -> "
                    + side.state().value() + ", events " + events);
            context.note(side.name + " refused its " + description.type().value() + " with " + change);
        }

        private void deliver(Side side, int argument) {
            var message = side.inbox.poll();
            if (message == null) {
                context.note("nothing to deliver to " + side.name);
                return;
            }
            var state = side.state();
            switch (message.type()) {
                case OFFER -> {
                    if (state == SignalingState.HAVE_LOCAL_OFFER) {
                        if (!side.polite) {
                            context.note(side.name + ", impolite, ignores the colliding offer");
                            reached("glare-ignored");
                            return;
                        }
                        if ((argument & 1) != 0) {
                            rollbackNow(side, false);
                            snapshot(side);
                            reached("glare-explicit-rollback");
                        } else {
                            context.note(side.name + ", polite, rolls back implicitly");
                            reached("glare-implicit-rollback");
                        }
                    } else if (state == SignalingState.STABLE) {
                        snapshot(side);
                    } else if (state == SignalingState.HAVE_REMOTE_OFFER) {
                        reached("replaced-remote-offer");
                    } else {
                        throw new TraceViolation("harness.signaling", side.name + " got an offer in " + state.value()
                                + ", which the signaling model never sends there");
                    }
                    setRemote(side, message);
                    if ((argument & 2) == 0) {
                        answer(side, argument >> 2);
                    }
                }
                case ANSWER, PRANSWER -> {
                    if (state != SignalingState.HAVE_LOCAL_OFFER && state != SignalingState.HAVE_REMOTE_PRANSWER) {
                        throw new TraceViolation("harness.signaling", side.name + " got an " + message.type().value()
                                + " in " + state.value() + ", which the signaling model never sends there");
                    }
                    setRemote(side, message);
                }
                default -> {
                    if (state == SignalingState.HAVE_LOCAL_OFFER) {
                        context.note(side.name + "'s offer was rejected");
                        rollbackNow(side, (argument & 1) != 0);
                    } else {
                        throw new TraceViolation("harness.signaling", side.name + " got a rejection in "
                                + state.value() + ", which the signaling model never sends there");
                    }
                }
            }
        }

        /// Applies a description of the other side.
        private void setRemote(Side side, Message message) {
            var before = side.state();
            var sdp = JsepSdp.parse(message.description().sdp());
            side.peer.drain();
            try {
                side.pc().setRemoteDescription(message.description());
            } catch (RuntimeException refused) {
                var violation = new TraceViolation("jsep.accepts-peer", side.name + " refused the unmodified "
                        + message.type().value() + " of " + side.other.name + " in " + before.value() + " (RFC 9429 "
                        + "section 5.4): " + refused);
                violation.initCause(refused);
                throw violation;
            }
            side.descriptionsSinceSnapshot++;
            if (message.type() == JsepType.OFFER && before == SignalingState.HAVE_LOCAL_OFFER) {
                // the implicit rollback discards the side's own offer
                side.applied.removeLast();
            }
            if (message.type() == JsepType.ANSWER) {
                // W3C: "if none of the ICE credentials in [[LocalIceCredentialsToReplace]] are present in the newly
                // set [[CurrentLocalDescription]], then set [[LocalIceCredentialsToReplace]] to an empty set", before
                // the flag is updated
                var local = side.currentLocal();
                if (local.isPresent() && Collections.disjoint(ufrags(local.get()), side.restartCredentials)) {
                    side.restartCredentials.clear();
                }
            }
            events(side, "setRemoteDescription(" + message.type().value() + ")", Kind.DESCRIPTION, before);
            if (message.type() != JsepType.OFFER) {
                currentDirections(side, sdp, false);
            }
            if (message.type() == JsepType.ANSWER) {
                stable(side);
            }
            context.note(side.name + " applied " + side.other.name + "'s " + message.type().value());
        }

        private void answer(Side side, int argument) {
            var state = side.state();
            if (state != SignalingState.HAVE_REMOTE_OFFER && state != SignalingState.HAVE_LOCAL_PRANSWER) {
                context.note(side.name + " has nothing to answer in " + state.value());
                return;
            }
            var offer = JsepSdp.parse(side.pc().pendingRemoteDescription().orElseThrow().sdp());
            var directions = new HashMap<String, String>();
            for (var transceiver : side.pc().getTransceivers()) {
                // W3C stop(): a stopping transceiver "will not affect createAnswer", and its [[Direction]] is inactive
                var stopped = transceiver.currentDirection().filter(TransceiverDirection.STOPPED::equals).isPresent();
                var stopping = !stopped && transceiver.direction() == TransceiverDirection.STOPPED;
                transceiver.mid().ifPresent(mid -> directions.put(mid, stopped ? "stopped"
                        : stopping ? "inactive" : transceiver.direction().value()));
            }
            var answer = call(side, "createAnswer()", Kind.QUIET, () -> side.pc().createAnswer());
            var sdp = JsepSdp.parse(answer.sdp());
            context.note(side.name + " created the answer\n" + answer.sdp().strip());
            side.created.add(Map.entry(false, sdp));
            var what = side.name + "'s answer";
            rule(() -> JsepRules.description(what, sdp));
            rule(() -> JsepRules.origin(side.name, side.created, side.applied));
            rule(() -> JsepRules.answerShape(what, offer, sdp));
            var local = side.currentLocal();
            var remote = side.currentRemote();
            var negotiated = local.map(found -> !found.bundleGroups().isEmpty()).orElse(false)
                    && remote.map(found -> !found.bundleGroups().isEmpty()).orElse(false);
            rule(() -> JsepRules.answerBundle(what, offer, sdp, negotiated));
            rule(() -> JsepRules.answerDirection(what, offer, sdp, directions));
            rule(() -> JsepRules.answerExtmaps(what, offer, sdp));
            if (local.isPresent() && remote.isPresent()) {
                var currentAnswer = side.pc().currentLocalDescription().orElseThrow().type() == JsepType.ANSWER
                        ? local.get() : remote.get();
                rule(() -> JsepRules.answerCredentials(what, offer, sdp, local.get(), remote.get(), currentAnswer));
                var answeredBefore = side.pc().currentLocalDescription().orElseThrow().type() == JsepType.ANSWER;
                rule(() -> JsepRules.dtlsRole(what, offer, sdp, local.get(), remote.get(), answeredBefore));
            }
            for (var index = 0; index < Math.min(offer.sections().size(), sdp.sections().size()); index++) {
                var answered = sdp.sections().get(index);
                var offered = offer.sections().get(index);
                var transceiver = transceiver(side, answered.mid());
                var preferences = transceiver.map(side.preferences::get).orElse(null);
                if (preferences != null) {
                    rule(() -> JsepRules.codecPreferences(what + " section " + answered.mid().orElse(""), answered, preferences));
                } else {
                    rule(() -> JsepRules.answerFormats(what + " section " + answered.mid().orElse(""),
                            offered, answered));
                }
            }
            if ((argument & 2) != 0) {
                munge(side, answer);
            }
            var provisional = (argument & 1) != 0 && state == SignalingState.HAVE_REMOTE_OFFER;
            if (provisional) {
                reached("provisional-answer");
            }
            var applied = provisional ? JsepDescription.pranswer(answer.sdp()) : answer;
            call(side, "setLocalDescription(" + applied.type().value() + ")", Kind.DESCRIPTION, () -> {
                side.pc().setLocalDescription(applied);
                return null;
            }, () -> {
                // W3C, for a local answer: "if none of the ICE credentials in [[LocalIceCredentialsToReplace]] are
                // present in description, then set [[LocalIceCredentialsToReplace]] to an empty set"
                if (!provisional && Collections.disjoint(ufrags(sdp), side.restartCredentials)) {
                    side.restartCredentials.clear();
                }
            });
            side.descriptionsSinceSnapshot++;
            appliedLocally(side, sdp);
            currentDirections(side, sdp, true);
            if (!provisional) {
                stable(side);
            }
            side.other.inbox.add(new Message(applied.type(), applied));
            context.note(side.name + " sent its " + applied.type().value());
        }

        private static Optional<RtpTransceiver> transceiver(Side side, Optional<String> mid) {
            if (mid.isEmpty()) {
                return Optional.empty();
            }
            return side.pc().getTransceivers().stream().filter(candidate -> candidate.mid().equals(mid)).findFirst();
        }

        private void rollback(Side side, int argument) {
            var remote = (argument & 1) != 0;
            var state = side.state();
            switch (state) {
                case STABLE, HAVE_LOCAL_PRANSWER, HAVE_REMOTE_PRANSWER -> refusedRollback(side, remote);
                case HAVE_LOCAL_OFFER -> {
                    if (!side.hasOwnOfferQueued()) {
                        context.note(side.name + "'s offer is delivered; it is not rolled back");
                        return;
                    }
                    side.other.inbox.removeIf(message -> message.type() == JsepType.OFFER);
                    rollbackNow(side, remote);
                    reached("local-rollback");
                }
                case HAVE_REMOTE_OFFER -> {
                    if (!side.inbox.isEmpty()) {
                        context.note(side.name + " has messages to read; it does not reject the offer");
                        return;
                    }
                    rollbackNow(side, remote);
                    side.other.inbox.add(new Message(JsepType.ROLLBACK, JsepDescription.rollback()));
                    context.note(side.name + " rejected the offer");
                    reached("rejected-offer");
                }
                default -> context.note(side.name + " is " + state.value());
            }
        }

        /// Tries a rollback the state does not allow, which must be refused without a change.
        private void refusedRollback(Side side, boolean remote) {
            reached("refused-rollback");
            var before = side.state();
            var local = side.pc().localDescription().map(JsepDescription::sdp);
            var remoteText = side.pc().remoteDescription().map(JsepDescription::sdp);
            side.peer.drain();
            RuntimeException refusal = null;
            try {
                if (remote) {
                    side.pc().setRemoteDescription(JsepDescription.rollback());
                } else {
                    side.pc().setLocalDescription(JsepDescription.rollback());
                }
            } catch (RuntimeException exception) {
                refusal = exception;
            }
            var thrown = refusal;
            require(thrown instanceof InvalidStateException, "jsep.rollback-refused", () -> side.name
                    + " rolled back in " + before.value() + ": " + (thrown == null ? "accepted" : "refused with "
                    + thrown) + " (RFC 9429 section 5.7: \"If a rollback is attempted in the stable state, "
                    + "processing MUST stop and an error MUST be returned\"; W3C: InvalidStateError in stable, "
                    + "have-local-pranswer and have-remote-pranswer)");
            var events = side.peer.drain();
            require(side.state() == before
                    && side.pc().localDescription().map(JsepDescription::sdp).equals(local)
                    && side.pc().remoteDescription().map(JsepDescription::sdp).equals(remoteText) && events.isEmpty(),
                    "jsep.rollback-refused", () -> side.name + " changed on a refused rollback: events " + events);
        }

        /// Rolls a side back to `stable` and checks what it restored.
        private void rollbackNow(Side side, boolean remote) {
            var ownOffer = side.state() == SignalingState.HAVE_LOCAL_OFFER;
            call(side, (remote ? "setRemoteDescription" : "setLocalDescription") + "(rollback)", Kind.DESCRIPTION,
                    () -> {
                        if (remote) {
                            side.pc().setRemoteDescription(JsepDescription.rollback());
                        } else {
                            side.pc().setLocalDescription(JsepDescription.rollback());
                        }
                        return null;
                    });
            if (ownOffer) {
                // a rolled-back offer is no longer one the side sent, for the version rule
                side.applied.removeLast();
            }
            var snapshot = side.snapshot;
            var pc = side.pc();
            require(side.state() == SignalingState.STABLE && pc.pendingLocalDescription().isEmpty()
                    && pc.pendingRemoteDescription().isEmpty(), "jsep.rollback-restores", () -> side.name
                    + " is " + side.state().value() + " with pending descriptions after a rollback (RFC 9429 section "
                    + "5.7: \"sets the signaling state to stable, and sets the pending local and/or remote description "
                    + "to null\")");
            if (snapshot == null) {
                return;
            }
            require(pc.currentLocalDescription().map(JsepDescription::sdp).equals(snapshot.currentLocal())
                    && pc.currentRemoteDescription().map(JsepDescription::sdp).equals(snapshot.currentRemote()),
                    "jsep.rollback-restores", () -> side.name + " has other current descriptions after a rollback "
                            + "(RFC 9429 section 5.7)");
            if (side.descriptionsSinceSnapshot == 1) {
                // a stopping or stopped transceiver may leave the set when a description is applied, and nothing
                // brings it back; every other transceiver from before the offer or added since stays
                Set<RtpTransceiver> allowed = identitySet();
                allowed.addAll(snapshot.transceivers());
                allowed.addAll(side.touched);
                Set<RtpTransceiver> required = identitySet();
                for (var transceiver : allowed) {
                    if (transceiver.direction() != TransceiverDirection.STOPPED
                            && transceiver.currentDirection().filter(TransceiverDirection.STOPPED::equals).isEmpty()) {
                        required.add(transceiver);
                    }
                }
                Set<RtpTransceiver> now = identitySet();
                now.addAll(pc.getTransceivers());
                require(now.containsAll(required) && allowed.containsAll(now), "jsep.rollback-restores",
                        () -> side.name + " has " + now.size() + " transceivers after a rollback, expected the "
                                + required.size() + " live ones of the " + snapshot.transceivers().size()
                                + " from before the offer and the " + side.touched.size() + " the application added, "
                                + "and no other (RFC 9429 section 5.7: \"RtpTransceivers that were created by applying "
                                + "a remote offer that was subsequently rolled back MUST be stopped and removed ... "
                                + "MUST NOT be removed if a track was attached to the RtpTransceiver via the addTrack "
                                + "method\")");
                for (var transceiver : pc.getTransceivers()) {
                    if (snapshot.mids().containsKey(transceiver)) {
                        var mid = snapshot.mids().get(transceiver);
                        require(transceiver.mid().equals(mid), "jsep.rollback-restores", () -> side.name
                                + " transceiver had the MID " + mid + " before the offer and has "
                                + transceiver.mid() + " after its rollback (RFC 9429 section 5.7)");
                        if (transceiver.direction() != TransceiverDirection.STOPPED) {
                            var current = snapshot.currentDirections().get(transceiver);
                            require(transceiver.currentDirection().equals(current),
                                    "jsep.rollback-restores", () -> side.name + " transceiver " + mid
                                            + " had the current direction " + current + " before the offer and has "
                                            + transceiver.currentDirection() + " after its rollback (RFC 9429 section "
                                            + "5.7: \"any media that is received is processed according to the "
                                            + "previous local and remote descriptions\")");
                        }
                    } else {
                        require(transceiver.mid().isEmpty(), "jsep.rollback-restores", () -> side.name
                                + " keeps the MID " + transceiver.mid().orElseThrow() + ", which the rolled-back "
                                + "description gave it (RFC 9429 section 5.7: \"the value of the RtpTransceiver's mid "
                                + "property MUST be set to null\")");
                    }
                }
            }
            side.snapshot = null;
        }

        private void snapshot(Side side) {
            var pc = side.pc();
            var mids = new IdentityHashMap<RtpTransceiver, Optional<String>>();
            var directions = new IdentityHashMap<RtpTransceiver, Optional<TransceiverDirection>>();
            for (var transceiver : pc.getTransceivers()) {
                mids.put(transceiver, transceiver.mid());
                directions.put(transceiver, transceiver.currentDirection());
            }
            side.snapshot = new Snapshot(pc.currentLocalDescription().map(JsepDescription::sdp),
                    pc.currentRemoteDescription().map(JsepDescription::sdp), pc.getTransceivers(), mids, directions);
            side.touched = identitySet();
            side.descriptionsSinceSnapshot = 0;
        }

        private void appliedLocally(Side side, JsepSdp sdp) {
            side.applied.add(sdp);
            rule(() -> JsepRules.origin(side.name, side.created, side.applied));
        }

        private static Set<String> mids(JsepSdp sdp) {
            var result = new HashSet<String>();
            for (var section : sdp.sections()) {
                section.mid().ifPresent(result::add);
            }
            return result;
        }

        /// Checks the current directions an applied answer sets (RFC 9429 section 4.2.5).
        private void currentDirections(Side side, JsepSdp answer, boolean local) {
            for (var transceiver : side.pc().getTransceivers()) {
                var section = JsepRules.section(answer, transceiver.mid());
                if (section.isEmpty() || section.get().rejected() || !section.get().rtp()
                        || transceiver.direction() == TransceiverDirection.STOPPED) {
                    continue;
                }
                var direction = answer.direction(section.get());
                var expected = TransceiverDirection.ofValue(local ? direction : JsepSdp.reverse(direction))
                        .orElseThrow();
                require(transceiver.currentDirection().equals(Optional.of(expected)),
                        "jsep.current-direction", () -> side.name + " transceiver " + transceiver.mid().orElseThrow()
                                + " has the current direction " + transceiver.currentDirection() + " after a "
                                + (local ? "local" : "remote") + " answer of " + direction + ", expected "
                                + expected.value() + " (RFC 9429 section 4.2.5)");
            }
        }

        /// Records a return to `stable` by an answer: the session's mappings from both current descriptions.
        private void stable(Side side) {
            side.snapshot = null;
            for (var description : List.of(side.currentLocal(), side.currentRemote())) {
                description.ifPresent(found -> rule(() -> JsepRules.mappingStable(side.name + "'s current description", found,
                        payloadTypes, extensionIds)));
                // a MID is used once a description that carries it is current: the MIDs of an offer replaced or
                // rolled back before its answer were never negotiated, and a replacing offer keeps the MIDs its
                // transceivers took from the offer it replaces (W3C createOffer reads transceiver.[[Mid]])
                description.ifPresent(found -> usedMids.addAll(mids(found)));
            }
        }


        @Override
        public void check() {
            try {
                finish();
            } catch (TraceViolation fatal) {
                throw composite(fatal);
            } catch (RuntimeException thrown) {
                throw composite(Violations.crashed("the end of the run", thrown));
            }
            if (!violations.isEmpty()) {
                throw composite(null);
            }
        }

        /// Empties the channel, lets the sides settle, and applies the rules of the end of a run.
        private void finish() {
            quiesce();
            for (var round = 0; round < SETTLE_EXCHANGES; round++) {
                var needing = a.flag ? a : b.flag ? b : null;
                if (needing == null) {
                    break;
                }
                context.note(needing.name + " raised NegotiationNeeded; it offers");
                reached("settle-exchange");
                needing.flag = false;
                offer(needing, 0);
                quiesce();
            }
            for (var side : List.of(a, b)) {
                require(!side.flag, "jsep.negotiation-settles", () -> side.name + " still raises "
                        + "NegotiationNeeded after " + SETTLE_EXCHANGES + " exchanges with no change (webrtc-pc 4.7.2: "
                        + "the flag is cleared once an answer matching the transceivers and data channels is set)");
                var needed = needed(side);
                require(needed.isEmpty(), "jsep.negotiation-settles", () -> side.name + " is stable "
                        + "and quiet while the W3C check is true: " + needed.orElse(""));
            }
            agree();
            for (var side : List.of(a, b)) {
                side.pc().close();
                require(side.state() == SignalingState.CLOSED, "jsep.close", () -> side.name + " is "
                        + side.state().value() + " after close() (W3C close: \"Set connection.[[SignalingState]] to "
                        + "closed\")");
            }
        }

        /// Delivers every queued message and sends every answer owed, until both sides are stable.
        private void quiesce() {
            for (var step = 0; step < QUIESCE_STEPS; step++) {
                if (!a.inbox.isEmpty() || !b.inbox.isEmpty()) {
                    deliver(!a.inbox.isEmpty() ? a : b, 0);
                    continue;
                }
                var owing = owesAnswer(a) ? a : owesAnswer(b) ? b : null;
                if (owing != null) {
                    answer(owing, 0);
                    continue;
                }
                if (a.state() == SignalingState.STABLE && b.state() == SignalingState.STABLE) {
                    return;
                }
                throw new TraceViolation("harness.signaling", "with nothing queued, A is " + a.state().value()
                        + " and B is " + b.state().value());
            }
            throw new TraceViolation("harness.signaling", "the channel did not empty in " + QUIESCE_STEPS + " steps");
        }

        private static boolean owesAnswer(Side side) {
            return side.state() == SignalingState.HAVE_REMOTE_OFFER
                    || side.state() == SignalingState.HAVE_LOCAL_PRANSWER;
        }

        /// Checks that the two sides agree once the channel is empty and both are stable.
        private void agree() {
            var local = a.pc().currentLocalDescription().map(JsepDescription::sdp);
            var remote = a.pc().currentRemoteDescription().map(JsepDescription::sdp);
            require(local.equals(b.pc().currentRemoteDescription().map(JsepDescription::sdp))
                            && remote.equals(b.pc().currentLocalDescription().map(JsepDescription::sdp)),
                    "jsep.sides-agree", () -> "the current descriptions of A and B are not each other's (RFC 9429 "
                            + "sections 4.1.13 and 4.1.15)");
            var answer = a.pc().currentLocalDescription().filter(found -> found.type() == JsepType.ANSWER)
                    .or(a.pc()::currentRemoteDescription).map(found -> JsepSdp.parse(found.sdp()));
            if (answer.isEmpty()) {
                return;
            }
            for (var section : answer.get().sections()) {
                if (section.rejected() || !section.rtp() || section.mid().isEmpty()) {
                    continue;
                }
                var atA = transceiver(a, section.mid()).map(PairRun::endpoint);
                var atB = transceiver(b, section.mid()).map(PairRun::endpoint);
                rule(() -> JsepRules.sectionAgrees(section.mid().orElseThrow(), atA, atB));
            }
        }

        /// {@return a transceiver as `jsep.sides-agree` reads it}
        private static JsepRules.Endpoint endpoint(RtpTransceiver transceiver) {
            return new JsepRules.Endpoint(transceiver.kind() == MediaKind.AUDIO ? "audio" : "video",
                    transceiver.currentDirection().map(TransceiverDirection::value));
        }

        @Override
        public void close() {
            JsepRules.countInto(null);
            a.pc().close();
            b.pc().close();
        }

        /// Counts a situation the run reached.
        private void reached(String situation) {
            JsepRules.judged("situation:" + situation);
        }
    }
}
