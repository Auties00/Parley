package com.github.auties00.parley.peer;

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
/// apply a copy with one security line changed, which must be refused), `deliver` (the next message to the side;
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
/// - `jsep.munging-refused`: a description whose `a=fingerprint`, `a=setup`, `a=ice-ufrag`, `a=ice-pwd` or
///   `a=crypto` line was changed is refused by `setLocalDescription` with an `InvalidModificationException`, and
///   nothing changes (RFC 9429 section 5.5: "its contents are identical to those generated in the last call ...
///   otherwise, processing MUST stop and an error MUST be returned"; W3C `InvalidModificationError`);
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
///   (`createOffer`, `createAnswer`, `setCodecPreferences`, `setHeaderExtensionsToNegotiate`); and one whenever the
///   W3C "check if negotiation is needed", computed here from the API and the current local description, is true:
///   on every return to `stable` (the flag is cleared and updated there) and on a change made in `stable` while
///   the flag is clear. An event the check does not explain is allowed (an implementation-specific negotiation);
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
    public static final List<String> SITUATIONS = List.of("glare-ignored", "glare-implicit-rollback",
            "glare-explicit-rollback", "local-rollback", "rejected-offer", "refused-rollback", "provisional-answer",
            "replaced-queued-offer", "replaced-remote-offer", "ice-restart-offer", "munged-description",
            "stopped-section", "recycled-section", "codec-preferences", "data-channel", "settle-exchange");

    /// The checks a campaign must have judged at least once.
    public static final List<String> CHECKS = List.of("sdp.grammar", "jsep.mid-unique", "rtp.extmap-ids",
            "bundle.single-session", "jsep.answer-shape", "bundle.answer-group", "jsep.answer-direction",
            "rtp.extmap-answer", "jsep.codec-preferences", "jsep.answer-formats", "jsep.offer-formats",
            "jsep.offer-sections", "jsep.offer-stopped", "jsep.msid-stable", "jsep.ice-credentials", "jsep.origin",
            "jsep.mapping-stable", "jsep.munging-refused", "jsep.rollback-refused", "jsep.rollback-restores",
            "jsep.signaling-events", "jsep.negotiationneeded", "jsep.current-direction", "jsep.offer-direction",
            "jsep.negotiation-settles", "jsep.sides-agree", "jsep.close");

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

    /// One run.
    private static final class PairRun implements Run {
        private final TraceContext context;
        private final Side a;
        private final Side b;
        private final Set<String> usedMids = new HashSet<>();
        private final Map<String, Map<String, JsepSdp.CodecId>> payloadTypes = new HashMap<>();
        private final Map<String, Map<String, Integer>> extensionIds = new HashMap<>();
        private final List<TraceViolation> violations = new ArrayList<>();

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
            if (violations.stream().noneMatch(known -> known.check().equals(violation.check()))) {
                violations.add(violation);
            }
        }

        /// {@return one violation for every check the run broke, recorded ones and the fatal one: its check is the
        /// sorted checks joined by `+`, so that shrinking keeps the same set and a new broken rule beside a known one
        /// is a failure of its own; its message has the first message of each check}
        private TraceViolation composite(TraceViolation fatal) {
            var all = new ArrayList<>(violations);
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
                require(!needed.isPresent() || raised > 0, "jsep.negotiationneeded", () -> side.name
                        + " " + what + " returned to stable without NegotiationNeeded while the W3C check is true: "
                        + needed.orElse("") + " (W3C: \"Clear the negotiation-needed flag and update the "
                        + "negotiation-needed flag\")");
                side.flag = raised > 0;
            } else {
                var clear = !side.flag;
                require(!needed.isPresent() || !clear || raised > 0, "jsep.negotiationneeded",
                        () -> side.name + " " + what + " made a negotiation needed in stable, with the flag clear, "
                                + "without NegotiationNeeded: " + needed.orElse("") + " (W3C 4.7.3)");
                if (raised > 0) {
                    side.flag = true;
                }
            }
        }

        /// {@return why the W3C "check if negotiation is needed" (webrtc-pc 4.7.3) is true for a side in `stable`,
        /// empty when it is false}
        ///
        /// It reads the API and the SDP of the current descriptions through [JsepSdp]. Where the algorithm can be
        /// read two ways, the reading under which fewer negotiations are needed is taken, since an implementation
        /// may need more (an implementation-specific negotiation).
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
            call(side, "createDataChannel(" + label + ")", Kind.CHANGE, () -> side.pc().createDataChannel(label));
            reached("data-channel");
            side.dataCreated = true;
        }

        private void restart(Side side) {
            var credentials = new HashSet<String>();
            for (var description : List.of(side.pc().currentLocalDescription(), side.pc().pendingLocalDescription())) {
                description.ifPresent(found -> credentials.addAll(ufrags(JsepSdp.parse(found.sdp()))));
            }
            call(side, "restartIce()", Kind.CHANGE, () -> {
                side.pc().restartIce();
                return null;
            });
            side.restartCredentials.clear();
            side.restartCredentials.addAll(credentials);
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
            var offer = call(side, "createOffer(iceRestart " + restart + ")", Kind.QUIET,
                    () -> side.pc().createOffer(new OfferOptions(restart)));
            var sdp = JsepSdp.parse(offer.sdp());
            context.note(side.name + " created the offer\n" + offer.sdp().strip());
            side.created.add(Map.entry(true, sdp));
            var what = side.name + "'s offer";
            rule(() -> JsepRules.description(what, sdp));
            rule(() -> JsepRules.origin(side.name, side.created, side.applied));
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

        /// Applies a copy of a created description with one security line changed, which must be refused.
        private void munge(Side side, JsepDescription description) {
            var lines = new ArrayList<>(List.of(description.sdp().split("\r\n", -1)));
            String changed = null;
            String target = null;
            var kinds = List.of("a=fingerprint:", "a=setup:", "a=ice-ufrag:", "a=ice-pwd:", "a=crypto:");
            var start = side.counter++ % kinds.size();
            for (var offset = 0; offset < kinds.size() && changed == null; offset++) {
                var kind = kinds.get((start + offset) % kinds.size());
                for (var index = 0; index < lines.size(); index++) {
                    var line = lines.get(index);
                    if (line.startsWith(kind)) {
                        target = kind.substring(2, kind.length() - 1);
                        changed = switch (target) {
                            case "setup" -> line.endsWith("passive") ? "a=setup:active" : "a=setup:passive";
                            default -> line.substring(0, line.length() - 1)
                                    + (line.charAt(line.length() - 1) == 'A' ? 'B' : 'A');
                        };
                        lines.set(index, changed);
                        break;
                    }
                }
            }
            if (changed == null) {
                return;
            }
            reached("munged-description");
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
            var line = target;
            var thrown = refusal;
            require(thrown instanceof InvalidModificationException, "jsep.munging-refused", () -> side.name
                    + " applied its " + description.type().value() + " with a changed a=" + line + " line: "
                    + (thrown == null ? "accepted" : "refused with " + thrown) + " (RFC 9429 section 5.5, W3C "
                    + "InvalidModificationError)");
            var events = side.peer.drain();
            require(side.state() == before && side.pc().localDescription().map(JsepDescription::sdp)
                            .equals(local) && events.isEmpty(), "jsep.munging-refused", () -> side.name
                    + " changed state on a refused description: " + before.value() + " -> " + side.state().value()
                    + ", events " + events);
            context.note(side.name + " refused a changed a=" + line + " line");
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
            usedMids.addAll(mids(sdp));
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
            usedMids.addAll(mids(sdp));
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
            }
        }


        @Override
        public void check() {
            try {
                finish();
            } catch (TraceViolation fatal) {
                throw composite(fatal);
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
                var atA = transceiver(a, section.mid());
                var atB = transceiver(b, section.mid());
                require(atA.isPresent() && atB.isPresent(), "jsep.sides-agree", () -> "the accepted "
                        + "section " + section.mid().orElseThrow() + " has a transceiver on " + (atA.isPresent() ? "A"
                        : "B") + " only (RFC 9429 section 5.10)");
                var directionA = atA.get().currentDirection().map(TransceiverDirection::value);
                var directionB = atB.get().currentDirection().map(TransceiverDirection::value);
                require(directionA.isPresent() && directionB.isPresent()
                                && directionA.get().equals(JsepSdp.reverse(directionB.get()))
                                && atA.get().kind() == atB.get().kind(), "jsep.sides-agree",
                        () -> "section " + section.mid().orElseThrow() + " is " + directionA + " on A and " + directionB
                                + " on B, which are not each other's reverse (RFC 3264 section 6.1)");
            }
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
