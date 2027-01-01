package com.github.auties00.parley.stacks;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTcpType;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.stats.IceCandidateStats;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.TestInstance;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The data channel scenarios Parley runs against another WebRTC stack as a black-box peer connection, one subclass
/// per stack: ICE, DTLS, SCTP and DCEP of the other stack on the far side, the offer/answer exchanged whole (with every
/// candidate) through the stack's driver.
///
/// Every check takes its right answer from outside Parley: the other stack's own report (what it decoded from Parley's
/// `DATA_CHANNEL_OPEN`, the messages it received with their kind, length and SHA-256, its ICE role and selected pair),
/// what the other stack was asked to send, or an RFC rule applied to the other stack's description (the DTLS role of
/// RFC 5763 section 5 from the answer's `a=setup`, the stream-id parity of RFC 8832 section 6, the size limit of RFC
/// 8841 section 6.1 from its `a=max-message-size`). Each case is accounted by a [CaseLedger], and every comparison it
/// made is written to the [Comparisons] table of the check. Each case names the comparisons it must make, and one it
/// did not make fails it, so a case whose key comparison was skipped is never a pass; a comparison a stack cannot
/// give (it does not report the value) is written to the table as not compared, with the reason.
///
/// The SCTP packets are encrypted by DTLS here, so partial reliability under loss, which needs the packets read, is
/// judged by [PionSctpInteropTest] over plain SCTP; here every partially reliable case runs without loss. Cost and
/// latency are not judged here: the loopback interface and the other stack's scheduling make a time bound either
/// loose enough to miss a per-message cost or a source of false failures, so cost belongs to the harness's
/// count-based cost check, and the bounds below only end a wait.
///
/// Bounds that are not RFC values are liveness bounds on the loopback interface, where every step takes well under a
/// second: [ParleyEnd#TIMEOUT] and [StackDriver#TIMEOUT] (30 s) for a state or an event, [#CLOSE_BOUND] for a close
/// to finish on both sides, [#LOSS_GRACE] for a partially reliable channel to deliver what it will, [#QUIET] for a
/// late duplicate or extra message to show itself once the expected ones arrived, and [#REFUSAL_HANDSHAKE_TIMEOUT]
/// with [#REFUSAL_MARGIN] for a connection that must fail to do so.
@Tag("stacks")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
abstract class PeerStackInterop {
    /// How long a close may take to reach `closed` on both sides. RFC 8831 section 6.7 sets no bound; a reset on the
    /// loopback interface is answered within milliseconds, so this fails only a reset that is never answered.
    static final Duration CLOSE_BOUND = Duration.ofSeconds(20);

    /// How long a partially reliable channel is given to deliver, after which what arrived is judged. Nothing is lost
    /// on the loopback interface, so the bound only ends the wait; loss is made and judged by the loss cases of
    /// [PionSctpInteropTest].
    static final Duration LOSS_GRACE = Duration.ofSeconds(5);

    /// How long a case waits after the messages it expects arrived, before it judges every message that arrived: a
    /// duplicate or a message nobody sent that comes after the expected ones arrives within milliseconds on the
    /// loopback interface, so a quiet period this long shows it.
    static final Duration QUIET = Duration.ofMillis(500);

    /// The handshake timeout of a case whose connection must fail: Parley gives up on ICE and DTLS only when its
    /// handshake timeout runs out, so a case waits for that timeout plus [#REFUSAL_MARGIN] instead of racing
    /// Parley's 30 s default with a wait of its own.
    static final Duration REFUSAL_HANDSHAKE_TIMEOUT = Duration.ofSeconds(10);

    /// How much longer than [#REFUSAL_HANDSHAKE_TIMEOUT] a case waits for the connection to fail: the timeout starts
    /// when the description is applied, after the case's own wait began, and the failure is raised on another thread.
    static final Duration REFUSAL_MARGIN = Duration.ofSeconds(20);

    /// The largest message a case sends: a peer may announce up to 2^32 - 1 bytes (`a=max-message-size`, RFC 8841),
    /// which no test can send whole.
    static final int LARGEST_SENT = 1 << 20;

    /// The `a=max-message-size` the past-limit cases give the stack's description before Parley applies it: below the
    /// 65536 RFC 8841 section 6.1 assumes without the attribute and below what every stack announces, so a sender
    /// that ignores the peer's value, falling back to the default or to no limit, sends one byte more.
    static final int LOWERED_MAX_MESSAGE_SIZE = 50000;

    /// The size RFC 8841 section 6.1 assumes when a description has no `a=max-message-size` attribute.
    static final long RFC_8841_DEFAULT_MAX_MESSAGE_SIZE = 65536;

    /// The stack under test.
    abstract Stack stack();

    /// {@return the driver's arguments for a plain peer connection}
    List<String> arguments() {
        return List.of();
    }

    /// {@return whether the driver reports its ICE role in `stats`}
    abstract boolean reportsIceRole();

    /// {@return whether the driver reports its selected candidate pair in `stats`}
    abstract boolean reportsSelectedPair();

    /// {@return why the stack cannot run the tapped cases, or empty when it can}
    ///
    /// A tapped case ([#tapped(String, Offerer, TappedBody)]) gives Parley the stack's description with the tap's
    /// address as its only candidate and the stack Parley's description with none, so the stack must learn Parley's
    /// addresses from the checks it receives (peer-reflexive candidates, RFC 8445 section 7.3.1.3) and must not give
    /// up on ICE before the first of them arrives.
    Optional<String> untappable() {
        return Optional.of(label() + " is not known to run ICE with no remote candidate until a check arrives");
    }

    /// {@return the stack's name in the comparison table and messages}
    String label() {
        return stack().name().toLowerCase(Locale.ROOT);
    }

    /// Adds the cases only this stack runs.
    ///
    /// @param cases the list to add them to, through [#test(String, Body)]
    void stackCases(List<DynamicTest> cases) {
    }

    /// Which side sends the offer.
    enum Offerer {
        PARLEY, STACK;

        @Override
        public String toString() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /// A data channel type, as both APIs ask for it.
    ///
    /// @param name              the case name
    /// @param ordered           whether messages are delivered in order
    /// @param maxRetransmits    the retransmission limit, or empty
    /// @param maxPacketLifeTime the lifetime in milliseconds, or empty
    /// @param protocol          the sub-protocol
    /// @param negotiatedId      the stream id of a negotiated channel, or empty for an in-band one
    record Kind(String name, boolean ordered, Optional<Integer> maxRetransmits, Optional<Integer> maxPacketLifeTime,
                String protocol, Optional<Integer> negotiatedId) {
        /// {@return the reliable kinds and the partially reliable ones of RFC 8831 section 6.1 and RFC 3758}
        static List<Kind> all() {
            return List.of(
                    new Kind("reliable", true, Optional.empty(), Optional.empty(), "", Optional.empty()),
                    new Kind("unordered", false, Optional.empty(), Optional.empty(), "", Optional.empty()),
                    new Kind("rexmit0-unordered", false, Optional.of(0), Optional.empty(), "", Optional.empty()),
                    new Kind("rexmit3", true, Optional.of(3), Optional.empty(), "", Optional.empty()),
                    new Kind("lifetime3000", true, Optional.empty(), Optional.of(3000), "", Optional.empty()),
                    new Kind("protocol", true, Optional.empty(), Optional.empty(), "chat/\u00e9\u00df-1",
                            Optional.empty()),
                    new Kind("negotiated", true, Optional.empty(), Optional.empty(), "", Optional.of(7)));
        }

        /// {@return whether every message must arrive}
        boolean reliable() {
            return maxRetransmits.isEmpty() && maxPacketLifeTime.isEmpty();
        }

        /// {@return Parley's options of this kind}
        DataChannelInit init() {
            var init = DataChannelInit.reliable().withOrdered(ordered).withProtocol(protocol);
            if (maxRetransmits.isPresent()) {
                init = init.withMaxRetransmits(maxRetransmits.get());
            }
            if (maxPacketLifeTime.isPresent()) {
                init = init.withMaxPacketLifeTime(Duration.ofMillis(maxPacketLifeTime.get()));
            }
            if (negotiatedId.isPresent()) {
                init = init.withNegotiatedId(negotiatedId.get());
            }
            return init;
        }

        /// {@return the driver's `channel` fields of this kind}
        String[] fields(String label) {
            return new String[]{"label", StackDriver.text(label), "ordered", ordered ? "1" : "0",
                    "maxRetransmits", StackDriver.number(maxRetransmits),
                    "maxPacketLifeTime", StackDriver.number(maxPacketLifeTime),
                    "protocol", StackDriver.text(protocol), "negotiated", negotiatedId.isPresent() ? "1" : "0",
                    "sid", StackDriver.number(negotiatedId)};
        }
    }

    /// A connected pair.
    ///
    /// @param id      the case
    /// @param driver  the other stack
    /// @param parley  Parley's side
    /// @param offerer who offered
    /// @param offer   the offer, as the answerer received it
    /// @param answer  the answer, as the offerer received it
    record Session(String id, StackDriver driver, ParleyEnd parley, Offerer offerer, String offer, String answer)
            implements AutoCloseable {
        /// {@return the description the other stack wrote}
        String stackDescription() {
            return offerer == Offerer.STACK ? offer : answer;
        }

        /// {@return the description Parley wrote}
        String parleyDescription() {
            return offerer == Offerer.PARLEY ? offer : answer;
        }

        /// {@return Parley's DTLS role as RFC 5763 section 5 assigns it from the answer's `a=setup`: an `active`
        /// answerer is the client, a `passive` one the server}
        DtlsRole parleyRole() {
            var setup = Sdp.attribute(answer, "setup").orElseThrow(() -> new AssertionError("no a=setup in the answer"));
            var answererIsClient = switch (setup) {
                case "active" -> true;
                case "passive" -> false;
                default -> throw new AssertionError("an answer's a=setup must be active or passive (RFC 5763 5): "
                        + setup);
            };
            return answererIsClient == (offerer == Offerer.STACK) ? DtlsRole.CLIENT : DtlsRole.SERVER;
        }

        /// {@return the largest message the other stack accepts: its `a=max-message-size`, 65536 when it has none
        /// (RFC 8841 section 6.1), or empty when it is `0`, no limit}
        OptionalInt stackMaxMessageSize() {
            var value = Sdp.attribute(stackDescription(), "max-message-size")
                    .map(Long::parseLong).orElse(RFC_8841_DEFAULT_MAX_MESSAGE_SIZE);
            return value == 0 ? OptionalInt.empty() : OptionalInt.of((int) Math.min(Integer.MAX_VALUE, value));
        }

        @Override
        public void close() {
            parley.close();
            driver.close();
        }
    }

    /// The body of a case.
    @FunctionalInterface
    interface Body {
        void run(String id) throws Exception;
    }

    /// The signalling path between the two sides, which may alter a description on its way, as a tampering or
    /// rewriting middlebox would.
    ///
    /// @param toStack  what happens to Parley's description on its way to the stack
    /// @param toParley what happens to the stack's description on its way to Parley
    record Signalling(UnaryOperator<String> toStack, UnaryOperator<String> toParley) {
        /// The path that delivers both descriptions as written.
        static final Signalling DIRECT = new Signalling(UnaryOperator.identity(), UnaryOperator.identity());
    }

    private final CaseLedger ledger = new CaseLedger("stacks-" + stackName());
    private final Comparisons comparisons = new Comparisons(stackName());

    private String stackName() {
        return getClass().getSimpleName().replace("InteropTest", "").toLowerCase(Locale.ROOT);
    }

    /// {@return the table of what the cases compared}
    Comparisons comparisons() {
        return comparisons;
    }

    /// {@return the ledger of the cases}
    CaseLedger ledger() {
        return ledger;
    }

    /// {@return a planned case that must make no comparison in particular}
    DynamicTest test(String id, Body body) {
        return test(id, Set.of(), body);
    }

    /// {@return a planned case that fails unless it made every comparison of `required`}
    DynamicTest test(String id, Set<String> required, Body body) {
        return ledger.test(id, () -> {
            body.run(id);
            var missing = comparisons.missing(id, required);
            if (!missing.isEmpty()) {
                throw new AssertionError("the case did not compare " + missing + ", which it must: it judged nothing "
                        + "there");
            }
        });
    }

    /// Plans the tapped case `id`, or rejects it, with the reason, when the stack cannot run it.
    void tappedCase(List<DynamicTest> cases, String id, Set<String> required, Body body) {
        var reason = untappable();
        if (reason.isPresent()) {
            ledger.reject(id, reason.get());
        } else {
            cases.add(test(id, required, body));
        }
    }

    /// Records a comparison of the running case.
    void compared(String id, String property, String judge) {
        comparisons.compared(id, property, judge);
    }

    @TestFactory
    Stream<DynamicTest> scenarios() {
        var cases = new ArrayList<DynamicTest>();
        for (var offerer : Offerer.values()) {
            cases.add(test("connect/" + offerer, connectRows(), id -> connect(id, offerer)));
        }
        for (var kind : Kind.all()) {
            cases.add(test("channel/parley-creates/" + kind.name(), channelRows(kind, "dcep.encode."),
                    id -> parleyCreates(id, Offerer.PARLEY, kind)));
            cases.add(test("channel/stack-creates/" + kind.name(), channelRows(kind, "dcep.decode."),
                    id -> stackCreates(id, Offerer.PARLEY, kind)));
        }
        var reliable = Kind.all().getFirst();
        cases.add(test("channel/parley-creates/reliable/stack-offers", channelRows(reliable, "dcep.encode."),
                id -> parleyCreates(id, Offerer.STACK, reliable)));
        cases.add(test("channel/stack-creates/reliable/stack-offers", channelRows(reliable, "dcep.decode."),
                id -> stackCreates(id, Offerer.STACK, reliable)));
        for (var closer : Offerer.values()) {
            cases.add(test("close/" + closer + "-closes", Set.of("close." + closer + "-closes"),
                    id -> close(id, closer)));
            cases.add(test("reopen/" + closer + "-closes", Set.of("reopen." + closer + "-closes"),
                    id -> reopen(id, closer)));
        }
        cases.add(test("closing-stream/parley-creates", Set.of("dcep.closing-stream-not-reused",
                "delivery.closing-stream"),
                this::closingStreamNotReused));
        cases.add(test("many-channels/parley-creates", Set.of("many-channels.parley-creates", "dcep.stream-id-parity"),
                id -> manyChannels(id, true)));
        cases.add(test("many-channels/stack-creates", Set.of("many-channels.stack-creates", "dcep.stream-id-parity"),
                id -> manyChannels(id, false)));
        cases.add(test("max-message-size/parley-sends", Set.of("max-message-size.at-limit"),
                this::parleySendsLargest));
        for (var offerer : Offerer.values()) {
            cases.add(test("max-message-size/past-limit/" + offerer + "-offers",
                    Set.of("max-message-size.past-limit"), id -> parleySendsPastLimit(id, offerer)));
        }
        cases.add(test("max-message-size/stack-sends", Set.of("max-message-size.announced"),
                this::stackSendsLargest));
        for (var tamper : Sdp.Tamper.values()) {
            for (var offerer : Offerer.values()) {
                cases.add(test("fingerprint-mismatch/" + tamper + "/" + offerer + "-offers",
                        Set.of("dtls.fingerprint-mismatch." + tamper), id -> fingerprintMismatch(id, offerer, tamper)));
            }
        }
        cases.add(test("dtls-1.2-only", Set.of("dtls.version", "message.setup-channel"), this::dtls12Only));
        for (var offerer : Offerer.values()) {
            tappedCase(cases, "ice-role-on-the-wire/" + offerer + "-offers",
                    Set.of("ice.role.wire", "ice.role-conflict", "ice.role", "dtls.role", "message.setup-channel"),
                    id -> iceRoleOnTheWire(id, offerer));
        }
        stackCases(cases);
        return cases.stream();
    }

    /// {@return the comparisons a connect case must make: the stack's selected pair only when it reports one}
    Set<String> connectRows() {
        var rows = new HashSet<>(Set.of("message.setup-channel", "dcep.stream-id-parity", "dtls.role", "ice.role"));
        if (reportsSelectedPair()) {
            rows.add("ice.selected-pair");
        }
        return Set.copyOf(rows);
    }

    /// {@return the comparisons a channel case of `kind` must make: its DCEP `decodePrefix` row and stream-id parity
    /// for an in-band channel, and delivery both ways}
    static Set<String> channelRows(Kind kind, String decodePrefix) {
        var rows = new HashSet<>(Set.of("delivery." + kind.name() + ".parley-to-stack",
                "delivery." + kind.name() + ".stack-to-parley"));
        if (kind.negotiatedId().isEmpty()) {
            rows.add(decodePrefix + kind.name());
            rows.add("dcep.stream-id-parity");
        }
        return Set.copyOf(rows);
    }

    @AfterAll
    void account() {
        comparisons.write();
        var ran = ledger.count(CaseLedger.Verdict.PASSED) + ledger.count(CaseLedger.Verdict.FAILED)
                + ledger.count(CaseLedger.Verdict.FLAKY);
        // A run without the stack skips every case, visibly; a run that requires the stacks, or ran any case, must
        // account for every case it planned
        if (Stack.required() || ran > 0) {
            ledger.verify();
        }
    }

    /// {@return Parley's configuration for a case: host candidates on the machine's interfaces, no TCP}
    Configuration.Builder configuration() {
        return Configuration.builder().tcpCandidates(false);
    }

    /// {@return `builder` with the handshake timeout of a case whose connection must fail}
    static Configuration.Builder refusing(Configuration.Builder builder) {
        return builder.handshakeTimeout(REFUSAL_HANDSHAKE_TIMEOUT);
    }

    /// Waits until Parley's connection fails or connects, for the handshake timeout of [#refusing] and its margin.
    static void awaitRefusalOutcome(ParleyEnd parley) throws InterruptedException {
        parley.await(PeerConnectionEvent.ConnectionStateChanged.class,
                event -> event.state() == PeerConnectionState.FAILED
                        || event.state() == PeerConnectionState.CONNECTED,
                REFUSAL_HANDSHAKE_TIMEOUT.plus(REFUSAL_MARGIN));
    }

    /// Connects Parley and the stack, `offerer` creating the in-band channel `setup` before its offer (an offer needs
    /// a data channel section); when the stack offers, Parley creates the in-band channel `early` before it applies
    /// the offer, so both sides have a channel whose stream id waits for the DTLS role.
    Session open(String id, Offerer offerer, UnaryOperator<Configuration.Builder> configure, List<String> extra)
            throws Exception {
        return open(id, offerer, configure, extra, Signalling.DIRECT);
    }

    /// Connects as [#open(String, Offerer, UnaryOperator, List)], the descriptions passing through `signalling`.
    Session open(String id, Offerer offerer, UnaryOperator<Configuration.Builder> configure, List<String> extra,
                 Signalling signalling) throws Exception {
        var arguments = new ArrayList<>(arguments());
        arguments.addAll(extra);
        var driver = StackDriver.start(stack(), id, arguments);
        ParleyEnd parley = null;
        try {
            parley = ParleyEnd.create(configure.apply(configuration()).build());
            String offer;
            String answer;
            if (offerer == Offerer.PARLEY) {
                parley.createDataChannel("setup", DataChannelInit.reliable());
                offer = signalling.toStack().apply(parley.offer());
                answer = signalling.toParley().apply(driver.call("answer", "answer", "sdp", StackDriver.text(offer))
                        .text("sdp"));
                parley.accept(answer);
            } else {
                driver.call("created", "channel", Kind.all().getFirst().fields("setup"));
                offer = signalling.toParley().apply(driver.call("offer", "offer").text("sdp"));
                parley.createDataChannel("early", DataChannelInit.reliable());
                answer = signalling.toStack().apply(parley.answer(offer));
                driver.call("accepted", "accept", "sdp", StackDriver.text(answer));
            }
            return new Session(id, driver, parley, offerer, offer, answer);
        } catch (Throwable failure) {
            if (parley != null) {
                parley.close();
            }
            driver.close();
            throw failure;
        }
    }

    /// Connects, as [#open(String, Offerer, UnaryOperator, List)], and waits for `connected` on both sides.
    Session connected(String id, Offerer offerer, UnaryOperator<Configuration.Builder> configure, List<String> extra)
            throws Exception {
        return connected(id, offerer, configure, extra, Signalling.DIRECT);
    }

    /// Connects, as [#open(String, Offerer, UnaryOperator, List, Signalling)], and waits for `connected` on both sides.
    Session connected(String id, Offerer offerer, UnaryOperator<Configuration.Builder> configure, List<String> extra,
                      Signalling signalling) throws Exception {
        var session = open(id, offerer, configure, extra, signalling);
        try {
            session.parley().awaitConnected();
            session.driver().awaitAny("state", event -> event.raw("pc").filter("connected"::equals).isPresent(),
                    StackDriver.TIMEOUT);
            return session;
        } catch (Throwable failure) {
            session.close();
            throw failure;
        }
    }

    Session connected(String id, Offerer offerer) throws Exception {
        return connected(id, offerer, UnaryOperator.identity(), List.of());
    }

    /// The connection: both sides connected, the `setup` channel open both ways, Parley's DTLS role the one RFC 5763
    /// assigns, its ICE role the one RFC 8445 section 6.1.1 assigns (the offerer controls when both are full agents),
    /// and the stack's own view of the ICE role and selected pair the counterpart of Parley's.
    void connect(String id, Offerer offerer) throws Exception {
        try (var session = connected(id, offerer)) {
            exchangeOnSetup(session);
            checkRoles(session, offerer == Offerer.PARLEY ? IceRole.CONTROLLING : IceRole.CONTROLLED,
                    "RFC 8445 6.1.1: the offerer controls when both agents are full");
            checkSelectedPair(session);
        }
    }

    /// The body of a case run through [#tapped(String, Offerer, TappedBody)].
    @FunctionalInterface
    interface TappedBody {
        void run(Session session, UdpTap tap) throws Exception;
    }

    /// Connects Parley to the stack, `offerer` offering, with every datagram between the two crossing a [UdpTap]: the
    /// stack's only candidate reaches Parley as the tap's address, in front of the stack's own UDP host candidate,
    /// and Parley's description reaches the stack without candidates, so the stack learns Parley's addresses from the
    /// checks the tap forwards (peer-reflexive, RFC 8445 section 7.3.1.3) and cannot send a check before Parley's
    /// first one crossed the tap. Checks that Parley's selected pair goes through the tap, sends one message each way
    /// on `setup`, then runs `body`.
    void tapped(String id, Offerer offerer, TappedBody body) throws Exception {
        var tap = new java.util.concurrent.atomic.AtomicReference<UdpTap>();
        var host = Hosts.requireHostAddress().getHostAddress();
        var signalling = new Signalling(Sdp::withoutCandidates, description -> {
            var candidates = Sdp.candidates(description).stream()
                    .filter(candidate -> candidate.transport().equals("udp") && candidate.type().equals("host"))
                    .toList();
            var target = candidates.stream().filter(candidate -> candidate.address().equals(host)).findFirst()
                    .or(() -> candidates.stream().filter(candidate -> !candidate.address().contains(":")).findFirst())
                    .orElseThrow(() -> new AssertionError(label() + "'s description has no IPv4 UDP host candidate:\n"
                            + description));
            try {
                tap.set(UdpTap.start(new java.net.InetSocketAddress(target.address(), target.port())));
            } catch (java.net.SocketException failure) {
                throw new AssertionError("the tap could not open", failure);
            }
            var front = tap.get().address();
            return Sdp.withOnlyCandidate(description, front.getAddress().getHostAddress(), front.getPort());
        });
        try (var session = connected(id, offerer, UnaryOperator.identity(), List.of(), signalling)) {
            exchangeOnSetup(session);
            var front = tap.get().address();
            var remote = session.parley().selectedCandidates()
                    .orElseThrow(() -> new AssertionError("no selected pair")).get(1);
            assertEquals(Optional.of(front.getAddress().getHostAddress()), remote.address(),
                    "Parley's selected pair does not go through the tap");
            assertEquals(front.getPort(), remote.port(), "Parley's selected pair does not go through the tap");
            body.run(session, tap.get());
        } finally {
            if (tap.get() != null) {
                tap.get().close();
            }
        }
    }

    /// The ICE role Parley takes from the start, read on the wire: through [#tapped(String, Offerer, TappedBody)],
    /// the first Binding request Parley sends carries ICE-CONTROLLING when it offered and ICE-CONTROLLED when it
    /// answered (RFC 8445 sections 6.1.1 and 7.1.3: the offerer controls when both agents are full), every later one
    /// the same, the stack's requests the counterpart, and neither side answers a request with the 487 Role Conflict
    /// of RFC 8445 section 7.3.1.1. A role checked only once connected cannot tell a right role from a wrong one that
    /// a role conflict repaired.
    void iceRoleOnTheWire(String id, Offerer offerer) throws Exception {
        tapped(id, offerer, (session, tap) -> {
            var expected = offerer == Offerer.PARLEY ? IceRole.CONTROLLING : IceRole.CONTROLLED;
            checkRoles(session, expected, "RFC 8445 6.1.1: the offerer controls when both agents are full");
            var seen = tap.messages();
            var own = expected == IceRole.CONTROLLING ? StunReading.ICE_CONTROLLING : StunReading.ICE_CONTROLLED;
            var other = expected == IceRole.CONTROLLING ? StunReading.ICE_CONTROLLED : StunReading.ICE_CONTROLLING;
            var parleyRequests = seen.stream()
                    .filter(each -> each.toServer() && each.message().is(StunReading.BINDING, StunReading.REQUEST))
                    .toList();
            assertFalse(parleyRequests.isEmpty(), "the tap saw no Binding request from Parley");
            for (var index = 0; index < parleyRequests.size(); index++) {
                var request = parleyRequests.get(index).message();
                assertTrue(request.attribute(own).isPresent() && request.attribute(other).isEmpty(),
                        "Parley's Binding request " + index + " of " + parleyRequests.size() + " claims "
                                + roleClaimed(request) + ", not " + expected + " (RFC 8445 6.1.1, 7.1.3)");
            }
            compared(id, "ice.role.wire", "RFC 8445 6.1.1, 7.1.3: the role attribute of Parley's Binding requests, "
                    + "read by the tap");
            for (var each : seen) {
                if (!each.toServer() && each.message().is(StunReading.BINDING, StunReading.REQUEST)) {
                    assertTrue(each.message().attribute(other).isPresent(), label() + "'s Binding request claims "
                            + roleClaimed(each.message()) + " while Parley is " + expected);
                }
            }
            var conflicts = seen.stream()
                    .filter(each -> each.message().is(StunReading.BINDING, StunReading.ERROR)
                            && each.message().errorCode().orElse(0) == StunReading.ROLE_CONFLICT)
                    .map(each -> (each.toServer() ? "from Parley" : "from " + label()))
                    .toList();
            assertTrue(conflicts.isEmpty(), "487 Role Conflict responses crossed the tap " + conflicts
                    + " (RFC 8445 7.3.1.1): a side took the wrong role at first");
            compared(id, "ice.role-conflict", "RFC 8445 7.3.1.1: no 487 on the wire, read by the tap");
        });
    }

    /// {@return the role attributes a Binding request carries, for a failure message}
    static String roleClaimed(StunReading.Message request) {
        var claims = new ArrayList<String>();
        if (request.attribute(StunReading.ICE_CONTROLLING).isPresent()) {
            claims.add("ICE-CONTROLLING");
        }
        if (request.attribute(StunReading.ICE_CONTROLLED).isPresent()) {
            claims.add("ICE-CONTROLLED");
        }
        return claims.isEmpty() ? "no role" : String.join(" and ", claims);
    }

    /// Sends one message each way on `setup`, the channel created before the offer, and checks the stream ids of the
    /// channels created before the DTLS role was known: `setup` and, when the stack offered, Parley's `early`, each
    /// of the parity RFC 8832 section 6 gives the role its creator ended up with.
    void exchangeOnSetup(Session session) throws Exception {
        var channel = session.parley().awaitChannel("setup");
        assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), "setup did not open on Parley's side");
        awaitStackOpen(session, "setup");
        checkEarlyParity(session);
        var toStack = Payload.generated(true, 32, 1);
        ParleyEnd.send(channel, toStack);
        var reported = stackReceived(session, "setup", 1);
        assertEquals(1, reported.size(), "the stack received " + reported.size() + " messages on setup, Parley sent 1");
        assertTrue(toStack.matches(reported.getFirst()), "the stack received " + reported.getFirst().fields()
                + ", Parley sent " + toStack);
        compared(session.id(), "message.setup-channel", label() + ": its receive");
        var toParley = Payload.generated(false, 32, 2);
        session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text("setup")},
                toParley.fields()));
        assertEquals(List.of(toParley), parleyReceived(session, "setup", 1));
        compared(session.id(), "message.setup-channel", label() + ": what it was asked to send");
    }

    /// Checks the stream ids of the channels created before the description that fixed the DTLS role was applied.
    void checkEarlyParity(Session session) throws Exception {
        var stackRole = session.parleyRole() == DtlsRole.CLIENT ? DtlsRole.SERVER : DtlsRole.CLIENT;
        if (session.offerer() == Offerer.PARLEY) {
            checkParity(session.id(), stackSid(session, "setup"), session.parleyRole(),
                    "Parley's setup channel, created before its offer, as the stack decoded it");
            return;
        }
        var setup = session.parley().awaitChannel("setup").id()
                .orElseThrow(() -> new AssertionError("Parley reports no stream id for setup"));
        checkParity(session.id(), setup, stackRole, "the stack's setup channel, as Parley reports it");
        var early = session.parley().awaitChannel("early");
        assertTrue(early.awaitOpen(ParleyEnd.TIMEOUT), "early did not open on Parley's side");
        awaitStackOpen(session, "early");
        checkParity(session.id(), stackSid(session, "early"), session.parleyRole(),
                "Parley's early channel, created before it applied the offer, as the stack decoded it");
    }

    /// {@return the stream id the stack reports for the channel `label` Parley opened: from its `datachannel` event,
    /// or its `open` event when the former has none}
    static int stackSid(Session session, String label) {
        var announced = session.driver().awaitAny("datachannel", labelled(label), StackDriver.TIMEOUT).number("sid");
        if (announced.isPresent()) {
            return announced.get();
        }
        return session.driver().awaitAny("open", labelled(label), StackDriver.TIMEOUT).number("sid")
                .orElseThrow(() -> new AssertionError("the stack reports no stream id for " + label));
    }

    /// {@return every message the stack reports on `label`, once at least `count` arrived and [#QUIET] passed after}
    static List<StackDriver.Event> stackReceived(Session session, String label, int count)
            throws InterruptedException {
        session.driver().awaitCount("message", labelled(label), count, StackDriver.TIMEOUT);
        Thread.sleep(QUIET);
        return session.driver().lines("message", labelled(label));
    }

    /// {@return every message Parley received on `label`, once at least `count` arrived and [#QUIET] passed after}
    static List<Payload> parleyReceived(Session session, String label, int count) throws InterruptedException {
        session.parley().awaitMessages(label, count, ParleyEnd.TIMEOUT);
        Thread.sleep(QUIET);
        return session.parley().messages(label);
    }

    /// Checks Parley's DTLS role against the answer's `a=setup` and its ICE role against `expectedIce`, and the
    /// stack's reported ICE role against the counterpart.
    void checkRoles(Session session, IceRole expectedIce, String iceJudge) throws Exception {
        var transport = session.parley().transport();
        assertEquals(DtlsState.CONNECTED, transport.dtlsState(), "Parley's DTLS state");
        var expected = session.parleyRole();
        assertEquals(Optional.of(expected), transport.dtlsRole(), "Parley's DTLS role, from the answer's a=setup "
                + Sdp.attribute(session.answer(), "setup").orElse("?"));
        compared(session.id(), "dtls.role", "RFC 5763 5: the answer's a=setup");
        assertEquals(expectedIce.name(), transport.iceRole().name(), "Parley's ICE role (" + iceJudge + ")");
        compared(session.id(), "ice.role", iceJudge);
        if (reportsIceRole()) {
            var stackRole = session.driver().call("stats", "stats").get("iceRole");
            var counterpart = expectedIce == IceRole.CONTROLLING ? "controlled" : "controlling";
            assertEquals(counterpart, stackRole.toLowerCase(Locale.ROOT), "the stack's own ICE role");
            compared(session.id(), "ice.role", label() + ": its own role");
        } else {
            comparisons.notCompared(session.id(), "ice.role", label() + " does not report its ICE role");
        }
    }

    /// Checks that the stack's selected pair is Parley's, seen from the other end: each side's local address,
    /// port and protocol are the other's remote ones.
    void checkSelectedPair(Session session) throws Exception {
        if (!reportsSelectedPair()) {
            comparisons.notCompared(session.id(), "ice.selected-pair", label() + " does not report its selected pair");
            return;
        }
        var stats = session.driver().call("stats", "stats");
        var stackLocal = Candidate.parse(stats.text("local"));
        var stackRemote = Candidate.parse(stats.text("remote"));
        var parleyPair = session.parley().selectedCandidates()
                .orElseThrow(() -> new AssertionError("Parley has no selected pair"));
        if (parleyPair.get(0).tcpType().filter(type -> type == IceTcpType.ACTIVE).isPresent()) {
            // RFC 6544 4.5: an active candidate is signalled, and reported, with port 9, while the stack sees the
            // port the connection left from; the address and protocol still match
            assertEquals(stackRemote.endpointWithoutPort(), Candidate.endpointWithoutPort(parleyPair.get(0)),
                    "Parley's local candidate is the stack's remote one");
            assertEquals(9, parleyPair.get(0).port(), "the port of an active TCP candidate (RFC 6544 4.5)");
        } else {
            assertEquals(stackRemote.endpoint(), Candidate.endpoint(parleyPair.get(0)),
                    "Parley's local candidate is the stack's remote one");
        }
        assertEquals(stackLocal.endpoint(), Candidate.endpoint(parleyPair.get(1)),
                "Parley's remote candidate is the stack's local one");
        compared(session.id(), "ice.selected-pair", label() + ": its selected pair");
    }

    /// Parley creates a channel of `kind` after the connection: the stack must decode Parley's `DATA_CHANNEL_OPEN` as
    /// what Parley was asked for, see the stream id of Parley's DTLS role (RFC 8832 section 6), and both directions
    /// must deliver by the kind's rules.
    void parleyCreates(String id, Offerer offerer, Kind kind) throws Exception {
        try (var session = connected(id, offerer)) {
            var label = "p-" + kind.name();
            var channel = session.parley().createDataChannel(label, kind.init());
            if (kind.negotiatedId().isPresent()) {
                session.driver().call("created", "channel", kind.fields(label));
            } else {
                var announced = session.driver().awaitAny("datachannel", labelled(label), StackDriver.TIMEOUT);
                checkAnnounced(id, kind, announced);
                var sid = announced.number("sid").orElseThrow(() -> new AssertionError("the stack reports no sid"));
                checkParity(id, sid, session.parleyRole(), "Parley's channel");
            }
            assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), label + " did not open on Parley's side");
            awaitStackOpen(session, label);
            exchange(session, label, channel, kind);
        }
    }

    /// The stack creates a channel of `kind`: Parley must report the options the stack was asked for, the stream id
    /// of the stack's role, and both directions must deliver by the kind's rules.
    void stackCreates(String id, Offerer offerer, Kind kind) throws Exception {
        try (var session = connected(id, offerer)) {
            var label = "s-" + kind.name();
            DataChannel channel;
            if (kind.negotiatedId().isPresent()) {
                channel = session.parley().createDataChannel(label, kind.init());
                session.driver().call("created", "channel", kind.fields(label));
            } else {
                session.driver().call("created", "channel", kind.fields(label));
                channel = session.parley().awaitChannel(label);
                assertEquals(kind.ordered(), channel.ordered(), "ordered");
                assertEquals(kind.maxRetransmits().map(OptionalInt::of).orElse(OptionalInt.empty()),
                        channel.maxRetransmits(), "maxRetransmits");
                assertEquals(kind.maxPacketLifeTime().map(Duration::ofMillis), channel.maxPacketLifeTime(),
                        "maxPacketLifeTime");
                assertEquals(kind.protocol(), channel.protocol(), "protocol");
                assertFalse(channel.negotiated(), "an announced channel is not negotiated");
                compared(id, "dcep.decode." + kind.name(), label() + ": what it was asked to announce");
                var sid = channel.id().orElseThrow(() -> new AssertionError("Parley reports no stream id"));
                var stackRole = session.parleyRole() == DtlsRole.CLIENT ? DtlsRole.SERVER : DtlsRole.CLIENT;
                checkParity(id, sid, stackRole, "the stack's channel, as Parley reports it");
            }
            assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), label + " did not open on Parley's side");
            awaitStackOpen(session, label);
            exchange(session, label, channel, kind);
        }
    }

    /// Checks what the stack decoded from Parley's `DATA_CHANNEL_OPEN` against what Parley was asked to announce.
    void checkAnnounced(String id, Kind kind, StackDriver.Event announced) {
        assertEquals(kind.ordered(), announced.flag("ordered"), "ordered, as the stack decoded it");
        assertEquals(kind.maxRetransmits(), announced.number("maxRetransmits"), "maxRetransmits, as the stack "
                + "decoded it");
        assertEquals(kind.maxPacketLifeTime(), announced.number("maxPacketLifeTime"), "maxPacketLifeTime, as the "
                + "stack decoded it");
        assertEquals(kind.protocol(), announced.text("protocol"), "protocol, as the stack decoded it");
        assertFalse(announced.flag("negotiated"), "an announced channel is not negotiated");
        compared(id, "dcep.encode." + kind.name(), label() + ": its DCEP decode");
    }

    /// Checks that an in-band stream id has the parity RFC 8832 section 6 gives the role of the side that opened it:
    /// even for the DTLS client, odd for the server.
    void checkParity(String id, int sid, DtlsRole opener, String what) {
        assertEquals(opener == DtlsRole.CLIENT ? 0 : 1, sid % 2, what + ": stream id " + sid + " opened by the DTLS "
                + opener + " (RFC 8832 6: the client uses even ids, the server odd ones)");
        compared(id, "dcep.stream-id-parity", "RFC 8832 6, the role from the answer's a=setup");
    }

    /// The messages a case sends each way: both kinds, empty ones (RFC 8831 section 6.6 sends them with the empty
    /// PPIDs), one byte, a multi-byte UTF-8 text, and sizes around one SCTP packet and past several.
    static List<Payload> sequence(int salt) {
        return List.of(
                Payload.generated(true, 0, salt), Payload.generated(false, 0, salt + 1),
                Payload.generated(true, 1, salt + 2), Payload.generated(false, 1, salt + 3),
                Payload.text("gr\u00fc\u00dfe \u65e5\u672c " + salt),
                Payload.generated(false, 1199, salt + 4), Payload.generated(true, 1200, salt + 5),
                Payload.generated(false, 1201, salt + 6), Payload.generated(false, 16384, salt + 7),
                Payload.generated(true, 40000, salt + 8), Payload.generated(false, 65536, salt + 9));
    }

    /// Sends [#sequence(int)] both ways on an open channel and checks delivery by the kind's rules: a reliable
    /// ordered channel delivers the exact sequence, a reliable unordered one the same messages in any order, a
    /// partially reliable one a subset without duplicates, in order when ordered (RFC 8831 section 6.1, RFC 3758).
    ///
    /// Both directions are judged on every message that arrived by the end, once [#QUIET] passed after the expected
    /// ones, so a duplicate or an extra that arrives after them is counted.
    void exchange(Session session, String label, DataChannel channel, Kind kind) throws Exception {
        var toStack = sequence(100);
        for (var payload : toStack) {
            ParleyEnd.send(channel, payload);
        }
        if (kind.reliable()) {
            session.driver().awaitCount("message", labelled(label), toStack.size(), StackDriver.TIMEOUT);
        } else {
            Thread.sleep(LOSS_GRACE);
        }
        var toParley = sequence(200);
        for (var payload : toParley) {
            session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text(label)},
                    payload.fields()));
        }
        if (kind.reliable()) {
            session.parley().awaitMessages(label, toParley.size(), ParleyEnd.TIMEOUT);
        } else {
            Thread.sleep(LOSS_GRACE);
        }
        Thread.sleep(QUIET);
        var stackGot = new ArrayList<Payload>();
        for (var event : session.driver().lines("message", labelled(label))) {
            stackGot.add(identify(event, toStack));
        }
        judgeDelivery(toStack, stackGot, kind, "the stack received");
        compared(session.id(), "delivery." + kind.name() + ".parley-to-stack", label() + ": its receive");
        var parleyGot = session.parley().messages(label);
        judgeDelivery(toParley, parleyGot, kind, "Parley received");
        compared(session.id(), "delivery." + kind.name() + ".stack-to-parley", label() + ": what it was asked to "
                + "send");
    }

    /// {@return the payload of `sent` a driver's message line reports, or a description of an unknown one}
    static Payload identify(StackDriver.Event message, List<Payload> sent) {
        for (var payload : sent) {
            if (payload.matches(message)) {
                return payload;
            }
        }
        throw new AssertionError("the stack received a message nobody sent: " + message.fields());
    }

    /// Judges what arrived against what was sent, by the delivery rules of the kind.
    static void judgeDelivery(List<Payload> sent, List<Payload> got, Kind kind, String who) {
        if (kind.reliable() && kind.ordered()) {
            assertEquals(sent, got, who + " (reliable, ordered: the exact sequence)");
            return;
        }
        var counts = new HashMap<Payload, Integer>();
        for (var payload : got) {
            counts.merge(payload, 1, Integer::sum);
        }
        for (var entry : counts.entrySet()) {
            assertEquals(1, entry.getValue(), who + " " + entry.getKey() + " more than once");
            assertTrue(sent.contains(entry.getKey()), who + " " + entry.getKey() + ", which was not sent");
        }
        if (kind.reliable()) {
            assertEquals(new HashSet<>(sent), counts.keySet(), who + " (reliable, unordered: every message)");
        } else if (kind.ordered()) {
            var position = -1;
            for (var payload : got) {
                var index = sent.indexOf(payload);
                assertTrue(index > position, who + " " + payload + " out of order on an ordered channel: " + got);
                position = index;
            }
        }
    }

    /// The closer closes a reliable channel right after sending on it: every message sent before the close arrives
    /// (the reset takes effect after the last TSN sent before it, RFC 6525 section 5.2.2), and both sides reach
    /// `closed` within [#CLOSE_BOUND] (RFC 8831 section 6.7).
    void close(String id, Offerer closer) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var label = "close";
            var channel = session.parley().createDataChannel(label, DataChannelInit.reliable());
            assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), "the channel did not open on Parley's side");
            awaitStackOpen(session, label);
            var burst = new ArrayList<Payload>();
            for (var index = 0; index < 20; index++) {
                burst.add(Payload.generated(index % 2 == 0, 3000 + index, 300 + index));
            }
            if (closer == Offerer.PARLEY) {
                for (var payload : burst) {
                    ParleyEnd.send(channel, payload);
                }
                channel.close();
                var reported = session.driver().awaitCount("message", labelled(label), burst.size(),
                        StackDriver.TIMEOUT);
                var got = new ArrayList<Payload>();
                for (var event : reported) {
                    got.add(identify(event, burst));
                }
                assertEquals(burst, got, "the stack received what Parley sent before closing");
                session.driver().awaitAny("closed", labelled(label), CLOSE_BOUND);
            } else {
                for (var payload : burst) {
                    session.driver().send("send", concat(new String[]{"label", StackDriver.text(label)},
                            payload.fields()));
                }
                session.driver().call("closing", "close", "label", StackDriver.text(label));
                assertEquals(burst, session.parley().awaitMessages(label, burst.size(), ParleyEnd.TIMEOUT),
                        "Parley received what the stack sent before closing");
                session.driver().awaitAny("closed", labelled(label), CLOSE_BOUND);
            }
            assertTrue(channel.awaitClosed(CLOSE_BOUND), "Parley's channel did not close within " + CLOSE_BOUND);
            // Once both sides closed and a quiet period passed, nothing more may have arrived either way
            Thread.sleep(QUIET);
            var stackGot = new ArrayList<Payload>();
            for (var event : session.driver().lines("message", labelled(label))) {
                stackGot.add(identify(event, burst));
            }
            assertEquals(closer == Offerer.PARLEY ? burst : List.of(), stackGot,
                    "everything the stack received on the closed channel");
            assertEquals(closer == Offerer.STACK ? burst : List.of(), session.parley().messages(label),
                    "everything Parley received on the closed channel");
            compared(id, "close." + closer + "-closes", label() + ": its closed event and receive");
        }
    }

    /// A negotiated channel is closed and a new one opened on the same stream id: the new one carries only its own
    /// messages, both ways, and nothing of the old one (RFC 8831 section 6.7: a stream is reused once its reset is
    /// performed; usrsctp may answer a reset "in progress" and perform it later).
    void reopen(String id, Offerer closer) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var kind = new Kind("negotiated", true, Optional.empty(), Optional.empty(), "", Optional.of(5));
            var first = session.parley().createDataChannel("gen-1", kind.init());
            session.driver().call("created", "channel", kind.fields("gen-1"));
            assertTrue(first.awaitOpen(ParleyEnd.TIMEOUT), "gen-1 did not open on Parley's side");
            awaitStackOpen(session, "gen-1");
            // Empty messages carry nothing to tell one generation's from another's, so the old stream sends none
            var old = sequence(400).stream().filter(payload -> payload.data().length > 0).limit(6).toList();
            for (var payload : old) {
                ParleyEnd.send(first, payload);
                session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text("gen-1")},
                        payload.fields()));
            }
            // Both sides hold the old stream's messages before it closes: a send the stack makes while the close
            // crosses it may fail on its side, which is not what this case judges (the reset-crossing cases do)
            awaitStackCount(session, "gen-1", old.size());
            session.parley().awaitMessages("gen-1", old.size(), ParleyEnd.TIMEOUT);
            if (closer == Offerer.PARLEY) {
                first.close();
            } else {
                session.driver().call("closing", "close", "label", StackDriver.text("gen-1"));
            }
            assertTrue(first.awaitClosed(CLOSE_BOUND), "gen-1 did not close on Parley's side");
            session.driver().awaitAny("closed", labelled("gen-1"), CLOSE_BOUND);
            var second = session.parley().createDataChannel("gen-2", kind.init());
            session.driver().call("created", "channel", kind.fields("gen-2"));
            assertTrue(second.awaitOpen(ParleyEnd.TIMEOUT), "gen-2 did not open on Parley's side");
            awaitStackOpen(session, "gen-2");
            var fresh = sequence(500);
            for (var payload : fresh) {
                ParleyEnd.send(second, payload);
            }
            for (var payload : fresh) {
                session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text("gen-2")},
                        payload.fields()));
            }
            var reported = session.driver().awaitCount("message", labelled("gen-2"), fresh.size(),
                    StackDriver.TIMEOUT);
            var stackGot = new ArrayList<Payload>();
            for (var event : reported) {
                stackGot.add(identify(event, fresh));
            }
            assertEquals(fresh, stackGot, "the stack received on the reused stream");
            assertEquals(fresh, session.parley().awaitMessages("gen-2", fresh.size(), ParleyEnd.TIMEOUT),
                    "Parley received on the reused stream");
            Thread.sleep(QUIET);
            assertEquals(fresh.size(), session.driver().lines("message", labelled("gen-2")).size(),
                    "the stack received more on the reused stream than was sent on it");
            assertEquals(fresh, session.parley().messages("gen-2"), "Parley received more on the reused stream");
            compared(id, "reopen." + closer + "-closes", label() + ": its receive on the reused stream");
        }
    }

    /// Parley closes an in-band channel it opened and at once, before the close is done, creates another: the new
    /// channel must not take the stream id of the closing one, which is free again only once its reset is done both
    /// ways (RFC 8831 section 6.7, RFC 6525), as the stack's own `datachannel` reports show, and neither channel may
    /// deliver the other's messages. The case cannot judge, and is skipped with the reason, when the close was done
    /// before the second channel was created.
    void closingStreamNotReused(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var first = session.parley().createDataChannel("closing-1", DataChannelInit.reliable());
            var firstSid = stackSid(session, "closing-1");
            assertTrue(first.awaitOpen(ParleyEnd.TIMEOUT), "closing-1 did not open on Parley's side");
            awaitStackOpen(session, "closing-1");
            var before = Payload.generated(false, 100, 850);
            ParleyEnd.send(first, before);
            awaitStackCount(session, "closing-1", 1);
            first.close();
            var second = session.parley().createDataChannel("closing-2", DataChannelInit.reliable());
            var done = first.readyState() == DataChannelState.CLOSED
                    || session.driver().saw("closed", labelled("closing-1"));
            org.junit.jupiter.api.Assumptions.assumeFalse(done, "closing-1 was closed before closing-2 was created, "
                    + "so its stream id was free again");
            var secondSid = stackSid(session, "closing-2");
            assertTrue(secondSid != firstSid, "closing-2 took stream id " + secondSid + " of closing-1 while closing-1 "
                    + "was still closing (RFC 8831 6.7: a stream is reused once its reset is done), as "
                    + label() + " decoded it");
            compared(id, "dcep.closing-stream-not-reused", label() + ": the stream ids it decoded, RFC 8831 6.7");
            assertTrue(second.awaitOpen(ParleyEnd.TIMEOUT), "closing-2 did not open on Parley's side");
            awaitStackOpen(session, "closing-2");
            var toStack = Payload.generated(false, 100, 851);
            ParleyEnd.send(second, toStack);
            var toParley = Payload.generated(false, 100, 852);
            session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text("closing-2")},
                    toParley.fields()));
            awaitStackCount(session, "closing-2", 1);
            session.parley().awaitMessages("closing-2", 1, ParleyEnd.TIMEOUT);
            assertTrue(first.awaitClosed(CLOSE_BOUND), "closing-1 did not close on Parley's side");
            session.driver().awaitAny("closed", labelled("closing-1"), CLOSE_BOUND);
            Thread.sleep(QUIET);
            var onFirst = session.driver().lines("message", labelled("closing-1"));
            assertEquals(1, onFirst.size(), "the stack received " + onFirst.size() + " messages on closing-1, Parley "
                    + "sent 1 before closing it");
            assertTrue(before.matches(onFirst.getFirst()), "closing-1 delivered " + onFirst.getFirst().fields());
            assertEquals(List.of(), session.parley().messages("closing-1"), "Parley received on closing-1");
            var onSecond = session.driver().lines("message", labelled("closing-2"));
            assertEquals(1, onSecond.size(), "the stack received " + onSecond.size() + " messages on closing-2");
            assertTrue(toStack.matches(onSecond.getFirst()), "closing-2 delivered " + onSecond.getFirst().fields());
            assertEquals(List.of(toParley), session.parley().messages("closing-2"), "Parley received on closing-2");
            compared(id, "delivery.closing-stream", label() + ": its receive on both channels");
        }
    }

    /// 32 in-band channels opened at once by one side: the other sees each with its own stream id, of the opener's
    /// parity, and each delivers its own message.
    void manyChannels(String id, boolean parleyCreates) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var count = 32;
            var ids = new HashSet<Integer>();
            var opener = parleyCreates ? session.parleyRole()
                    : session.parleyRole() == DtlsRole.CLIENT ? DtlsRole.SERVER : DtlsRole.CLIENT;
            var parleyChannels = new HashMap<String, DataChannel>();
            for (var index = 0; index < count; index++) {
                var label = "m-" + index;
                if (parleyCreates) {
                    parleyChannels.put(label, session.parley().createDataChannel(label, DataChannelInit.reliable()));
                } else {
                    session.driver().call("created", "channel", Kind.all().getFirst().fields(label));
                }
            }
            for (var index = 0; index < count; index++) {
                var label = "m-" + index;
                int sid;
                if (parleyCreates) {
                    sid = session.driver().awaitAny("datachannel", labelled(label), StackDriver.TIMEOUT)
                            .number("sid").orElseThrow();
                } else {
                    var channel = session.parley().awaitChannel(label);
                    parleyChannels.put(label, channel);
                    sid = channel.id().orElseThrow();
                }
                assertTrue(ids.add(sid), "stream id " + sid + " used by two channels");
                checkParity(id, sid, opener, label);
            }
            for (var index = 0; index < count; index++) {
                var label = "m-" + index;
                var channel = parleyChannels.get(label);
                assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), label + " did not open on Parley's side");
                awaitStackOpen(session, label);
                ParleyEnd.send(channel, Payload.generated(false, 100, 600 + index));
            }
            for (var index = 0; index < count; index++) {
                var label = "m-" + index;
                var reported = session.driver().awaitCount("message", labelled(label), 1, StackDriver.TIMEOUT);
                assertEquals(1, reported.size(), label + " delivered more than one message");
                assertTrue(Payload.generated(false, 100, 600 + index).matches(reported.getFirst()),
                        label + " delivered another channel's message: " + reported.getFirst().fields());
            }
            Thread.sleep(QUIET);
            for (var index = 0; index < count; index++) {
                var label = "m-" + index;
                assertEquals(1, session.driver().lines("message", labelled(label)).size(),
                        label + " delivered more than one message");
            }
            compared(id, "many-channels." + (parleyCreates ? "parley" : "stack") + "-creates",
                    label() + ": its channels and receive");
        }
    }

    /// Parley sends a message of exactly the stack's own `a=max-message-size` (RFC 8841 section 6.1: 65536 when
    /// absent), capped at [#LARGEST_SENT], which must arrive whole.
    void parleySendsLargest(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var limit = session.stackMaxMessageSize();
            var size = (int) Math.min(LARGEST_SENT, limit.orElse(LARGEST_SENT));
            var channel = session.parley().createDataChannel("large", DataChannelInit.reliable());
            assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), "the channel did not open on Parley's side");
            awaitStackOpen(session, "large");
            var largest = Payload.generated(false, size, 700);
            ParleyEnd.send(channel, largest);
            var reported = stackReceived(session, "large", 1);
            assertEquals(1, reported.size(), "the stack received " + reported.size() + " messages, Parley sent 1");
            assertTrue(largest.matches(reported.getFirst()), "the stack received " + reported.getFirst().fields()
                    + ", Parley sent " + largest);
            compared(id, "max-message-size.at-limit", label() + ": its receive of its own a=max-message-size");
        }
    }

    /// The stack's description reaches Parley with its `a=max-message-size` lowered to at most
    /// [#LOWERED_MAX_MESSAGE_SIZE]: Parley sends a message of exactly that size, which must arrive whole, and refuses
    /// one byte more, which must never reach the stack (RFC 8841 section 6.1; the W3C `send()` throws a `TypeError`
    /// for a message larger than the peer's maximum). The stack itself accepts more, so only Parley's own check keeps
    /// the larger message off the wire.
    void parleySendsPastLimit(String id, Offerer offerer) throws Exception {
        var signalling = new Signalling(UnaryOperator.identity(), PeerStackInterop::lowerMaxMessageSize);
        try (var session = connected(id, offerer, UnaryOperator.identity(), List.of(), signalling)) {
            var limit = session.stackMaxMessageSize()
                    .orElseThrow(() -> new AssertionError("the lowered description has no limit"));
            assertTrue(limit > 0 && limit <= LOWERED_MAX_MESSAGE_SIZE, "the lowered a=max-message-size: " + limit);
            var channel = session.parley().createDataChannel("large", DataChannelInit.reliable());
            assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), "the channel did not open on Parley's side");
            awaitStackOpen(session, "large");
            var largest = Payload.generated(false, limit, 703);
            ParleyEnd.send(channel, largest);
            awaitStackCount(session, "large", 1);
            var tooLarge = Payload.generated(false, limit + 1, 704);
            assertThrows(IllegalArgumentException.class, () -> ParleyEnd.send(channel, tooLarge),
                    "Parley sent " + (limit + 1) + " bytes to a peer whose a=max-message-size is " + limit
                            + " (RFC 8841 6.1)");
            Thread.sleep(QUIET);
            var reported = session.driver().lines("message", labelled("large"));
            assertEquals(1, reported.size(), "the stack received " + reported.size() + " messages, of which Parley "
                    + "was allowed to send 1");
            assertTrue(largest.matches(reported.getFirst()), "the stack received " + reported.getFirst().fields()
                    + ", Parley sent " + largest);
            compared(id, "max-message-size.past-limit", "RFC 8841 6.1, the lowered a=max-message-size");
        }
    }

    /// {@return `sdp` with its `a=max-message-size` lowered to at most [#LOWERED_MAX_MESSAGE_SIZE]: its own value
    /// (65536 when absent, RFC 8841 section 6.1; `0`, no limit) when that is lower}
    static String lowerMaxMessageSize(String sdp) {
        var own = Sdp.attribute(sdp, "max-message-size").map(Long::parseLong).orElse(RFC_8841_DEFAULT_MAX_MESSAGE_SIZE);
        var lowered = own == 0 ? LOWERED_MAX_MESSAGE_SIZE : Math.min(own, LOWERED_MAX_MESSAGE_SIZE);
        return Sdp.withAttribute(sdp, "max-message-size", String.valueOf(lowered));
    }

    /// Waits until the stack reports at least `count` messages on `label`.
    static void awaitStackCount(Session session, String label, int count) {
        session.driver().awaitCount("message", labelled(label), count, StackDriver.TIMEOUT);
    }

    /// The stack sends a message of Parley's announced `a=max-message-size`, capped at [#LARGEST_SENT]: Parley must
    /// accept what it announced (RFC 8841 section 6.1).
    void stackSendsLargest(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var announced = Sdp.attribute(session.parleyDescription(), "max-message-size")
                    .map(Long::parseLong).orElse(RFC_8841_DEFAULT_MAX_MESSAGE_SIZE);
            var size = (int) (announced == 0 ? LARGEST_SENT : Math.min(LARGEST_SENT, announced));
            var channel = session.parley().createDataChannel("large", DataChannelInit.reliable());
            assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), "the channel did not open on Parley's side");
            awaitStackOpen(session, "large");
            var largest = Payload.generated(false, size, 702);
            session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text("large")},
                    largest.fields()));
            assertEquals(List.of(largest), parleyReceived(session, "large", 1),
                    "Parley received the largest message it announced");
            compared(id, "max-message-size.announced", "RFC 8841 6.1, Parley's own a=max-message-size");
        }
    }

    /// The stack's description reaches Parley with its `a=fingerprint` altered by `tamper`: the certificate the stack
    /// presents no longer matches, so Parley must end the DTLS handshake and never connect (RFC 5763 section 6.7.1,
    /// RFC 8122 section 5: the whole fingerprint, hash function and every byte, must match), and the stack must never
    /// see a channel open.
    ///
    /// A fingerprint whose hash function or length changed may be refused with the description already, which
    /// `setRemoteDescription` reports as the W3C `InvalidAccessError` or `OperationError`; one whose bytes changed is
    /// well formed and must be accepted with it, since only the handshake can tell it from the right one.
    void fingerprintMismatch(String id, Offerer offerer, Sdp.Tamper tamper) throws Exception {
        var driver = StackDriver.start(stack(), id, arguments());
        try (driver; var parley = ParleyEnd.create(refusing(configuration()).build())) {
            DataChannel setup = null;
            RuntimeException refusal = null;
            try {
                if (offerer == Offerer.PARLEY) {
                    setup = parley.createDataChannel("setup", DataChannelInit.reliable());
                    var offer = parley.offer();
                    var answer = driver.call("answer", "answer", "sdp", StackDriver.text(offer)).text("sdp");
                    parley.accept(Sdp.alterFingerprint(answer, tamper));
                } else {
                    driver.call("created", "channel", Kind.all().getFirst().fields("setup"));
                    var offer = driver.call("offer", "offer").text("sdp");
                    var answer = parley.answer(Sdp.alterFingerprint(offer, tamper));
                    driver.call("accepted", "accept", "sdp", StackDriver.text(answer));
                }
            } catch (IllegalStateException | IllegalArgumentException refused) {
                refusal = refused;
            }
            var wellFormed = tamper == Sdp.Tamper.FIRST_BYTE || tamper == Sdp.Tamper.MIDDLE_BYTE
                    || tamper == Sdp.Tamper.LAST_BYTE;
            if (refusal != null && wellFormed) {
                throw new AssertionError("Parley refused a description whose fingerprint is well formed (" + tamper
                        + "); only the handshake can tell it from the certificate's", refusal);
            }
            if (refusal == null) {
                awaitRefusalOutcome(parley);
            }
            assertFalse(parley.raised(PeerConnectionEvent.ConnectionStateChanged.class,
                    event -> event.state() == PeerConnectionState.CONNECTED),
                    "Parley connected to a peer whose certificate does not match its a=fingerprint (" + tamper + ")");
            if (setup != null) {
                assertFalse(openedWithin(setup, Duration.ofSeconds(1)), "Parley's setup channel opened");
            }
            assertFalse(parley.raised(PeerConnectionEvent.RemoteDataChannel.class, event -> true),
                    "Parley saw the stack's channel");
            assertFalse(driver.saw("open", labelled("setup")), "the stack saw the setup channel open");
            compared(id, "dtls.fingerprint-mismatch." + tamper, refusal == null ? "RFC 5763 6.7.1, RFC 8122 5"
                    : "RFC 8122 5, refused with the description");
        }
    }

    /// Parley offering only DTLS 1.2 connects and reports the version number of RFC 6347 section 4.1, `FEFD`.
    void dtls12Only(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY, builder -> builder.dtlsVersions(Set.of(DtlsVersion.DTLS_1_2)),
                List.of())) {
            exchangeOnSetup(session);
            var version = session.parley().transport().tlsVersion()
                    .orElseThrow(() -> new AssertionError("Parley reports no tlsVersion"));
            assertEquals("FEFD", version.toUpperCase(Locale.ROOT), "tlsVersion (RFC 6347 4.1: DTLS 1.2 is 0xFEFD)");
            compared(id, "dtls.version", "RFC 6347 4.1, the only version offered");
        }
    }

    /// {@return whether `channel` opened within `timeout`; a channel that closed without opening did not}
    static boolean openedWithin(DataChannel channel, Duration timeout) throws InterruptedException {
        try {
            return channel.awaitOpen(timeout);
        } catch (java.nio.channels.ClosedChannelException closed) {
            return false;
        } catch (java.io.IOException failure) {
            return false;
        }
    }

    /// Waits until the stack reports `label` open.
    static void awaitStackOpen(Session session, String label) {
        session.driver().awaitAny("open", labelled(label), StackDriver.TIMEOUT);
    }

    /// {@return a filter of driver lines whose `label` field is `label`}
    static java.util.function.Predicate<StackDriver.Event> labelled(String label) {
        return event -> event.raw("label").isPresent() && event.text("label").equals(label);
    }

    /// {@return the two arrays one after the other}
    static String[] concat(String[] first, String[] second) {
        var result = new String[first.length + second.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    /// A candidate as a driver reports it: `type,protocol,tcptype,address,port`.
    ///
    /// @param type     the candidate type
    /// @param protocol `udp` or `tcp`
    /// @param tcpType  `active`, `passive`, `so` or `-`
    /// @param address  the address
    /// @param port     the port
    record Candidate(String type, String protocol, String tcpType, String address, int port) {
        static Candidate parse(String text) {
            var cells = text.split(",", -1);
            if (cells.length != 5) {
                throw new AssertionError("a candidate is type,protocol,tcptype,address,port: " + text);
            }
            return new Candidate(cells[0], cells[1].toLowerCase(Locale.ROOT), cells[2], cells[3],
                    Integer.parseInt(cells[4]));
        }

        /// {@return the address, port and protocol}
        String endpoint() {
            return normalise(address) + ":" + port + "/" + protocol;
        }

        /// {@return the address and protocol}
        String endpointWithoutPort() {
            return normalise(address) + "/" + protocol;
        }

        /// {@return the address and protocol of one of Parley's candidates}
        static String endpointWithoutPort(IceCandidateStats candidate) {
            return normalise(candidate.address().orElse("?")) + "/"
                    + candidate.protocol().name().toLowerCase(Locale.ROOT);
        }

        /// {@return the address, port and protocol of one of Parley's candidates}
        static String endpoint(IceCandidateStats candidate) {
            return normalise(candidate.address().orElse("?")) + ":" + candidate.port() + "/"
                    + candidate.protocol().name().toLowerCase(Locale.ROOT);
        }

        private static String normalise(String address) {
            try {
                return java.net.InetAddress.ofLiteral(address).getHostAddress();
            } catch (IllegalArgumentException notLiteral) {
                return address;
            }
        }
    }
}
