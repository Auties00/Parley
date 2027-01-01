package com.github.auties00.parley.stacks;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.transport.UdpPath;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.TestInstance;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Parley's SCTP association and data channel protocol against pion/sctp and pion/datachannel directly, over one UDP
/// socket each on the loopback interface, without ICE or DTLS, in both roles: pion as the side that sends the INIT
/// and opens even stream ids, and as the side that waits for it.
///
/// pion reports what it decoded from each `DATA_CHANNEL_OPEN` Parley sent: the channel type and its reliability
/// parameter (RFC 8832 section 5.1), the label, the protocol and the priority, which must be the value the W3C
/// priority API assigns to the priority Parley was given. In the other direction Parley must report what pion was
/// asked to announce. Messages go both ways by the delivery rules of [PeerStackInterop].
///
/// The packets are plain SCTP here, so the loss cases run the association through an [SctpRelay] that drops chosen
/// DATA chunks and read both ends' packets with [SctpReading]: Parley's retransmissions and FORWARD TSNs
/// (I-FORWARD-TSNs once I-DATA is negotiated, RFC 8260) are judged by the partial reliability policies of RFC 3758 and
/// RFC 7496, and its delivery by pion's receive. Each case names the comparisons it must make, and one it did not make fails it.
@Tag("stacks")
@DisplayName("SCTP and DCEP against pion over UDP")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PionSctpInteropTest {
    /// The SCTP port both ends use, the one pion/sctp always uses and Parley's default.
    private static final int PORT = 5000;

    /// The `DATA_CHANNEL_OPEN` priority of each W3C priority: very-low 128, low 256, medium 512, high 1024 (WebRTC
    /// Priority Control API, RFC 8831 section 6.4).
    private static final Map<Priority, Integer> WIRE_PRIORITY = Map.of(Priority.VERY_LOW, 128, Priority.LOW, 256,
            Priority.MEDIUM, 512, Priority.HIGH, 1024);

    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    private final CaseLedger ledger = new CaseLedger("stacks-pion-sctp");
    private final Comparisons comparisons = new Comparisons("pion-sctp");

    /// The labels of the channels the pending cases create before the association starts.
    private static final List<String> PENDING = List.of("pending-0", "pending-1", "pending-2");

    /// A running association.
    ///
    /// @param driver     pion
    /// @param path       Parley's UDP socket
    /// @param sctp       Parley's association
    /// @param parleyRole the role whose stream-id parity Parley uses
    /// @param pending    the channels created before the association started, by label
    /// @param relay      the relay every datagram crosses, when the case makes loss
    record Association(StackDriver driver, UdpPath path, SctpTransport sctp, DtlsRole parleyRole,
                       Map<String, DataChannel> pending, Optional<SctpRelay> relay) implements AutoCloseable {
        @Override
        public void close() {
            sctp.close();
            path.close();
            driver.close();
            relay.ifPresent(SctpRelay::close);
        }
    }

    @FunctionalInterface
    interface Body {
        void run(String id, Association association) throws Exception;
    }

    @TestFactory
    Stream<DynamicTest> cases() {
        var cases = new ArrayList<DynamicTest>();
        for (var pionRole : List.of("client", "server")) {
            var suffix = "/pion-" + pionRole;
            cases.add(test("connect" + suffix, pionRole, Set.of("sctp.association"), (id, association) -> {
                assertEquals(SctpTransportState.CONNECTED, association.sctp().state(), "Parley's association");
                comparisons.compared(id, "sctp.association", "pion/sctp: its established state");
            }));
            for (var kind : PeerStackInterop.Kind.all()) {
                if (kind.negotiatedId().isPresent()) {
                    continue;
                }
                cases.add(test("parley-opens/" + kind.name() + suffix, pionRole, openRows(kind, Priority.LOW, true),
                        (id, association) -> parleyOpens(id, association, kind, Priority.LOW)));
                cases.add(test("pion-opens/" + kind.name() + suffix, pionRole, openRows(kind, Priority.LOW, false),
                        (id, association) -> pionOpens(id, association, kind, 256, Priority.LOW)));
            }
            for (var priority : Priority.values()) {
                var reliable = PeerStackInterop.Kind.all().getFirst();
                cases.add(test("parley-priority/" + priority.value() + suffix, pionRole,
                        openRows(reliable, priority, true),
                        (id, association) -> parleyOpens(id, association, reliable, priority)));
                cases.add(test("pion-priority/" + priority.value() + suffix, pionRole,
                        openRows(reliable, priority, false),
                        (id, association) -> pionOpens(id, association, reliable, WIRE_PRIORITY.get(priority),
                                priority)));
            }
            cases.add(test("close/parley-closes" + suffix, pionRole, Set.of("close.parley-closes"),
                    (id, association) -> close(id, association, true)));
            cases.add(test("close/pion-closes" + suffix, pionRole, Set.of("close.pion-closes"),
                    (id, association) -> close(id, association, false)));
            var pendingRows = Set.of("dcep.stream-id-parity.pending", "delivery.pending");
            cases.add(test("pending-opens" + suffix, pionRole, PENDING, false, false, pendingRows,
                    this::pendingOpens));
            cases.add(test("pending-opens/role-changed" + suffix, pionRole, PENDING, true, false, pendingRows,
                    this::pendingOpens));
            for (var kind : LOSS_KINDS) {
                cases.add(test("loss/parley-sends/" + kind.name() + suffix, pionRole, List.of(), false, true,
                        Set.of("sctp.loss." + kind.name() + ".parley-sends",
                                "delivery.loss." + kind.name() + ".parley-to-pion"),
                        (id, association) -> parleySendsThroughLoss(id, association, kind)));
                var pionSends = "loss/pion-sends/" + kind.name() + suffix;
                if (kind.maxPacketLifeTime().isPresent()) {
                    ledger.reject(pionSends, PION_TIMED_RELIABILITY);
                    continue;
                }
                cases.add(test(pionSends, pionRole, List.of(), false, true,
                        Set.of("delivery.loss." + kind.name() + ".pion-to-parley"),
                        (id, association) -> pionSendsThroughLoss(id, association, kind)));
            }
        }
        return cases.stream();
    }

    @AfterAll
    void account() {
        comparisons.write();
        var ran = ledger.count(CaseLedger.Verdict.PASSED) + ledger.count(CaseLedger.Verdict.FAILED)
                + ledger.count(CaseLedger.Verdict.FLAKY);
        if (Stack.required() || ran > 0) {
            ledger.verify();
        }
    }

    private DynamicTest test(String id, String pionRole, Set<String> required, Body body) {
        return test(id, pionRole, List.of(), false, false, required, body);
    }

    /// {@return a planned case on an association opened by [#open(String, String, List, boolean, boolean)], which
    /// fails unless it made every comparison of `required`}
    private DynamicTest test(String id, String pionRole, List<String> pending, boolean roleChanged, boolean relayed,
                             Set<String> required, Body body) {
        return ledger.test(id, () -> {
            try (var association = open(id, pionRole, pending, roleChanged, relayed)) {
                body.run(id, association);
            }
            var missing = comparisons.missing(id, required);
            if (!missing.isEmpty()) {
                throw new AssertionError("the case did not compare " + missing + ", which it must: it judged nothing "
                        + "there");
            }
        });
    }

    /// {@return the comparisons an open case must make: the DCEP rows of `kind` and `priority`, the stream-id parity
    /// and delivery both ways}
    private static Set<String> openRows(PeerStackInterop.Kind kind, Priority priority, boolean parleyOpens) {
        var direction = parleyOpens ? "dcep.encode." : "dcep.decode.";
        return Set.of(direction + kind.name(), direction + "priority." + priority.value(), "dcep.stream-id-parity",
                "delivery." + kind.name() + ".parley-to-pion", "delivery." + kind.name() + ".pion-to-parley");
    }

    /// Opens Parley's association to a pion association in `pionRole`, creating the reliable in-band channels
    /// `pending` before it starts, and waits until both are established.
    ///
    /// With `roleChanged`, a description first gives Parley the other DTLS role (`negotiate`), so the pending channels
    /// get stream ids of that role's parity, and the association then starts in the role pion's makes it take, as a
    /// renegotiation before the transport connects would leave it. With `relayed`, every datagram crosses an
    /// [SctpRelay], which drops nothing until the case gives it a rule.
    private Association open(String id, String pionRole, List<String> pending, boolean roleChanged, boolean relayed)
            throws Exception {
        var path = UdpPath.open(NetworkStack.system(Thread.ofVirtual().name("stacks-sctp-", 0).factory()),
                new InetSocketAddress(LOOPBACK, 0), false);
        StackDriver driver = null;
        SctpTransport sctp = null;
        SctpRelay relay = null;
        try {
            var parleyAddress = new InetSocketAddress(LOOPBACK, path.localAddress().getPort());
            if (relayed) {
                relay = SctpRelay.open(parleyAddress);
            }
            var remote = relay != null ? relay.peerFacing() : parleyAddress;
            driver = StackDriver.start(Stack.PION_SCTP, id, List.of("-mode", "sctp", "-remote",
                    LOOPBACK.getHostAddress() + ":" + remote.getPort(), "-role", pionRole));
            var pion = new InetSocketAddress(LOOPBACK, Integer.parseInt(driver.ready().get("port")));
            if (relay != null) {
                relay.peer(pion);
                path.connect(relay.parleyFacing());
            } else {
                path.connect(pion);
            }
            sctp = SctpTransport.overDatagrams(path, SctpConfig.defaults());
            var parleyRole = pionRole.equals("client") ? DtlsRole.SERVER : DtlsRole.CLIENT;
            if (roleChanged) {
                sctp.negotiate(parleyRole == DtlsRole.CLIENT ? DtlsRole.SERVER : DtlsRole.CLIENT);
            }
            var created = new java.util.LinkedHashMap<String, DataChannel>();
            for (var label : pending) {
                created.put(label, sctp.createDataChannel(label, PeerStackInterop.Kind.all().getFirst().init()));
            }
            sctp.start(parleyRole, PORT, StackDriver.TIMEOUT);
            driver.awaitAny("state", event -> event.raw("sctp").filter("established"::equals).isPresent(),
                    StackDriver.TIMEOUT);
            return new Association(driver, path, sctp, parleyRole, Map.copyOf(created), Optional.ofNullable(relay));
        } catch (Throwable failure) {
            if (sctp != null) {
                sctp.close();
            }
            path.close();
            if (driver != null) {
                driver.close();
            }
            if (relay != null) {
                relay.close();
            }
            throw failure;
        }
    }

    /// Parley opens a channel of `kind` and `priority`: pion must decode its OPEN as the channel type of RFC 8832
    /// section 5.1, the reliability parameter, label, protocol and wire priority Parley was given, on a stream id of
    /// Parley's parity, and messages must go both ways.
    private void parleyOpens(String id, Association association, PeerStackInterop.Kind kind, Priority priority)
            throws Exception {
        var label = "p-" + kind.name() + "-" + priority.value();
        var channel = association.sctp().createDataChannel(label, kind.init().withPriority(priority));
        var announced = association.driver().awaitAny("datachannel", PeerStackInterop.labelled(label),
                StackDriver.TIMEOUT);
        assertEquals(channelType(kind), Integer.parseInt(announced.get("type")),
                "the channel type pion decoded (RFC 8832 5.1)");
        assertEquals(kind.ordered(), announced.flag("ordered"), "ordered, as pion decoded it");
        assertEquals(kind.maxRetransmits(), announced.number("maxRetransmits"), "maxRetransmits, as pion decoded it");
        assertEquals(kind.maxPacketLifeTime(), announced.number("maxPacketLifeTime"),
                "maxPacketLifeTime, as pion decoded it");
        assertEquals(kind.protocol(), announced.text("protocol"), "protocol, as pion decoded it");
        assertEquals(WIRE_PRIORITY.get(priority), Integer.parseInt(announced.get("priority")),
                "the priority pion decoded for " + priority.value());
        comparisons.compared(id, "dcep.encode." + kind.name(), "pion/datachannel: its DCEP decode, RFC 8832 5.1");
        comparisons.compared(id, "dcep.encode.priority." + priority.value(),
                "pion/datachannel: its DCEP decode, W3C priority values");
        var sid = announced.number("sid").orElseThrow();
        assertEquals(association.parleyRole() == DtlsRole.CLIENT ? 0 : 1, sid % 2,
                "stream id " + sid + " of Parley's role " + association.parleyRole() + " (RFC 8832 6)");
        comparisons.compared(id, "dcep.stream-id-parity", "RFC 8832 6, pion's role");
        assertTrue(channel.awaitOpen(StackDriver.TIMEOUT), label + " did not open: pion sent no ACK");
        exchange(id, association, label, channel, kind);
    }

    /// pion opens a channel of `kind` with the wire priority `wirePriority`: Parley must report what pion was asked to
    /// announce, `priority` included, and messages must go both ways.
    private void pionOpens(String id, Association association, PeerStackInterop.Kind kind, int wirePriority,
                           Priority priority) throws Exception {
        var label = "s-" + kind.name() + "-" + wirePriority;
        var fields = new ArrayList<>(List.of(kind.fields(label)));
        fields.addAll(List.of("priority", String.valueOf(wirePriority)));
        association.driver().call("created", "channel", fields.toArray(String[]::new));
        var channel = association.sctp().acceptDataChannel(StackDriver.TIMEOUT)
                .orElseThrow(() -> new AssertionError("Parley accepted no channel pion opened"));
        assertEquals(label, channel.label(), "label");
        assertEquals(kind.ordered(), channel.ordered(), "ordered");
        assertEquals(kind.maxRetransmits().map(OptionalInt::of).orElse(OptionalInt.empty()), channel.maxRetransmits(),
                "maxRetransmits");
        assertEquals(kind.maxPacketLifeTime().map(Duration::ofMillis), channel.maxPacketLifeTime(),
                "maxPacketLifeTime");
        assertEquals(kind.protocol(), channel.protocol(), "protocol");
        assertEquals(priority, channel.priority(), "the priority of wire value " + wirePriority);
        assertFalse(channel.negotiated(), "an announced channel is not negotiated");
        comparisons.compared(id, "dcep.decode." + kind.name(), "pion/datachannel: what it was asked to announce");
        comparisons.compared(id, "dcep.decode.priority." + priority.value(), "W3C priority values");
        var sid = channel.id().orElseThrow();
        assertEquals(association.parleyRole() == DtlsRole.CLIENT ? 1 : 0, sid % 2,
                "stream id " + sid + " of pion's role (RFC 8832 6)");
        comparisons.compared(id, "dcep.stream-id-parity", "RFC 8832 6, pion's role");
        assertTrue(channel.awaitOpen(StackDriver.TIMEOUT), label + " did not open on Parley's side");
        exchange(id, association, label, channel, kind);
    }

    /// Sends [PeerStackInterop#sequence(int)] both ways and judges delivery by the kind's rules.
    private void exchange(String id, Association association, String label, DataChannel channel,
                          PeerStackInterop.Kind kind) throws Exception {
        var reader = ChannelReader.start(channel);
        var toPion = PeerStackInterop.sequence(100);
        for (var payload : toPion) {
            ParleyEnd.send(channel, payload);
        }
        if (kind.reliable()) {
            association.driver().awaitCount("message", PeerStackInterop.labelled(label), toPion.size(),
                    StackDriver.TIMEOUT);
        } else {
            Thread.sleep(PeerStackInterop.LOSS_GRACE);
        }
        var toParley = PeerStackInterop.sequence(200);
        for (var payload : toParley) {
            association.driver().call("sent", "send", PeerStackInterop.concat(new String[]{"label",
                    StackDriver.text(label)}, payload.fields()));
        }
        if (kind.reliable()) {
            reader.await(toParley.size(), StackDriver.TIMEOUT);
        } else {
            Thread.sleep(PeerStackInterop.LOSS_GRACE);
        }
        // Both directions are judged on everything that arrived once a quiet period passed after the expected
        // messages, so a late duplicate or extra is counted
        Thread.sleep(PeerStackInterop.QUIET);
        var pionGot = new ArrayList<Payload>();
        for (var event : association.driver().lines("message", PeerStackInterop.labelled(label))) {
            pionGot.add(PeerStackInterop.identify(event, toPion));
        }
        PeerStackInterop.judgeDelivery(toPion, pionGot, kind, "pion received");
        comparisons.compared(id, "delivery." + kind.name() + ".parley-to-pion", "pion/sctp: its receive");
        var parleyGot = reader.messages();
        PeerStackInterop.judgeDelivery(toParley, parleyGot, kind, "Parley received");
        comparisons.compared(id, "delivery." + kind.name() + ".pion-to-parley", "pion/sctp: what it was asked to send");
    }

    /// A reliable channel closed by one side right after a burst: the burst arrives whole and both sides close
    /// (RFC 6525 section 5.2.2, RFC 8831 section 6.7).
    private void close(String id, Association association, boolean parleyCloses) throws Exception {
        var label = "close";
        var channel = association.sctp().createDataChannel(label, PeerStackInterop.Kind.all().getFirst().init());
        association.driver().awaitAny("datachannel", PeerStackInterop.labelled(label), StackDriver.TIMEOUT);
        assertTrue(channel.awaitOpen(StackDriver.TIMEOUT), "the channel did not open");
        var reader = ChannelReader.start(channel);
        var burst = new ArrayList<Payload>();
        for (var index = 0; index < 20; index++) {
            burst.add(Payload.generated(index % 2 == 0, 3000 + index, 300 + index));
        }
        if (parleyCloses) {
            for (var payload : burst) {
                ParleyEnd.send(channel, payload);
            }
            channel.close();
            var reported = association.driver().awaitCount("message", PeerStackInterop.labelled(label), burst.size(),
                    StackDriver.TIMEOUT);
            var got = new ArrayList<Payload>();
            for (var event : reported) {
                got.add(PeerStackInterop.identify(event, burst));
            }
            assertEquals(burst, got, "pion received what Parley sent before closing");
        } else {
            for (var payload : burst) {
                association.driver().send("send", PeerStackInterop.concat(new String[]{"label",
                        StackDriver.text(label)}, payload.fields()));
            }
            association.driver().call("closing", "close", "label", StackDriver.text(label));
            assertEquals(burst, reader.await(burst.size(), StackDriver.TIMEOUT),
                    "Parley received what pion sent before closing");
        }
        association.driver().awaitAny("closed", PeerStackInterop.labelled(label), PeerStackInterop.CLOSE_BOUND);
        assertTrue(channel.awaitClosed(PeerStackInterop.CLOSE_BOUND), "Parley's channel did not close");
        assertEquals(Optional.of("closed"), reader.awaitEnding(StackDriver.TIMEOUT),
                "Parley's reading ended otherwise than by the close");
        // Once both sides closed and a quiet period passed, nothing more may have arrived either way
        Thread.sleep(PeerStackInterop.QUIET);
        var pionGot = new ArrayList<Payload>();
        for (var event : association.driver().lines("message", PeerStackInterop.labelled(label))) {
            pionGot.add(PeerStackInterop.identify(event, burst));
        }
        assertEquals(parleyCloses ? burst : List.of(), pionGot, "everything pion received on the closed channel");
        assertEquals(parleyCloses ? List.of() : burst, reader.messages(),
                "everything Parley received on the closed channel");
        comparisons.compared(id, "close." + (parleyCloses ? "parley" : "pion") + "-closes",
                "pion/sctp: its receive and stream reset");
    }

    /// The channels Parley created before the association started open once it is established, each on a stream id of
    /// its own of the parity RFC 8832 section 6 gives Parley's role, as pion decodes them, and each carries its own
    /// message.
    private void pendingOpens(String id, Association association) throws Exception {
        var sids = new java.util.HashSet<Integer>();
        for (var label : PENDING) {
            var announced = association.driver().awaitAny("datachannel", PeerStackInterop.labelled(label),
                    StackDriver.TIMEOUT);
            var sid = announced.number("sid").orElseThrow(() -> new AssertionError("pion reports no sid for "
                    + label));
            assertTrue(sids.add(sid), "stream id " + sid + " used by two pending channels");
            assertEquals(association.parleyRole() == DtlsRole.CLIENT ? 0 : 1, sid % 2,
                    "stream id " + sid + " of " + label + ", created before the association started with Parley's "
                            + "role " + association.parleyRole() + " (RFC 8832 6)");
        }
        comparisons.compared(id, "dcep.stream-id-parity.pending", "RFC 8832 6, pion's role");
        for (var index = 0; index < PENDING.size(); index++) {
            var channel = association.pending().get(PENDING.get(index));
            assertTrue(channel.awaitOpen(StackDriver.TIMEOUT), PENDING.get(index) + " did not open: pion sent no ACK");
            ParleyEnd.send(channel, Payload.generated(false, 100, 800 + index));
        }
        for (var label : PENDING) {
            association.driver().awaitCount("message", PeerStackInterop.labelled(label), 1, StackDriver.TIMEOUT);
        }
        Thread.sleep(PeerStackInterop.QUIET);
        for (var index = 0; index < PENDING.size(); index++) {
            var label = PENDING.get(index);
            var reported = association.driver().lines("message", PeerStackInterop.labelled(label));
            assertEquals(1, reported.size(), label + " delivered " + reported.size() + " messages, Parley sent 1");
            assertTrue(Payload.generated(false, 100, 800 + index).matches(reported.getFirst()),
                    label + " delivered another channel's message: " + reported.getFirst().fields());
        }
        comparisons.compared(id, "delivery.pending", "pion/sctp: its receive");
    }

    /// The kinds the loss cases run: reliable, and the three partially reliable kinds of
    /// [PeerStackInterop.Kind#all()], one per PR-SCTP policy and ordering.
    private static final List<PeerStackInterop.Kind> LOSS_KINDS = PeerStackInterop.Kind.all().stream()
            .filter(kind -> kind.negotiatedId().isEmpty() && kind.protocol().isEmpty()
                    && !kind.name().equals("unordered"))
            .toList();

    /// Why pion cannot send through loss on a channel with a lifetime: the pinned pion/sctp (v1.12.4) never abandons
    /// such a message. Between two pion associations through an [SctpRelay] that dropped every transmission of one
    /// message on a channel with a 3000 ms lifetime, pion sent it again at 3.1 s, 7.1 s and 15.1 s and sent no
    /// I-FORWARD-TSN within 20 s, where on a channel limited to 3 retransmissions it sent four and then skipped it.
    private static final String PION_TIMED_RELIABILITY = "pion/sctp v1.12.4 never abandons a message whose lifetime "
            + "ran out (observed: a dropped message with a 3000 ms lifetime resent at 3.1, 7.1 and 15.1 s, no "
            + "I-FORWARD-TSN), so it cannot drive Parley's receive of a skipped timed message";

    /// The positions, in [#lossMessages(int)], of the messages the relay drops: two, so the second is abandoned after
    /// the first, in the middle of the sequence, so messages follow each.
    private static final List<Integer> DOOMED = List.of(5, 17);

    /// How long a loss case waits for the sender to skip past the abandoned messages with a FORWARD TSN: a liveness
    /// bound on the loopback interface, where the retransmission timer (RFC 9260 section 6.3) fires within seconds.
    private static final Duration FORWARD_BOUND = Duration.ofSeconds(30);

    /// How late after its lifetime a transmission of a message is still taken as sent within it: the scheduling of
    /// the sender's timer thread, the relay's thread and the test's, which on a loaded runner wake up late by tens of
    /// milliseconds; not an RFC value.
    private static final Duration LIFETIME_SLACK = Duration.ofMillis(250);

    /// {@return the messages of a loss case: thirty binary messages of 200 bytes each, which RFC 9260 section 6.9
    /// never fragments on any path, so each is one DATA or I-DATA chunk the relay can recognise by its user data}
    private static List<Payload> lossMessages(int salt) {
        var result = new ArrayList<Payload>();
        for (var index = 0; index < 30; index++) {
            result.add(Payload.generated(false, 200, salt + index));
        }
        return List.copyOf(result);
    }

    /// Drops every packet of one direction that carries a DATA or I-DATA chunk whose user data is a doomed message:
    /// every transmission of it when `always`, else only the first.
    private static final class Doom implements SctpRelay.Rule {
        private final boolean fromParley;
        private final List<byte[]> doomed;
        private final boolean always;
        private final java.util.Set<Integer> droppedOnce = java.util.concurrent.ConcurrentHashMap.newKeySet();

        Doom(boolean fromParley, List<byte[]> doomed, boolean always) {
            this.fromParley = fromParley;
            this.doomed = doomed;
            this.always = always;
        }

        @Override
        public boolean drop(boolean from, byte[] packet) {
            if (from != fromParley) {
                return false;
            }
            List<SctpReading.Data> chunks;
            try {
                chunks = SctpReading.dataChunks(packet);
            } catch (AssertionError malformed) {
                return false;
            }
            for (var chunk : chunks) {
                for (var index = 0; index < doomed.size(); index++) {
                    if (java.util.Arrays.equals(chunk.userData(), doomed.get(index))
                            && (always || droppedOnce.add(index))) {
                        return true;
                    }
                }
            }
            return false;
        }
    }

    /// What the wire shows of one message: its TSN and when each transmission of it reached the relay.
    ///
    /// @param tsn   the TSN of the DATA or I-DATA chunk that carried it whole
    /// @param nanos the [System#nanoTime()] of each transmission, in order
    private record Transmissions(long tsn, List<Long> nanos) {
    }

    /// {@return the transmissions of `message` in one direction, or empty while it has not been sent}
    private static Optional<Transmissions> transmissions(List<SctpRelay.Datagram> seen, boolean fromParley,
                                                         byte[] message) {
        Long tsn = null;
        var nanos = new ArrayList<Long>();
        for (var datagram : seen) {
            if (datagram.fromParley() != fromParley) {
                continue;
            }
            for (var chunk : SctpReading.dataChunks(datagram.data())) {
                if (tsn == null && chunk.whole() && java.util.Arrays.equals(chunk.userData(), message)) {
                    tsn = chunk.tsn();
                }
                if (tsn != null && chunk.tsn() == tsn) {
                    nanos.add(datagram.nanos());
                }
            }
        }
        return tsn == null ? Optional.empty() : Optional.of(new Transmissions(tsn, List.copyOf(nanos)));
    }

    /// {@return the new cumulative TSNs of every FORWARD TSN or I-FORWARD-TSN chunk (RFC 8260 section 2.3.1) sent in
    /// one direction, in order}
    private static List<Long> forwarded(List<SctpRelay.Datagram> seen, boolean fromParley) {
        var result = new ArrayList<Long>();
        for (var datagram : seen) {
            if (datagram.fromParley() == fromParley) {
                result.addAll(SctpReading.forwardTsns(datagram.data()));
            }
        }
        return result;
    }

    /// {@return whether a FORWARD TSN of one direction moved the cumulative TSN to `tsn` or past it}
    private static boolean skippedPast(List<Long> forwarded, long tsn) {
        return forwarded.stream().anyMatch(cumulative -> SctpReading.atOrAfter(cumulative, tsn));
    }

    /// Waits up to [#FORWARD_BOUND] until every doomed message went on the wire in one direction and a FORWARD TSN
    /// of that direction skipped past it.
    private static void awaitSkipped(SctpRelay relay, boolean fromParley, List<byte[]> doomed)
            throws InterruptedException {
        var deadline = System.nanoTime() + FORWARD_BOUND.toNanos();
        while (System.nanoTime() - deadline < 0) {
            var seen = relay.datagrams();
            var forwarded = forwarded(seen, fromParley);
            var skipped = true;
            for (var message : doomed) {
                var sent = transmissions(seen, fromParley, message);
                if (sent.isEmpty() || !skippedPast(forwarded, sent.get().tsn())) {
                    skipped = false;
                    break;
                }
            }
            if (skipped) {
                return;
            }
            Thread.sleep(50);
        }
    }

    /// {@return whether `got` came to hold `message` within `timeout`, polling `got`}
    private static boolean arrives(java.util.function.Supplier<List<Payload>> got, Payload message, Duration timeout)
            throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() - deadline < 0) {
            if (got.get().contains(message)) {
                return true;
            }
            Thread.sleep(50);
        }
        return got.get().contains(message);
    }

    /// Parley sends thirty messages on a channel of `kind` through a relay that drops the packets carrying the doomed
    /// ones: every transmission of them on a partially reliable channel, the first only on a reliable one. The relay's
    /// own reading of Parley's packets judges the sender by the policy of the channel (RFC 8831 section 6.1): a
    /// reliable message is retransmitted (RFC 9260 section 6.3.3) and nothing is ever skipped, a message limited to
    /// `n` retransmissions goes on the wire at most `n + 1` times and at least twice when `n > 0` (RFC 7496 section
    /// 3.1), a message with a lifetime is never sent after it (RFC 3758, timed reliability), and an abandoned message
    /// is skipped with a FORWARD TSN (RFC 3758 section 3.5). pion's receive judges the delivery: a reliable channel
    /// delivers every message, a partially reliable one never a doomed message and still the last one, which only a
    /// receiver that the FORWARD TSN moved past the gap can deliver on an ordered channel.
    private void parleySendsThroughLoss(String id, Association association, PeerStackInterop.Kind kind)
            throws Exception {
        var relay = association.relay().orElseThrow();
        var label = "loss-" + kind.name();
        var channel = association.sctp().createDataChannel(label, kind.init());
        association.driver().awaitAny("datachannel", PeerStackInterop.labelled(label), StackDriver.TIMEOUT);
        assertTrue(channel.awaitOpen(StackDriver.TIMEOUT), label + " did not open: pion sent no ACK");
        var messages = lossMessages(1000);
        var doomed = DOOMED.stream().map(index -> messages.get(index).data()).toList();
        relay.rule(new Doom(true, doomed, !kind.reliable()));
        var submitted = new ArrayList<Long>();
        for (var message : messages) {
            submitted.add(System.nanoTime());
            ParleyEnd.send(channel, message);
        }
        var last = messages.getLast();
        java.util.function.Supplier<List<Payload>> pionGot = () -> {
            var got = new ArrayList<Payload>();
            for (var event : association.driver().lines("message", PeerStackInterop.labelled(label))) {
                got.add(PeerStackInterop.identify(event, messages));
            }
            return got;
        };
        if (kind.reliable()) {
            association.driver().awaitCount("message", PeerStackInterop.labelled(label), messages.size(),
                    StackDriver.TIMEOUT);
        } else {
            awaitSkipped(relay, true, doomed);
            arrives(pionGot, last, StackDriver.TIMEOUT);
        }
        Thread.sleep(PeerStackInterop.QUIET);
        var seen = relay.datagrams();
        var forwarded = forwarded(seen, true);
        for (var index : DOOMED) {
            var sent = transmissions(seen, true, messages.get(index).data()).orElseThrow(() -> new AssertionError(
                    "message " + index + " never went on the wire as one DATA or I-DATA chunk"));
            var count = sent.nanos().size();
            if (kind.reliable()) {
                assertTrue(count >= 2, "message " + index + ", whose first transmission the relay dropped, went on the "
                        + "wire " + count + " time(s) on a reliable channel (RFC 9260 6.3.3: it is retransmitted)");
                assertTrue(forwarded.isEmpty(), "Parley sent FORWARD TSNs " + forwarded + " on an association whose "
                        + "only channel is reliable (RFC 3758 3.5: only abandoned data is skipped)");
            } else {
                if (kind.maxRetransmits().isPresent()) {
                    var limit = kind.maxRetransmits().get();
                    assertTrue(count <= limit + 1 && count >= Math.min(2, limit + 1), "message " + index + " went on "
                            + "the wire " + count + " time(s) on a channel limited to " + limit + " retransmission(s) "
                            + "(RFC 7496 3.1: at most " + (limit + 1) + ", and retransmitted while the limit allows)");
                } else {
                    var lifetime = Duration.ofMillis(kind.maxPacketLifeTime().orElseThrow());
                    for (var at : sent.nanos()) {
                        var after = Duration.ofNanos(at - submitted.get(index));
                        assertTrue(after.compareTo(lifetime.plus(LIFETIME_SLACK)) <= 0, "message " + index + " went "
                                + "on the wire " + after.toMillis() + " ms after it was sent, past its lifetime of "
                                + lifetime.toMillis() + " ms (RFC 3758 timed reliability, RFC 8831 6.1); transmissions "
                                + "at " + sent.nanos().stream().map(nanos -> (nanos - submitted.get(index)) / 1_000_000
                                + " ms").toList());
                    }
                }
                assertTrue(skippedPast(forwarded, sent.tsn()), "Parley never skipped past the abandoned TSN "
                        + sent.tsn() + " of message " + index + " with a FORWARD TSN (RFC 3758 3.5); its FORWARD TSNs: "
                        + forwarded);
            }
        }
        comparisons.compared(id, "sctp.loss." + kind.name() + ".parley-sends", "RFC 9260, RFC 3758, RFC 7496: the "
                + "relay's reading of Parley's packets");
        var got = pionGot.get();
        PeerStackInterop.judgeDelivery(messages, got, kind, "pion received");
        if (!kind.reliable()) {
            for (var index : DOOMED) {
                assertFalse(got.contains(messages.get(index)), "pion received message " + index + ", every "
                        + "transmission of which the relay dropped");
            }
            assertTrue(got.contains(last), "pion never received the last message: the receiver was not moved past "
                    + "the abandoned messages (RFC 3758 3.5, 3.6); it received " + got.size() + " of "
                    + messages.size());
        }
        comparisons.compared(id, "delivery.loss." + kind.name() + ".parley-to-pion", "pion/sctp: its receive");
    }

    /// pion sends thirty messages on a channel of `kind` through a relay that drops the packets carrying the doomed
    /// ones, as [#parleySendsThroughLoss] does the other way: once pion skipped past them (its own FORWARD TSN, read
    /// by the relay), Parley must deliver by the kind's rules, never a doomed message on a partially reliable
    /// channel, and the last message, which an ordered channel delivers only once the FORWARD TSN moved its receiver
    /// past the gap (RFC 3758 section 3.6).
    private void pionSendsThroughLoss(String id, Association association, PeerStackInterop.Kind kind)
            throws Exception {
        var relay = association.relay().orElseThrow();
        var label = "loss-" + kind.name();
        association.driver().call("created", "channel", kind.fields(label));
        var channel = association.sctp().acceptDataChannel(StackDriver.TIMEOUT)
                .orElseThrow(() -> new AssertionError("Parley accepted no channel pion opened"));
        assertTrue(channel.awaitOpen(StackDriver.TIMEOUT), label + " did not open on Parley's side");
        var reader = ChannelReader.start(channel);
        var messages = lossMessages(2000);
        var doomed = DOOMED.stream().map(index -> messages.get(index).data()).toList();
        relay.rule(new Doom(false, doomed, !kind.reliable()));
        for (var message : messages) {
            association.driver().call("sent", "send", PeerStackInterop.concat(new String[]{"label",
                    StackDriver.text(label)}, message.fields()));
        }
        var last = messages.getLast();
        if (kind.reliable()) {
            reader.await(messages.size(), StackDriver.TIMEOUT);
        } else {
            awaitSkipped(relay, false, doomed);
            arrives(reader::messages, last, StackDriver.TIMEOUT);
        }
        Thread.sleep(PeerStackInterop.QUIET);
        var seen = relay.datagrams();
        var forwarded = forwarded(seen, false);
        for (var index : DOOMED) {
            var sent = transmissions(seen, false, messages.get(index).data()).orElseThrow(() -> new AssertionError(
                    "pion never sent message " + index + " as one DATA or I-DATA chunk"));
            if (!kind.reliable()) {
                var first = sent.nanos().getFirst();
                assertTrue(skippedPast(forwarded, sent.tsn()), "pion never skipped past the TSN " + sent.tsn()
                        + " of message " + index + ", so the case cannot judge Parley's receive; its FORWARD TSNs: "
                        + forwarded + "; its transmissions of the message at " + sent.nanos().stream()
                        .map(nanos -> (nanos - first) / 1_000_000 + " ms").toList());
            }
        }
        // Each message went out under one TSN, so a message Parley delivers twice is a duplicate TSN it delivered
        // again (RFC 9260 6.2 discards them), never a second message pion sent
        for (var index = 0; index < messages.size(); index++) {
            var tsns = new java.util.TreeSet<Long>();
            for (var datagram : seen) {
                if (!datagram.fromParley()) {
                    for (var chunk : SctpReading.dataChunks(datagram.data())) {
                        if (chunk.whole() && java.util.Arrays.equals(chunk.userData(), messages.get(index).data())) {
                            tsns.add(chunk.tsn());
                        }
                    }
                }
            }
            assertTrue(tsns.size() <= 1, "pion sent message " + index + " under the TSNs " + tsns);
        }
        var got = reader.messages();
        PeerStackInterop.judgeDelivery(messages, got, kind, "Parley received");
        if (!kind.reliable()) {
            for (var index : DOOMED) {
                assertFalse(got.contains(messages.get(index)), "Parley received message " + index + ", every "
                        + "transmission of which the relay dropped");
            }
            assertTrue(got.contains(last), "Parley never delivered the last message: pion's FORWARD TSN did not move "
                    + "it past the abandoned messages (RFC 3758 3.6); it delivered " + got.size() + " of "
                    + messages.size());
        }
        comparisons.compared(id, "delivery.loss." + kind.name() + ".pion-to-parley", "pion/sctp: what it was asked "
                + "to send, RFC 3758 3.6");
    }

    /// {@return the `DATA_CHANNEL_OPEN` channel type of RFC 8832 section 5.1: `0x00` reliable, `0x01` partial
    /// reliability by retransmissions, `0x02` by time, each with `0x80` set when unordered}
    private static int channelType(PeerStackInterop.Kind kind) {
        var type = kind.maxRetransmits().isPresent() ? 0x01 : kind.maxPacketLifeTime().isPresent() ? 0x02 : 0x00;
        return kind.ordered() ? type : type | 0x80;
    }
}
