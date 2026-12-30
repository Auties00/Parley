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

    /// A running association.
    ///
    /// @param driver     pion
    /// @param path       Parley's UDP socket
    /// @param sctp       Parley's association
    /// @param parleyRole the role whose stream-id parity Parley uses
    record Association(StackDriver driver, UdpPath path, SctpTransport sctp, DtlsRole parleyRole)
            implements AutoCloseable {
        @Override
        public void close() {
            sctp.close();
            path.close();
            driver.close();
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
            cases.add(test("connect" + suffix, pionRole, (id, association) -> {
                assertEquals(SctpTransportState.CONNECTED, association.sctp().state(), "Parley's association");
                comparisons.compared(id, "sctp.association", "pion/sctp: its established state");
            }));
            for (var kind : PeerStackInterop.Kind.all()) {
                if (kind.negotiatedId().isPresent()) {
                    continue;
                }
                cases.add(test("parley-opens/" + kind.name() + suffix, pionRole,
                        (id, association) -> parleyOpens(id, association, kind, Priority.LOW)));
                cases.add(test("pion-opens/" + kind.name() + suffix, pionRole,
                        (id, association) -> pionOpens(id, association, kind, 256, Priority.LOW)));
            }
            for (var priority : Priority.values()) {
                var reliable = PeerStackInterop.Kind.all().getFirst();
                cases.add(test("parley-priority/" + priority.value() + suffix, pionRole,
                        (id, association) -> parleyOpens(id, association, reliable, priority)));
                cases.add(test("pion-priority/" + priority.value() + suffix, pionRole,
                        (id, association) -> pionOpens(id, association, reliable, WIRE_PRIORITY.get(priority),
                                priority)));
            }
            cases.add(test("close/parley-closes" + suffix, pionRole, (id, association) -> close(id, association, true)));
            cases.add(test("close/pion-closes" + suffix, pionRole, (id, association) -> close(id, association, false)));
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

    private DynamicTest test(String id, String pionRole, Body body) {
        return ledger.test(id, () -> {
            try (var association = open(id, pionRole)) {
                body.run(id, association);
            }
        });
    }

    /// Opens Parley's association to a pion association in `pionRole` and waits until both are established.
    private Association open(String id, String pionRole) throws Exception {
        var path = UdpPath.open(NetworkStack.system(Thread.ofVirtual().name("stacks-sctp-", 0).factory()),
                new InetSocketAddress(LOOPBACK, 0), false);
        StackDriver driver = null;
        SctpTransport sctp = null;
        try {
            driver = StackDriver.start(Stack.PION_SCTP, id, List.of("-mode", "sctp", "-remote",
                    LOOPBACK.getHostAddress() + ":" + path.localAddress().getPort(), "-role", pionRole));
            path.connect(new InetSocketAddress(LOOPBACK, Integer.parseInt(driver.ready().get("port"))));
            sctp = SctpTransport.overDatagrams(path, SctpConfig.defaults());
            var parleyRole = pionRole.equals("client") ? DtlsRole.SERVER : DtlsRole.CLIENT;
            sctp.start(parleyRole, PORT, StackDriver.TIMEOUT);
            driver.awaitAny("state", event -> event.raw("sctp").filter("established"::equals).isPresent(),
                    StackDriver.TIMEOUT);
            return new Association(driver, path, sctp, parleyRole);
        } catch (Throwable failure) {
            if (sctp != null) {
                sctp.close();
            }
            path.close();
            if (driver != null) {
                driver.close();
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
        List<StackDriver.Event> reported;
        if (kind.reliable()) {
            reported = association.driver().awaitCount("message", PeerStackInterop.labelled(label), toPion.size(),
                    StackDriver.TIMEOUT);
        } else {
            Thread.sleep(PeerStackInterop.LOSS_GRACE);
            reported = association.driver().lines("message", PeerStackInterop.labelled(label));
        }
        var pionGot = new ArrayList<Payload>();
        for (var event : reported) {
            pionGot.add(PeerStackInterop.identify(event, toPion));
        }
        PeerStackInterop.judgeDelivery(toPion, pionGot, kind, "pion received");
        comparisons.compared(id, "delivery." + kind.name() + ".parley-to-pion", "pion/sctp: its receive");
        var toParley = PeerStackInterop.sequence(200);
        for (var payload : toParley) {
            association.driver().call("sent", "send", PeerStackInterop.concat(new String[]{"label",
                    StackDriver.text(label)}, payload.fields()));
        }
        List<Payload> parleyGot;
        if (kind.reliable()) {
            parleyGot = reader.await(toParley.size(), StackDriver.TIMEOUT);
        } else {
            Thread.sleep(PeerStackInterop.LOSS_GRACE);
            parleyGot = reader.messages();
        }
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
        comparisons.compared(id, "close." + (parleyCloses ? "parley" : "pion") + "-closes",
                "pion/sctp: its receive and stream reset");
    }

    /// {@return the `DATA_CHANNEL_OPEN` channel type of RFC 8832 section 5.1: `0x00` reliable, `0x01` partial
    /// reliability by retransmissions, `0x02` by time, each with `0x80` set when unordered}
    private static int channelType(PeerStackInterop.Kind kind) {
        var type = kind.maxRetransmits().isPresent() ? 0x01 : kind.maxPacketLifeTime().isPresent() ? 0x02 : 0x00;
        return kind.ordered() ? type : type | 0x80;
    }
}
