package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

/// The data channel layer of two connected SCTP transports against a model written from RFC 8831, RFC 8832, the W3C
/// `RTCDataChannel` and the documented bounds of [SctpConfig], [SctpTransport] and [DataChannel], over many seeds.
///
/// - **Queues and resets.** Every message whose `send` returned is delivered to the peer's channel exactly once, in
///   send order on an ordered channel, as the same multiset on an unordered one; a closed channel delivers what was
///   sent before it closed and then ends. The events of each end are judged by the W3C `RTCDataChannel` state
///   machine (RFC 8831 section 6.7 for the closing): `Opened` exactly once and first; no `Failed`; `Closing` at most
///   once, exactly once when the channel closed and the application did not close that end itself (a close the peer
///   started), and only before `Closed`; `Closed` exactly once, last, when the channel closed, and never otherwise;
///   `BufferedAmountLow` only before `Closed`, and only after a send since the previous one (with the threshold at
///   its default of zero, the amount must have risen above it again: the test notes each send in the end's events
///   before it makes it).
/// - **Stream ids and the open handshake.** An in-band channel gets a stream id of its side's parity, even for the
///   DTLS client and odd for the server (RFC 8832 section 6; which one is free, the W3C API leaves the choice to the
///   implementation); a new channel never takes the id of a channel either end still holds open ([SctpTransport]'s
///   Closing section); a negotiated id in use is refused. The wire is read by a reader of the test's own, from the
///   SCTP packets on the loopback (RFC 9260 DATA and RFC 8260 I-DATA chunks of PPID 50): the opener sends one
///   `DATA_CHANNEL_OPEN` on the channel's stream whose channel type, reliability parameter, priority, label and
///   protocol are what the application asked for (RFC 8832 section 5.1, the priorities of the W3C priority control
///   API), the peer answers it with a `DATA_CHANNEL_ACK` on the same stream (section 6), a negotiated channel sends
///   no `DATA_CHANNEL_OPEN`, and the accepted channel carries the label, protocol, ordering and id the application
///   asked for, the id being the stream the open travelled on.
/// - **Receive bounds.** A channel the application does not read holds each message at its payload size plus 128
///   bytes ([SctpConfig#maxReceiveBufferedBytes()]); a message that would take a channel past its bound is dropped and
///   fails the channel, whose kept messages are still read before the failure; a message that would take the
///   association past [SctpConfig#maxReceiveBufferedBytesTotal()] evicts the channel holding the most unread bytes,
///   while it does not fit, discarding its messages; a message no channel keeps (one for a failed channel) evicts
///   nothing. Each family isolates one bound (the other set far above it). The sender waits until it learned of a
///   failed channel before its next message, so the outcomes do not depend on how fast the reset travels. In
///   `budget-late-messages` the loopback holds back the receiver's stream resets (the SCTP packets carrying a
///   RE-CONFIG chunk, RFC 6525) while the sender sends one to three more messages into each channel that just failed,
///   which the receiver drops without evicting anything, then lets them through and waits for the sender to learn of
///   the failure: every such message is late, on every seed. A late message that evicts the channel holding the most
///   unread bytes before it is dropped, exactly as a message that joins a channel would, is a rule Parley is known to
///   break: it is recorded by that symptom (the message, its channel and the channels evicted) and the seed goes on
///   from Parley's state ([com.github.auties00.parley.harness.model.ModelTrace#diverged(String)]).
/// - **A peer that breaks the protocol, or answers resets late.** In `peer-protocol` the loopback plays the part of
///   the peer on the wire: it moves the `DATA_CHANNEL_OPEN` of one end onto a stream of the other end's parity, which
///   the other end refuses (RFC 8832 section 6 gives each DTLS role half of the ids; [SctpTransport#refusedChannels()]
///   counts the refusal of "one whose stream id has this side's parity"): no channel to accept, no
///   `DATA_CHANNEL_ACK`, and a stream reset of that stream (an RFC 6525 Outgoing SSN Reset Request naming it). Then
///   one end closes a negotiated channel the other never created, which the other answers by resetting its own
///   direction of the stream (RFC 8831 section 6.7), and the loopback answers that reset at once, later, "In progress"
///   first (RFC 6525 section 4.4, result 6) or never, by holding back or rewriting the RE-CONFIG responses of the
///   first end (the CRC32c recomputed, RFC 9260 appendix A): while the reset is under way the id stays taken, so a
///   negotiated channel on it is refused and an in-band channel gets another id ([SctpTransport]'s Closing section);
///   once the reset is performed the id is free again.
/// - **Unordered delivery.** A message whose first transmission is lost, then one more on the same channel, in a
///   packet of its own: an unordered channel delivers the second at once (RFC 9260 section 6.6), an ordered one in
///   send order.
@Tag("harness")
@DisplayName("Model check: data channel queues, resets, ids and receive bounds")
class DataChannelModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-datachannel");
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    /// SctpConfig: each received message is counted "plus 128 bytes for the objects holding it".
    private static final long MESSAGE_OVERHEAD = 128;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    @TestFactory
    @DisplayName("matches the model of RFC 8831, RFC 8832, the W3C data channel and the documented bounds")
    Stream<DynamicTest> channels() {
        CHECK.compares("queues", "messages delivered per channel and direction (order, exactly once)",
                "RFC 8831 6.6, W3C send")
                .compares("queues", "end of a closed channel after its messages", "RFC 8831 6.7, W3C closing procedure")
                .compares("queues", "events of each end", "W3C RTCDataChannel events, DataChannelEvent doc")
                .compares("ids", "in-band stream id of the role's parity", "RFC 8832 6")
                .compares("ids", "no id of a channel an end still holds open", "SctpTransport doc, Closing")
                .compares("ids", "negotiated id in use refused", "SctpTransport.createDataChannel doc")
                .compares("ids", "DATA_CHANNEL_OPEN on the wire: channel type, reliability, priority, label, protocol",
                        "RFC 8832 5.1 (test's own reader of the SCTP packets), W3C priority control")
                .compares("ids", "DATA_CHANNEL_ACK on the wire, no OPEN for a negotiated channel", "RFC 8832 6")
                .compares("ids", "accepted channel label, protocol, ordering, id: as asked", "RFC 8832 5.1, 6")
                .compares("channel-bound", "messages read, then the failure", "SctpConfig, DataChannel doc")
                .compares("association-budget", "evicted channels and messages read", "SctpConfig, SctpTransport doc")
                .compares("text-charge", "charge of non-ASCII text toward the bound", "SctpConfig doc");
        CHECK.compares("unordered-loss", "delivery order after a lost message",
                "RFC 9260 6.6 (U flag bypasses ordering), RFC 8831 6.6");
        CHECK.compares("peer-protocol", "DATA_CHANNEL_OPEN on this side's parity refused: no channel, no ACK, a "
                        + "stream reset", "RFC 8832 6, SctpTransport.refusedChannels doc, RFC 6525 4.1")
                .compares("peer-protocol", "id taken while its reset waits for the peer: negotiated refused, in-band "
                        + "elsewhere", "RFC 8831 6.7, SctpTransport doc (Closing)")
                .compares("peer-protocol", "id free once the reset is performed: at once, later, after In progress",
                        "RFC 6525 4.4 and 5.2, SctpTransport doc (Closing)");
        CHECK.compares("budget-late-messages", "received plus dropped (no eviction for a message no channel keeps)",
                "SctpTransport doc, Receive budget")
                .compares("budget-late-messages", "messages into a failed channel before the reset arrives: dropped",
                        "SctpConfig doc, RFC 8831 6.7");
        return Stream.of("queues", "unordered-loss", "ids", "channel-bound", "association-budget", "text-charge",
                        "budget-late-messages", "peer-protocol")
                .flatMap(family -> CHECK.family(family, 0x44434D4FL + family.hashCode(),
                        // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
                        (seed, trace) -> new Run(family, new Random(seed), trace).run()));
    }

    /// The two ends of one channel and what the model expects of it.
    private static final class Pair {
        final String label;
        final boolean ordered;
        /// The ends, by side: 0 the client, 1 the server.
        final DataChannel[] ends = new DataChannel[2];
        /// The messages each side's send accepted, in order.
        final List<List<String>> sent = List.of(new ArrayList<>(), new ArrayList<>());
        /// Whether the application closed each end.
        final boolean[] closedByApp = new boolean[2];

        Pair(String label, boolean ordered) {
            this.label = label;
            this.ordered = ordered;
        }
    }

    /// One seed.
    private static final class Run {
        /// The note of a send in the events of an end.
        private static final String SEND = "send";
        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private final Map<DataChannel, List<String>> events = Collections.synchronizedMap(new IdentityHashMap<>());
        private final List<SctpTransport> opened = new ArrayList<>();
        private SctpTransport[] sides;
        private final List<Pair> pairs = new ArrayList<>();
        private int nextMessage;
        private int nextLabel;
        /// The SCTP packets on the loopback, read by the test's own reader.
        private final Wire wire = new Wire();
        /// The loopback ends: 0 the client's, 1 the server's.
        private LoopbackDatagramTransport[] pipe;

        Run(String family, Random random, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.trace = trace;
        }

        void run() throws Exception {
            try {
                switch (family) {
                    case "queues" -> queues();
                    case "ids" -> ids();
                    case "unordered-loss" -> unorderedLoss();
                    case "peer-protocol" -> peerProtocol();
                    default -> bounds();
                }
            } finally {
                opened.forEach(SctpTransport::close);
            }
        }

        private SctpConfig config(SctpConfig base) {
            return base.withChannelEventListener((channel, event) -> events
                    .computeIfAbsent(channel, _ -> Collections.synchronizedList(new ArrayList<>()))
                    .add(event.getClass().getSimpleName()));
        }

        private void connect(SctpConfig clientConfig, SctpConfig serverConfig) throws Exception {
            pipe = LoopbackDatagramTransport.pair();
            wire.ends = pipe;
            pipe[0].setDatagramDrop((_, datagram) -> wire.sent(0, datagram));
            pipe[1].setDatagramDrop((_, datagram) -> wire.sent(1, datagram));
            var client = SctpTransport.overDatagrams(pipe[0], config(clientConfig));
            var server = SctpTransport.overDatagrams(pipe[1], config(serverConfig));
            opened.add(client);
            opened.add(server);
            var failure = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, clientConfig.localPort(), clientConfig.maxMessageSize(), TIMEOUT);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.start(DtlsRole.CLIENT, serverConfig.localPort(), serverConfig.maxMessageSize(), TIMEOUT);
            serverThread.join();
            if (failure.get() != null) {
                throw new AssertionError("the server failed to start", failure.get());
            }
            sides = new SctpTransport[]{client, server};
        }

        /// Opens a channel from `side`, in band or negotiated, and returns it with its accepted end.
        private Pair open(int side, boolean negotiated, boolean ordered) throws Exception {
            // The ids family asks for every option of RFC 8832 section 5.1; the others keep reliable channels, whose
            // messages a lossless loopback always delivers
            var options = family.equals("ids");
            var label = "c" + nextLabel++ + (options && random.nextBoolean() ? "-\u00E9\u20AC" + random.nextInt(1000) : "");
            var pair = new Pair(label, ordered);
            var protocol = random.nextBoolean() ? "" : "p" + random.nextInt(100)
                    + (options && random.nextBoolean() ? "\u00FC" : "");
            var init = DataChannelInit.reliable().withOrdered(ordered).withProtocol(protocol);
            var reliability = options ? random.nextInt(3) : 0;
            var parameter = 0L;
            if (reliability == 1) {
                parameter = random.nextInt(4) == 0 ? 0 : random.nextInt(1, 65_536);
                init = init.withMaxRetransmits((int) parameter);
            } else if (reliability == 2) {
                parameter = random.nextInt(4) == 0 ? 0 : random.nextInt(1, 65_536);
                init = init.withMaxPacketLifeTime(Duration.ofMillis(parameter));
            }
            var priority = options ? com.github.auties00.parley.media.Priority.values()[random.nextInt(4)]
                    : com.github.auties00.parley.media.Priority.LOW;
            init = init.withPriority(priority);
            if (negotiated) {
                var id = freeNegotiatedId();
                trace.op("negotiated " + pair.label + " id " + id + " ordered " + ordered);
                var opensBefore = wire.opens(id);
                pair.ends[0] = sides[0].createDataChannel(pair.label, init.withNegotiatedId(id));
                pair.ends[1] = sides[1].createDataChannel(pair.label, init.withNegotiatedId(id));
                trace.holds(pair.ends[0].awaitOpen(TIMEOUT) && pair.ends[1].awaitOpen(TIMEOUT),
                        "negotiated channel opens",
                        () -> pair.label);
                trace.same("DATA_CHANNEL_OPEN messages on negotiated stream " + id, opensBefore, wire.opens(id));
            } else {
                trace.op("open " + pair.label + " from " + side + " ordered " + ordered + " reliability "
                        + reliability + "/" + parameter + " priority " + priority);
                pair.ends[side] = sides[side].createDataChannel(pair.label, init);
                var accepted = sides[1 - side].acceptDataChannel(TIMEOUT);
                trace.holds(accepted.isPresent(), "the peer accepts " + pair.label, () -> "nothing within " + TIMEOUT);
                var other = accepted.get();
                pair.ends[1 - side] = other;
                var local = pair.ends[side];
                var stream = local.id().orElseThrow();
                // RFC 8832 section 5.1, read off the wire by the test's own reader
                var open = wire.take(side, stream, Wire.OPEN);
                trace.holds(open != null, "a DATA_CHANNEL_OPEN on stream " + stream + " from side " + side,
                        () -> "none of " + wire.describe());
                var expectedType = (ordered ? 0x00 : 0x80) | reliability;
                trace.same("DATA_CHANNEL_OPEN channel type of " + pair.label, expectedType, open.u8(1));
                trace.same("DATA_CHANNEL_OPEN priority of " + pair.label, wirePriority(priority), open.u16(2));
                trace.same("DATA_CHANNEL_OPEN reliability parameter of " + pair.label, parameter, open.u32(4));
                var labelLength = open.u16(8);
                var protocolLength = open.u16(10);
                trace.same("DATA_CHANNEL_OPEN length of " + pair.label, 12 + labelLength + protocolLength,
                        open.body.length);
                trace.same("DATA_CHANNEL_OPEN label", pair.label, open.text(12, labelLength));
                trace.same("DATA_CHANNEL_OPEN protocol of " + pair.label, protocol,
                        open.text(12 + labelLength, protocolLength));
                var ack = wire.await(1 - side, stream, Wire.ACK, TIMEOUT);
                trace.holds(ack != null, "a DATA_CHANNEL_ACK on stream " + stream + " from side " + (1 - side),
                        () -> "none of " + wire.describe());
                trace.same("DATA_CHANNEL_ACK length", 1, ack.body.length);
                // The accepted channel against what the application asked for and the stream the open came on
                trace.same("accepted label", pair.label, other.label());
                trace.same("accepted protocol", protocol, other.protocol());
                trace.same("accepted ordering", ordered, other.ordered());
                trace.same("accepted id", java.util.OptionalInt.of(stream), other.id());
                trace.holds(other.awaitOpen(TIMEOUT) && local.awaitOpen(TIMEOUT), "in-band channel opens",
                        () -> pair.label);
            }
            pairs.add(pair);
            return pair;
        }

        /// {@return the `DATA_CHANNEL_OPEN` priority of `priority`: the W3C priority control API's 128, 256, 512 and
        /// 1024 for very-low, low, medium and high (RFC 8831 section 6.4)}
        private static int wirePriority(com.github.auties00.parley.media.Priority priority) {
            return switch (priority) {
                case VERY_LOW -> 128;
                case LOW -> 256;
                case MEDIUM -> 512;
                case HIGH -> 1024;
            };
        }

        private int freeNegotiatedId() {
            var used = new TreeSet<Integer>();
            for (var pair : pairs) {
                for (var end : pair.ends) {
                    if (end != null && end.readyState() != DataChannelState.CLOSED) {
                        end.id().ifPresent(used::add);
                    }
                }
            }
            int id;
            do {
                id = 100 + random.nextInt(400);
            } while (used.contains(id));
            return id;
        }

        private ByteBuffer binary(String id, int size) {
            var bytes = new byte[Math.max(size, id.length() + 1)];
            var text = (id + ";").getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(text, 0, bytes, 0, text.length);
            return ByteBuffer.wrap(bytes);
        }

        private static String idOf(DataChannelMessage message) {
            return switch (message) {
                case DataChannelMessage.Text(var text) -> text.substring(0, text.indexOf(';'));
                case DataChannelMessage.Binary binary -> {
                    var bytes = binary.toByteArray();
                    var end = 0;
                    while (bytes[end] != ';') {
                        end++;
                    }
                    yield new String(bytes, 0, end, StandardCharsets.US_ASCII);
                }
            };
        }

        /// Sends one message on `side`'s end; returns its id when `send` accepted it.
        private Optional<String> send(Pair pair, int side, boolean text, int size) throws Exception {
            var id = "m" + nextMessage++;
            var end = pair.ends[side];
            trace.op("send " + id + " on " + pair.label + " from " + side + " (" + size + (text ? " text" : "")
                    + ") state " + end.readyState());
            // Noted before the send, which may drain the buffered amount before it returns
            events.computeIfAbsent(end, _ -> Collections.synchronizedList(new ArrayList<>())).add(SEND);
            try {
                if (text) {
                    end.send(id + ";" + "x".repeat(Math.max(0, size - id.length() - 1)));
                } else {
                    end.send(binary(id, size));
                }
                pair.sent.get(side).add(id);
                return Optional.of(id);
            } catch (ClosedChannelException closed) {
                var state = end.readyState();
                trace.holds(state == DataChannelState.CLOSING || state == DataChannelState.CLOSED,
                        "a send refused as closed only on a closing or closed channel", () -> "state " + state);
                return Optional.empty();
            }
        }

        private void queues() throws Exception {
            connect(SctpConfig.defaults(), SctpConfig.defaults());
            var count = 1 + random.nextInt(4);
            for (var index = 0; index < count; index++) {
                open(random.nextInt(2), random.nextInt(4) == 0, random.nextBoolean());
            }
            var received = new HashMap<DataChannel, List<String>>();
            for (var step = 0; step < ModelCheck.operations(120); step++) {
                var pair = pairs.get(random.nextInt(pairs.size()));
                var side = random.nextInt(2);
                var choice = random.nextInt(100);
                if (choice < 60) {
                    send(pair, side, random.nextBoolean(), random.nextInt(8) == 0 ? random.nextInt(2000, 60_000)
                            : random.nextInt(1, 1500));
                } else if (choice < 92) {
                    var end = pair.ends[side];
                    trace.op("receive on " + pair.label + " at " + side);
                    try {
                        end.receive(Duration.ZERO).ifPresent(message -> received
                                .computeIfAbsent(end, _ -> new ArrayList<>()).add(idOf(message)));
                    } catch (ClosedChannelException _) {
                        // Ended: what it delivered is compared at the end
                    }
                } else if (choice < 98 || pairs.size() == 1) {
                    trace.op("close " + pair.label + " at " + side);
                    pair.closedByApp[side] = true;
                    pair.ends[side].close();
                } else {
                    open(random.nextInt(2), random.nextInt(4) == 0, random.nextBoolean());
                }
            }
            for (var pair : pairs) {
                var closing = pair.closedByApp[0] || pair.closedByApp[1];
                for (var side = 0; side < 2; side++) {
                    var receiver = pair.ends[1 - side];
                    var expected = pair.sent.get(side);
                    var got = received.computeIfAbsent(receiver, _ -> new ArrayList<>());
                    drain(pair, receiver, got, expected.size(), closing);
                    if (pair.ordered) {
                        trace.same("messages " + pair.label + " from side " + side, expected, got);
                    } else {
                        trace.same("messages " + pair.label + " from side " + side + " (unordered, as a set)",
                                new ArrayList<>(new TreeSet<>(expected)), sortedChecked(got));
                    }
                }
                for (var side = 0; side < 2; side++) {
                    var end = pair.ends[side];
                    var seen = List.copyOf(events.getOrDefault(end, List.of()));
                    judgeEvents("events of " + pair.label + " at side " + side, seen, closing,
                            pair.closedByApp[side]);
                }
            }
        }

        /// {@return `got` sorted, failing on a duplicate}
        private List<String> sortedChecked(List<String> got) {
            var set = new TreeSet<>(got);
            trace.holds(set.size() == got.size(), "each message delivered once", () -> got.toString());
            return new ArrayList<>(set);
        }

        /// Takes the rest of the messages of `receiver`: until it ends for a closed channel, until `count` arrived
        /// (and nothing more within a short wait) for an open one.
        private void drain(Pair pair, DataChannel receiver, List<String> got, int count, boolean closing)
                throws Exception {
            if (closing) {
                trace.holds(pair.ends[0].awaitClosed(TIMEOUT) && pair.ends[1].awaitClosed(TIMEOUT),
                        "both ends of " + pair.label + " close", () -> pair.ends[0].readyState() + "/"
                                + pair.ends[1].readyState());
            }
            while (true) {
                try {
                    var wait = got.size() < count ? TIMEOUT : Duration.ofMillis(closing ? 2000 : 50);
                    var message = receiver.receive(wait);
                    if (message.isEmpty()) {
                        trace.holds(!closing, "a closed channel ends after its messages", () -> pair.label
                                + " gave nothing within the wait and did not end");
                        return;
                    }
                    got.add(idOf(message.get()));
                } catch (ClosedChannelException ended) {
                    trace.holds(closing, "only a closed channel ends", () -> pair.label + " ended unclosed");
                    return;
                }
            }
        }

        /// Judges the events of one end, with the sends the test noted among them, by the W3C state machine.
        private void judgeEvents(String property, List<String> seen, boolean closed, boolean closedByApp) {
            var opened = 0;
            var closings = 0;
            var closeds = 0;
            var sendsSinceLow = 0;
            for (var index = 0; index < seen.size(); index++) {
                var event = seen.get(index);
                var at = index;
                switch (event) {
                    case SEND -> sendsSinceLow++;
                    case "Opened" -> {
                        opened++;
                        trace.holds(opened == 1 && closeds == 0 && closings == 0, property + ": Opened once, first",
                                () -> seen.toString());
                    }
                    case "BufferedAmountLow" -> {
                        trace.holds(opened == 1 && closeds == 0, property + ": BufferedAmountLow only while open or "
                                + "closing", () -> seen.toString());
                        trace.holds(sendsSinceLow > 0, property + ": BufferedAmountLow only after a send since the "
                                + "previous one", () -> "event " + at + " of " + seen);
                        sendsSinceLow = 0;
                    }
                    case "Closing" -> {
                        closings++;
                        trace.holds(opened == 1 && closings == 1 && closeds == 0, property + ": Closing at most "
                                + "once, after Opened, before Closed", () -> seen.toString());
                    }
                    case "Closed" -> {
                        closeds++;
                        trace.holds(opened == 1 && closeds == 1, property + ": Closed once, after Opened",
                                () -> seen.toString());
                    }
                    default -> throw trace.mismatch(property + ": an event the W3C state machine has no place for: "
                            + event + " in " + seen);
                }
                if (closeds > 0 && !event.equals("Closed") && !event.equals(SEND)) {
                    throw trace.mismatch(property + ": an event after Closed: " + seen);
                }
            }
            trace.same(property + ": Opened", 1, opened);
            trace.same(property + ": Closed", closed ? 1 : 0, closeds);
            if (!closed) {
                trace.same(property + ": Closing of an open channel", 0, closings);
            } else if (!closedByApp) {
                trace.same(property + ": Closing of a close the peer started", 1, closings);
            }
        }

        /// A message whose first transmission is lost, then one more on the same channel: an unordered channel
        /// delivers the second at once (RFC 9260 section 6.6: a chunk with the U flag bypasses the ordering), an
        /// ordered one only after the first, once retransmitted.
        private void unorderedLoss() throws Exception {
            pipe = LoopbackDatagramTransport.pair();
            var dropped = new java.util.concurrent.atomic.AtomicReference<byte[]>();
            pipe[1].setDatagramDrop((_, datagram) -> wire.sent(1, datagram));
            pipe[0].setDatagramDrop((_, datagram) -> {
                wire.sent(0, datagram);
                var marker = dropped.get();
                if (marker == null || !contains(datagram, marker)) {
                    return false;
                }
                // Only the first transmission is lost
                return dropped.compareAndSet(marker, null);
            });
            var client = SctpTransport.overDatagrams(pipe[0], config(SctpConfig.defaults()));
            var server = SctpTransport.overDatagrams(pipe[1], config(SctpConfig.defaults()));
            opened.add(client);
            opened.add(server);
            var failure = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            serverThread.join();
            if (failure.get() != null) {
                throw new AssertionError("the server failed to start", failure.get());
            }
            sides = new SctpTransport[]{client, server};
            var ordered = random.nextBoolean();
            // Opened by the server, so the client's end, which sends, is the one that accepted: RFC 8832 section 6
            // keeps the opener's messages ordered until its DATA_CHANNEL_ACK arrives, the acceptor's not
            var pair = open(1, false, ordered);
            // Settle the association, so the next datagrams are this round's messages
            send(pair, 0, false, 10);
            trace.holds(pair.ends[1].receive(TIMEOUT).isPresent(), "the first message arrives", () -> pair.label);
            pair.sent.get(0).clear();
            var first = "m" + nextMessage;
            dropped.set((first + ";").getBytes(StandardCharsets.US_ASCII));
            send(pair, 0, false, 20 + random.nextInt(400));
            // The second message must travel in a packet of its own: it is sent once the first one's was lost
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (dropped.get() != null && System.nanoTime() < deadline) {
                Thread.sleep(1);
            }
            trace.holds(dropped.get() == null, "the first transmission was sent and lost", () -> first);
            send(pair, 0, false, 20 + random.nextInt(400));
            var got = new ArrayList<String>();
            for (var index = 0; index < 2; index++) {
                var message = pair.ends[1].receive(TIMEOUT);
                trace.holds(message.isPresent(), "both messages arrive", () -> got.toString());
                got.add(idOf(message.get()));
            }
            var sent = pair.sent.get(0);
            var expected = ordered ? List.copyOf(sent) : List.of(sent.get(1), sent.get(0));
            trace.same((ordered ? "ordered" : "unordered") + " delivery after a lost first transmission", expected,
                    got);
        }

        /// {@return whether `datagram` holds `marker`}
        private static boolean contains(ByteBuffer datagram, byte[] marker) {
            var bytes = new byte[datagram.remaining()];
            datagram.duplicate().get(bytes);
            outer:
            for (var start = 0; start + marker.length <= bytes.length; start++) {
                for (var index = 0; index < marker.length; index++) {
                    if (bytes[start + index] != marker[index]) {
                        continue outer;
                    }
                }
                return true;
            }
            return false;
        }

        private void ids() throws Exception {
            connect(SctpConfig.defaults(), SctpConfig.defaults());
            for (var step = 0; step < ModelCheck.operations(40); step++) {
                var choice = random.nextInt(100);
                if (choice < 45 || pairs.isEmpty()) {
                    var side = random.nextInt(2);
                    if (random.nextBoolean()) {
                        settle();
                    }
                    var pair = open(side, false, true);
                    var id = pair.ends[side].id().orElseThrow();
                    trace.same("parity of an in-band id from side " + side, side, id % 2);
                    for (var other : pairs) {
                        if (other == pair) {
                            continue;
                        }
                        for (var end : other.ends) {
                            if (end.readyState() != DataChannelState.CLOSED) {
                                trace.holds(end.id().orElseThrow() != id, "a new channel takes no id an end still holds"
                                        + " open", () -> other.label + " " + end.readyState() + " id " + id);
                            }
                        }
                    }
                } else if (choice < 60) {
                    // A pair neither end closed holds its id for certain: a pair whose close is under way may free
                    // it at any moment
                    var used = pairs.stream().filter(pair -> !pair.closedByApp[0] && !pair.closedByApp[1]
                            && pair.ends[0].readyState() == DataChannelState.OPEN
                            && pair.ends[1].readyState() == DataChannelState.OPEN).findAny();
                    if (used.isPresent()) {
                        var id = used.get().ends[0].id().orElseThrow();
                        trace.op("negotiated in use " + id);
                        var refused = false;
                        try {
                            sides[0].createDataChannel("n" + nextLabel++,
                                    DataChannelInit.reliable().withNegotiatedId(id));
                        } catch (SctpTransportException _) {
                            refused = true;
                        }
                        trace.same("negotiated id " + id + " in use refused", true, refused);
                    } else {
                        open(0, true, true);
                    }
                } else {
                    var pair = pairs.get(random.nextInt(pairs.size()));
                    var side = random.nextInt(2);
                    trace.op("close " + pair.label + " at " + side);
                    pair.closedByApp[side] = true;
                    pair.ends[side].close();
                }
            }
        }

        /// A peer that opens a channel on the other side's parity, then a reset answered at once, later, "In progress"
        /// first or never.
        private void peerProtocol() throws Exception {
            connect(SctpConfig.defaults(), SctpConfig.defaults());
            // RFC 8832 section 6: the DTLS client (side 0) takes even ids, the server (side 1) odd ones
            var liar = random.nextInt(2);
            var victim = 1 - liar;
            var misplaced = 2 * random.nextInt(500, 2000) + victim;
            var refusedBefore = sides[victim].refusedChannels();
            wire.moveNextOpen(liar, misplaced);
            var label = "c" + nextLabel++;
            trace.op("open " + label + " from " + liar + " moved onto stream " + misplaced);
            var liarChannel = sides[liar].createDataChannel(label, DataChannelInit.reliable());
            trace.holds(wire.awaitMoved(TIMEOUT), "the DATA_CHANNEL_OPEN of " + label + " was sent and moved",
                    () -> wire.describe());
            var accepted = sides[victim].acceptDataChannel(Duration.ofMillis(300));
            trace.same("a channel accepted from an OPEN on stream " + misplaced + " of side " + victim + "'s parity",
                    "none", accepted.map(channel -> "id " + channel.id()).orElse("none"));
            var request = wire.awaitResetRequest(victim, misplaced, 0, TIMEOUT);
            trace.holds(request, "an Outgoing SSN Reset Request for stream " + misplaced + " from side " + victim,
                    () -> wire.describeResets());
            // The liar has no channel on that stream and answers by resetting its own direction
            trace.holds(wire.awaitResetRequest(liar, misplaced, 0, TIMEOUT), "an Outgoing SSN Reset Request for "
                    + "stream " + misplaced + " from side " + liar, () -> wire.describeResets());
            trace.same("OPEN messages refused at side " + victim, refusedBefore + 1, sides[victim].refusedChannels());
            trace.same("DATA_CHANNEL_ACK messages from side " + victim + " on stream " + misplaced, 0,
                    wire.count(victim, misplaced, Wire.ACK));
            // The reset of a stream the other end never had: one end closes a negotiated channel the other never
            // created, and the other resets its own direction of the stream in answer
            var closer = random.nextInt(2);
            var answerer = 1 - closer;
            var used = new TreeSet<Integer>();
            used.add(misplaced);
            liarChannel.id().ifPresent(used::add);
            var id = answerer;
            while (used.contains(id)) {
                id += 2;
            }
            var mode = List.of("now", "later", "in progress", "never").get(random.nextInt(4));
            var negotiated = sides[closer].createDataChannel("n" + nextLabel++,
                    DataChannelInit.reliable().withNegotiatedId(id));
            trace.holds(negotiated.awaitOpen(TIMEOUT), "a negotiated channel on " + id + " opens at side " + closer,
                    () -> negotiated.readyState().toString());
            trace.op("close negotiated " + id + " at side " + closer + ", answered " + mode);
            var answers = wire.resetRequests(answerer, id);
            switch (mode) {
                case "later", "never" -> wire.holdResponses(closer, id, false);
                case "in progress" -> wire.holdResponses(closer, id, true);
                default -> {
                }
            }
            negotiated.close();
            var reset = wire.awaitResetRequest(answerer, id, answers, TIMEOUT);
            trace.holds(reset, "side " + answerer + " resets its direction of stream " + id + ", which the peer reset",
                    () -> wire.describeResets());
            if (!mode.equals("now")) {
                trace.holds(wire.awaitHeldResponse(TIMEOUT), "side " + closer + " answers the reset of stream " + id,
                        () -> wire.describeResets());
                // The reset is under way: the id stays taken
                var refused = false;
                try {
                    sides[answerer].createDataChannel("n" + nextLabel++,
                            DataChannelInit.reliable().withNegotiatedId(id));
                } catch (SctpTransportException _) {
                    refused = true;
                }
                trace.same("negotiated id " + id + " refused while its reset is " + mode, true, refused);
                var inBand = sides[answerer].createDataChannel("c" + nextLabel++, DataChannelInit.reliable());
                var inBandId = inBand.id().orElseThrow();
                trace.holds(inBandId != id, "an in-band channel takes no id whose reset is " + mode,
                        () -> "id " + inBandId);
                trace.holds(sides[closer].acceptDataChannel(TIMEOUT).isPresent(), "the in-band channel is accepted",
                        () -> "nothing accepted");
                if (mode.equals("never")) {
                    Thread.sleep(300);
                    var stillRefused = false;
                    try {
                        sides[answerer].createDataChannel("n" + nextLabel++,
                                DataChannelInit.reliable().withNegotiatedId(id));
                    } catch (SctpTransportException _) {
                        stillRefused = true;
                    }
                    trace.same("negotiated id " + id + " refused while its reset is never answered", true,
                            stillRefused);
                    return;
                }
                wire.releaseResponses();
            }
            // Performed: the id is free again
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            var freed = false;
            while (!freed && System.nanoTime() < deadline) {
                try {
                    sides[answerer].createDataChannel("n" + nextLabel++,
                            DataChannelInit.reliable().withNegotiatedId(id));
                    freed = true;
                } catch (SctpTransportException _) {
                    Thread.sleep(5);
                }
            }
            trace.holds(freed, "negotiated id " + id + " free once its reset was answered " + mode,
                    () -> wire.describeResets());
        }

        /// Waits for every close under way to complete at both ends.
        private void settle() throws InterruptedException {
            for (var pair : pairs) {
                if (pair.closedByApp[0] || pair.closedByApp[1]) {
                    trace.holds(pair.ends[0].awaitClosed(TIMEOUT) && pair.ends[1].awaitClosed(TIMEOUT),
                            "close of " + pair.label + " completes", () -> pair.ends[0].readyState() + "/"
                                    + pair.ends[1].readyState());
                }
            }
        }

        /// The receive bounds: the client sends, the server never reads but when the generator says so.
        private void bounds() throws Exception {
            var budget = family.equals("association-budget") || family.equals("budget-late-messages");
            var late = family.equals("budget-late-messages");
            var channelBound = budget ? 1L << 40 : random.nextLong(600, 20_000);
            var total = budget ? random.nextLong(600, 30_000) : 1L << 40;
            trace.op("bounds channel " + channelBound + " total " + total);
            connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytes(channelBound)
                    .withMaxReceiveBufferedBytesTotal(total));
            var count = 1 + random.nextInt(4);
            for (var index = 0; index < count; index++) {
                open(0, false, true);
            }
            var model = new BoundsModel(channelBound, total, count);
            if (late) {
                // From here on the receiver's stream resets wait until the sender sent into the failed channels
                wire.hold(true);
            }
            for (var step = 0; step < ModelCheck.operations(80); step++) {
                var index = random.nextInt(count);
                var pair = pairs.get(index);
                if (random.nextInt(100) < 75) {
                    var failedBefore = model.failed.clone();
                    if (!deliver(model, index, count, false)) {
                        continue;
                    }
                    if (late) {
                        // Every channel that just failed takes one to three more messages its sender sends before
                        // the reset reaches it: the receiver drops them and evicts nothing for them
                        var failedNow = false;
                        for (var other = 0; other < count; other++) {
                            if (model.failed[other] && !failedBefore[other]) {
                                failedNow = true;
                                for (var extra = 1 + random.nextInt(3); extra > 0; extra--) {
                                    deliver(model, other, count, true);
                                }
                            }
                        }
                        if (failedNow) {
                            trace.op("release the held stream resets");
                            wire.release(pipe[1]);
                            awaitFailedSenders(model, count);
                            wire.hold(true);
                        }
                    } else {
                        // The sender learns of each failed channel before the next message, so what it may still
                        // send does not depend on how fast the reset travels
                        awaitFailedSenders(model, count);
                    }
                } else {
                    var receiver = pair.ends[1];
                    trace.op("read " + pair.label);
                    String got;
                    try {
                        got = receiver.receive(Duration.ofMillis(20)).map(Run::idOf).orElse("none");
                    } catch (DataChannelReceiveOverflowException _) {
                        got = "overflow";
                    } catch (ClosedChannelException _) {
                        got = "closed";
                    }
                    trace.same("read on " + pair.label, model.read(index), got);
                }
            }
            for (var index = 0; index < count; index++) {
                var receiver = pairs.get(index).ends[1];
                trace.same("dropped on " + pairs.get(index).label, model.dropped[index],
                        receiver.statistics().messagesDropped());
            }
        }

        /// Waits until the sender of every channel the model holds failed has learned of it.
        private void awaitFailedSenders(BoundsModel model, int count) throws InterruptedException {
            for (var other = 0; other < count; other++) {
                var sender = pairs.get(other).ends[0];
                if (model.failed[other]) {
                    var wait = System.nanoTime() + TIMEOUT.toNanos();
                    while (sender.readyState() == DataChannelState.OPEN && System.nanoTime() < wait) {
                        Thread.sleep(1);
                    }
                    var label = pairs.get(other).label;
                    trace.holds(sender.readyState() != DataChannelState.OPEN, "a failed channel closes at "
                            + "the sender", () -> label);
                }
            }
        }

        /// Sends one message on channel `index` from the client and judges its arrival; `intoFailed` for a message the
        /// sender sends into a channel whose reset the loopback holds back. {@return whether `send` accepted it}
        private boolean deliver(BoundsModel model, int index, int count, boolean intoFailed) throws Exception {
            var pair = pairs.get(index);
            var text = family.equals("text-charge") || random.nextInt(4) == 0;
            var size = random.nextInt(4, 2500);
            var id = "m" + nextMessage++;
            String body = null;
            ByteBuffer buffer = null;
            long charge;
            if (text) {
                var filler = family.equals("text-charge") ? "\u20AC\u20AC\u20AC\u00E9a".repeat(size / 5)
                        : "x".repeat(size);
                body = id + ";" + filler;
                charge = chargeOf(body);
            } else {
                buffer = binary(id, size);
                charge = buffer.remaining() + MESSAGE_OVERHEAD;
            }
            var receiver = pair.ends[1];
            var before = arrivals(receiver);
            var totalBefore = totalArrivals(count);
            var droppedBefore = new long[count];
            for (var other = 0; other < count; other++) {
                droppedBefore[other] = pairs.get(other).ends[1].statistics().messagesDropped();
            }
            trace.op("send " + id + " on " + pair.label + " charge " + charge + (intoFailed ? " into the failed "
                    + "channel" : ""));
            try {
                if (text) {
                    pair.ends[0].send(body);
                } else {
                    pair.ends[0].send(buffer);
                }
            } catch (ClosedChannelException _) {
                trace.holds(model.failed[index] && !intoFailed, intoFailed ? "a channel whose reset was held back "
                                + "accepts the send" : "a send refused as closed only after the receiver failed",
                        () -> pair.label);
                return false;
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (arrivals(receiver) == before && System.nanoTime() < deadline) {
                Thread.sleep(1);
            }
            trace.holds(arrivals(receiver) != before, "the message reaches the receiver",
                    () -> "arrivals " + before + " -> " + arrivals(receiver));
            var heldBefore = model.messagesHeld();
            java.util.function.Function<List<Integer>, Integer> tieBreak = tie -> {
                // Equally full channels: the documented choice is any of them (row datachannel-eviction-tie), so the
                // model takes the one Parley discarded
                trace.differs(family.equals("budget-late-messages") ? "datachannel-eviction-tie-late"
                        : "datachannel-eviction-tie");
                for (var candidate : tie) {
                    var droppedNow = pairs.get(candidate).ends[1].statistics().messagesDropped();
                    if (droppedNow > droppedBefore[candidate]) {
                        return candidate;
                    }
                }
                return tie.getFirst();
            };
            var modelBefore = intoFailed ? model.copy() : null;
            var evicted = model.arrive(index, id, charge, tieBreak);
            trace.op("model evicted " + evicted);
            if (intoFailed && !dropsAgree(model, count)) {
                // Known: SctpTransport makes room in the receive budget for a message to a channel that already
                // failed, evicting the channel holding the most unread bytes, then drops the message; recognised
                // only when Parley's drops are exactly that eviction's
                var victims = modelBefore.arriveEvicting(index, charge, tieBreak);
                if (!victims.isEmpty() && dropsAgree(modelBefore, count)) {
                    var names = new ArrayList<String>();
                    for (var victim : victims) {
                        names.add(pairs.get(victim).label);
                    }
                    trace.diverged("message " + id + " into failed channel " + pair.label + " evicted " + names
                            + ": model none");
                    model.assign(modelBefore);
                }
            }
            // An eviction counts the messages it discards as dropped, besides the message that arrived
            var discarded = heldBefore - model.messagesHeld() + (model.kept(index, id) ? 1 : 0);
            var expectedTotal = totalBefore + 1 + Math.max(0, discarded);
            var actualTotal = totalArrivals(count);
            for (var other = 0; other < count; other++) {
                trace.same("dropped on " + pairs.get(other).label + " after " + id, model.dropped[other],
                        pairs.get(other).ends[1].statistics().messagesDropped());
            }
            trace.same("received plus dropped over every channel after " + id, expectedTotal, actualTotal);
            return true;
        }

        /// {@return whether the messages `model` counts dropped on each receiving end are Parley's}
        private boolean dropsAgree(BoundsModel model, int count) {
            for (var other = 0; other < count; other++) {
                if (model.dropped[other] != pairs.get(other).ends[1].statistics().messagesDropped()) {
                    return false;
                }
            }
            return true;
        }

        /// SctpConfig: "two bytes per character for text with any character beyond one UTF-8 byte", plus 128.
        private static long chargeOf(String text) {
            var size = text.getBytes(StandardCharsets.UTF_8).length;
            return (size == text.length() ? size : 2L * text.length()) + MESSAGE_OVERHEAD;
        }

        /// {@return the messages received plus dropped over the receiving ends of the first `count` channels}
        private long totalArrivals(int count) {
            var total = 0L;
            for (var index = 0; index < count; index++) {
                total += arrivals(pairs.get(index).ends[1]);
            }
            return total;
        }

        private static long arrivals(DataChannel receiver) {
            var statistics = receiver.statistics();
            return statistics.messagesReceived() + statistics.messagesDropped();
        }

    }

    /// The receive bounds model, one entry per channel.
    private static final class BoundsModel {
        private final long channelBound;
        private final long total;
        final List<List<Object[]>> inbox = new ArrayList<>();
        final boolean[] failed;
        final long[] dropped;

        BoundsModel(long channelBound, long total, int channels) {
            this.channelBound = channelBound;
            this.total = total;
            this.failed = new boolean[channels];
            this.dropped = new long[channels];
            for (var index = 0; index < channels; index++) {
                inbox.add(new ArrayList<>());
            }
        }

        /// {@return a copy of this model}
        BoundsModel copy() {
            var copy = new BoundsModel(channelBound, total, failed.length);
            copy.assign(this);
            return copy;
        }

        /// Takes the state of `other`.
        void assign(BoundsModel other) {
            for (var index = 0; index < inbox.size(); index++) {
                inbox.get(index).clear();
                inbox.get(index).addAll(other.inbox.get(index));
            }
            System.arraycopy(other.failed, 0, failed, 0, failed.length);
            System.arraycopy(other.dropped, 0, dropped, 0, dropped.length);
        }

        /// A message arrives for the failed `channel` and evicts, while it would not fit, the channel holding the most
        /// unread bytes before it is dropped; {@return the channels evicted}
        List<Integer> arriveEvicting(int channel, long charge, java.util.function.Function<List<Integer>, Integer> tie) {
            var evicted = evict(charge, tie);
            dropped[channel]++;
            return evicted;
        }

        private long unread(int channel) {
            var sum = 0L;
            for (var message : inbox.get(channel)) {
                sum += (Long) message[1];
            }
            return sum;
        }

        private long held() {
            var sum = 0L;
            for (var index = 0; index < inbox.size(); index++) {
                sum += unread(index);
            }
            return sum;
        }

        /// A message arrives; returns the channels it evicted.
        List<Integer> arrive(int channel, String id, long charge, java.util.function.Function<List<Integer>,
                Integer> tie) {
            if (failed[channel]) {
                dropped[channel]++;
                return new ArrayList<>();
            }
            var evicted = evict(charge, tie);
            if (failed[channel]) {
                dropped[channel]++;
                return evicted;
            }
            if (unread(channel) + charge > channelBound) {
                dropped[channel]++;
                failed[channel] = true;
                return evicted;
            }
            inbox.get(channel).add(new Object[]{id, charge});
            return evicted;
        }

        /// Evicts, while a message of `charge` would not fit the association's budget, the channel holding the most
        /// unread bytes; {@return the channels evicted}
        private List<Integer> evict(long charge, java.util.function.Function<List<Integer>, Integer> tie) {
            var evicted = new ArrayList<Integer>();
            while (held() + charge > total) {
                var most = 0L;
                var largest = new ArrayList<Integer>();
                for (var index = 0; index < inbox.size(); index++) {
                    var unread = unread(index);
                    if (unread > most) {
                        most = unread;
                        largest.clear();
                        largest.add(index);
                    } else if (unread == most && unread > 0) {
                        largest.add(index);
                    }
                }
                if (largest.isEmpty()) {
                    break;
                }
                var victim = largest.size() == 1 ? largest.getFirst() : tie.apply(largest);
                dropped[victim] += inbox.get(victim).size();
                inbox.get(victim).clear();
                failed[victim] = true;
                evicted.add(victim);
            }
            return evicted;
        }

        /// {@return the messages the channels hold unread}
        int messagesHeld() {
            var held = 0;
            for (var messages : inbox) {
                held += messages.size();
            }
            return held;
        }

        /// {@return whether `channel` holds the message `id`}
        boolean kept(int channel, String id) {
            for (var message : inbox.get(channel)) {
                if (message[0].equals(id)) {
                    return true;
                }
            }
            return false;
        }

        /// {@return what a read of `channel` gives: its next message, the failure once its kept messages were read,
        /// or none}
        String read(int channel) {
            var messages = inbox.get(channel);
            if (!messages.isEmpty()) {
                return (String) messages.removeFirst()[0];
            }
            return failed[channel] ? "overflow" : "none";
        }
    }

    /// The SCTP packets each end sent on the loopback, read by the test's own reader of RFC 9260 (the common header
    /// and the DATA chunk), RFC 8260 (the I-DATA chunk), RFC 6525 (the Outgoing SSN Reset Request and Re-configuration
    /// Response parameters of a RE-CONFIG chunk) and RFC 8832 (the messages of PPID 50), never by Parley's: a wire
    /// error Parley makes alike when it writes and when it reads shows here. It plays the peer's part where the test
    /// asks: it can hold back the packets one end sends that carry a RE-CONFIG chunk and send them later, hold back the
    /// RE-CONFIG responses of one end or answer the first "In progress", and move the next `DATA_CHANNEL_OPEN` of one
    /// end onto another stream, recomputing the CRC32c of a packet it rewrites (RFC 9260 appendix A).
    private static final class Wire {
        /// RFC 8832 section 8.2.1: the message type of `DATA_CHANNEL_OPEN` and `DATA_CHANNEL_ACK`.
        static final int OPEN = 0x03;
        static final int ACK = 0x02;
        /// RFC 8832 section 8.1: the payload protocol identifier of DCEP, "WebRTC DCEP".
        private static final long DCEP_PPID = 50;
        /// RFC 9260 section 3.2: the DATA chunk type; RFC 8260 section 2.1: I-DATA; RFC 6525 section 3.1:
        /// RE-CONFIG.
        private static final int DATA = 0;
        private static final int I_DATA = 64;
        private static final int RE_CONFIG = 130;
        /// RFC 6525 section 4: the Outgoing SSN Reset Request and Re-configuration Response parameters.
        private static final int OUTGOING_RESET = 13;
        private static final int RESPONSE = 16;
        /// RFC 6525 section 4.4: the result "In progress".
        private static final int IN_PROGRESS = 6;
        /// RFC 9260 section 3.3.1: the B and E flags of a DATA chunk, both set on an unfragmented message.
        private static final int BEGIN_END = 0x03;

        /// One DCEP message, as sent.
        static final class Message {
            final int side;
            final int stream;
            final byte[] body;
            boolean taken;

            Message(int side, int stream, byte[] body) {
                this.side = side;
                this.stream = stream;
                this.body = body;
            }

            int u8(int offset) {
                return body.length > offset ? body[offset] & 0xFF : -1;
            }

            int u16(int offset) {
                return body.length > offset + 1 ? (body[offset] & 0xFF) << 8 | body[offset + 1] & 0xFF : -1;
            }

            long u32(int offset) {
                return body.length > offset + 3 ? (long) u16(offset) << 16 | u16(offset + 2) : -1;
            }

            String text(int offset, int length) {
                if (offset < 0 || length < 0 || offset + length > body.length) {
                    return "<" + length + " bytes past the message>";
                }
                return new String(body, offset, length, StandardCharsets.UTF_8);
            }

            @Override
            public String toString() {
                return "side " + side + " stream " + stream + " type " + u8(0);
            }
        }

        /// The DCEP messages, in the order sent; guarded by this.
        private final List<Message> messages = new ArrayList<>();
        /// The chunks already read, so a retransmission is read once: side, chunk type, stream, TSN; guarded by
        /// this.
        private final java.util.Set<String> chunks = new java.util.HashSet<>();
        /// The packets held back; guarded by this.
        private final List<byte[]> held = new ArrayList<>();
        /// Whether the packets of side 1 carrying a RE-CONFIG chunk are held back; guarded by this.
        private boolean holding;
        /// The loopback ends, to send the packets the wire rewrites.
        LoopbackDatagramTransport[] ends;
        /// Whether the calling thread sends a packet the wire rewrote, which passes untouched.
        private final ThreadLocal<Boolean> reinjecting = ThreadLocal.withInitial(() -> false);
        /// The side whose next `DATA_CHANNEL_OPEN` moves to stream [#moveTo], or -1; guarded by this.
        private int moveSide = -1;
        private int moveTo;
        private boolean moved;
        /// The Outgoing SSN Reset Requests read: side, stream and request sequence number, one entry per stream named;
        /// guarded by this.
        private final List<long[]> resetRequests = new ArrayList<>();
        /// The side whose RE-CONFIG responses are held back, or -1, and the stream whose reset they answer; guarded by
        /// this.
        private int responsesSide = -1;
        private int responsesStream;
        /// Whether the first response held is instead sent rewritten to "In progress"; guarded by this.
        private boolean inProgressFirst;
        private boolean rewritten;
        /// The responses held back or rewritten; guarded by this.
        private int answered;
        private final List<byte[]> heldResponses = new ArrayList<>();

        /// Reads a packet `side` sent; {@return whether the loopback must hold it back instead of delivering it}
        boolean sent(int side, ByteBuffer datagram) {
            var bytes = new byte[datagram.remaining()];
            datagram.duplicate().get(bytes);
            byte[] rewrite = null;
            synchronized (this) {
                var read = read(side, bytes);
                if (reinjecting.get()) {
                    return false;
                }
                if (side == moveSide && !moved && read.openChunk >= 0) {
                    rewrite = bytes.clone();
                    var order = checksumOrder(bytes);
                    rewrite[read.openChunk + 8] = (byte) (moveTo >>> 8);
                    rewrite[read.openChunk + 9] = (byte) moveTo;
                    writeChecksum(rewrite, order);
                    moved = true;
                } else if (side == responsesSide && answering(read, side) >= 0) {
                    var response = answering(read, side);
                    answered++;
                    if (inProgressFirst && !rewritten) {
                        rewrite = bytes.clone();
                        var order = checksumOrder(bytes);
                        rewrite[response + 8] = 0;
                        rewrite[response + 9] = 0;
                        rewrite[response + 10] = 0;
                        rewrite[response + 11] = IN_PROGRESS;
                        writeChecksum(rewrite, order);
                        rewritten = true;
                    } else {
                        heldResponses.add(bytes);
                        return true;
                    }
                } else if (side == 1 && holding && read.reconfig) {
                    held.add(bytes);
                    return true;
                }
            }
            if (rewrite == null) {
                return false;
            }
            reinjecting.set(true);
            try {
                ends[side].send(ByteBuffer.wrap(rewrite));
            } catch (java.io.IOException exception) {
                throw new java.io.UncheckedIOException(exception);
            } finally {
                reinjecting.set(false);
            }
            return true;
        }

        /// What [#read(int, byte\[\])] found in a packet: a RE-CONFIG chunk, the offset of the chunk carrying a
        /// `DATA_CHANNEL_OPEN` (-1 when absent) and the offsets of the Re-configuration Response parameters, with the
        /// packet.
        private record Read(boolean reconfig, int openChunk, List<Integer> responses, byte[] bytes) {
        }

        /// {@return the offset of the response in `read` that answers a request of the other side naming
        /// [#responsesStream], or -1}; the caller holds this
        private int answering(Read read, int side) {
            for (var offset : read.responses) {
                var sequence = u32(read.bytes, offset + 4);
                for (var request : resetRequests) {
                    if (request[0] == 1 - side && request[1] == responsesStream && request[2] == sequence) {
                        return offset;
                    }
                }
            }
            return -1;
        }

        /// {@return the order the packet's CRC32c is stored in: 0 for a zero checksum (RFC 9653), 1 little-endian, 2
        /// big-endian, -1 when neither matches}
        private static int checksumOrder(byte[] packet) {
            var stored = u32(packet, 8);
            if (stored == 0) {
                return 0;
            }
            var crc = crc32c(packet);
            if (crc == stored) {
                return 2;
            }
            return Long.reverseBytes(crc) >>> 32 == stored ? 1 : -1;
        }

        /// Writes the CRC32c of `packet` in `order` ([#checksumOrder(byte\[\])]).
        private static void writeChecksum(byte[] packet, int order) {
            if (order <= 0) {
                return;
            }
            var crc = crc32c(packet);
            if (order == 1) {
                crc = Long.reverseBytes(crc) >>> 32;
            }
            packet[8] = (byte) (crc >>> 24);
            packet[9] = (byte) (crc >>> 16);
            packet[10] = (byte) (crc >>> 8);
            packet[11] = (byte) crc;
        }

        /// {@return the CRC32c of `packet` with its checksum field taken as zero (RFC 9260 appendix A)}
        private static long crc32c(byte[] packet) {
            var copy = packet.clone();
            copy[8] = copy[9] = copy[10] = copy[11] = 0;
            var crc = new java.util.zip.CRC32C();
            crc.update(copy);
            return crc.getValue();
        }

        /// Reads the chunks of a packet, recording its DCEP messages and reset requests.
        private Read read(int side, byte[] bytes) {
            // RFC 9260 section 3: a 12-byte common header, then chunks padded to four bytes
            var reconfig = false;
            var openChunk = -1;
            var responses = new ArrayList<Integer>();
            var offset = 12;
            while (offset + 4 <= bytes.length) {
                var type = bytes[offset] & 0xFF;
                var flags = bytes[offset + 1] & 0xFF;
                var length = (bytes[offset + 2] & 0xFF) << 8 | bytes[offset + 3] & 0xFF;
                if (length < 4 || offset + length > bytes.length) {
                    break;
                }
                if (type == RE_CONFIG) {
                    reconfig = true;
                    // RFC 6525 section 3.1: parameters of a type and a length, padded to four bytes
                    var parameter = offset + 4;
                    while (parameter + 4 <= offset + length) {
                        var kind = (bytes[parameter] & 0xFF) << 8 | bytes[parameter + 1] & 0xFF;
                        var size = (bytes[parameter + 2] & 0xFF) << 8 | bytes[parameter + 3] & 0xFF;
                        if (size < 4 || parameter + size > offset + length) {
                            break;
                        }
                        if (kind == OUTGOING_RESET && size >= 16) {
                            var sequence = u32(bytes, parameter + 4);
                            for (var stream = parameter + 16; stream + 2 <= parameter + size; stream += 2) {
                                resetRequests.add(new long[]{side, (bytes[stream] & 0xFF) << 8
                                        | bytes[stream + 1] & 0xFF, sequence});
                            }
                        } else if (kind == RESPONSE && size >= 12) {
                            responses.add(parameter);
                        }
                        parameter += (size + 3) & ~3;
                    }
                } else if (type == DATA && length >= 16 || type == I_DATA && length >= 20) {
                    var tsn = u32(bytes, offset + 4);
                    var stream = (bytes[offset + 8] & 0xFF) << 8 | bytes[offset + 9] & 0xFF;
                    // DATA: TSN, stream, SSN, PPID; I-DATA: TSN, stream, reserved, MID, PPID (on the first fragment)
                    var ppid = u32(bytes, offset + (type == DATA ? 12 : 16));
                    var data = offset + (type == DATA ? 16 : 20);
                    if ((flags & BEGIN_END) == BEGIN_END && ppid == DCEP_PPID) {
                        if (data < offset + length && (bytes[data] & 0xFF) == OPEN && openChunk < 0) {
                            openChunk = offset;
                        }
                        if (chunks.add(side + "/" + type + "/" + stream + "/" + tsn)) {
                            messages.add(new Message(side, stream, java.util.Arrays.copyOfRange(bytes, data,
                                    offset + length)));
                        }
                    }
                }
                offset += (length + 3) & ~3;
            }
            return new Read(reconfig, openChunk, responses, bytes);
        }

        /// Moves the next `DATA_CHANNEL_OPEN` `side` sends onto stream `stream`.
        synchronized void moveNextOpen(int side, int stream) {
            moveSide = side;
            moveTo = stream;
            moved = false;
        }

        /// {@return whether the `DATA_CHANNEL_OPEN` [#moveNextOpen(int, int)] asked for was moved within `timeout`}
        boolean awaitMoved(Duration timeout) throws InterruptedException {
            var deadline = System.nanoTime() + timeout.toNanos();
            while (System.nanoTime() < deadline) {
                synchronized (this) {
                    if (moved) {
                        return true;
                    }
                }
                Thread.sleep(1);
            }
            return false;
        }

        /// {@return the Outgoing SSN Reset Requests naming `stream` that `side` sent, retransmissions included}
        synchronized int resetRequests(int side, int stream) {
            var count = 0;
            for (var request : resetRequests) {
                if (request[0] == side && request[1] == stream) {
                    count++;
                }
            }
            return count;
        }

        /// {@return whether `side` sent more than `before` Outgoing SSN Reset Requests naming `stream` within
        /// `timeout`}
        boolean awaitResetRequest(int side, int stream, int before, Duration timeout) throws InterruptedException {
            var deadline = System.nanoTime() + timeout.toNanos();
            while (System.nanoTime() < deadline) {
                if (resetRequests(side, stream) > before) {
                    return true;
                }
                Thread.sleep(1);
            }
            return false;
        }

        /// Holds back the RE-CONFIG responses `side` sends to the other side's reset requests naming `stream`, the
        /// first one sent rewritten to "In progress" instead when `inProgressFirst`.
        synchronized void holdResponses(int side, int stream, boolean inProgressFirst) {
            responsesSide = side;
            responsesStream = stream;
            this.inProgressFirst = inProgressFirst;
            rewritten = false;
            answered = 0;
        }

        /// {@return whether a response was held back or rewritten within `timeout`}
        boolean awaitHeldResponse(Duration timeout) throws InterruptedException {
            var deadline = System.nanoTime() + timeout.toNanos();
            while (System.nanoTime() < deadline) {
                synchronized (this) {
                    if (answered > 0) {
                        return true;
                    }
                }
                Thread.sleep(1);
            }
            return false;
        }

        /// Stops holding back responses and sends those held, in order.
        void releaseResponses() throws java.io.IOException {
            List<byte[]> packets;
            int side;
            synchronized (this) {
                side = responsesSide;
                responsesSide = -1;
                packets = List.copyOf(heldResponses);
                heldResponses.clear();
            }
            for (var packet : packets) {
                ends[side].send(ByteBuffer.wrap(packet));
            }
        }

        /// {@return the DCEP messages of `type` `side` sent on `stream`}
        synchronized int count(int side, int stream, int type) {
            var count = 0;
            for (var message : messages) {
                if (message.side == side && message.stream == stream && message.u8(0) == type) {
                    count++;
                }
            }
            return count;
        }

        /// {@return the reset requests read, for a failure}
        synchronized String describeResets() {
            var text = new StringBuilder();
            for (var request : resetRequests) {
                text.append(request[0]).append(':').append(request[1]).append('#').append(request[2]).append(' ');
            }
            return text + "responses held or rewritten " + answered;
        }

        private static long u32(byte[] bytes, int offset) {
            return (long) (bytes[offset] & 0xFF) << 24 | (bytes[offset + 1] & 0xFF) << 16
                    | (bytes[offset + 2] & 0xFF) << 8 | bytes[offset + 3] & 0xFF;
        }

        /// {@return the first message of `type` on `stream` from `side` not taken yet, taking it, or `null`}
        synchronized Message take(int side, int stream, int type) {
            for (var message : messages) {
                if (!message.taken && message.side == side && message.stream == stream && message.u8(0) == type) {
                    message.taken = true;
                    return message;
                }
            }
            return null;
        }

        /// {@return [#take(int, int, int)] once it finds the message within `timeout`, or `null`}
        Message await(int side, int stream, int type, Duration timeout) throws InterruptedException {
            var deadline = System.nanoTime() + timeout.toNanos();
            while (true) {
                var message = take(side, stream, type);
                if (message != null || System.nanoTime() > deadline) {
                    return message;
                }
                Thread.sleep(1);
            }
        }

        /// {@return the `DATA_CHANNEL_OPEN` messages sent on `stream` by either side}
        synchronized int opens(int stream) {
            var count = 0;
            for (var message : messages) {
                if (message.stream == stream && message.u8(0) == OPEN) {
                    count++;
                }
            }
            return count;
        }

        /// {@return the DCEP messages read, for a failure}
        synchronized String describe() {
            return messages.toString();
        }

        /// Starts or stops holding back the packets of side 1 that carry a RE-CONFIG chunk.
        synchronized void hold(boolean hold) {
            holding = hold;
        }

        /// Stops holding back and sends the packets held, in order, from `end`.
        void release(LoopbackDatagramTransport end) throws java.io.IOException {
            List<byte[]> packets;
            synchronized (this) {
                holding = false;
                packets = List.copyOf(held);
                held.clear();
            }
            for (var packet : packets) {
                end.send(ByteBuffer.wrap(packet));
            }
        }
    }
}
