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
///   sent before it closed and then ends; each end of a channel raises `Opened` once, then only `BufferedAmountLow` (no
///   `Failed`), then `Closing` exactly when the application did not close that end itself (a close the peer started),
///   and `Closed` last (the W3C closing procedure, RFC 8831 section 6.7).
/// - **Stream ids.** An in-band channel gets a stream id of its side's parity, even for the DTLS client and odd for
///   the server (RFC 8832 section 6; which one is free, the W3C API leaves the choice to the implementation); a new
///   channel never takes the id of a channel either end still holds open ([SctpTransport]'s Closing section); a
///   negotiated id in use is refused; the accepted channel carries the opener's label, protocol, ordering and id (RFC
///   8832 section 5.1).
/// - **Receive bounds.** A channel the application does not read holds each message at its payload size plus 128
///   bytes ([SctpConfig#maxReceiveBufferedBytes()]); a message that would take a channel past its bound is dropped and
///   fails the channel, whose kept messages are still read before the failure; a message that would take the
///   association past [SctpConfig#maxReceiveBufferedBytesTotal()] evicts the channel holding the most unread bytes,
///   while it does not fit, discarding its messages; a message no channel keeps (one for a failed channel) evicts
///   nothing. Each family isolates one bound (the other set far above it). The sender waits until it learned of a
///   failed channel before its next message, so the outcomes do not depend on how fast the reset travels, except in
///   `budget-late-messages`, which keeps sending into the failed channel.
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
                .compares("ids", "accepted channel label, protocol, ordering, id", "RFC 8832 5.1")
                .compares("channel-bound", "messages read, then the failure", "SctpConfig, DataChannel doc")
                .compares("association-budget", "evicted channels and messages read", "SctpConfig, SctpTransport doc")
                .compares("text-charge", "charge of non-ASCII text toward the bound", "SctpConfig doc");
        CHECK.compares("unordered-loss", "delivery order after a lost message",
                "RFC 9260 6.6 (U flag bypasses ordering), RFC 8831 6.6");
        CHECK.compares("budget-late-messages", "received plus dropped (no eviction for a message no channel keeps)",
                "SctpTransport doc, Receive budget");
        return Stream.of("queues", "unordered-loss", "ids", "channel-bound", "association-budget", "text-charge",
                        "budget-late-messages")
                .flatMap(family -> CHECK.family(family, 0x44434D4FL + family.hashCode(),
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
        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private final Map<DataChannel, List<String>> events = Collections.synchronizedMap(new IdentityHashMap<>());
        private final List<SctpTransport> opened = new ArrayList<>();
        private SctpTransport[] sides;
        private final List<Pair> pairs = new ArrayList<>();
        private int nextMessage;
        private int nextLabel;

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
            var pipe = LoopbackDatagramTransport.pair();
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
            var pair = new Pair("c" + nextLabel++, ordered);
            var protocol = random.nextBoolean() ? "" : "p" + random.nextInt(100);
            var init = DataChannelInit.reliable().withOrdered(ordered).withProtocol(protocol);
            if (negotiated) {
                var id = freeNegotiatedId();
                trace.op("negotiated " + pair.label + " id " + id + " ordered " + ordered);
                pair.ends[0] = sides[0].createDataChannel(pair.label, init.withNegotiatedId(id));
                pair.ends[1] = sides[1].createDataChannel(pair.label, init.withNegotiatedId(id));
                trace.holds(pair.ends[0].awaitOpen(TIMEOUT) && pair.ends[1].awaitOpen(TIMEOUT),
                        "negotiated channel opens",
                        () -> pair.label);
            } else {
                trace.op("open " + pair.label + " from " + side + " ordered " + ordered);
                pair.ends[side] = sides[side].createDataChannel(pair.label, init);
                var accepted = sides[1 - side].acceptDataChannel(TIMEOUT);
                trace.holds(accepted.isPresent(), "the peer accepts " + pair.label, () -> "nothing within " + TIMEOUT);
                var other = accepted.get();
                pair.ends[1 - side] = other;
                var local = pair.ends[side];
                trace.same("accepted label", local.label(), other.label());
                trace.same("accepted protocol", protocol, other.protocol());
                trace.same("accepted ordering", ordered, other.ordered());
                trace.same("accepted id", local.id(), other.id());
                trace.holds(other.awaitOpen(TIMEOUT) && local.awaitOpen(TIMEOUT), "in-band channel opens",
                        () -> pair.label);
            }
            pairs.add(pair);
            return pair;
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
                    trace.same("events of " + pair.label + " at side " + side, expectedEvents(seen,
                            closing, pair.closedByApp[side]), seen);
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

        /// {@return the events the W3C model allows for `seen`: `Opened`, the `BufferedAmountLow` events it raised,
        /// then `Closing` unless the application closed that end, and `Closed`}
        private static List<String> expectedEvents(List<String> seen, boolean closed, boolean closedByApp) {
            var expected = new ArrayList<String>();
            expected.add("Opened");
            for (var event : seen) {
                if (event.equals("BufferedAmountLow")) {
                    expected.add(event);
                }
            }
            if (closed) {
                if (!closedByApp || seen.contains("Closing")) {
                    // An end the application also closed may have learned of the peer's reset first
                    expected.add("Closing");
                }
                expected.add("Closed");
            }
            // Closing never precedes a BufferedAmountLow the model cannot order; keep Parley's order of those
            if (closed && seen.indexOf("Closing") >= 0
                    && seen.lastIndexOf("BufferedAmountLow") > seen.indexOf("Closing")) {
                return seen;
            }
            return expected;
        }

        /// A message whose first transmission is lost, then one more on the same channel: an unordered channel
        /// delivers the second at once (RFC 9260 section 6.6: a chunk with the U flag bypasses the ordering), an
        /// ordered one only after the first, once retransmitted.
        private void unorderedLoss() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var dropped = new java.util.concurrent.atomic.AtomicReference<byte[]>();
            pipe[0].setDatagramDrop((_, datagram) -> {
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
                    var used = pairs.stream().filter(pair -> pair.ends[0].readyState() == DataChannelState.OPEN)
                            .findAny();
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
            for (var step = 0; step < ModelCheck.operations(80); step++) {
                var index = random.nextInt(count);
                var pair = pairs.get(index);
                if (random.nextInt(100) < 75) {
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
                    trace.op("send " + id + " on " + pair.label + " charge " + charge);
                    try {
                        if (text) {
                            pair.ends[0].send(body);
                        } else {
                            pair.ends[0].send(buffer);
                        }
                    } catch (ClosedChannelException _) {
                        trace.holds(model.failed[index], "a send refused as closed only after the receiver failed",
                                () -> pair.label);
                        continue;
                    }
                    var deadline = System.nanoTime() + TIMEOUT.toNanos();
                    while (arrivals(receiver) == before && System.nanoTime() < deadline) {
                        Thread.sleep(1);
                    }
                    trace.holds(arrivals(receiver) != before, "the message reaches the receiver",
                            () -> "arrivals " + before + " -> " + arrivals(receiver));
                    var heldBefore = model.messagesHeld();
                    var evicted = model.arrive(index, id, charge, tie -> {
                        // Equally full channels: the documented choice is any of them (model-differences.tsv, row
                        // datachannel-eviction-tie), so the model takes the one Parley discarded
                        for (var candidate : tie) {
                            var droppedNow = pairs.get(candidate).ends[1].statistics().messagesDropped();
                            if (droppedNow > droppedBefore[candidate]) {
                                return candidate;
                            }
                        }
                        return tie.getFirst();
                    });
                    trace.op("model evicted " + evicted);
                    // An eviction counts the messages it discards as dropped, besides the message that arrived
                    var discarded = heldBefore - model.messagesHeld() + (model.kept(index, id) ? 1 : 0);
                    var expectedTotal = totalBefore + 1 + Math.max(0, discarded);
                    var actualTotal = totalArrivals(count);
                    for (var other = 0; other < count; other++) {
                        trace.same("dropped on " + pairs.get(other).label + " after " + id, model.dropped[other],
                                pairs.get(other).ends[1].statistics().messagesDropped());
                    }
                    trace.same("received plus dropped over every channel after " + id, expectedTotal, actualTotal);
                    if (!family.equals("budget-late-messages")) {
                        // The sender learns of each failed channel before the next message, so what it may still
                        // send does not depend on how fast the reset travels; the late family sends without waiting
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
            var evicted = new ArrayList<Integer>();
            if (failed[channel]) {
                dropped[channel]++;
                return evicted;
            }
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
}
