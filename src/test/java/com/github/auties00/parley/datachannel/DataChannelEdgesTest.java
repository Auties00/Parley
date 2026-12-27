package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.sctp.PacketTransport;
import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SctpSocket;
import com.github.auties00.sctp.StreamId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The edges of the data channel protocol, run against a raw SCTP socket that plays a browser exactly as a test
/// needs: a user message before the `DATA_CHANNEL_ACK`, an ABORT with a cause, a peer with few streams, the deprecated
/// partial payload protocol identifiers; plus the remote maximum message size rules and the closing procedure.
@DisplayName("Data channel edges")
@Timeout(60)
class DataChannelEdgesTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final PayloadProtocolId DCEP = PayloadProtocolId.of(50);

    private final List<AutoCloseable> opened = new ArrayList<>();

    /// The streams Parley reset, as the raw peer saw their incoming resets.
    private final List<Integer> peerResets = new CopyOnWriteArrayList<>();

    @AfterEach
    void closeAll() throws Exception {
        for (var closeable : opened.reversed()) {
            closeable.close();
        }
    }

    /// A [PacketTransport] over one end of a [LoopbackDatagramTransport], for the raw peer.
    private static final class LoopbackPackets implements PacketTransport {
        private final LoopbackDatagramTransport end;
        private final java.util.concurrent.LinkedBlockingQueue<ByteBuffer> inbox =
                new java.util.concurrent.LinkedBlockingQueue<>();
        private static final ByteBuffer END = ByteBuffer.allocate(0);

        LoopbackPackets(LoopbackDatagramTransport end) {
            this.end = end;
            end.setReceiver((packet, _) -> {
                var copy = new byte[packet.remaining()];
                packet.duplicate().get(copy);
                inbox.offer(ByteBuffer.wrap(copy));
            });
        }

        @Override
        public ByteBuffer receive() {
            try {
                var next = inbox.take();
                if (next == END) {
                    inbox.offer(END);
                    return null;
                }
                return next;
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return null;
            }
        }

        @Override
        public void send(ByteBuffer packet) throws IOException {
            end.send(packet);
        }

        @Override
        public void close() {
            inbox.offer(END);
        }
    }

    /// A Parley transport (the DTLS client) and a raw socket peer, connected.
    private record Pair(SctpTransport parley, SctpSocket peer) {
    }

    private Pair connect(SctpConfig config, int peerStreams, OptionalLong peerMaxMessageSize) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var parley = SctpTransport.overDatagrams(pipe[0], config);
        opened.add(parley);
        var peerBuilder = SctpSocket.builder(new LoopbackPackets(pipe[1]))
                // seed: the peer stack's own tags and TSNs, not input to the stack under test
                .random(new Random(7))
                .announcedMaximumIncomingStreams(peerStreams)
                .announcedMaximumOutgoingStreams(peerStreams)
                .heartbeatInterval(Duration.ZERO)
                .onIncomingStreamsReset(streams -> streams.forEach(stream -> peerResets.add(stream.id().value())));
        var peer = new AtomicReference<SctpSocket>();
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                peer.set(peerBuilder.connect(TIMEOUT));
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        if (peerMaxMessageSize.isPresent()) {
            parley.start(DtlsRole.CLIENT, 5000, peerMaxMessageSize.getAsLong(), TIMEOUT);
        } else {
            parley.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        }
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        opened.add(peer.get());
        return new Pair(parley, peer.get());
    }

    /// {@return a Parley client and server connected over `pipe`, the client with `clientConfig`}
    private SctpTransport[] connectPair(LoopbackDatagramTransport[] pipe, SctpConfig clientConfig) throws Exception {
        var client = SctpTransport.overDatagrams(pipe[0], clientConfig);
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        return new SctpTransport[]{client, server};
    }

    private Pair connect() throws Exception {
        return connect(SctpConfig.defaults(), 65535, OptionalLong.empty());
    }

    private static DcepMessage.Open receiveOpen(SctpSocket peer) throws Exception {
        var message = peer.receive(TIMEOUT);
        assertEquals(DCEP, message.payloadProtocol());
        return assertInstanceOf(DcepMessage.Open.class, DcepMessage.parse(message.payload()).orElseThrow());
    }

    private static void sendText(SctpSocket peer, int stream, String text, boolean ordered) throws Exception {
        peer.selectStream(StreamId.of(stream)).prepareSend(PayloadProtocolId.of(PayloadProtocol.STRING))
                .ordered(ordered).send(ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    @DisplayName("a user message that arrives before the DATA_CHANNEL_ACK is delivered and counts as the ACK")
    void messageBeforeAck() throws Exception {
        var pair = connect();
        var channel = pair.parley().createDataChannel("early", DataChannelInit.reliable()
                .withOrdered(false).withMaxRetransmits(0));
        assertEquals(DataChannelState.OPEN, channel.readyState());
        var stream = channel.id().orElseThrow();
        receiveOpen(pair.peer());
        // A browser that greets as soon as its channel opens may have the greeting overtake the ACK on an unordered
        // channel; RFC 8832 section 6 makes any user message an implicit ACK
        sendText(pair.peer(), stream, "hello before ack", false);
        assertEquals(new DataChannelMessage.Text("hello before ack"), channel.receive(TIMEOUT).orElseThrow());
        // The channel now sends unordered, as its options say
        channel.send("reply");
        var reply = pair.peer().receive(TIMEOUT);
        assertEquals("reply", StandardCharsets.UTF_8.decode(reply.payload()).toString());
        // The late ACK changes nothing
        pair.peer().selectStream(StreamId.of(stream)).prepareSend(DCEP).send(new DcepMessage.Ack().encode());
        sendText(pair.peer(), stream, "after ack", true);
        assertEquals(new DataChannelMessage.Text("after ack"), channel.receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("a peer ABORT reaches every channel as an error carrying its SCTP cause code")
    void abortCause() throws Exception {
        var pair = connect();
        var events = new CopyOnWriteArrayList<DataChannelEvent>();
        var channel = pair.parley().createDataChannel("doomed", DataChannelInit.reliable());
        try (var stream = channel.events()) {
            receiveOpen(pair.peer());
            pair.peer().close();
            assertTrue(channel.awaitClosed(TIMEOUT));
            for (var event : stream) {
                events.add(event);
            }
        }
        var error = events.stream().filter(DataChannelEvent.Failed.class::isInstance)
                .map(DataChannelEvent.Failed.class::cast).findFirst().orElseThrow(() -> new AssertionError(events));
        assertEquals(OptionalInt.of(12), error.sctpCauseCode());
        assertInstanceOf(SctpTransportException.class, error.cause());
        assertEquals(SctpTransportState.CLOSED, pair.parley().state());
    }

    @Test
    @DisplayName("maxChannels follows the negotiated stream counts, and exhausting them fails like an OperationError")
    void streamLimit() throws Exception {
        var pair = connect(SctpConfig.defaults(), 4, OptionalLong.empty());
        assertEquals(OptionalInt.of(4), pair.parley().maxChannels());
        // The DTLS client takes the even ids below the limit: 0 and 2
        var first = pair.parley().createDataChannel("a", DataChannelInit.reliable());
        var second = pair.parley().createDataChannel("b", DataChannelInit.reliable());
        assertEquals(OptionalInt.of(0), first.id());
        assertEquals(OptionalInt.of(2), second.id());
        assertThrows(SctpTransportException.class, () -> pair.parley().createDataChannel("c", DataChannelInit.reliable()));
        assertThrows(SctpTransportException.class,
                () -> pair.parley().createDataChannel("d", DataChannelInit.reliable().withNegotiatedId(4)));
        var third = pair.parley().createDataChannel("e", DataChannelInit.reliable().withNegotiatedId(3));
        assertEquals(DataChannelState.OPEN, third.readyState());
    }

    @Test
    @DisplayName("channels created before the start beyond the negotiated limit fail instead of opening")
    void streamLimitBeforeStart() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var parley = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        opened.add(parley);
        var early = new ArrayList<DataChannel>();
        for (var index = 0; index < 3; index++) {
            early.add(parley.createDataChannel("early" + index, DataChannelInit.reliable()));
        }
        var tooHigh = parley.createDataChannel("negotiated", DataChannelInit.reliable().withNegotiatedId(9));
        var errors = new CopyOnWriteArrayList<DataChannelEvent>();
        var stream = tooHigh.events();
        // seed: the peer stack's own tags and TSNs, not input to the stack under test
        var peerBuilder = SctpSocket.builder(new LoopbackPackets(pipe[1])).random(new Random(3))
                .announcedMaximumIncomingStreams(4).announcedMaximumOutgoingStreams(4).heartbeatInterval(Duration.ZERO);
        var peerRef = new AtomicReference<SctpSocket>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                peerRef.set(peerBuilder.connect(TIMEOUT));
            } catch (Exception exception) {
                throw new RuntimeException(exception);
            }
        });
        parley.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        thread.join();
        opened.add(peerRef.get());
        assertEquals(DataChannelState.OPEN, early.get(0).readyState());
        assertEquals(DataChannelState.OPEN, early.get(1).readyState());
        assertEquals(DataChannelState.CLOSED, early.get(2).readyState());
        assertEquals(DataChannelState.CLOSED, tooHigh.readyState());
        // The channel's stream ended when it failed, so iterating it takes what it queued and stops
        for (var event : stream) {
            errors.add(event);
        }
        stream.close();
        assertInstanceOf(DataChannelEvent.Failed.class, errors.getFirst());
        assertInstanceOf(DataChannelEvent.Closed.class, errors.getLast());
    }

    @Test
    @DisplayName("the deprecated partial payload identifiers 52 and 54 are refused, and the channel keeps working")
    void deprecatedPartialPpids() throws Exception {
        var pair = connect();
        var channel = pair.parley().createDataChannel("partial", DataChannelInit.reliable());
        var stream = channel.id().orElseThrow();
        receiveOpen(pair.peer());
        for (var ppid : new int[]{52, 54}) {
            pair.peer().selectStream(StreamId.of(stream)).prepareSend(PayloadProtocolId.of(ppid))
                    .send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
        }
        pair.peer().selectStream(StreamId.of(stream)).prepareSend(PayloadProtocolId.of(99))
                .send(ByteBuffer.wrap(new byte[]{4}));
        sendText(pair.peer(), stream, "whole", true);
        assertEquals(new DataChannelMessage.Text("whole"), channel.receive(TIMEOUT).orElseThrow());
        assertEquals(3, pair.parley().refusedMessages());
        assertTrue(channel.receive(Duration.ofMillis(50)).isEmpty());
        assertEquals(DataChannelState.OPEN, channel.readyState());
    }

    @Test
    @DisplayName("a remote description without a=max-message-size limits sends to 64 KiB, and 0 lifts the limit")
    void remoteMaxMessageSize() throws Exception {
        var absent = connect(SctpConfig.defaults(), 65535, OptionalLong.empty());
        assertEquals(65_536L, /* RFC 8841 section 6: 64K without a=max-message-size */ absent.parley().maxMessageSize());
        assertEquals(65536, absent.parley().maxMessageSize());
        var limited = absent.parley().createDataChannel("limited", DataChannelInit.reliable());
        assertThrows(IllegalArgumentException.class, () -> limited.send(ByteBuffer.allocate(65537)));
        limited.send(ByteBuffer.allocate(65536));
        closeAll();
        opened.clear();
        var unlimited = connect(SctpConfig.defaults(), 65535, OptionalLong.of(0));
        assertEquals(16L * 1024 * 1024, /* README: 16 MiB by default */ unlimited.parley().maxMessageSize(),
                "0 lifts the peer's limit, leaving the most a channel can buffer");
        var channel = unlimited.parley().createDataChannel("big", DataChannelInit.reliable());
        receiveOpen(unlimited.peer());
        channel.send(ByteBuffer.allocate(200_000));
        assertEquals(200_000, unlimited.peer().receive(TIMEOUT).payload().remaining());
    }

    @Test
    @DisplayName("a message larger than the send buffer fails as above the maximum message size, waiting or not")
    void messageAboveSendBuffer() throws Exception {
        var pair = connect(SctpConfig.defaults().withMaxBufferedAmount(1024), 65535, OptionalLong.of(1 << 20));
        assertEquals(1024, pair.parley().maxMessageSize(), "the send buffer bounds the maximum message size");
        var channel = pair.parley().createDataChannel("small", DataChannelInit.reliable());
        receiveOpen(pair.peer());
        assertEquals(1024, channel.maxMessageSize());
        var message = new DataChannelMessage.Binary(ByteBuffer.allocate(2000));
        assertThrows(IllegalArgumentException.class, () -> channel.send(message, Duration.ofSeconds(5)));
        assertThrows(IllegalArgumentException.class, () -> channel.send(message));
        assertTrue(channel.send(new DataChannelMessage.Binary(ByteBuffer.allocate(1024)), TIMEOUT));
        assertEquals(1024, pair.peer().receive(TIMEOUT).payload().remaining());
    }

    private static void sendDcep(SctpSocket peer, int stream, ByteBuffer message) throws Exception {
        peer.selectStream(StreamId.of(stream)).prepareSend(DCEP).send(message);
    }

    private void awaitPeerReset(int stream) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!peerResets.contains(stream)) {
            assertTrue(System.nanoTime() < deadline, "the peer saw no reset of stream " + stream);
            Thread.sleep(5);
        }
    }

    /// {@return the OPEN of a reliable channel, whose stream the sender chooses}
    private static ByteBuffer openMessage(String label) {
        return new DcepMessage.Open(0x00, 256, 0, label, "").encode();
    }

    @Test
    @DisplayName("an OPEN whose stream id has this side's parity is refused with a stream reset and no ACK")
    void openWithLocalParity() throws Exception {
        var pair = connect();
        // Parley is the DTLS client, so the peer must open odd streams
        sendDcep(pair.peer(), 10, openMessage("even"));
        awaitPeerReset(10);
        assertEquals(1, pair.parley().refusedChannels());
        assertTrue(pair.parley().acceptDataChannel(Duration.ofMillis(100)).isEmpty());
        assertEquals(null, pair.peer().receive(Duration.ofMillis(100)), "the refused OPEN was acknowledged");
    }

    @Test
    @DisplayName("an OPEN that cannot be parsed is refused with a stream reset, a stray unknown DCEP message is not")
    void malformedOpen() throws Exception {
        var pair = connect();
        var unknownType = openMessage("unknown type");
        unknownType.put(1, (byte) 0x7F);
        sendDcep(pair.peer(), 11, unknownType);
        sendDcep(pair.peer(), 13, ByteBuffer.wrap(new byte[]{0x03, 0x00, 0x01}));
        var badLabel = openMessage("ab");
        badLabel.put(DcepMessage.OPEN_HEADER_SIZE, (byte) 0xFF);
        sendDcep(pair.peer(), 15, badLabel);
        sendDcep(pair.peer(), 17, ByteBuffer.wrap(new byte[]{0x7E, 0x01}));
        awaitPeerReset(11);
        awaitPeerReset(13);
        awaitPeerReset(15);
        assertEquals(3, pair.parley().refusedChannels());
        // A valid OPEN after them still opens, and the stray message reset nothing
        sendDcep(pair.peer(), 19, openMessage("valid"));
        var accepted = pair.parley().acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("valid", accepted.label());
        assertFalse(peerResets.contains(17), "a DCEP message of an unknown type reset its stream");
    }

    @Test
    @DisplayName("answers every mutated OPEN on a fresh stream: an ACK when it parses, a stream reset when it does not")
    void fuzzOpens() throws Exception {
        var pair = connect();
        var random = FuzzInputs.random(0x0be7L);
        var iterations = Math.min(FuzzInputs.iterations(150), 4_000);
        var refused = 0;
        for (var iteration = 0; iteration < iterations; iteration++) {
            var stream = 2 * iteration + 1;
            var encoded = openMessage("label" + iteration);
            var data = new byte[encoded.remaining()];
            encoded.get(data);
            if (random.nextBoolean()) {
                data = java.util.Arrays.copyOf(data, random.nextInt(data.length + 1));
            }
            for (var flips = random.nextInt(3); flips > 0 && data.length > 1; flips--) {
                data[1 + random.nextInt(data.length - 1)] = (byte) random.nextInt(256);
            }
            if (data.length == 0) {
                data = new byte[]{DcepMessage.OPEN_TYPE};
            }
            data[0] = DcepMessage.OPEN_TYPE;
            var valid = DcepMessage.parse(ByteBuffer.wrap(data)).isPresent();
            sendDcep(pair.peer(), stream, ByteBuffer.wrap(data));
            if (valid) {
                var accepted = pair.parley().acceptDataChannel(TIMEOUT).orElseThrow();
                assertEquals(OptionalInt.of(stream), accepted.id());
                var ack = pair.peer().receive(TIMEOUT);
                assertEquals(StreamId.of(stream), ack.streamId());
                assertInstanceOf(DcepMessage.Ack.class, DcepMessage.parse(ack.payload()).orElseThrow());
            } else {
                refused++;
                awaitPeerReset(stream);
            }
        }
        assertTrue(refused > 0 && refused < iterations, refused + " of " + iterations + " OPENs were malformed");
        assertEquals(refused, pair.parley().refusedChannels());
    }

    @Test
    @DisplayName("an OPEN for a stream a channel uses fails and closes that channel through a stream reset")
    void openOnStreamInUse() throws Exception {
        var pair = connect();
        var channel = pair.parley().createDataChannel("taken", DataChannelInit.reliable());
        var stream = channel.id().orElseThrow();
        receiveOpen(pair.peer());
        var events = channel.events();
        sendDcep(pair.peer(), stream, openMessage("duplicate"));
        awaitPeerReset(stream);
        assertEquals(DataChannelState.CLOSING, channel.readyState());
        pair.peer().selectStream(StreamId.of(stream)).reset();
        assertTrue(channel.awaitClosed(TIMEOUT));
        var seen = new ArrayList<Class<?>>();
        for (var event : events) {
            if (!(event instanceof DataChannelEvent.BufferedAmountLow)) {
                seen.add(event.getClass());
            }
        }
        events.close();
        assertEquals(List.of(DataChannelEvent.Opened.class, DataChannelEvent.Failed.class,
                DataChannelEvent.Closing.class, DataChannelEvent.Closed.class), seen);
        assertEquals(1, pair.parley().refusedChannels());
        assertTrue(pair.parley().acceptDataChannel(Duration.ofMillis(100)).isEmpty());
    }

    @Test
    @DisplayName("closing resets the outgoing stream, then the peer's, and goes closing then closed without a closing event")
    void closingProcedure() throws Exception {
        var pair = connect();
        var channel = pair.parley().createDataChannel("bye", DataChannelInit.reliable());
        var stream = channel.id().orElseThrow();
        receiveOpen(pair.peer());
        var resets = new CopyOnWriteArrayList<Integer>();
        var events = channel.events();
        channel.send("last words");
        channel.close();
        assertEquals(DataChannelState.CLOSING, channel.readyState());
        assertThrows(ClosedChannelException.class, () -> channel.send("too late"));
        // The data sent before close arrives before the reset
        assertEquals("last words", StandardCharsets.UTF_8.decode(pair.peer().receive(TIMEOUT).payload()).toString());
        // Parley's outgoing reset alone does not close the channel: it waits for the peer's
        assertFalse(channel.awaitClosed(Duration.ofMillis(200)));
        pair.peer().selectStream(StreamId.of(stream)).reset();
        resets.add(stream);
        assertTrue(channel.awaitClosed(TIMEOUT));
        var seen = new ArrayList<Class<?>>();
        for (var event : events) {
            if (!(event instanceof DataChannelEvent.BufferedAmountLow)) {
                seen.add(event.getClass());
            }
        }
        events.close();
        assertEquals(List.of(DataChannelEvent.Opened.class, DataChannelEvent.Closed.class), seen,
                "a close the application started raises no closing event");
        // The stream id is free again
        var reused = pair.parley().createDataChannel("again", DataChannelInit.reliable());
        assertEquals(OptionalInt.of(stream), reused.id());
    }
    @Test
    @DisplayName("bufferedamountlow fires exactly once per fall below the threshold, never for a threshold change")
    void bufferedAmountLowEvents() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var stalled = new AtomicBoolean();
        pipe[0].setDrop(_ -> stalled.get());
        var pair = connectPair(pipe, SctpConfig.defaults());
        var channel = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var lows = new AtomicInteger();
        var stream = channel.events();
        var counter = Thread.ofVirtual().start(() -> {
            try {
                for (var next = stream.next(TIMEOUT); next.isPresent(); next = stream.next(TIMEOUT)) {
                    if (next.get() instanceof DataChannelEvent.BufferedAmountLow) {
                        lows.incrementAndGet();
                    }
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        channel.setBufferedAmountLowThreshold(4096);
        assertEquals(0, lows.get());
        var expected = 0;
        for (var burst = 1; burst <= 3; burst++) {
            stalled.set(true);
            for (var index = 0; index < 16; index++) {
                channel.send(ByteBuffer.allocate(8192));
            }
            // The congestion window lets the first packets leave at once, which may be a fall of its own
            Thread.sleep(50);
            expected = lows.get() + 1;
            assertTrue(channel.bufferedAmount() > 4096, "buffered " + channel.bufferedAmount());
            assertFalse(channel.awaitBufferedAmountLow(Duration.ofMillis(20)));
            assertEquals(expected - 1, lows.get());
            stalled.set(false);
            assertTrue(channel.awaitBufferedAmountLow(TIMEOUT));
            for (var index = 0; index < 16; index++) {
                remote.receive(TIMEOUT).orElseThrow();
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (lows.get() < expected && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            Thread.sleep(50);
            assertEquals(expected, lows.get(), "events after burst " + burst);
        }
        // Raising the threshold above an empty buffer, then lowering it, raises nothing
        channel.setBufferedAmountLowThreshold(1 << 20);
        channel.setBufferedAmountLowThreshold(0);
        Thread.sleep(100);
        assertEquals(expected, lows.get());
        channel.close();
        assertTrue(channel.awaitClosed(TIMEOUT));
        counter.join();
        assertEquals(expected, lows.get());
    }

    /// Collects the [DataChannelEvent.BufferedAmountLow] events of a channel on a thread of its own.
    private static AtomicInteger countLows(DataChannel channel) {
        var lows = new AtomicInteger();
        var stream = channel.events();
        Thread.ofVirtual().start(() -> {
            try {
                for (var next = stream.next(TIMEOUT); next.isPresent(); next = stream.next(TIMEOUT)) {
                    if (next.get() instanceof DataChannelEvent.BufferedAmountLow) {
                        lows.incrementAndGet();
                    }
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        return lows;
    }

    /// Sends one-byte probes on a channel of a stalled path, 300 ms apart, until three in a row each added exactly
    /// their byte to the buffered amount, so no later send lets queued data leave: for the first few hundred
    /// milliseconds of a stall a send may still release a congestion window's worth of the queue.
    ///
    /// @return the probes sent, which the peer receives once the path recovers
    private static int quiesce(DataChannel channel) throws Exception {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        var probes = 0;
        var steady = 0;
        while (steady < 3 && System.nanoTime() < deadline) {
            Thread.sleep(300);
            var before = channel.bufferedAmount();
            channel.send("x");
            probes++;
            steady = channel.bufferedAmount() == before + 1 ? steady + 1 : 0;
        }
        return probes;
    }

    @Test
    @DisplayName("an empty message on an idle channel raises no bufferedamountlow")
    void emptyMessageRaisesNoLow() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectPair(pipe, SctpConfig.defaults());
        var channel = pair[0].createDataChannel("empty", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertTrue(channel.awaitBufferedAmountLow(TIMEOUT));
        // Lets the DATA_CHANNEL_OPEN's own fall pass before the events are counted
        Thread.sleep(100);
        var lows = countLows(channel);
        channel.send("");
        channel.send(ByteBuffer.allocate(0));
        channel.send(new DataChannelMessage.Text(""));
        assertEquals(0, channel.bufferedAmount());
        for (var index = 0; index < 3; index++) {
            remote.receive(TIMEOUT).orElseThrow();
        }
        assertTrue(channel.awaitBufferedAmountLow(TIMEOUT));
        Thread.sleep(200);
        assertEquals(0, lows.get());
        assertEquals(0, channel.bufferedAmount());
    }

    @Test
    @DisplayName("empty messages count no bytes of bufferedAmount while they wait, and only user data raises bufferedamountlow")
    void emptyMessagesUncounted() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var stalled = new AtomicBoolean();
        pipe[0].setDrop(_ -> stalled.get());
        var pair = connectPair(pipe, SctpConfig.defaults());
        var channel = pair[0].createDataChannel("empty", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertTrue(channel.awaitBufferedAmountLow(TIMEOUT));
        Thread.sleep(100);
        var lows = countLows(channel);
        stalled.set(true);
        channel.send(ByteBuffer.allocate(64 * 1024));
        var probes = quiesce(channel);
        var base = channel.bufferedAmount();
        channel.send("");
        channel.send(ByteBuffer.allocate(0));
        assertEquals(base, channel.bufferedAmount());
        channel.send(ByteBuffer.allocate(100));
        channel.send("");
        channel.send("abc");
        assertEquals(base + 103, channel.bufferedAmount());
        stalled.set(false);
        assertTrue(channel.awaitBufferedAmountLow(TIMEOUT));
        for (var index = 0; index < 6 + probes; index++) {
            remote.receive(TIMEOUT).orElseThrow();
        }
        assertEquals(0, channel.bufferedAmount());
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (lows.get() < 1 && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        Thread.sleep(100);
        assertEquals(1, lows.get());

        // At the threshold, an empty message behind the data takes the stream, never bufferedAmount, above it
        stalled.set(true);
        channel.send(ByteBuffer.allocate(64 * 1024));
        probes = quiesce(channel);
        base = channel.bufferedAmount();
        channel.setBufferedAmountLowThreshold(base + 10);
        channel.send(ByteBuffer.allocate(10));
        channel.send("");
        assertEquals(base + 10, channel.bufferedAmount());
        stalled.set(false);
        assertTrue(channel.awaitBufferedAmountLow(TIMEOUT));
        for (var index = 0; index < 3 + probes; index++) {
            remote.receive(TIMEOUT).orElseThrow();
        }
        Thread.sleep(200);
        assertEquals(1, lows.get());
    }

    @Test
    @DisplayName("a timed send waits for the peer's acknowledgements, and times out while the path is stalled")
    void timedSend() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectPair(pipe, SctpConfig.defaults().withMaxBufferedAmount(32 * 1024));
        var client = pair[0];
        var server = pair[1];
        var local = client.createDataChannel("timed", DataChannelInit.reliable());
        var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        var message = new DataChannelMessage.Binary(ByteBuffer.allocate(8 * 1024));
        var sent = 0;
        while (local.send(message, Duration.ZERO)) {
            sent++;
        }
        assertTrue(sent >= 4 && sent <= 8, "sent " + sent);
        assertThrows(DataChannelBufferFullException.class, () -> local.send(message));
        var started = System.nanoTime();
        assertFalse(local.send(message, Duration.ofMillis(100)));
        assertTrue(System.nanoTime() - started >= 90_000_000L);
        assertThrows(IllegalArgumentException.class,
                () -> local.send(new DataChannelMessage.Binary(ByteBuffer.allocate(32 * 1024 + 1)), TIMEOUT),
                "a message the channel could never buffer is above its maximum message size");
        var waiter = Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(100);
            } catch (InterruptedException exception) {
                return;
            }
            stalled.set(false);
        });
        assertTrue(local.send(message, TIMEOUT));
        waiter.join();
        for (var index = 0; index <= sent; index++) {
            assertEquals(8 * 1024, remote.receive(TIMEOUT).orElseThrow().sizeBytes());
        }
        assertEquals(sent + 1, local.statistics().messagesSent());
    }
    @Test
    @DisplayName("a timed send waiting for room on a stalled path throws as soon as the channel starts closing")
    void timedSendWokenByClose() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectPair(pipe, SctpConfig.defaults().withMaxBufferedAmount(32 * 1024));
        var local = pair[0].createDataChannel("closing", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        var message = new DataChannelMessage.Binary(ByteBuffer.allocate(8 * 1024));
        while (local.send(message, Duration.ZERO)) {
            // fill the send buffer, which no acknowledgement drains while the path is stalled
        }
        var outcome = new AtomicReference<Object>();
        var waiting = new java.util.concurrent.CountDownLatch(1);
        var sender = Thread.ofVirtual().start(() -> {
            waiting.countDown();
            try {
                outcome.set(local.send(message, Duration.ofSeconds(30)));
            } catch (Exception exception) {
                outcome.set(exception);
            }
        });
        waiting.await();
        Thread.sleep(300);
        assertTrue(sender.isAlive(), "the send did not wait for room: " + outcome.get());
        var closed = System.nanoTime();
        local.close();
        assertEquals(DataChannelState.CLOSING, local.readyState());
        sender.join(TIMEOUT);
        var woken = (System.nanoTime() - closed) / 1_000_000;
        assertFalse(sender.isAlive(), "the send still waits " + woken + " ms after the close");
        assertInstanceOf(ClosedChannelException.class, outcome.get(), "the send returned " + outcome.get());
        assertTrue(woken < 2_000, "the send took " + woken + " ms to see the close");
        stalled.set(false);
        assertTrue(local.awaitClosed(TIMEOUT));
    }

    /// A timed send on a channel whose own buffer is empty, waiting for room in the association's send buffer, which
    /// two other channels filled on a stalled path.
    private record SharedBufferWait(LoopbackDatagramTransport[] pipe, SctpTransport client, DataChannel waiting,
                                    Thread sender, AtomicReference<Object> outcome) {
    }

    private SharedBufferWait waitForSharedBuffer() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        // The association's buffer is max(maxSendBufferSize, maxBufferedAmount), 32 KiB, shared by every channel
        var pair = connectPair(pipe, SctpConfig.defaults().withMaxBufferedAmount(32 * 1024).withMaxSendBufferSize(1));
        var filler = pair[0].createDataChannel("filler", DataChannelInit.reliable());
        var waiting = pair[0].createDataChannel("waiting", DataChannelInit.reliable());
        var topper = pair[0].createDataChannel("topper", DataChannelInit.reliable());
        for (var i = 0; i < 3; i++) {
            pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        }
        assertTrue(topper.awaitOpen(TIMEOUT));
        assertTrue(waiting.awaitOpen(TIMEOUT));
        pipe[0].setDrop(_ -> true);
        var small = new DataChannelMessage.Binary(ByteBuffer.allocate(1024));
        while (filler.send(small, Duration.ZERO)) {
            // fill the filler's own buffer, which leaves a little of the association's
        }
        while (topper.send(small, Duration.ZERO)) {
            // take the rest of the association's buffer
        }
        assertEquals(0, waiting.bufferedAmount());
        var outcome = new AtomicReference<Object>();
        var started = new java.util.concurrent.CountDownLatch(1);
        var sender = Thread.ofVirtual().start(() -> {
            started.countDown();
            try {
                outcome.set(waiting.send(new DataChannelMessage.Binary(ByteBuffer.allocate(8 * 1024)),
                        Duration.ofSeconds(30)));
            } catch (Exception exception) {
                outcome.set(exception);
            }
        });
        started.await();
        Thread.sleep(300);
        assertTrue(sender.isAlive(), "the send did not wait for room: " + outcome.get());
        return new SharedBufferWait(pipe, pair[0], waiting, sender, outcome);
    }

    @Test
    @DisplayName("a timed send waiting for room in the association's buffer, which other channels filled, is woken by the close of its channel")
    void timedSendOnSharedBufferWokenByClose() throws Exception {
        var wait = waitForSharedBuffer();
        var closed = System.nanoTime();
        wait.waiting().close();
        assertEquals(DataChannelState.CLOSING, wait.waiting().readyState());
        wait.sender().join(TIMEOUT);
        var woken = (System.nanoTime() - closed) / 1_000_000;
        assertFalse(wait.sender().isAlive(), "the send still waits " + woken + " ms after the close");
        assertInstanceOf(ClosedChannelException.class, wait.outcome().get(), "the send returned " + wait.outcome().get());
        assertTrue(woken < 2_000, "the send took " + woken + " ms to see the close");
        // The reset no longer waits for the send: the channel closes once the peer answers it
        wait.pipe()[0].setDrop(_ -> false);
        assertTrue(wait.waiting().awaitClosed(TIMEOUT));
    }

    @Test
    @DisplayName("a timed send waiting for room in the association's buffer reports a close of its transport as the close of its channel")
    void timedSendOnSharedBufferEndedByTransportClose() throws Exception {
        for (var abrupt : new boolean[]{false, true}) {
            var wait = waitForSharedBuffer();
            if (abrupt) {
                wait.client().abort();
            } else {
                wait.client().close();
            }
            wait.sender().join(TIMEOUT);
            assertFalse(wait.sender().isAlive(), "the send still waits after the transport closed");
            assertEquals(DataChannelState.CLOSED, wait.waiting().readyState());
            assertInstanceOf(ClosedChannelException.class, wait.outcome().get(),
                    (abrupt ? "abort" : "close") + ": the send ended with " + wait.outcome().get());
        }
    }

    @Test
    @DisplayName("an untimed send racing the close of its transport reports the close of its channel, never an aborted association")
    void untimedSendRacingTransportClose() throws Exception {
        for (var round = 0; round < 20; round++) {
            var pipe = LoopbackDatagramTransport.pair();
            var pair = connectPair(pipe, SctpConfig.defaults());
            var channel = pair[0].createDataChannel("racing", DataChannelInit.reliable());
            pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            assertTrue(channel.awaitOpen(TIMEOUT));
            var failures = new CopyOnWriteArrayList<Throwable>();
            var go = new java.util.concurrent.CountDownLatch(1);
            var senders = new ArrayList<Thread>();
            for (var i = 0; i < 4; i++) {
                senders.add(Thread.ofVirtual().start(() -> {
                    try {
                        go.await();
                        while (true) {
                            try {
                                channel.send(ByteBuffer.allocate(64));
                            } catch (DataChannelBufferFullException _) {
                                Thread.onSpinWait();
                            }
                        }
                    } catch (ClosedChannelException _) {
                        // the expected end
                    } catch (Throwable throwable) {
                        failures.add(throwable);
                    }
                }));
            }
            go.countDown();
            Thread.sleep(5);
            if ((round & 1) == 0) {
                pair[0].close();
            } else {
                pair[0].abort();
            }
            for (var sender : senders) {
                sender.join(TIMEOUT);
                assertFalse(sender.isAlive(), "a send never ended");
            }
            assertEquals(List.of(), failures, "round " + round);
        }
    }

    @Test
    @DisplayName("every thread of the transport and its association comes from the configured factory")
    void threadFactory() throws Exception {
        var made = new CopyOnWriteArrayList<Thread>();
        java.util.concurrent.ThreadFactory factory = task -> {
            var thread = Thread.ofVirtual().name("counted-" + made.size()).unstarted(task);
            made.add(thread);
            return thread;
        };
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectPair(pipe, SctpConfig.defaults().withThreadFactory(factory));
        // The association's timer and writer: its packets are processed, and its messages delivered, on the threads
        // of the DTLS application data
        assertEquals(2, made.size());
        var channel = pair[0].createDataChannel("counted", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        channel.send("x");
        assertEquals(new DataChannelMessage.Text("x"), remote.receive(TIMEOUT).orElseThrow());
        channel.close();
        assertTrue(channel.awaitClosed(TIMEOUT));
        // Closing the channel drained its stream on one more thread of the factory, and the reset worker reset it
        assertEquals(4, made.size());
        pair[0].close();
        for (var thread : made) {
            thread.join(TIMEOUT);
            assertFalse(thread.isAlive(), thread + " is still running");
        }
    }

    /// A factory whose threads, virtual ones, wait for [#release()] before they run their task once [#hold()] was
    /// called, so a test decides when a channel's closing thread runs.
    private static final class HeldFactory implements java.util.concurrent.ThreadFactory {
        private volatile java.util.concurrent.CountDownLatch gate;

        @Override
        public Thread newThread(Runnable task) {
            var held = gate;
            return Thread.ofVirtual().unstarted(() -> {
                if (held != null) {
                    try {
                        held.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
                task.run();
            });
        }

        void hold() {
            gate = new java.util.concurrent.CountDownLatch(1);
        }

        void release() {
            var held = gate;
            gate = null;
            held.countDown();
        }
    }

    /// Opens a channel from the raw peer on stream 1, has the peer reset the stream, and, while the thread that
    /// answers the reset is held so the channel stays [DataChannelState#CLOSING] on its stream, has the peer open
    /// the next channel on the stream and greet on it, as a peer does that reuses the id as soon as its own side of
    /// the close is done.
    ///
    /// @return the channel left closing
    private DataChannel reopenOnClosingStream(Pair pair, HeldFactory factory, List<String> failures)
            throws Exception {
        sendDcep(pair.peer(), 1, openMessage("first"));
        var first = pair.parley().acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals(OptionalInt.of(1), first.id());
        assertEquals(DCEP, pair.peer().receive(TIMEOUT).payloadProtocol());
        factory.hold();
        pair.peer().resetStreams(List.of(StreamId.of(1)));
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (first.readyState() != DataChannelState.CLOSING) {
            assertTrue(System.nanoTime() < deadline, "the first channel is " + first.readyState());
            Thread.sleep(5);
        }
        sendDcep(pair.peer(), 1, openMessage("second"));
        sendText(pair.peer(), 1, "hello", true);
        assertTrue(pair.peer().selectStream(StreamId.of(1)).awaitBufferedAmount(0, TIMEOUT));
        // The loopback hands each packet to Parley on the peer's sending thread: both messages are handled by now
        Thread.sleep(100);
        assertEquals(DataChannelState.CLOSING, first.readyState());
        assertEquals(0, pair.parley().refusedChannels(), "the OPEN that reuses the stream was refused");
        assertEquals(List.of(), failures);
        return first;
    }

    @Test
    @DisplayName("a DATA_CHANNEL_OPEN on a stream whose channel is still closing opens the next channel once it closed")
    void openOnClosingStream() throws Exception {
        var factory = new HeldFactory();
        var failures = new CopyOnWriteArrayList<String>();
        var pair = connect(SctpConfig.defaults().withThreadFactory(factory).withChannelEventListener((channel, event) -> {
            if (event instanceof DataChannelEvent.Failed(var cause, _)) {
                failures.add(channel.label() + ": " + cause.getMessage());
            }
        }), 65535, OptionalLong.empty());
        var first = reopenOnClosingStream(pair, factory, failures);
        factory.release();
        var second = pair.parley().acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("second", second.label());
        assertEquals(OptionalInt.of(1), second.id());
        assertEquals(new DataChannelMessage.Text("hello"), second.receive(TIMEOUT).orElseThrow());
        assertTrue(first.awaitClosed(TIMEOUT));
        assertEquals(DataChannelState.OPEN, second.readyState());
        // The peer is told its second channel opened, on the stream this side reset for the first
        awaitPeerReset(1);
        var ack = pair.peer().receive(TIMEOUT);
        assertEquals(DCEP, ack.payloadProtocol());
        assertInstanceOf(DcepMessage.Ack.class, DcepMessage.parse(ack.payload()).orElseThrow());
        // The channel works both ways
        second.send("reply");
        assertEquals("reply", StandardCharsets.UTF_8.decode(pair.peer().receive(TIMEOUT).payload()).toString());
        sendText(pair.peer(), 1, "again", true);
        assertEquals(new DataChannelMessage.Text("again"), second.receive(TIMEOUT).orElseThrow());
        assertEquals(0, pair.parley().refusedChannels());
        assertEquals(0, pair.parley().unclaimedMessagesDropped());
        assertEquals(List.of(), failures);
    }

    @Test
    @DisplayName("a channel the peer opens and closes on a stream whose channel is still closing is handed over, then closes")
    void resetWhileWaitingForStream() throws Exception {
        var factory = new HeldFactory();
        var failures = new CopyOnWriteArrayList<String>();
        var pair = connect(SctpConfig.defaults().withThreadFactory(factory).withChannelEventListener((channel, event) -> {
            if (event instanceof DataChannelEvent.Failed(var cause, _)) {
                failures.add(channel.label() + ": " + cause.getMessage());
            }
        }), 65535, OptionalLong.empty());
        var first = reopenOnClosingStream(pair, factory, failures);
        pair.peer().resetStreams(List.of(StreamId.of(1)));
        Thread.sleep(100);
        factory.release();
        var second = pair.parley().acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("second", second.label());
        assertEquals(new DataChannelMessage.Text("hello"), second.receive(TIMEOUT).orElseThrow());
        assertTrue(first.awaitClosed(TIMEOUT));
        assertTrue(second.awaitClosed(TIMEOUT), "the second channel is " + second.readyState());
        // This side reset the stream once for each channel
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (peerResets.stream().filter(stream -> stream == 1).count() < 2) {
            assertTrue(System.nanoTime() < deadline, "the peer saw the resets " + peerResets);
            Thread.sleep(5);
        }
        assertEquals(0, pair.parley().refusedChannels());
        assertEquals(List.of(), failures);
    }

    @Test
    @DisplayName("a negotiated channel can be created again on its id as soon as the one before it reports CLOSED")
    void negotiatedIdFreeOnClosed() throws Exception {
        var closedSeen = new java.util.concurrent.CountDownLatch(1);
        var proceed = new java.util.concurrent.CountDownLatch(1);
        // The listener runs where the channel becomes CLOSED, before the thread that closed it frees its id
        var config = SctpConfig.defaults().withChannelEventListener((channel, event) -> {
            if (event instanceof DataChannelEvent.Closed && channel.label().equals("old")) {
                closedSeen.countDown();
                try {
                    proceed.await(10, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        var pair = connectPair(LoopbackDatagramTransport.pair(), config);
        var init = DataChannelInit.reliable().withNegotiatedId(10);
        var old = pair[0].createDataChannel("old", init);
        var remoteOld = pair[1].createDataChannel("old", init);
        assertTrue(old.awaitOpen(TIMEOUT));
        remoteOld.close();
        assertTrue(closedSeen.await(10, java.util.concurrent.TimeUnit.SECONDS));
        try {
            // The listener still holds the old channel where it became CLOSED
            var renewed = pair[0].createDataChannel("new", init);
            assertEquals(OptionalInt.of(10), renewed.id());
            proceed.countDown();
            assertTrue(remoteOld.awaitClosed(TIMEOUT));
            var remoteRenewed = pair[1].createDataChannel("new", init);
            remoteRenewed.send("fresh");
            assertEquals(new DataChannelMessage.Text("fresh"), renewed.receive(TIMEOUT).orElseThrow());
            renewed.send("back");
            assertEquals(new DataChannelMessage.Text("back"), remoteRenewed.receive(TIMEOUT).orElseThrow());
            assertEquals(DataChannelState.OPEN, renewed.readyState());
        } finally {
            proceed.countDown();
        }
    }

    @Test
    @DisplayName("every channel a peer opens right after closing the one before it, on the same stream, is accepted")
    void immediateStreamReuse() throws Exception {
        var failures = new CopyOnWriteArrayList<String>();
        var config = SctpConfig.defaults().withChannelEventListener((channel, event) -> {
            if (event instanceof DataChannelEvent.Failed(var cause, _)) {
                failures.add(channel.label() + ": " + cause.getMessage());
            }
        });
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectPair(pipe, config);
        var ids = new java.util.TreeSet<Integer>();
        for (var round = 0; round < 300; round++) {
            var channel = pair[1].createDataChannel("c" + round, DataChannelInit.reliable());
            assertTrue(channel.awaitOpen(TIMEOUT), "round " + round + " did not open");
            ids.add(channel.id().orElseThrow());
            channel.send("hello-" + round);
            var remote = pair[0].acceptDataChannel(TIMEOUT)
                    .orElseThrow(() -> new AssertionError("a channel never arrived; refused "
                            + pair[0].refusedChannels() + ", failures " + failures));
            assertEquals(channel.label(), remote.label());
            assertEquals(new DataChannelMessage.Text(channel.label().replace("c", "hello-")),
                    remote.receive(TIMEOUT).orElseThrow());
            channel.close();
            assertTrue(channel.awaitClosed(TIMEOUT), "round " + round + " did not close");
        }
        assertEquals(0, pair[0].refusedChannels());
        assertEquals(0, pair[0].unclaimedMessagesDropped());
        assertEquals(List.of(), failures);
        assertTrue(ids.size() <= 2, "the peer reused its stream ids: " + ids);
    }
}
