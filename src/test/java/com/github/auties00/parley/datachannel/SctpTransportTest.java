package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs two [SctpTransport]s against each other over an in-memory datagram pipe that stands in for the DTLS
/// application data, so the association, DCEP and the stream resets are exercised end to end without DTLS.
@DisplayName("SCTP transport and data channels")
@Timeout(60)
class SctpTransportTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    private SctpTransport[] connectedPair(SctpConfig clientConfig, SctpConfig serverConfig,
                                          LoopbackDatagramTransport[] pipe) throws Exception {
        var client = SctpTransport.overDatagrams(pipe[0], clientConfig);
        var server = SctpTransport.overDatagrams(pipe[1], serverConfig);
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
            throw new AssertionError("server failed to start", failure.get());
        }
        return new SctpTransport[]{client, server};
    }

    private SctpTransport[] connectedPair() throws Exception {
        return connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), LoopbackDatagramTransport.pair());
    }

    @Test
    @DisplayName("connects both sides at once and reports the negotiated limits")
    void connects() throws Exception {
        var pair = connectedPair();
        assertEquals(SctpTransportState.CONNECTED, pair[0].state());
        assertEquals(SctpTransportState.CONNECTED, pair[1].state());
        assertEquals(SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, pair[0].maxMessageSize());
        assertTrue(pair[0].maxChannels().isPresent());
        assertTrue(pair[0].messageInterleaving(), "both sides offer I-DATA by default");
        assertEquals(DtlsRole.CLIENT, pair[0].role().orElseThrow());
    }

    @Test
    @DisplayName("does not negotiate interleaving when one side does not offer it")
    void noInterleaving() throws Exception {
        var pair = connectedPair(SctpConfig.defaults().withMessageInterleaving(false), SctpConfig.defaults(),
                LoopbackDatagramTransport.pair());
        assertFalse(pair[0].messageInterleaving());
        assertFalse(pair[1].messageInterleaving());
        var channel = pair[0].createDataChannel("plain", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        channel.send("works");
        assertEquals(new DataChannelMessage.Text("works"), remote.receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("sends a one-fragment message of another channel while a message of half the peer's window is sent")
    void shortMessageInterleavedWithAHugeOne() throws Exception {
        // 8 MiB is half the window a peer with this limit announces: the huge message alone takes the whole bound
        // of the messages interleaving may have started
        var size = 8 << 20;
        var config = SctpConfig.defaults().withMaxMessageSize(size);
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(config, config, pipe);
        assertTrue(pair[0].messageInterleaving());
        var huge = pair[0].createDataChannel("huge", DataChannelInit.reliable());
        var remoteHuge = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var small = pair[0].createDataChannel("small", DataChannelInit.reliable());
        var remoteSmall = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        // The path loses everything past 500 more datagrams, of the 7,000 and more the huge message takes, until
        // the short one arrived: a short message held to the end of the huge one never arrives
        var limit = new java.util.concurrent.atomic.AtomicLong(Long.MAX_VALUE);
        pipe[0].setDrop(index -> index >= limit.get());
        huge.send(ByteBuffer.wrap(new byte[size]));
        small.send("interleaved");
        limit.set(pipe[0].sentDatagrams() + 500);
        assertEquals(Optional.of(new DataChannelMessage.Text("interleaved")), remoteSmall.receive(TIMEOUT));
        limit.set(Long.MAX_VALUE);
        var received = assertInstanceOf(DataChannelMessage.Binary.class,
                remoteHuge.receive(Duration.ofSeconds(50)).orElseThrow());
        assertEquals(size, received.toByteArray().length);
    }

    @Test
    @DisplayName("opens an in-band channel with DCEP and carries its label, protocol and options to the peer")
    void inBandOpen() throws Exception {
        var pair = connectedPair();
        var init = DataChannelInit.reliable()
                .withOrdered(false)
                .withMaxRetransmits(3)
                .withProtocol("chat-v1")
                .withPriority(Priority.HIGH);
        var local = pair[0].createDataChannel("chat", init);
        assertEquals(DataChannelState.OPEN, local.readyState());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("chat", remote.label());
        assertEquals("chat-v1", remote.protocol());
        assertFalse(remote.ordered());
        assertEquals(3, remote.maxRetransmits().orElseThrow());
        assertTrue(remote.maxPacketLifeTime().isEmpty());
        assertEquals(Priority.HIGH, remote.priority());
        assertFalse(remote.negotiated());
        assertEquals(local.id(), remote.id());
        assertEquals(DataChannelState.OPEN, remote.readyState());
    }

    @Test
    @DisplayName("gives the DTLS client even stream ids and the server odd ones")
    void streamIdParity() throws Exception {
        var pair = connectedPair();
        var clientIds = new HashSet<Integer>();
        var serverIds = new HashSet<Integer>();
        for (var index = 0; index < 4; index++) {
            clientIds.add(pair[0].createDataChannel("c" + index, DataChannelInit.reliable()).id().orElseThrow());
            serverIds.add(pair[1].createDataChannel("s" + index, DataChannelInit.reliable()).id().orElseThrow());
        }
        assertEquals(4, clientIds.size());
        assertEquals(4, serverIds.size());
        assertTrue(clientIds.stream().allMatch(id -> id % 2 == 0), clientIds.toString());
        assertTrue(serverIds.stream().allMatch(id -> id % 2 == 1), serverIds.toString());
        for (var index = 0; index < 4; index++) {
            pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            pair[0].acceptDataChannel(TIMEOUT).orElseThrow();
        }
    }

    @Test
    @DisplayName("carries text, binary and empty messages in both directions with their types")
    void messages() throws Exception {
        var pair = connectedPair();
        var local = pair[0].createDataChannel("data", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("hello, \u00e8\u4e16\u754c");
        local.send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
        local.send("");
        local.send(ByteBuffer.allocate(0));
        assertEquals(new DataChannelMessage.Text("hello, \u00e8\u4e16\u754c"), remote.receive());
        var binary = assertInstanceOf(DataChannelMessage.Binary.class, remote.receive());
        assertArrayEquals(new byte[]{1, 2, 3}, binary.toByteArray());
        assertEquals(new DataChannelMessage.Text(""), remote.receive());
        var empty = assertInstanceOf(DataChannelMessage.Binary.class, remote.receive());
        assertEquals(0, empty.sizeBytes());
        remote.send("back");
        assertEquals(new DataChannelMessage.Text("back"), local.receive(TIMEOUT).orElseThrow());
        var sent = local.statistics();
        assertEquals(4, sent.messagesSent());
        assertEquals("hello, \u00e8\u4e16\u754c".getBytes(StandardCharsets.UTF_8).length + 3, sent.bytesSent());
        assertEquals(4, remote.statistics().messagesReceived());
    }

    @Test
    @DisplayName("delivers an unpaired surrogate as U+FFFD, as a browser sends a USVString, and counts its three bytes")
    void unpairedSurrogate() throws Exception {
        var pair = connectedPair();
        var local = pair[0].createDataChannel("text", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("\ud800");
        local.send(new DataChannelMessage.Text("x\udc00y"));
        assertTrue(local.send(new DataChannelMessage.Text("😀\ud83d"), TIMEOUT));
        assertEquals(new DataChannelMessage.Text("�"), remote.receive(TIMEOUT).orElseThrow());
        assertEquals(new DataChannelMessage.Text("x�y"), remote.receive(TIMEOUT).orElseThrow());
        assertEquals(new DataChannelMessage.Text("😀�"), remote.receive(TIMEOUT).orElseThrow());
        assertEquals(3 + 5 + 7, local.statistics().bytesSent());
        assertEquals(3 + 5 + 7, remote.statistics().bytesReceived());
    }

    @Test
    @DisplayName("keeps a label and protocol with an unpaired surrogate as their USVString on both sides")
    void unpairedSurrogateLabel() throws Exception {
        var pair = connectedPair();
        var init = DataChannelInit.reliable().withProtocol("p\udc00");
        assertEquals("p�", init.protocol());
        var local = pair[0].createDataChannel("a\ud800", init);
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("a�", local.label());
        assertEquals("a�", remote.label());
        assertEquals("p�", local.protocol());
        assertEquals("p�", remote.protocol());
        var limit = "\ud800".repeat(0xFFFF / 3);
        assertEquals(limit.replace('\ud800', '�'), pair[0].createDataChannel(limit, DataChannelInit.reliable())
                .label());
        assertThrows(IllegalArgumentException.class,
                () -> pair[0].createDataChannel(limit + "x", DataChannelInit.reliable()));
        assertThrows(IllegalArgumentException.class, () -> DataChannelInit.reliable().withProtocol(limit + "x"));
    }

    @Test
    @DisplayName("keeps message order and content across many messages larger than one packet")
    void ordering() throws Exception {
        var pair = connectedPair();
        var local = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        // seed: fixture payloads, compared exactly; an association is too costly to scale with the campaign
        var random = new java.util.Random(7);
        var expected = new ArrayList<byte[]>();
        for (var index = 0; index < 50; index++) {
            var payload = new byte[1 + random.nextInt(20_000)];
            random.nextBytes(payload);
            expected.add(payload);
            local.send(ByteBuffer.wrap(payload));
        }
        for (var payload : expected) {
            var received = assertInstanceOf(DataChannelMessage.Binary.class, remote.receive(TIMEOUT).orElseThrow());
            assertArrayEquals(payload, received.toByteArray());
        }
    }

    @Test
    @DisplayName("delivers reliably over a lossy path")
    void lossyPath() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("lossy", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        pipe[0].setDrop(index -> index % 7 == 3);
        pipe[1].setDrop(index -> index % 11 == 5);
        for (var index = 0; index < 100; index++) {
            local.send("message " + index);
        }
        for (var index = 0; index < 100; index++) {
            assertEquals(new DataChannelMessage.Text("message " + index), remote.receive(TIMEOUT).orElseThrow());
        }
    }

    @Test
    @Timeout(90)
    @DisplayName("keeps the association through a 30 second path outage and delivers the message sent into it within 5 seconds of its end")
    void pathOutage() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("outage", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("before");
        assertEquals(Optional.of(new DataChannelMessage.Text("before")), remote.receive(TIMEOUT));
        var down = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> down.get());
        pipe[1].setDrop(_ -> down.get());
        local.send("during");
        // With retransmissions 3 seconds apart at most, the eleventh, where an association limited to ten
        // retransmissions aborts, falls 27 seconds into the outage; with a wait that doubles without a bound the
        // sixth falls 25 seconds into it and the next 26 seconds later
        Thread.sleep(30_000);
        assertEquals(DataChannelState.OPEN, local.readyState());
        assertEquals(SctpTransportState.CONNECTED, pair[0].state());
        down.set(false);
        assertEquals(Optional.of(new DataChannelMessage.Text("during")), remote.receive(Duration.ofSeconds(5)));
        assertEquals(DataChannelState.OPEN, remote.readyState());
    }

    @Test
    @DisplayName("abandons messages of a channel with no retransmissions when the path drops everything")
    void partialReliability() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("unreliable",
                DataChannelInit.reliable().withOrdered(false).withMaxRetransmits(0));
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("first");
        assertEquals(new DataChannelMessage.Text("first"), remote.receive(TIMEOUT).orElseThrow());
        var dropping = new java.util.concurrent.atomic.AtomicBoolean(true);
        var base = pipe[0].sentDatagrams();
        pipe[0].setDrop(index -> dropping.get() && index >= base);
        local.send("lost");
        Thread.sleep(200);
        dropping.set(false);
        local.send("after");
        var received = remote.receive(TIMEOUT).orElseThrow();
        assertEquals(new DataChannelMessage.Text("after"), received);
        assertTrue(remote.receive(Duration.ofMillis(1500)).isEmpty(), "the dropped message is never retransmitted");
    }

    @Test
    @DisplayName("abandons messages of a timed channel once their lifetime expires")
    void timedReliability() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("timed",
                DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(50)));
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals(Duration.ofMillis(50), remote.maxPacketLifeTime().orElseThrow());
        local.send("first");
        assertEquals(new DataChannelMessage.Text("first"), remote.receive(TIMEOUT).orElseThrow());
        var dropping = new java.util.concurrent.atomic.AtomicBoolean(true);
        var base = pipe[0].sentDatagrams();
        pipe[0].setDrop(index -> dropping.get() && index >= base);
        local.send("expired");
        Thread.sleep(700);
        dropping.set(false);
        local.send("fresh");
        assertEquals(new DataChannelMessage.Text("fresh"), remote.receive(TIMEOUT).orElseThrow(),
                "the ordered channel skips the expired message instead of waiting for it");
        assertTrue(remote.receive(Duration.ofMillis(1500)).isEmpty());
    }

    @Test
    @DisplayName("treats a send the open DTLS transport fails as a lost packet and retransmits it")
    void transientSendFailure() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("resilient", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("before");
        assertEquals(new DataChannelMessage.Text("before"), remote.receive(TIMEOUT).orElseThrow());
        var failing = new AtomicInteger(1);
        pipe[0].setSendFailure((_, _) -> failing.getAndUpdate(n -> Math.max(0, n - 1)) > 0);
        local.send("during");
        assertEquals(new DataChannelMessage.Text("during"), remote.receive(TIMEOUT).orElseThrow(),
                "the packet the transport failed is retransmitted");
        assertEquals(0, failing.get());
        assertEquals(1, pair[0].failedSends());
        local.send("after");
        assertEquals(new DataChannelMessage.Text("after"), remote.receive(TIMEOUT).orElseThrow());
        assertEquals(DataChannelState.OPEN, local.readyState());
        assertEquals(SctpTransportState.CONNECTED, pair[0].state());
    }

    @Test
    @DisplayName("opens out-of-band negotiated channels on both sides without DCEP")
    void negotiated() throws Exception {
        var pair = connectedPair();
        var init = DataChannelInit.reliable().withNegotiatedId(42).withProtocol("p");
        var a = pair[0].createDataChannel("shared", init);
        var b = pair[1].createDataChannel("shared", init);
        assertEquals(42, a.id().orElseThrow());
        assertTrue(a.negotiated());
        a.send("ping");
        assertEquals(new DataChannelMessage.Text("ping"), b.receive(TIMEOUT).orElseThrow());
        b.send("pong");
        assertEquals(new DataChannelMessage.Text("pong"), a.receive(TIMEOUT).orElseThrow());
        assertTrue(pair[1].acceptDataChannel(Duration.ofMillis(100)).isEmpty(), "negotiated channels are not announced");
        assertThrows(SctpTransportException.class, () -> pair[0].createDataChannel("again", init));
    }

    @Test
    @DisplayName("opens channels created before the transport connects")
    void createdBeforeStart() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var early = client.createDataChannel("early", DataChannelInit.reliable());
        var negotiated = server.createDataChannel("neg", DataChannelInit.reliable().withNegotiatedId(7));
        var counterpart = client.createDataChannel("neg", DataChannelInit.reliable().withNegotiatedId(7));
        assertEquals(DataChannelState.CONNECTING, early.readyState());
        assertTrue(early.id().isEmpty());
        assertThrows(IllegalStateException.class, () -> early.send("too soon"));
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, TIMEOUT);
            } catch (Exception exception) {
                throw new RuntimeException(exception);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        serverThread.join();
        assertTrue(early.awaitOpen(TIMEOUT));
        assertEquals(0, early.id().orElseThrow() % 2);
        var accepted = server.acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("early", accepted.label());
        early.send("now");
        assertEquals(new DataChannelMessage.Text("now"), accepted.receive(TIMEOUT).orElseThrow());
        assertTrue(negotiated.awaitOpen(TIMEOUT));
        counterpart.send("x");
        assertEquals(new DataChannelMessage.Text("x"), negotiated.receive(TIMEOUT).orElseThrow());
        assertEquals(65536, client.maxMessageSize());
    }

    @Test
    @DisplayName("closes a channel by resetting both streams, delivering what was sent before")
    void closeByReset() throws Exception {
        var pair = connectedPair();
        var local = pair[0].createDataChannel("closing", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("last words");
        local.close();
        assertTrue(local.awaitClosed(TIMEOUT), "local side closes once the peer resets back");
        assertTrue(remote.awaitClosed(TIMEOUT), "remote side closes once both streams are reset");
        assertEquals(new DataChannelMessage.Text("last words"), remote.receive(TIMEOUT).orElseThrow());
        assertThrows(ClosedChannelException.class, remote::receive);
        assertThrows(ClosedChannelException.class, () -> local.send("nope"));
        var reused = pair[0].createDataChannel("reused", DataChannelInit.reliable());
        assertEquals(local.id(), reused.id(), "a closed channel frees its stream id");
        assertEquals("reused", pair[1].acceptDataChannel(TIMEOUT).orElseThrow().label());
    }

    @Test
    @DisplayName("closes when the peer closes")
    void remoteClose() throws Exception {
        var pair = connectedPair();
        var local = pair[0].createDataChannel("victim", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        remote.close();
        assertTrue(local.awaitClosed(TIMEOUT));
        assertTrue(remote.awaitClosed(TIMEOUT));
    }

    @Test
    @DisplayName("enforces the peer's maximum message size")
    void maxMessageSize() throws Exception {
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults().withMaxMessageSize(1000),
                LoopbackDatagramTransport.pair());
        assertEquals(1000, pair[0].maxMessageSize());
        var local = pair[0].createDataChannel("small", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertThrows(IllegalArgumentException.class, () -> local.send(ByteBuffer.allocate(1001)));
        local.send(ByteBuffer.allocate(1000));
        assertEquals(1000, remote.receive(TIMEOUT).orElseThrow().sizeBytes());
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {999, 1000, 1001, 4000, 3_000_000})
    @DisplayName("refuses a received message larger than its own maximum message size, from a peer that ignores it")
    void receivedMaxMessageSize(int size) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var hostile = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var victim = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults().withMaxMessageSize(1000));
        opened.add(hostile);
        opened.add(victim);
        var failure = new AtomicReference<Throwable>();
        var victimThread = Thread.ofVirtual().start(() -> {
            try {
                victim.start(DtlsRole.SERVER, 5000, SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        // The hostile peer acts as if the victim had announced a=max-message-size:100000000
        hostile.start(DtlsRole.CLIENT, 5000, 100_000_000, TIMEOUT);
        victimThread.join();
        assertEquals(null, failure.get());
        var local = hostile.createDataChannel("big", DataChannelInit.reliable());
        var remote = victim.acceptDataChannel(TIMEOUT).orElseThrow();
        var remoteEvents = remote.events();
        local.send(ByteBuffer.allocate(size));
        if (size <= 1000) {
            assertEquals(size, remote.receive(TIMEOUT).orElseThrow().sizeBytes());
            return;
        }
        java.util.Optional<DataChannelMessage> received;
        try {
            received = remote.receive(TIMEOUT);
        } catch (ClosedChannelException _) {
            received = java.util.Optional.empty();
        }
        assertTrue(received.isEmpty(), "the oversized message is not delivered: " + received);
        assertTrue(remote.awaitClosed(TIMEOUT));
        assertTrue(local.awaitClosed(TIMEOUT), "the peer sees the association end");
        var failed = false;
        // the closed channel ended its stream, so the iteration stops after the queued events
        for (var event : remoteEvents) {
            failed |= event instanceof DataChannelEvent.Failed;
        }
        assertTrue(failed, "the channel fails with the association");
    }

    @Test
    @DisplayName("ends both transports of a synchronous pipe when the receiver of an oversized message aborts")
    void crossingEnds() throws Exception {
        // Each side sees the end on a thread delivering from inside the other's write: neither may wait for the
        // other's writer (receivedMaxMessageSize hung this way in loaded runs)
        var failure = new AtomicReference<Throwable>();
        var workers = new ArrayList<Thread>();
        for (var worker = 0; worker < 8; worker++) {
            workers.add(Thread.ofPlatform().start(() -> {
                try {
                    for (var round = 0; round < 20; round++) {
                        var pipe = LoopbackDatagramTransport.pair();
                        try (var hostile = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
                             var victim = SctpTransport.overDatagrams(pipe[1],
                                     SctpConfig.defaults().withMaxMessageSize(1000))) {
                            var victimStart = Thread.ofVirtual().start(() -> {
                                try {
                                    victim.start(DtlsRole.SERVER, 5000, SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, TIMEOUT);
                                } catch (Throwable throwable) {
                                    failure.compareAndSet(null, throwable);
                                }
                            });
                            hostile.start(DtlsRole.CLIENT, 5000, 100_000_000, TIMEOUT);
                            victimStart.join();
                            var local = hostile.createDataChannel("big", DataChannelInit.reliable());
                            var remote = victim.acceptDataChannel(TIMEOUT).orElseThrow();
                            local.send(ByteBuffer.allocate(4000));
                            assertTrue(remote.awaitClosed(TIMEOUT), "the receiver closed");
                            assertTrue(local.awaitClosed(TIMEOUT), "the sender closed");
                        }
                    }
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                }
            }));
        }
        for (var worker : workers) {
            worker.join(Duration.ofSeconds(50));
            assertFalse(worker.isAlive(), "the transports deadlocked");
        }
        assertEquals(null, failure.get());
    }

    /// {@return the bytes the current thread allocates running `task`}
    private static long allocatedBy(ThrowingRunnable task) throws Exception {
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var before = threads.getCurrentThreadAllocatedBytes();
        task.run();
        return threads.getCurrentThreadAllocatedBytes() - before;
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    @Test
    @DisplayName("checks state, size and room before copying a message, so a refused send copies nothing")
    void refusedSendCopiesNothing() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("refused", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var oversized = ByteBuffer.allocateDirect(16 * 1024 * 1024);
        var oversizedText = "x".repeat(4 * 1024 * 1024);
        local.send(ByteBuffer.allocate(10));
        var tooLarge = allocatedBy(() -> {
            for (var i = 0; i < 20; i++) {
                assertThrows(IllegalArgumentException.class, () -> local.send(oversized));
                assertThrows(IllegalArgumentException.class, () -> local.send(oversizedText));
            }
        });
        assertTrue(tooLarge < 4 * 1024 * 1024, "20 oversized sends allocated " + tooLarge + " bytes");

        // A stalled path fills the channel's send buffer; every retry of a non-blocking send then fails at once
        pipe[0].setDrop(_ -> true);
        var message = ByteBuffer.allocate(64 * 1024);
        try {
            while (true) {
                local.send(message);
            }
        } catch (DataChannelBufferFullException _) {
            // full
        }
        var retries = allocatedBy(() -> {
            for (var i = 0; i < 200; i++) {
                assertThrows(DataChannelBufferFullException.class, () -> local.send(message));
            }
        });
        assertTrue(retries < 200 * 16 * 1024, "200 refused retries of 64 KiB allocated " + retries + " bytes");

        local.close();
        var closed = allocatedBy(() -> {
            for (var i = 0; i < 20; i++) {
                assertThrows(ClosedChannelException.class, () -> local.send(message));
            }
        });
        assertTrue(closed < 1024 * 1024, "20 sends on a closed channel allocated " + closed + " bytes");
    }

    @Test
    @DisplayName("reports buffered data and wakes a producer once it drains below the threshold")
    void bufferedAmount() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var stalled = new java.util.concurrent.atomic.AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        local.setBufferedAmountLowThreshold(1024);
        for (var index = 0; index < 20; index++) {
            local.send(ByteBuffer.allocate(16 * 1024));
        }
        assertTrue(local.bufferedAmount() > 1024, "data piles up while the path is stalled: " + local.bufferedAmount());
        assertFalse(local.awaitBufferedAmountLow(Duration.ofMillis(50)));
        stalled.set(false);
        assertTrue(local.awaitBufferedAmountLow(TIMEOUT));
        for (var index = 0; index < 20; index++) {
            remote.receive(TIMEOUT).orElseThrow();
        }
    }

    @Test
    @DisplayName("closes every channel when the transport closes")
    void transportClose() throws Exception {
        var pair = connectedPair();
        var local = pair[0].createDataChannel("doomed", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        pair[0].close();
        assertEquals(SctpTransportState.CLOSED, pair[0].state());
        assertEquals(DataChannelState.CLOSED, local.readyState());
        assertTrue(remote.awaitClosed(TIMEOUT), "the peer sees the association end");
        assertThrows(ClosedChannelException.class, pair[0]::acceptDataChannel);
        assertThrows(IllegalStateException.class, () -> pair[0].createDataChannel("late", DataChannelInit.reliable()));
    }

    @Test
    @DisplayName("aborts at once, closing every channel without the closing procedure, even when the peer is silent")
    void abortWithSilentPeer() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), SctpConfig.defaults(), pipe);
        var local = pair[0].createDataChannel("doomed", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var remoteEvents = remote.events();
        pipe[1].setDrop(_ -> true);
        var start = System.nanoTime();
        pair[0].abort();
        var elapsed = Duration.ofNanos(System.nanoTime() - start);
        assertTrue(elapsed.compareTo(SctpTransport.SHUTDOWN_TIMEOUT) < 0, "no graceful shutdown wait: " + elapsed);
        assertEquals(SctpTransportState.CLOSED, pair[0].state());
        assertEquals(DataChannelState.CLOSED, local.readyState());
        assertTrue(remote.awaitClosed(TIMEOUT), "the peer sees the association end");
        var failed = false;
        for (var event : remoteEvents) {
            failed |= event instanceof DataChannelEvent.Failed;
        }
        assertTrue(failed, "the peer sees an aborted association, not a per-channel close");
    }

    @Test
    @DisplayName("fails to start when the peer never answers")
    void startTimeout() {
        var pipe = LoopbackDatagramTransport.pair();
        pipe[0].setDrop(_ -> true);
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        opened.add(client);
        var early = assertDoesNotThrowCreate(client);
        assertThrows(SctpTransportException.class,
                () -> client.start(DtlsRole.CLIENT, 5000, Duration.ofMillis(300)));
        assertEquals(SctpTransportState.CLOSED, client.state());
        assertEquals(DataChannelState.CLOSED, early.readyState());
        assertThrows(IllegalStateException.class,
                () -> client.start(DtlsRole.CLIENT, 5000, Duration.ofMillis(300)));
    }

    private static DataChannel assertDoesNotThrowCreate(SctpTransport transport) {
        try {
            return transport.createDataChannel("early", DataChannelInit.reliable());
        } catch (Exception exception) {
            throw new AssertionError(exception);
        }
    }

    @Test
    @DisplayName("treats a zero or negative start timeout as zero, failing without throwing IllegalArgumentException")
    void nonPositiveStartTimeout() {
        for (var timeout : List.of(Duration.ZERO, Duration.ofSeconds(-1))) {
            var pipe = LoopbackDatagramTransport.pair();
            pipe[0].setDrop(_ -> true);
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            opened.add(client);
            assertThrows(SctpTransportException.class,
                    () -> client.start(DtlsRole.CLIENT, 5000, timeout));
            assertEquals(SctpTransportState.CLOSED, client.state());
        }
    }

    @Test
    @DisplayName("starts with a timeout too long to count, which waits without bound")
    void unboundedStartTimeout() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var forever = java.time.temporal.ChronoUnit.FOREVER.getDuration();
        var failure = new AtomicReference<Throwable>();
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, forever);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, forever);
        serverThread.join();
        assertEquals(null, failure.get());
        assertEquals(SctpTransportState.CONNECTED, client.state());
        assertEquals(SctpTransportState.CONNECTED, server.state());
    }

    @Test
    @DisplayName("validates its arguments")
    void validation() {
        var pipe = LoopbackDatagramTransport.pair();
        var transport = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        opened.add(transport);
        assertThrows(IllegalArgumentException.class, () -> transport.start(DtlsRole.CLIENT, 0, 0, TIMEOUT));
        assertThrows(IllegalArgumentException.class, () -> transport.start(DtlsRole.CLIENT, 5000, -1, TIMEOUT));
        assertThrows(NullPointerException.class, () -> transport.createDataChannel(null, DataChannelInit.reliable()));
        assertThrows(IllegalArgumentException.class,
                () -> transport.createDataChannel("x".repeat(70_000), DataChannelInit.reliable()));
        assertEquals(65_536L, /* RFC 8841 section 6: 64K without a=max-message-size */ transport.maxMessageSize());
        assertEquals(SctpConfig.DEFAULT_PORT, transport.localPort());
    }

    @Test
    @DisplayName("reads a description without a=max-message-size as 64 KiB, and one with it as its value")
    void negotiateOverloads() {
        var transport = SctpTransport.overDatagrams(LoopbackDatagramTransport.pair()[0], SctpConfig.defaults());
        opened.add(transport);
        transport.negotiate(DtlsRole.CLIENT);
        assertEquals(65_536L, /* RFC 8841 section 6: 64K without a=max-message-size */ transport.maxMessageSize());
        transport.negotiate(DtlsRole.CLIENT, 1000);
        assertEquals(1000, transport.maxMessageSize());
        assertThrows(IllegalArgumentException.class, () -> transport.negotiate(DtlsRole.CLIENT, -1));
    }

    @Nested
    @DisplayName("under concurrency")
    class Concurrency {
        @Test
        @DisplayName("carries many channels in parallel without mixing their messages")
        void parallelChannels() throws Exception {
            var pair = connectedPair();
            var count = 8;
            var locals = new ArrayList<DataChannel>();
            for (var index = 0; index < count; index++) {
                locals.add(pair[0].createDataChannel("ch" + index, DataChannelInit.reliable()));
            }
            var remotes = new java.util.HashMap<String, DataChannel>();
            for (var index = 0; index < count; index++) {
                var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
                remotes.put(remote.label(), remote);
            }
            var threads = new ArrayList<Thread>();
            for (var local : locals) {
                threads.add(Thread.ofVirtual().start(() -> {
                    try {
                        for (var message = 0; message < 50; message++) {
                            local.send(local.label() + ":" + message);
                        }
                    } catch (Exception exception) {
                        throw new RuntimeException(exception);
                    }
                }));
            }
            for (var thread : threads) {
                thread.join();
            }
            for (var entry : remotes.entrySet()) {
                for (var message = 0; message < 50; message++) {
                    assertEquals(new DataChannelMessage.Text(entry.getKey() + ":" + message),
                            entry.getValue().receive(TIMEOUT).orElseThrow());
                }
            }
        }
    }
}
