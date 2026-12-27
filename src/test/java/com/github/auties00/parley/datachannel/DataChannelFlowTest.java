package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Flow control and events of data channels: a channel the application does not read never stalls another, a send
/// never blocks on the association, an in-band channel opens only once its `DATA_CHANNEL_OPEN` is queued, messages for
/// a negotiated channel created late are kept, an in-band open on this side's stream parity is refused, events arrive
/// in order, and close survives a failing DTLS layer.
@DisplayName("Data channel flow and events")
@Timeout(60)
class DataChannelFlowTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    private SctpTransport[] connect(SctpConfig clientConfig, SctpConfig serverConfig, DatagramTransport clientPath,
                                    DatagramTransport serverPath) throws Exception {
        var client = SctpTransport.overDatagrams(clientPath, clientConfig);
        var server = SctpTransport.overDatagrams(serverPath, serverConfig);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, clientConfig.localPort(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, serverConfig.localPort(), TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("server failed to start", failure.get());
        }
        return new SctpTransport[]{client, server};
    }

    private SctpTransport[] connect(SctpConfig clientConfig, SctpConfig serverConfig) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        return connect(clientConfig, serverConfig, pipe[0], pipe[1]);
    }

    @Test
    @DisplayName("closes an unread channel that overflows and keeps delivering on another")
    void unreadChannelDoesNotStallAnother() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytes(64 * 1024));
        var bulk = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remoteBulk = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var bulkEvents = remoteBulk.events();
        var chat = pair[0].createDataChannel("chat", DataChannelInit.reliable());
        var remoteChat = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        // The receiver can close the channel between the state check and a send, which then fails as W3C requires
        for (var index = 0; index < 40 && bulk.readyState() == DataChannelState.OPEN; index++) {
            try {
                bulk.send(ByteBuffer.allocate(16 * 1024));
            } catch (IllegalStateException | ClosedChannelException closing) {
                break;
            }
        }
        chat.send("hello");
        assertEquals(new DataChannelMessage.Text("hello"), remoteChat.receive(TIMEOUT).orElseThrow());
        assertTrue(remoteBulk.awaitClosed(TIMEOUT), "the overflowing channel closes");
        var error = bulkEvents.stream().takeWhile(event -> !(event instanceof DataChannelEvent.Closed))
                .filter(DataChannelEvent.Failed.class::isInstance)
                .map(DataChannelEvent.Failed.class::cast).findFirst().orElseThrow();
        assertInstanceOf(DataChannelReceiveOverflowException.class, error.cause());
        assertTrue(remoteBulk.statistics().messagesDropped() > 0);
        chat.send("still here");
        assertEquals(new DataChannelMessage.Text("still here"), remoteChat.receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("reports an overflow to a receive-only reader once it took the kept messages, never as a clean end")
    void overflowReachesReceive() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytes(64 * 1024));
        var bulk = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remoteBulk = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var sent = 0;
        for (var index = 0; index < 12 && bulk.readyState() == DataChannelState.OPEN; index++) {
            try {
                bulk.send(ByteBuffer.allocate(16 * 1024));
                sent++;
            } catch (IllegalStateException | ClosedChannelException closing) {
                break;
            }
        }
        assertTrue(remoteBulk.awaitClosed(TIMEOUT), "the overflowing channel closes");
        var received = 0;
        var end = (IOException) null;
        while (end == null) {
            try {
                remoteBulk.receive();
                received++;
            } catch (IOException exception) {
                end = exception;
            }
        }
        assertInstanceOf(DataChannelReceiveOverflowException.class, end, "a clean end hides the lost messages");
        var statistics = remoteBulk.statistics();
        assertTrue(received > 0 && statistics.messagesDropped() > 0, received + " kept, "
                + statistics.messagesDropped() + " dropped");
        // The sender's messages still queued when the peer's reset arrived are never sent, so they count on neither side
        assertTrue(received + statistics.messagesDropped() <= sent, sent + " sent");
        assertEquals(received, statistics.messagesReceived());
        // Every later read reports the loss again, with a throwable of its own
        var again = assertThrows(DataChannelReceiveOverflowException.class, () -> remoteBulk.receive(Duration.ZERO));
        assertNotSame(end, again);
    }

    @Test
    @DisplayName("reports an eviction that discarded unread messages to the reader at once")
    void evictionReachesReceive() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytesTotal(64 * 1024));
        var flood = pair[0].createDataChannel("flood", DataChannelInit.reliable());
        var remoteFlood = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var talker = pair[0].createDataChannel("talker", DataChannelInit.reliable());
        var remoteTalker = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        for (var index = 0; index < 3; index++) {
            flood.send(ByteBuffer.allocate(16 * 1024));
        }
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (remoteFlood.statistics().messagesReceived() < 3 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(3, remoteFlood.statistics().messagesReceived());
        // 48 KiB unread plus 32 KiB pass the 64 KiB budget, so the flood, holding the most, is evicted
        talker.send(ByteBuffer.allocate(32 * 1024));
        assertEquals(32 * 1024, remoteTalker.receive(TIMEOUT).orElseThrow().sizeBytes());
        var start = System.nanoTime();
        assertThrows(DataChannelReceiveOverflowException.class, () -> remoteFlood.receive(TIMEOUT));
        assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(5)) < 0,
                "the reader waited for the close instead of learning of the loss");
        assertEquals(3, remoteFlood.statistics().messagesDropped());
        assertTrue(pair[1].evictedChannels() > 0);
    }

    @Test
    @DisplayName("ends receive with a ClosedChannelException caused by the failure that closed the channel")
    void failureIsTheCauseOfTheEnd() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults());
        var local = pair[0].createDataChannel("failing", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var cause = new IOException("the session description was rejected");
        pair[0].fail(cause);
        var end = assertThrows(ClosedChannelException.class, () -> local.receive(TIMEOUT));
        assertSame(cause, end.getCause());
        assertEquals(0, local.statistics().messagesDropped());
        assertTrue(remote.awaitClosed(TIMEOUT));
        // The peer's channel closed with the association, which is not a failure this side reports as a loss
        var remoteEnd = assertThrows(IOException.class, () -> remote.receive(TIMEOUT));
        assertFalse(remoteEnd instanceof DataChannelReceiveOverflowException, remoteEnd.toString());
    }

    @Test
    @DisplayName("ends receive of a cleanly closed channel with a ClosedChannelException without a cause")
    void cleanCloseHasNoCause() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults());
        var local = pair[0].createDataChannel("clean", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        local.send("last");
        local.close();
        assertTrue(remote.awaitClosed(TIMEOUT));
        assertEquals(new DataChannelMessage.Text("last"), remote.receive());
        var end = assertThrows(ClosedChannelException.class, remote::receive);
        assertNull(end.getCause());
        assertEquals(0, remote.statistics().messagesDropped());
    }

    @Test
    @DisplayName("fails a send past the buffered amount limit at once, and waits for room when asked to")
    void sendNeverBlocks() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connect(SctpConfig.defaults().withMaxBufferedAmount(64 * 1024), SctpConfig.defaults(), pipe[0], pipe[1]);
        var local = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        var message = new DataChannelMessage.Binary(ByteBuffer.allocate(16 * 1024));
        var sent = 0;
        var start = System.nanoTime();
        assertThrows(DataChannelBufferFullException.class, () -> {
            for (var index = 0; index < 100; index++) {
                local.send(message);
            }
        });
        assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(2)) < 0, "send blocked");
        assertFalse(local.send(message, Duration.ofMillis(100)));
        // A negative timeout is zero, as everywhere in the library, never an IllegalArgumentException
        assertFalse(local.send(message, Duration.ofSeconds(-1)));
        stalled.set(false);
        assertTrue(local.send(message, TIMEOUT));
        while (remote.receive(Duration.ofMillis(500)).isPresent()) {
            sent++;
        }
        assertTrue(sent >= 4, "received " + sent);
    }

    @Test
    @DisplayName("raises CONNECTED and CLOSED as state change events, then ends the stream")
    void stateEvents() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults());
        var events = pair[0].events();
        assertEquals(Optional.of(SctpTransportState.CONNECTED), events.next(TIMEOUT));
        pair[0].close();
        assertEquals(Optional.of(SctpTransportState.CLOSED), events.next(TIMEOUT));
        assertThrows(NoSuchElementException.class, () -> events.next(TIMEOUT));
        assertTrue(events.isEnded(), "the stream ends with the transport");
    }

    @Test
    @DisplayName("opens a channel without blocking while another fills the association's send buffer")
    void openWithFullSendBuffer() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024).withMaxSendBufferSize(64 * 1024);
        var pair = connect(config, SctpConfig.defaults(), pipe[0], pipe[1]);
        var bulk = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        var message = new DataChannelMessage.Binary(ByteBuffer.allocate(8 * 1024));
        assertThrows(DataChannelBufferFullException.class, () -> {
            for (var index = 0; index < 100; index++) {
                bulk.send(message);
            }
        });
        var start = System.nanoTime();
        var chat = pair[0].createDataChannel("chat", DataChannelInit.reliable());
        assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(1)) < 0,
                "createDataChannel waited for room in the send buffer");
        stalled.set(false);
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("chat", remote.label());
        assertTrue(chat.awaitOpen(TIMEOUT));
    }

    @Test
    @DisplayName("keeps a channel CONNECTING until its DATA_CHANNEL_OPEN is queued, the first message of its stream")
    void openPrecedesUserData() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var sniffer = new FirstFragmentSniffer(pipe[1]);
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024).withMaxSendBufferSize(64 * 1024);
        var pair = connect(config, SctpConfig.defaults(), pipe[0], sniffer);
        var stalled = stallWithFullAssociation(pair, pipe[0]);
        var chat = pair[0].createDataChannel("chat", DataChannelInit.reliable());
        assertEquals(DataChannelState.CONNECTING, chat.readyState(),
                "the channel opened before its DATA_CHANNEL_OPEN was queued");
        var failure = new AtomicReference<Throwable>();
        var sender = Thread.ofVirtual().start(() -> {
            try {
                assertTrue(chat.awaitOpen(TIMEOUT));
                assertTrue(chat.send(new DataChannelMessage.Text("first"), TIMEOUT));
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        stalled.set(false);
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("chat", remote.label());
        assertEquals(new DataChannelMessage.Text("first"), remote.receive(TIMEOUT).orElseThrow());
        sender.join();
        if (failure.get() != null) {
            throw new AssertionError("the sender failed", failure.get());
        }
        var first = sniffer.firstFragments(chat.id().orElseThrow());
        assertEquals(Integer.valueOf((int) PayloadProtocol.DCEP), first.get(0L),
                "the first message on the stream was not the DATA_CHANNEL_OPEN: " + first);
        assertEquals(Integer.valueOf((int) PayloadProtocol.STRING), first.get(1L),
                "unexpected messages on the stream: " + first);
    }

    @Test
    @DisplayName("resets the stream of a channel closed while its DATA_CHANNEL_OPEN waits for room, once the OPEN is sent")
    void closeWhileOpenQueues() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024).withMaxSendBufferSize(64 * 1024);
        var pair = connect(config, SctpConfig.defaults(), pipe[0], pipe[1]);
        var stalled = stallWithFullAssociation(pair, pipe[0]);
        var chat = pair[0].createDataChannel("chat", DataChannelInit.reliable());
        assertEquals(DataChannelState.CONNECTING, chat.readyState());
        chat.close();
        assertEquals(DataChannelState.CLOSING, chat.readyState());
        stalled.set(false);
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals("chat", remote.label());
        assertTrue(remote.awaitClosed(TIMEOUT), "the peer's side of the channel never closed");
        assertTrue(chat.awaitClosed(TIMEOUT), "the channel never closed");
    }

    @Test
    @DisplayName("keeps reporting a closed channel's own buffered amount and threshold once its stream id is reused")
    void closedChannelLeavesReusedStreamAlone() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024);
        var pair = connect(config, SctpConfig.defaults(), pipe[0], pipe[1]);
        var old = pair[0].createDataChannel("old", DataChannelInit.reliable());
        var remoteOld = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        old.close();
        assertTrue(old.awaitClosed(TIMEOUT), "the channel never closed");
        assertTrue(remoteOld.awaitClosed(TIMEOUT), "the peer's side never closed");
        Thread.sleep(300);
        var reused = pair[0].createDataChannel("reused", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals(old.id(), reused.id(), "the new channel did not take the closed channel's stream id");
        var events = reused.events();
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        for (var index = 0; index < 6; index++) {
            reused.send(ByteBuffer.allocate(8 * 1024));
        }
        assertTrue(reused.bufferedAmount() > 0, "nothing waits on the stalled path");
        assertEquals(0, old.bufferedAmount(), "the closed channel reports the buffered amount of the stream's new channel");
        // A threshold this high on the live stream would hide the fall of its buffered amount
        old.setBufferedAmountLowThreshold(Integer.MAX_VALUE);
        assertEquals(Integer.MAX_VALUE, old.bufferedAmountLowThreshold());
        assertEquals(0, reused.bufferedAmountLowThreshold());
        stalled.set(false);
        var low = false;
        while (!low) {
            var event = events.next(TIMEOUT);
            if (event.isEmpty()) {
                break;
            }
            low = event.get() instanceof DataChannelEvent.BufferedAmountLow;
        }
        assertTrue(low, "the new channel's buffered amount drained without BufferedAmountLow, its threshold changed");
        assertEquals(0, reused.bufferedAmount());
    }

    @Test
    @DisplayName("leaves a queued DATA_CHANNEL_OPEN out of the buffered amount and the send bound")
    void openNotBuffered() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024);
        var pair = connect(config, SctpConfig.defaults(), pipe[0], pipe[1]);
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        // An OPEN larger than the congestion window stays queued until the peer acknowledges its first packets
        var channel = pair[0].createDataChannel("x".repeat(30_000), DataChannelInit.reliable());
        assertEquals(DataChannelState.OPEN, channel.readyState());
        assertEquals(0, channel.bufferedAmount(), "the DATA_CHANNEL_OPEN counts as buffered user data");
        channel.send(ByteBuffer.allocate(1000));
        assertEquals(1000, channel.bufferedAmount());
        channel.send(ByteBuffer.allocate(60_000));
        assertEquals(61_000, channel.bufferedAmount());
        assertThrows(DataChannelBufferFullException.class, () -> channel.send(ByteBuffer.allocate(4600)));
        stalled.set(false);
        assertTrue(channel.awaitBufferedAmountLow(TIMEOUT), "the buffered amount never drained");
        assertEquals(0, channel.bufferedAmount());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals(30_000, remote.label().length());
    }

    @Test
    @DisplayName("leaves a queued DATA_CHANNEL_ACK out of the buffered amount of a channel the peer opened")
    void ackNotBuffered() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults(), pipe[0], pipe[1]);
        var bulk = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var remoteBulk = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertTrue(bulk.awaitBufferedAmountLow(TIMEOUT));
        // The server's packets are lost, so the data it queues fills its congestion window and the rest waits
        var stalled = new AtomicBoolean(true);
        pipe[1].setDrop(_ -> stalled.get());
        for (var index = 0; index < 32; index++) {
            remoteBulk.send(ByteBuffer.allocate(1024));
        }
        assertTrue(remoteBulk.bufferedAmount() > 0, "the server's congestion window did not fill");
        pair[0].createDataChannel("late", DataChannelInit.reliable());
        var late = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        assertEquals(0, late.bufferedAmount(), "the DATA_CHANNEL_ACK counts as buffered user data");
        late.send(ByteBuffer.allocate(10));
        assertEquals(10, late.bufferedAmount());
        stalled.set(false);
        assertTrue(late.awaitBufferedAmountLow(TIMEOUT), "the buffered amount never drained");
        assertEquals(0, late.bufferedAmount());
    }

    @Test
    @DisplayName("ends a send waiting for room in the association when the channel closes meanwhile, never sending its message")
    void sendRacingClose() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var sniffer = new FirstFragmentSniffer(pipe[1]);
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024).withMaxSendBufferSize(64 * 1024);
        var pair = connect(config, SctpConfig.defaults(), pipe[0], sniffer);
        var closing = pair[0].createDataChannel("closing", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var stalled = stallWithFullAssociation(pair, pipe[0]);
        assertEquals(0, closing.bufferedAmount());
        var outcome = new AtomicReference<Object>();
        var sender = Thread.ofVirtual().start(() -> {
            try {
                outcome.set(closing.send(new DataChannelMessage.Text("last words"), TIMEOUT));
            } catch (Throwable throwable) {
                outcome.set(throwable);
            }
        });
        // Let the send park, waiting for room in the association's buffer that only the stalled path frees
        Thread.sleep(300);
        assertTrue(sender.isAlive(), "the send did not wait for room");
        var closed = System.nanoTime();
        closing.close();
        sender.join(TIMEOUT);
        var woken = (System.nanoTime() - closed) / 1_000_000;
        assertFalse(sender.isAlive(), "the send still waits " + woken + " ms after the close");
        assertInstanceOf(java.nio.channels.ClosedChannelException.class, outcome.get(),
                "the send ended with " + outcome.get());
        assertTrue(woken < 2_000, "the send took " + woken + " ms to see the close");
        stalled.set(false);
        assertEquals(Optional.empty(), receiveOrClosed(remote), "the message of the cancelled send was delivered");
        assertTrue(closing.awaitClosed(TIMEOUT), "the channel never closed");
        // Only the OPEN went out on the stream: the cancelled message neither followed it nor started the stream's
        // next incarnation after the reset
        var first = sniffer.firstFragments(closing.id().orElseThrow());
        assertFalse(first.containsValue((int) PayloadProtocol.STRING), "the cancelled message was sent: " + first);
    }

    /// {@return the next message of `channel`, or empty when it closes or none arrives in time}
    private static Optional<DataChannelMessage> receiveOrClosed(DataChannel channel) throws Exception {
        try {
            return channel.receive(TIMEOUT);
        } catch (java.nio.channels.ClosedChannelException closed) {
            return Optional.empty();
        }
    }

    @Test
    @DisplayName("sends the acknowledgements a full send buffer refused from one thread, and bounds how many wait")
    void refusedAcknowledgementsBounded() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var threads = new java.util.concurrent.atomic.AtomicInteger();
        var virtual = Thread.ofVirtual().name("counted-", 0).factory();
        var config = SctpConfig.defaults().withMaxBufferedAmount(64 * 1024).withMaxSendBufferSize(64 * 1024)
                .withThreadFactory(task -> {
                    threads.incrementAndGet();
                    return virtual.newThread(task);
                });
        var pair = connect(config, SctpConfig.defaults(), pipe[0], pipe[1]);
        var stalled = stallWithFullAssociation(pair, pipe[0]);
        var accepted = new java.util.concurrent.CopyOnWriteArrayList<DataChannel>();
        var acceptor = Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    accepted.add(pair[0].acceptDataChannel());
                }
            } catch (Exception ended) {
                // The transport closed
            }
        });
        var before = threads.get();
        var extra = 4;
        var opened = new ArrayList<DataChannel>();
        for (var index = 0; index < SctpTransport.MAX_PENDING_ACKNOWLEDGEMENTS + extra; index++) {
            opened.add(pair[1].createDataChannel("c", DataChannelInit.reliable()));
        }
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (accepted.size() + pair[0].refusedChannels() < opened.size() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(opened.size(), accepted.size() + pair[0].refusedChannels(), "not every OPEN was handled");
        assertEquals(extra, pair[0].refusedChannels(), "the OPENs beyond the waiting acknowledgements were not refused");
        // One thread sends the queued acknowledgements; each refused OPEN resets its stream on a thread of its own
        assertTrue(threads.get() - before <= 1 + extra, (threads.get() - before) + " threads were started");
        stalled.set(false);
        assertTrue(opened.getFirst().send(new DataChannelMessage.Text("acknowledged"), TIMEOUT));
        assertEquals(new DataChannelMessage.Text("acknowledged"),
                accepted.getFirst().receive(TIMEOUT).orElseThrow());
        assertTrue(accepted.getFirst().send(new DataChannelMessage.Text("back"), TIMEOUT));
        assertEquals(new DataChannelMessage.Text("back"), opened.getFirst().receive(TIMEOUT).orElseThrow());
        pair[0].close();
        acceptor.join();
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(TinyMessage.class)
    @DisplayName("charges every received message more than its payload, so tiny and empty ones cannot fill the heap")
    void tinyMessagesBounded(TinyMessage kind) throws Exception {
        var budget = 64 * 1024;
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytes(budget));
        var local = pair[0].createDataChannel("tiny", DataChannelInit.reliable());
        var unread = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var events = unread.events();
        // seed: the message contents are irrelevant, the test counts what the receive bound charges for them
        var random = new Random(kind.ordinal());
        var count = 4 * budget / ReceivedMessage.OVERHEAD;
        for (var index = 0; index < count && unread.readyState() == DataChannelState.OPEN; index++) {
            try {
                assertTrue(local.send(kind.next(random), TIMEOUT));
            } catch (IllegalStateException closed) {
                break;
            }
        }
        assertTrue(unread.awaitClosed(TIMEOUT), "the unread channel took " + count + " " + kind
                + " messages without passing its receive bound");
        var error = events.stream().takeWhile(event -> !(event instanceof DataChannelEvent.Closed))
                .filter(DataChannelEvent.Failed.class::isInstance)
                .map(DataChannelEvent.Failed.class::cast).findFirst().orElseThrow();
        assertInstanceOf(DataChannelReceiveOverflowException.class, error.cause());
        assertTrue(unread.unreadBytes() <= budget, "unread " + unread.unreadBytes());
        var held = 0;
        try {
            while (unread.receive(Duration.ZERO).isPresent()) {
                held++;
            }
        } catch (DataChannelReceiveOverflowException drained) {
            // Every message kept before the channel overflowed was taken, and the reader learns of the loss
        }
        assertTrue(held <= budget / ReceivedMessage.OVERHEAD, held + " messages held");
    }

    /// The small messages a peer can flood a channel with.
    enum TinyMessage {
        EMPTY_BINARY, EMPTY_TEXT, ONE_BYTE, WIDE_TEXT;

        DataChannelMessage next(Random random) {
            return switch (this) {
                case EMPTY_BINARY -> new DataChannelMessage.Binary(ByteBuffer.allocate(0));
                case EMPTY_TEXT -> new DataChannelMessage.Text("");
                case ONE_BYTE -> new DataChannelMessage.Binary(ByteBuffer.wrap(new byte[]{(byte) random.nextInt()}));
                case WIDE_TEXT -> new DataChannelMessage.Text("\u4e2d" + "a".repeat(random.nextInt(4)));
            };
        }
    }

    /// Opens four channels, then stalls the path from the first transport and fills its association's send buffer,
    /// which no single channel can, so a `DATA_CHANNEL_OPEN` sent next is refused.
    ///
    /// @return the flag that keeps the path stalled while set
    private static AtomicBoolean stallWithFullAssociation(SctpTransport[] pair, LoopbackDatagramTransport path)
            throws Exception {
        var bulk = new ArrayList<DataChannel>();
        for (var index = 0; index < 4; index++) {
            bulk.add(pair[0].createDataChannel("bulk" + index, DataChannelInit.reliable()));
            pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        }
        var stalled = new AtomicBoolean(true);
        path.setDrop(_ -> stalled.get());
        var filler = new DataChannelMessage.Binary(ByteBuffer.allocate(1024));
        var associationFull = false;
        for (var index = 0; index < 1000 && !associationFull; index++) {
            try {
                bulk.get(index % bulk.size()).send(filler);
            } catch (DataChannelBufferFullException exception) {
                associationFull = exception.getMessage().contains("association");
            }
        }
        assertTrue(associationFull, "the association's send buffer never filled");
        return stalled;
    }

    /// Records, per stream, the payload protocol of the first fragment of each message delivered through a datagram
    /// path, keyed by the message's sequence number (the SSN of DATA, the MID of I-DATA).
    private static final class FirstFragmentSniffer implements DatagramTransport {
        private final DatagramTransport delegate;
        private final java.util.Map<Integer, java.util.Map<Long, Integer>> streams =
                new java.util.concurrent.ConcurrentHashMap<>();

        FirstFragmentSniffer(DatagramTransport delegate) {
            this.delegate = delegate;
        }

        java.util.Map<Long, Integer> firstFragments(int streamId) {
            return java.util.Map.copyOf(streams.getOrDefault(streamId, java.util.Map.of()));
        }

        private void inspect(ByteBuffer packet) {
            var position = packet.position() + 12;
            var limit = packet.limit();
            while (position + 4 <= limit) {
                var type = packet.get(position) & 0xFF;
                var flags = packet.get(position + 1) & 0xFF;
                var length = packet.getShort(position + 2) & 0xFFFF;
                if (length < 4) {
                    return;
                }
                var beginning = (flags & 0x02) != 0;
                if (type == 0 && beginning && length >= 16) {
                    record(packet.getShort(position + 8) & 0xFFFF, packet.getShort(position + 10) & 0xFFFF,
                            packet.getInt(position + 12));
                } else if (type == 64 && beginning && length >= 20) {
                    record(packet.getShort(position + 8) & 0xFFFF, packet.getInt(position + 12) & 0xFFFFFFFFL,
                            packet.getInt(position + 16));
                }
                position += (length + 3) & ~3;
            }
        }

        private void record(int streamId, long sequence, int ppid) {
            streams.computeIfAbsent(streamId, _ -> new java.util.concurrent.ConcurrentHashMap<>())
                    .putIfAbsent(sequence, ppid);
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            delegate.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            delegate.setReceiver((packet, at) -> {
                inspect(packet);
                receiver.receive(packet, at);
            });
        }

        @Override
        public int maxDatagramSize() {
            return delegate.maxDatagramSize();
        }

        @Override
        public void close() {
            delegate.close();
        }
    }

    @Test
    @DisplayName("hands messages that arrived before a negotiated channel was created to that channel")
    void lateNegotiatedChannel() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults());
        var init = DataChannelInit.reliable().withNegotiatedId(7);
        var early = pair[0].createDataChannel("late", init);
        early.send("early");
        early.send("second");
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        Thread.sleep(300);
        var late = pair[1].createDataChannel("late", init);
        assertEquals(new DataChannelMessage.Text("early"), late.receive(TIMEOUT).orElseThrow());
        assertEquals(new DataChannelMessage.Text("second"), late.receive(TIMEOUT).orElseThrow());
        assertTrue(System.nanoTime() < deadline);
        assertEquals(0, pair[1].unclaimedMessagesDropped());
    }

    @Test
    @DisplayName("bounds the messages kept for streams without a channel and counts the rest")
    void unclaimedBound() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults());
        var channel = pair[0].createDataChannel("flood", DataChannelInit.reliable().withNegotiatedId(9));
        for (var index = 0; index < SctpTransport.MAX_UNCLAIMED_MESSAGES + 10; index++) {
            channel.send("m" + index);
        }
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (pair[1].unclaimedMessagesDropped() < 10 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(10, pair[1].unclaimedMessagesDropped());
        var late = pair[1].createDataChannel("flood", DataChannelInit.reliable().withNegotiatedId(9));
        assertEquals(new DataChannelMessage.Text("m0"), late.receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("refuses a DATA_CHANNEL_OPEN on a stream id of this side's parity")
    void openWithLocalParity() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults());
        var open = DcepMessage.Open.of("intruder", DataChannelInit.reliable());
        // The client opens on an even id of its own and on an odd id, which is the server's to use.
        assertTrue(pair[0].trySendMessage(2, PayloadProtocol.DCEP, open.encode(), true, DataChannelInit.reliable(), 0));
        assertTrue(pair[1].acceptDataChannel(TIMEOUT).isPresent());
        assertTrue(pair[0].trySendMessage(1, PayloadProtocol.DCEP, open.encode(), true, DataChannelInit.reliable(), 0));
        assertTrue(pair[1].acceptDataChannel(Duration.ofMillis(500)).isEmpty());
    }

    @Test
    @DisplayName("raises Opened and Closed on a local close, Closing too on the peer's, and reports the maximum message size")
    void events() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults().withMaxMessageSize(5000));
        opened.add(client);
        opened.add(server);
        var channel = client.createDataChannel("events", DataChannelInit.reliable());
        assertEquals(65_536L, /* RFC 8841 section 6: 64K without a=max-message-size */ channel.maxMessageSize());
        var stream = channel.events();
        var thread = Thread.ofVirtual().start(() -> assertDoesNotThrow(() ->
                server.start(DtlsRole.SERVER, 5000, TIMEOUT)));
        client.start(DtlsRole.CLIENT, 5000, 5000, TIMEOUT);
        thread.join();
        assertTrue(channel.awaitOpen(TIMEOUT));
        assertEquals(5000, channel.maxMessageSize());
        var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        var remoteStream = remote.events();
        channel.close();
        assertTrue(channel.awaitClosed(TIMEOUT));
        assertTrue(remote.awaitClosed(TIMEOUT));
        assertEquals(List.of(new DataChannelEvent.Opened(), new DataChannelEvent.Closed()), stream.stream().toList(),
                "the side that called close() raises no Closing, as the W3C closing procedure");
        assertTrue(stream.isEnded());
        assertEquals(List.of(new DataChannelEvent.Opened(), new DataChannelEvent.Closing(), new DataChannelEvent.Closed()),
                remoteStream.stream().toList(), "the side the peer closed raises Closing");
    }

    @Test
    @DisplayName("closes without throwing when the DTLS layer underneath fails during shutdown")
    void closeSurvivesFailingLower() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var failing = new AtomicBoolean();
        var path = new DatagramTransport() {
            @Override
            public void send(ByteBuffer datagram) throws IOException {
                if (failing.get()) {
                    throw new IllegalStateException("the DTLS association is not connected");
                }
                pipe[0].send(datagram);
            }

            @Override
            public void setReceiver(PacketReceiver receiver) {
                pipe[0].setReceiver(receiver);
            }

            @Override
            public int maxDatagramSize() {
                return pipe[0].maxDatagramSize();
            }

            @Override
            public void close() {
                pipe[0].close();
            }
        };
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults(), path, pipe[1]);
        var channel = pair[0].createDataChannel("doomed", DataChannelInit.reliable());
        failing.set(true);
        assertDoesNotThrow(pair[0]::close);
        assertEquals(SctpTransportState.CLOSED, pair[0].state());
        assertEquals(DataChannelState.CLOSED, channel.readyState());
    }
}
