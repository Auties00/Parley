package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.sctp.SctpSocket;
import com.github.auties00.sctp.StreamId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how associations and channels end and what they hold meanwhile: a reset racing the `DATA_CHANNEL_OPEN` it
/// closes, a peer that never answers a reset, a start aborted by a close and its path handed to a successor, the
/// ids and limits known before the association starts, and the receive budget across channels.
@DisplayName("SCTP transport lifecycle")
@Timeout(120)
class SctpTransportLifecycleTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<AutoCloseable> opened = new ArrayList<>();

    @AfterEach
    void closeAll() throws Exception {
        for (var closeable : opened.reversed()) {
            closeable.close();
        }
    }

    /// {@return a client and a server connected over `pipe`}
    private SctpTransport[] connect(LoopbackDatagramTransport[] pipe, SctpConfig client, SctpConfig server)
            throws Exception {
        var clientTransport = SctpTransport.overDatagrams(pipe[0], client);
        var serverTransport = SctpTransport.overDatagrams(pipe[1], server);
        opened.add(clientTransport);
        opened.add(serverTransport);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                serverTransport.start(DtlsRole.SERVER, 5000, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        clientTransport.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("server failed to start", failure.get());
        }
        return new SctpTransport[]{clientTransport, serverTransport};
    }

    private static void awaitTrue(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(5);
        }
    }

    @Nested
    @DisplayName("closing")
    class Closing {
        @Test
        @DisplayName("answers a reset that arrives before the DATA_CHANNEL_OPEN of its channel was handled")
        void resetBeforeOpen() throws Exception {
            var held = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var serverConfig = SctpConfig.defaults().withChannelEventListener((channel, event) -> {
                if (channel.label().equals("blocker") && event instanceof DataChannelEvent.Opened) {
                    // Holds the server's delivery, so the victim's OPEN stays queued while its reset arrives
                    held.countDown();
                    try {
                        release.await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
            // The server handles each datagram on a thread of its own, so the one delivering the blocker's opening
            // holds no other
            var pipe = LoopbackDatagramTransport.pair();
            pipe[0].setThreadPerDatagram();
            var pair = connect(pipe, SctpConfig.defaults(), serverConfig);
            var blocker = pair[0].createDataChannel("blocker", DataChannelInit.reliable());
            // The datagrams take a thread each and the two OPENs travel on different streams, so the victim's could
            // be handled first: it is sent only once the blocker's holds the delivery
            assertTrue(held.await(30, TimeUnit.SECONDS), "the server to open the blocker");
            var victim = pair[0].createDataChannel("victim", DataChannelInit.reliable());
            var victimId = victim.id().orElseThrow();
            victim.close();
            awaitTrue(() -> pair[1].remoteResets() >= 1, "the server to see the reset");
            release.countDown();
            assertTrue(victim.awaitClosed(TIMEOUT), "the server answers the reset: " + victim.readyState());
            assertEquals("blocker", pair[1].acceptDataChannel(TIMEOUT).orElseThrow().label());
            var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            assertEquals("victim", remote.label());
            assertTrue(remote.awaitClosed(TIMEOUT), "the late OPEN yields a channel that closes");
            awaitTrue(() -> {
                try (var next = pair[0].createDataChannel("next", DataChannelInit.reliable())) {
                    return next.id().orElseThrow() == victimId;
                } catch (IOException exception) {
                    throw new AssertionError(exception);
                }
            }, "the victim's stream id to be free again");
            assertEquals(DataChannelState.OPEN, blocker.readyState());
        }

        @Test
        @DisplayName("delivers the messages a peer sent between opening a channel and resetting it")
        void messagesBeforeReset() throws Exception {
            var held = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var serverConfig = SctpConfig.defaults().withChannelEventListener((channel, event) -> {
                if (channel.label().equals("blocker") && event instanceof DataChannelEvent.Opened) {
                    held.countDown();
                    try {
                        release.await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
            var pipe = LoopbackDatagramTransport.pair();
            pipe[0].setThreadPerDatagram();
            var pair = connect(pipe, SctpConfig.defaults(), serverConfig);
            pair[0].createDataChannel("blocker", DataChannelInit.reliable());
            // As in resetBeforeOpen, the victim's OPEN could be handled before the blocker's, which would then hold
            // the delivery of the victim's reset: the victim is opened only once the blocker's holds it
            assertTrue(held.await(30, TimeUnit.SECONDS), "the server to open the blocker");
            var victim = pair[0].createDataChannel("victim", DataChannelInit.reliable());
            for (var i = 0; i < 5; i++) {
                victim.send("m" + i);
            }
            victim.close();
            awaitTrue(() -> pair[1].remoteResets() >= 1, "the server to see the reset");
            release.countDown();
            pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            for (var i = 0; i < 5; i++) {
                assertEquals(new DataChannelMessage.Text("m" + i), remote.receive(TIMEOUT).orElseThrow());
            }
            assertTrue(remote.awaitClosed(TIMEOUT));
            assertTrue(victim.awaitClosed(TIMEOUT));
        }

        @Test
        @DisplayName("fails a channel whose peer never resets its stream, keeping the id until the peer does")
        void peerNeverResets() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var parley = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            opened.add(parley);
            parley.setRemoteResetTimeout(Duration.ofMillis(300));
            var peerPackets = new DatagramChannelAdapter(pipe[1]);
            var peer = new AtomicReference<SctpSocket>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    peer.set(SctpSocket.builder(peerPackets).connect(TIMEOUT));
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            parley.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            thread.join();
            assertNotNull(peer.get());
            opened.add(peer.get());
            var init = DataChannelInit.reliable().withNegotiatedId(0);
            var channel = parley.createDataChannel("quiet", init);
            try (var events = channel.events()) {
                channel.close();
                assertTrue(channel.awaitClosed(TIMEOUT), "the wait for the peer's reset is bounded");
                var errors = events.stream().filter(DataChannelEvent.Failed.class::isInstance).toList();
                assertEquals(1, errors.size(), "the timeout is reported: " + errors);
            }
            assertThrows(SctpTransportException.class, () -> parley.createDataChannel("again", init),
                    "the id stays reserved while the peer holds its side open");
            peer.get().selectStream(StreamId.of(0)).reset();
            awaitTrue(() -> {
                try {
                    parley.createDataChannel("again", init).close();
                    return true;
                } catch (SctpTransportException stillInUse) {
                    return false;
                } catch (IOException exception) {
                    throw new AssertionError(exception);
                }
            }, "the peer's late reset to free the id");
        }
    }

    @Nested
    @DisplayName("ending")
    class Ending {
        @Test
        @DisplayName("resets the stream of a negotiated channel closed before the start once the association is up")
        void negotiatedClosedBeforeStart() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
            opened.add(client);
            opened.add(server);
            var init = DataChannelInit.reliable().withNegotiatedId(6);
            var local = client.createDataChannel("shared", init);
            var remote = server.createDataChannel("shared", init);
            local.close();
            assertEquals(DataChannelState.CLOSED, local.readyState());
            assertThrows(SctpTransportException.class, () -> client.createDataChannel("shared", init),
                    "the id stays taken until its stream is reset");
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            serverThread.join();
            assertTrue(remote.awaitClosed(TIMEOUT), "the peer's side is closed by the stream reset: "
                    + remote.readyState());
            awaitTrue(() -> {
                try {
                    client.createDataChannel("again", init).close();
                    return true;
                } catch (SctpTransportException stillInUse) {
                    return false;
                } catch (IOException exception) {
                    throw new AssertionError(exception);
                }
            }, "the id to be free once the reset completed");
        }

        @Test
        @DisplayName("applies a reset the peer sent before this side's association was in place, with no message after it")
        void resetBeforeInstalled() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
            opened.add(client);
            opened.add(server);
            var init = DataChannelInit.reliable().withNegotiatedId(6);
            client.createDataChannel("shared", init).close();
            var remote = server.createDataChannel("shared", init);
            // The server's start waits, established but not in place, until the client's reset reached it
            server.setEstablishedHook(() -> {
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (server.remoteResets() == 0 && System.nanoTime() < deadline) {
                    Thread.onSpinWait();
                    Thread.yield();
                }
            });
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            serverThread.join();
            assertEquals(1, server.remoteResets(), "the client's reset reached the server before its start ended");
            assertTrue(remote.awaitClosed(TIMEOUT), "the peer's side is closed by the stream reset: "
                    + remote.readyState());
        }

        @Test
        @DisplayName("closes the channels without an error when the peer shuts the association down gracefully")
        void peerShutdown() throws Exception {
            var pair = connect(LoopbackDatagramTransport.pair(), SctpConfig.defaults(), SctpConfig.defaults());
            var local = pair[0].createDataChannel("graceful", DataChannelInit.reliable());
            var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            try (var events = remote.events()) {
                pair[0].close();
                assertTrue(remote.awaitClosed(TIMEOUT));
                assertEquals(DataChannelState.CLOSED, local.readyState());
                var seen = events.stream().map(Object::getClass).toList();
                assertEquals(List.of(DataChannelEvent.Opened.class, DataChannelEvent.Closed.class), seen,
                        "a SHUTDOWN is no failure");
            }
            awaitTrue(() -> pair[1].state() == SctpTransportState.CLOSED, "the peer's transport to close");
        }
    }

    @Nested
    @DisplayName("limits")
    class Limits {
        @Test
        @DisplayName("refuses a negotiated id in use or beyond the streams as the W3C OperationError")
        void negotiatedIdErrors() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults().withAnnouncedStreams(4));
            var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults().withAnnouncedStreams(4));
            opened.add(client);
            opened.add(server);
            client.createDataChannel("taken", DataChannelInit.reliable().withNegotiatedId(2));
            assertThrows(SctpTransportException.class,
                    () -> client.createDataChannel("again", DataChannelInit.reliable().withNegotiatedId(2)));
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            serverThread.join();
            assertThrows(SctpTransportException.class,
                    () -> client.createDataChannel("high", DataChannelInit.reliable().withNegotiatedId(10)));
            assertThrows(SctpTransportException.class,
                    () -> client.createDataChannel("again", DataChannelInit.reliable().withNegotiatedId(2)));
        }

        @Test
        @DisplayName("bounds the maximum message size by what a channel can buffer, whatever the peer accepts")
        void maxMessageSizeBoundedBySendBuffer() throws Exception {
            var buffered = 100_000;
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults().withMaxBufferedAmount(buffered));
            var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
            opened.add(client);
            opened.add(server);
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, 0, TIMEOUT);
            serverThread.join();
            assertEquals(buffered, client.maxMessageSize(), "0 means any size, but no channel sends more than it buffers");
            client.negotiate(DtlsRole.CLIENT, 1L << 30);
            assertEquals(buffered, client.maxMessageSize());
            var channel = client.createDataChannel("big", DataChannelInit.reliable());
            var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
            assertEquals(buffered, channel.maxMessageSize());
            assertTrue(channel.send(new DataChannelMessage.Binary(ByteBuffer.allocate(buffered)), TIMEOUT));
            assertEquals(buffered, remote.receive(TIMEOUT).orElseThrow().sizeBytes());
            assertThrows(IllegalArgumentException.class, () -> channel.send(ByteBuffer.allocate(buffered + 1)),
                    "a message above the limit is refused as oversized, not as a full buffer");
        }
    }

    @Nested
    @DisplayName("start and close")
    class StartAndClose {
        @Test
        @DisplayName("aborts a start in progress when closed")
        void closeAbortsStart() throws Exception {
            var silent = LoopbackDatagramTransport.pair();
            var transport = SctpTransport.overDatagrams(silent[0], SctpConfig.defaults());
            opened.add(transport);
            var failure = new AtomicReference<Throwable>();
            var ended = new CountDownLatch(1);
            Thread.ofVirtual().start(() -> {
                try {
                    transport.start(DtlsRole.CLIENT, 5000, Duration.ofSeconds(60));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                } finally {
                    ended.countDown();
                }
            });
            Thread.sleep(300);
            transport.close();
            assertTrue(ended.await(5, TimeUnit.SECONDS), "close aborts the connect instead of letting it time out");
            assertInstanceOf(SctpTransportException.class, failure.get());
            assertEquals(SctpTransportState.CLOSED, transport.state());
        }

        @Test
        @DisplayName("keeps a running association receiving when start is called again")
        void repeatedStartKeepsReceiver() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var pair = connect(pipe, SctpConfig.defaults(), SctpConfig.defaults());
            assertThrows(IllegalStateException.class,
                    () -> pair[0].start(DtlsRole.CLIENT, 5000, TIMEOUT));
            assertEquals(SctpTransportState.CONNECTED, pair[0].state());
            var remote = pair[1].createDataChannel("after", DataChannelInit.reliable());
            var local = pair[0].acceptDataChannel(TIMEOUT);
            assertTrue(local.isPresent(), "the association stopped receiving after the refused start");
            remote.send("still here");
            assertEquals(new DataChannelMessage.Text("still here"), local.get().receive(TIMEOUT).orElseThrow());
        }

        @Test
        @DisplayName("refuses a start racing another without taking the path from it")
        void concurrentStartKeepsReceiver() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
            opened.add(client);
            opened.add(server);
            var refused = new java.util.concurrent.atomic.AtomicInteger();
            var failure = new AtomicReference<Throwable>();
            var starters = new ArrayList<Thread>();
            for (var index = 0; index < 8; index++) {
                starters.add(Thread.ofVirtual().start(() -> {
                    try {
                        client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
                    } catch (IllegalStateException expected) {
                        refused.incrementAndGet();
                    } catch (Throwable throwable) {
                        failure.set(throwable);
                    }
                }));
            }
            server.start(DtlsRole.SERVER, 5000, TIMEOUT);
            for (var starter : starters) {
                starter.join();
            }
            if (failure.get() != null) {
                throw new AssertionError("the start that won failed", failure.get());
            }
            assertEquals(7, refused.get());
            var remote = server.createDataChannel("after", DataChannelInit.reliable());
            var local = client.acceptDataChannel(TIMEOUT).orElseThrow();
            remote.send("still here");
            assertEquals(new DataChannelMessage.Text("still here"), local.receive(TIMEOUT).orElseThrow());
        }

        @Test
        @DisplayName("leaves the receiver of a path alone when an adapter that no longer owns it closes")
        void closedAdapterKeepsSuccessorsReceiver() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var path = new SwitchablePath(pipe[0]);
            var stale = new DatagramChannelAdapter(path);
            var current = new DatagramChannelAdapter(path);
            var received = new AtomicReference<ByteBuffer>();
            current.start(new com.github.auties00.sctp.PacketReceiver() {
                @Override
                public void receive(ByteBuffer packet) {
                    received.set(packet);
                }

                @Override
                public void end() {
                }

                @Override
                public void fail(IOException cause) {
                }
            });
            stale.close();
            pipe[1].send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
            current.close();
            assertNotNull(received.get(), "the successor still receives");
            assertEquals(3, received.get().remaining());
        }

        @Test
        @DisplayName("keeps a successor association working after a replaced one that was still connecting ends")
        void successorSurvivesStaleStart() throws Exception {
            var blackHole = LoopbackDatagramTransport.pair();
            var path = new SwitchablePath(blackHole[0]);
            var stale = SctpTransport.overDatagrams(path, SctpConfig.defaults());
            opened.add(stale);
            var staleEnded = new CountDownLatch(1);
            Thread.ofVirtual().start(() -> {
                try {
                    stale.start(DtlsRole.CLIENT, 5000, Duration.ofSeconds(2));
                } catch (Exception expected) {
                    // The stale association never connects
                } finally {
                    staleEnded.countDown();
                }
            });
            Thread.sleep(200);
            stale.close();
            var live = LoopbackDatagramTransport.pair();
            path.retarget(live[0]);
            var successor = SctpTransport.overDatagrams(path, SctpConfig.defaults());
            var server = SctpTransport.overDatagrams(live[1], SctpConfig.defaults());
            opened.add(successor);
            opened.add(server);
            var serverStart = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            successor.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            serverStart.join();
            assertTrue(staleEnded.await(5, TimeUnit.SECONDS));
            Thread.sleep(500);
            var channel = successor.createDataChannel("after", DataChannelInit.reliable());
            var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
            remote.send("to successor");
            assertEquals(new DataChannelMessage.Text("to successor"), channel.receive(TIMEOUT).orElseThrow());
        }
    }

    @Nested
    @DisplayName("zero checksum")
    class ZeroChecksum {
        @Test
        @DisplayName("negotiates the RFC 9653 zero checksum between two transports and carries data without CRC32C")
        void negotiated() throws Exception {
            var pair = connect(LoopbackDatagramTransport.pair(), SctpConfig.defaults(), SctpConfig.defaults());
            assertTrue(pair[0].zeroChecksum());
            assertTrue(pair[1].zeroChecksum());
            var channel = pair[0].createDataChannel("plain", DataChannelInit.reliable());
            var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
            channel.send(ByteBuffer.allocate(50_000));
            assertEquals(50_000, remote.receive(TIMEOUT).orElseThrow().sizeBytes());
        }

        @Test
        @DisplayName("keeps the checksum with a peer that does not offer the zero checksum")
        void notOffered() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var parley = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            opened.add(parley);
            var peer = new AtomicReference<SctpSocket>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    peer.set(SctpSocket.builder(new DatagramChannelAdapter(pipe[1])).connect(TIMEOUT));
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            parley.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            thread.join();
            opened.add(peer.get());
            assertFalse(parley.zeroChecksum());
            assertFalse(peer.get().capabilities().orElseThrow().zeroChecksum());
        }
    }

    @Nested
    @DisplayName("before the start")
    class BeforeStart {
        @Test
        @DisplayName("gives in-band channels their ids and reports the peer's limit once negotiated")
        void negotiatedAhead() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
            opened.add(client);
            opened.add(server);
            var early = client.createDataChannel("early", DataChannelInit.reliable());
            assertTrue(early.id().isEmpty());
            assertEquals(65_536L, /* RFC 8841 section 6: 64K without a=max-message-size */ client.maxMessageSize());
            client.negotiate(DtlsRole.CLIENT, 262_144);
            assertEquals(OptionalInt.of(0), early.id());
            assertEquals(262_144, client.maxMessageSize());
            var later = client.createDataChannel("later", DataChannelInit.reliable());
            assertEquals(OptionalInt.of(2), later.id());
            client.negotiate(DtlsRole.CLIENT, 0);
            assertEquals(16L * 1024 * 1024, /* README: 16 MiB by default */ client.maxMessageSize(),
                    "0 means the peer accepts any size, leaving the most a channel can buffer");
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, 262_144, TIMEOUT);
            serverThread.join();
            assertTrue(early.awaitOpen(TIMEOUT));
            assertEquals(OptionalInt.of(0), early.id(), "the id given ahead is kept");
            assertEquals(OptionalInt.of(2), later.id());
            var ids = List.of(server.acceptDataChannel(TIMEOUT).orElseThrow().id(),
                    server.acceptDataChannel(TIMEOUT).orElseThrow().id());
            assertTrue(ids.containsAll(List.of(OptionalInt.of(0), OptionalInt.of(2))), ids.toString());
            client.negotiate(DtlsRole.CLIENT, 1024);
            assertEquals(1024, client.maxMessageSize(), "a lower limit applies to a running association");
            client.negotiate(DtlsRole.CLIENT, 1_000_000);
            assertEquals(262_144, client.maxMessageSize(), "a higher one is capped by the one it started with");
        }

        @Test
        @DisplayName("gives the pending channels new ids when the start uses another role")
        void roleChangedAtStart() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var transport = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            opened.add(transport);
            transport.negotiate(DtlsRole.SERVER);
            var channel = transport.createDataChannel("odd", DataChannelInit.reliable());
            assertEquals(OptionalInt.of(1), channel.id());
            transport.negotiate(DtlsRole.CLIENT);
            assertEquals(OptionalInt.of(0), channel.id());
        }
    }

    @Nested
    @DisplayName("receive budget")
    class ReceiveBudget {
        @Test
        @DisplayName("evicts the channels holding the most once the budget is spent, never the one being read")
        void boundsAcrossChannels() throws Exception {
            var budget = 1024L * 1024;
            var message = 64 * 1024;
            var floods = 6;
            var rounds = 16;
            var clientConfig = SctpConfig.defaults().withMaxReceiveBufferedBytesTotal(budget);
            var pair = connect(LoopbackDatagramTransport.pair(), clientConfig, SctpConfig.defaults());
            var talker = pair[1].createDataChannel("talker", DataChannelInit.reliable());
            var senders = new ArrayList<DataChannel>();
            for (var i = 0; i < floods; i++) {
                senders.add(pair[1].createDataChannel("flood-" + i, DataChannelInit.reliable()));
            }
            var accepted = new ArrayList<DataChannel>();
            for (var i = 0; i <= floods; i++) {
                accepted.add(pair[0].acceptDataChannel(TIMEOUT).orElseThrow());
            }
            var listened = accepted.stream().filter(channel -> channel.label().equals("talker")).findFirst()
                    .orElseThrow();
            var heard = new ArrayList<DataChannelMessage>();
            var reader = Thread.ofVirtual().start(() -> {
                try {
                    for (var i = 0; i < rounds; i++) {
                        heard.add(listened.receive(TIMEOUT).orElseThrow());
                    }
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            var peak = new java.util.concurrent.atomic.AtomicLong();
            var watching = new java.util.concurrent.atomic.AtomicBoolean(true);
            var watcher = Thread.ofVirtual().start(() -> {
                while (watching.get()) {
                    peak.accumulateAndGet(pair[0].receiveBufferedAmount(), Math::max);
                    Thread.onSpinWait();
                }
            });
            for (var round = 0; round < rounds; round++) {
                for (var channel : senders) {
                    // an evicted channel is closed by the receiver, so its sender may find it closing
                    if (channel.readyState() != DataChannelState.OPEN) {
                        continue;
                    }
                    try {
                        assertTrue(channel.send(new DataChannelMessage.Binary(ByteBuffer.allocate(message)),
                                Duration.ofSeconds(30)));
                    } catch (IllegalStateException | java.nio.channels.ClosedChannelException closing) {
                        // the eviction's reset may close it between the check above and the send
                        assertNotEquals(DataChannelState.OPEN, channel.readyState(), closing.toString());
                    }
                }
                assertTrue(talker.send(new DataChannelMessage.Text("round " + round), Duration.ofSeconds(30)));
            }
            reader.join();
            awaitTrue(() -> senders.stream().allMatch(channel -> channel.bufferedAmount() == 0), "the floods to leave");
            Thread.sleep(300);
            watching.set(false);
            watcher.join();
            assertEquals(rounds, heard.size(), "the channel being read is never evicted");
            var retained = 0L;
            for (var channel : accepted) {
                if (channel == listened) {
                    continue;
                }
                while (true) {
                    try {
                        var next = channel.receive(Duration.ZERO);
                        if (next.isEmpty()) {
                            break;
                        }
                        retained += next.get().sizeBytes();
                    } catch (java.nio.channels.ClosedChannelException | DataChannelReceiveOverflowException drained) {
                        break;
                    }
                }
            }
            assertTrue(retained <= budget, "the unread channels retained " + retained + " bytes");
            assertTrue(peak.get() <= budget, "the association held " + peak.get() + " bytes at its peak");
            assertTrue(pair[0].evictedChannels() > 0);
            assertTrue(accepted.stream().anyMatch(channel -> channel.readyState() != DataChannelState.OPEN));
            assertEquals(0, pair[0].receiveBufferedAmount());
        }

        @Test
        @DisplayName("refuses the peer's channels beyond those waiting to be accepted")
        void capsPendingChannels() throws Exception {
            var pair = connect(LoopbackDatagramTransport.pair(), SctpConfig.defaults(), SctpConfig.defaults());
            var created = new ArrayList<DataChannel>();
            for (var i = 0; i <= SctpTransport.MAX_PENDING_INCOMING_CHANNELS; i++) {
                created.add(pair[1].createDataChannel("c" + i, DataChannelInit.reliable()));
            }
            awaitTrue(() -> pair[0].refusedChannels() == 1, "one channel to be refused");
            assertTrue(created.getLast().awaitClosed(TIMEOUT), "the refused channel closes on the peer");
            Thread.sleep(500);
            assertEquals(1, pair[1].remoteResets(), "the peer sees the refusal once");
            assertEquals(1, pair[0].remoteResets(), "the peer's answer to the refusal is not answered again");
            for (var i = 0; i < SctpTransport.MAX_PENDING_INCOMING_CHANNELS; i++) {
                assertEquals(DataChannelState.OPEN, pair[0].acceptDataChannel(TIMEOUT).orElseThrow().readyState());
            }
            assertTrue(pair[0].acceptDataChannel(Duration.ofMillis(200)).isEmpty());
            assertFalse(created.getFirst().readyState() == DataChannelState.CLOSED);
        }
    }

    /// A datagram path whose target can change, as the deferred path of a peer connection: the receiver it was given
    /// is installed on every target.
    private static final class SwitchablePath implements DatagramTransport {
        private volatile DatagramTransport target;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        SwitchablePath(DatagramTransport target) {
            this.target = target;
        }

        void retarget(DatagramTransport next) {
            target = next;
            next.setReceiver(receiver);
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            target.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
            target.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return target.maxDatagramSize();
        }

        @Override
        public void close() {
        }
    }
}
