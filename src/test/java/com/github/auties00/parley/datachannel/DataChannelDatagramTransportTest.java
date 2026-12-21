package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.cc.ComposedController;
import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionSignal;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.rtp.session.SendStreamConfig;
import com.github.auties00.parley.transport.PlainRtpTransport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the push-model datagram view of a data channel over two SCTP transports joined by an in-memory pipe that
/// delivers each datagram on the sending thread, both ends holding the negotiated channel 0, unordered and without
/// retransmissions, as a datagram carrier is set up.
@DisplayName("DataChannelDatagramTransport")
class DataChannelDatagramTransportTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final int BINARY = 53;

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void close() {
        opened.forEach(SctpTransport::close);
    }

    /// The two ends of the carrier channel.
    private record Ends(LoopbackDatagramTransport[] pipe, SctpTransport client, SctpTransport server,
                        DataChannel local, DataChannel remote) {
    }

    private static DataChannelInit carrier() {
        return DataChannelInit.reliable().withNegotiatedId(0).withOrdered(false).withMaxRetransmits(0);
    }

    private Ends connect(SctpConfig clientConfig) throws Exception {
        return connect(clientConfig, path -> path);
    }

    /// Connects the two ends, the server's association running over what `serverPath` makes of its end of the pipe.
    private Ends connect(SctpConfig clientConfig, UnaryOperator<DatagramTransport> serverPath) throws Exception {
        return connect(clientConfig, SctpConfig.defaults(), serverPath);
    }

    /// Connects the two ends, the server's association configured by `serverConfig` and running over what
    /// `serverPath` makes of its end of the pipe.
    private Ends connect(SctpConfig clientConfig, SctpConfig serverConfig, UnaryOperator<DatagramTransport> serverPath)
            throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], clientConfig);
        var server = SctpTransport.overDatagrams(serverPath.apply(pipe[1]), serverConfig);
        opened.add(client);
        opened.add(server);
        var local = client.createDataChannel("carrier", carrier());
        var remote = server.createDataChannel("carrier", carrier());
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, 0, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, 0, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        assertTrue(local.awaitOpen(TIMEOUT));
        assertTrue(remote.awaitOpen(TIMEOUT));
        return new Ends(pipe, client, server, local, remote);
    }

    @Nested
    @DisplayName("receiving")
    class Receiving {
        @Test
        @DisplayName("pushes each message to the receiver as a writable buffer the receiver may change in place")
        void writable() throws Exception {
            var ends = connect(SctpConfig.defaults());
            var sender = ends.local().asDatagramTransport(BINARY);
            var view = ends.remote().asDatagramTransport(BINARY);
            var received = new LinkedBlockingQueue<byte[]>();
            var threads = new CopyOnWriteArrayList<Thread>();
            view.setReceiver((packet, arrivalNanos) -> {
                assertFalse(packet.isReadOnly());
                assertEquals(0, packet.position());
                var bytes = new byte[packet.remaining()];
                packet.get(0, bytes);
                received.add(bytes);
                // Decrypting in place writes into the buffer; the next message must not see it
                for (var index = 0; index < packet.remaining(); index++) {
                    packet.put(index, (byte) 0x5A);
                }
                threads.add(Thread.currentThread());
            });
            var first = new byte[]{(byte) 0x80, 1, 2, 3, 4, 5};
            var second = new byte[]{(byte) 0x81, 9};
            sender.send(ByteBuffer.wrap(first));
            sender.send(ByteBuffer.wrap(second));
            assertArrayEquals(first, received.poll(10, TimeUnit.SECONDS));
            assertArrayEquals(second, received.poll(10, TimeUnit.SECONDS));
            assertEquals(2, view.datagramsReceived());
            assertEquals(2, sender.datagramsSent());
            assertNotNull(threads.getFirst());
        }

        @Test
        @DisplayName("stamps each message with the association's runtime clock, which an RTP session on it shares")
        void arrivalTime() throws Exception {
            var clock = new AtomicLong(5_000_000_000L);
            var runtime = ParleyRuntime.builder().clock(clock::get).build();
            // The path stamps a clock of its own, which the association's clock replaces
            var ends = connect(SctpConfig.defaults(), SctpConfig.defaults().withRuntime(runtime),
                    path -> new StampedPath(path, () -> 42));
            var sender = ends.local().asDatagramTransport(BINARY);
            var view = ends.remote().asDatagramTransport(BINARY);
            var arrivals = new LinkedBlockingQueue<Long>();
            var session = RtpSession.builder(PlainRtpTransport.over(view)).clock(clock::get).localSsrc(0x10)
                    .cname("view").arrivalObserver(arrival -> arrivals.add(arrival.arrivalNanos())).build();
            try {
                for (var step = 1; step <= 3; step++) {
                    clock.addAndGet(20_000_000);
                    var rtp = ByteBuffer.allocate(16).put(0, (byte) 0x80).put(1, (byte) 111)
                            .putShort(2, (short) step).putInt(8, 0x2000);
                    sender.send(rtp);
                    assertEquals(clock.get(), arrivals.poll(10, TimeUnit.SECONDS));
                }
            } finally {
                session.close();
            }
        }

        @Test
        @DisplayName("hands over a message larger than the reused buffer whole")
        void large() throws Exception {
            var ends = connect(SctpConfig.defaults());
            var received = new LinkedBlockingQueue<byte[]>();
            var big = new byte[DataChannelDatagramTransport.MAX_RECEIVE_SCRATCH + 10_000];
            for (var index = 0; index < big.length; index++) {
                big[index] = (byte) index;
            }
            var medium = new byte[20_000];
            medium[19_999] = 7;
            // The large message rides an ordered, reliable view of its own, so it arrives whole however the pipe goes
            var reliableLocal = ends.client().createDataChannel("bulk", DataChannelInit.reliable().withNegotiatedId(2));
            var reliableRemote = ends.server().createDataChannel("bulk", DataChannelInit.reliable().withNegotiatedId(2));
            assertTrue(reliableLocal.awaitOpen(TIMEOUT));
            assertTrue(reliableRemote.awaitOpen(TIMEOUT));
            var bulkSender = reliableLocal.asDatagramTransport(BINARY);
            var bulkView = reliableRemote.asDatagramTransport(BINARY);
            bulkView.setReceiver((packet, _) -> {
                assertFalse(packet.isReadOnly());
                var bytes = new byte[packet.remaining()];
                packet.get(bytes);
                received.add(bytes);
            });
            bulkSender.send(ByteBuffer.wrap(medium));
            bulkSender.send(ByteBuffer.wrap(big));
            assertArrayEquals(medium, received.poll(10, TimeUnit.SECONDS));
            assertArrayEquals(big, received.poll(10, TimeUnit.SECONDS));
            assertEquals(0, bulkSender.droppedSends());
            assertEquals(2, bulkView.datagramsReceived());
        }

        @Test
        @DisplayName("keeps a lent datagram intact while the receiver's own send comes back to the view")
        void reentrant() throws Exception {
            var ends = connect(SctpConfig.defaults());
            var client = ends.local().asDatagramTransport(BINARY);
            var server = ends.remote().asDatagramTransport(BINARY);
            var intact = new LinkedBlockingQueue<Boolean>();
            server.setReceiver((packet, _) -> {
                var first = packet.get(0);
                try {
                    server.send(packet.duplicate());
                } catch (java.io.IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
                intact.add(packet.get(0) == first && packet.remaining() > 0);
            });
            var replied = new java.util.concurrent.atomic.AtomicBoolean();
            client.setReceiver((packet, _) -> {
                if (replied.compareAndSet(false, true)) {
                    try {
                        client.send(ByteBuffer.wrap(new byte[]{2, 2, 2, 2, 2, 2, 2, 2}));
                    } catch (java.io.IOException exception) {
                        throw new java.io.UncheckedIOException(exception);
                    }
                }
            });
            client.send(ByteBuffer.wrap(new byte[]{1, 1}));
            assertEquals(Boolean.TRUE, intact.poll(10, TimeUnit.SECONDS));
            assertEquals(Boolean.TRUE, intact.poll(10, TimeUnit.SECONDS));
        }

        @Test
        @DisplayName("drops and counts messages of another payload protocol and those that arrive with no receiver")
        void drops() throws Exception {
            var ends = connect(SctpConfig.defaults());
            var view = ends.remote().asDatagramTransport(BINARY);
            ends.local().send("text, payload protocol 51");
            var sender = ends.local();
            sender.send(ByteBuffer.wrap(new byte[]{1, 2}));
            waitUntil(() -> view.droppedReceives() == 2);
            var received = new LinkedBlockingQueue<byte[]>();
            view.setReceiver((packet, _) -> received.add(new byte[packet.remaining()]));
            sender.send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
            assertEquals(3, received.poll(10, TimeUnit.SECONDS).length);
            assertEquals(2, view.droppedReceives());
            assertEquals(1, view.datagramsReceived());
        }

        @Test
        @DisplayName("switches the channel to push for good, discarding what was received and not taken")
        void switches() throws Exception {
            var ends = connect(SctpConfig.defaults());
            ends.local().send(ByteBuffer.wrap(new byte[]{1}));
            waitUntil(() -> ends.remote().statistics().messagesReceived() == 1);
            var view = ends.remote().asDatagramTransport(BINARY);
            assertEquals(1, ends.remote().statistics().messagesDropped());
            assertEquals(0, ends.server().receiveBufferedAmount());
            assertThrows(IllegalStateException.class, () -> ends.remote().receive());
            assertThrows(IllegalStateException.class, () -> ends.remote().receive(Duration.ZERO));
            assertSame(view, ends.remote().asDatagramTransport(BINARY));
            assertSame(view, ends.remote().datagramView());
            assertThrows(IllegalStateException.class, () -> ends.remote().asDatagramTransport(51));
            assertThrows(IllegalArgumentException.class, () -> ends.local().asDatagramTransport(50));
            assertEquals(BINARY, view.payloadProtocol());
            assertSame(ends.remote(), view.channel());
            assertThrows(IllegalArgumentException.class, () -> ends.local().asDatagramTransport(-1));
            assertThrows(IllegalArgumentException.class, () -> ends.local().asDatagramTransport(1L << 32));
            assertEquals(0xFFFFFFFFL, ends.local().asDatagramTransport(0xFFFFFFFFL).payloadProtocol());
        }
    }

    @Nested
    @DisplayName("sending")
    class Sending {
        @Test
        @DisplayName("drops a datagram sent while the channel is connecting instead of throwing")
        void connecting() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            opened.add(client);
            var view = client.createDataChannel("carrier", carrier()).asDatagramTransport(BINARY);
            view.send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
            assertEquals(1, view.droppedSends());
            assertEquals(0, view.datagramsSent());
        }

        @Test
        @DisplayName("drops and counts datagrams the send buffer has no room for, telling the listener the amount")
        void fullBuffer() throws Exception {
            var ends = connect(SctpConfig.defaults().withMaxBufferedAmount(4_000));
            var view = ends.local().asDatagramTransport(BINARY);
            var amounts = new CopyOnWriteArrayList<Long>();
            view.setBufferedAmountListener(amounts::add);
            // The peer never sees a packet again, so nothing is acknowledged and the buffer fills up
            ends.pipe()[0].setDrop(_ -> true);
            var payload = ByteBuffer.wrap(new byte[1_000]);
            for (var index = 0; index < 200; index++) {
                view.send(payload);
            }
            assertEquals(0, payload.position(), "the datagram's position is left as it was");
            assertTrue(view.droppedSends() > 0, "dropped " + view.droppedSends());
            assertEquals(200, view.datagramsSent() + view.droppedSends());
            assertTrue(amounts.size() >= 200, "listened " + amounts.size());
            assertTrue(amounts.stream().anyMatch(amount -> amount > 0));
            assertTrue(amounts.stream().allMatch(amount -> amount >= 0 && amount <= 4_000));
        }

        @Test
        @DisplayName("tells the listener when the buffered amount drained")
        void drained() throws Exception {
            var ends = connect(SctpConfig.defaults());
            var view = ends.local().asDatagramTransport(BINARY);
            ends.remote().asDatagramTransport(BINARY).setReceiver((_, _) -> {
            });
            var amounts = new LinkedBlockingQueue<Long>();
            view.setBufferedAmountListener(amounts::add);
            view.send(ByteBuffer.wrap(new byte[30_000]));
            var drained = false;
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!drained && System.nanoTime() < deadline) {
                var amount = amounts.poll(100, TimeUnit.MILLISECONDS);
                drained = amount != null && amount == 0;
            }
            assertTrue(drained, "the listener heard the amount fall to the threshold");
        }

        @Test
        @DisplayName("refuses empty and oversized datagrams, and every send once the channel is closing")
        void refuses() throws Exception {
            var ends = connect(SctpConfig.defaults());
            var view = ends.local().asDatagramTransport(BINARY);
            assertEquals(ends.local().maxMessageSize(), view.maxDatagramSize());
            assertThrows(IllegalArgumentException.class, () -> view.send(ByteBuffer.allocate(0)));
            assertThrows(IllegalArgumentException.class,
                    () -> view.send(ByteBuffer.allocate(view.maxDatagramSize() + 1)));
            view.close();
            assertTrue(ends.local().readyState() == DataChannelState.CLOSING
                    || ends.local().readyState() == DataChannelState.CLOSED);
            assertThrows(ClosedChannelException.class, () -> view.send(ByteBuffer.allocate(1)));
        }
    }

    @Nested
    @DisplayName("congestion signal")
    class Signal {
        @Test
        @DisplayName("tells the signal the buffered amount the listener hears, stamped by the signal's clock")
        void levels() throws Exception {
            var ends = connect(SctpConfig.defaults().withMaxBufferedAmount(4_000));
            var view = ends.local().asDatagramTransport(BINARY);
            var amounts = new CopyOnWriteArrayList<Long>();
            var levels = new CopyOnWriteArrayList<long[]>();
            view.setBufferedAmountListener(amounts::add);
            view.setCongestionSignal(new CongestionSignal() {
                @Override
                public void onSendBufferLevel(long bytes, long nanos) {
                    levels.add(new long[]{bytes, nanos});
                }
            }, () -> 42L);
            ends.pipe()[0].setDrop(_ -> true);
            var payload = ByteBuffer.wrap(new byte[1_000]);
            for (var index = 0; index < 50; index++) {
                view.send(payload);
            }
            assertEquals(amounts.size(), levels.size(), "the signal heard every report the listener heard");
            for (var index = 0; index < levels.size(); index++) {
                assertEquals(amounts.get(index), levels.get(index)[0]);
                assertEquals(42L, levels.get(index)[1]);
            }
            assertTrue(levels.stream().anyMatch(level -> level[0] > ComposedController.BUFFER_LIMIT),
                    "the buffer backed up");
            view.setCongestionSignal(CongestionSignal.none(), () -> 0L);
            var before = levels.size();
            view.send(payload);
            assertEquals(before, levels.size(), "none() turns the reports off");
        }

        @Test
        @DisplayName("lets an RTP session's custom controller see the channel back up before any feedback")
        void sessionController() throws Exception {
            var ends = connect(SctpConfig.defaults().withMaxBufferedAmount(20_000));
            var view = ends.local().asDatagramTransport(BINARY);
            var start = 400_000L;
            var session = RtpSession.builder(PlainRtpTransport.over(view)).localSsrc(0x10).cname("carrier")
                    .congestionController(ComposedController::new, CongestionConfig.defaults()
                            .withBitrates(50_000, start, 2_000_000))
                    .build();
            try {
                var controller = (ComposedController) session.congestionController().orElseThrow();
                view.setCongestionSignal(controller, MonotonicClock.system());
                // The peer stops acknowledging, so every datagram stays in the channel's buffer
                ends.pipe()[0].setDrop(_ -> true);
                var stream = session.createSendStream(SendStreamConfig.bySsrc(0x2000, 111, 48_000).build());
                for (var index = 0; index < 40; index++) {
                    stream.send(List.of(new PacketizedPayload(ByteBuffer.wrap(new byte[500]), true, Map.of())),
                            index * 960L, OutgoingPacketScheduler.Priority.AUDIO);
                }
                assertEquals(40, controller.packetsSent.get());
                assertTrue(controller.bufferLevels.size() >= 40, "every datagram reported a level");
                assertTrue(controller.bufferLevels.getLast() > ComposedController.BUFFER_LIMIT,
                        "levels: " + controller.bufferLevels);
                assertTrue(controller.currentTarget().bitsPerSecond() < start,
                        "the controller backed off: " + controller.currentTarget());
                assertTrue(controller.pacer().isCongested(), "the controller held its pacer");
                assertEquals(0, controller.feedbacks.get(), "with no RTCP feedback at all");
            } finally {
                session.close();
            }
        }
    }

    /// A path that stamps every datagram it delivers with a clock of the test's, as a transport on a simulated clock
    /// does.
    ///
    /// @param path  the path below
    /// @param clock the clock of the arrival times
    private record StampedPath(DatagramTransport path, LongSupplier clock) implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) throws java.io.IOException {
            path.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            path.setReceiver((packet, _) -> receiver.receive(packet, clock.getAsLong()));
        }

        @Override
        public int maxDatagramSize() {
            return path.maxDatagramSize();
        }

        @Override
        public void close() {
            path.close();
        }
    }

    private static void waitUntil(java.util.function.BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("condition not met in time");
            }
            Thread.sleep(5);
        }
    }
}
