package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression tests for [SrtpTransport] driven from several threads at once: RTCP from the RTCP timer, the feedback
/// generators and key frame requests on one feedback SSRC, packets of one stream arriving on two reader threads, and a
/// close racing both. The SRTP library requires each stream to be driven by one thread at a time; the transport must
/// serialize, never corrupt a context or reuse a GCM nonce.
@DisplayName("SrtpTransport under concurrency")
class SrtpConcurrencyTest {
    /// A path that records what it is asked to send and hands nothing back by itself.
    static final class Capture implements DatagramTransport {
        volatile PacketReceiver receiver;
        final List<byte[]> sent = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void send(ByteBuffer datagram) {
            var bytes = new byte[datagram.remaining()];
            datagram.get(bytes);
            sent.add(bytes);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("protects RTCP of one SSRC from four threads with every packet authenticating at the peer")
    void concurrentSrtcpProtect(SrtpCryptoSuite suite) throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(suite, SrtpOptions.DEFAULT)) {
            var threads = 4;
            var perThread = 2_000;
            var failures = new CopyOnWriteArrayList<Throwable>();
            var start = new CountDownLatch(1);
            var done = new CountDownLatch(threads);
            for (var thread = 0; thread < threads; thread++) {
                Thread.ofPlatform().start(() -> {
                    try {
                        start.await();
                        for (var index = 0; index < perThread; index++) {
                            pair.left().sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(0x1234),
                                    pair.left().protectionOverhead()));
                        }
                    } catch (Throwable throwable) {
                        failures.add(throwable);
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            assertTrue(done.await(60, TimeUnit.SECONDS));
            assertEquals(List.of(), failures);
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (pair.rtcpAtRight().size() < threads * perThread && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var statistics = pair.right().statistics();
            assertEquals(0, statistics.authenticationFailures());
            assertEquals(0, statistics.replayedPackets());
            assertEquals(threads * perThread, pair.rtcpAtRight().size());
        }
    }

    @Test
    @DisplayName("unprotects one SSRC arriving on two reader threads without a corrupted context")
    void concurrentUnprotectOneSsrc() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 7);
        var out = new Capture();
        var sender = SrtpTransport.sdes(out, keys.first(suite), keys.second(suite));
        var count = 20_000;
        for (var index = 0; index < count; index++) {
            sender.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(0xABCD, index & 0xFFFF, 200),
                    sender.protectionOverhead()));
        }
        var in = new Capture();
        var receiver = SrtpTransport.sdes(in, keys.second(suite), keys.first(suite));
        var delivered = new AtomicInteger();
        receiver.setRtpReceiver((packet, arrival) -> delivered.incrementAndGet());
        var failures = new CopyOnWriteArrayList<Throwable>();
        var start = new CountDownLatch(1);
        var threads = new ArrayList<Thread>();
        for (var reader = 0; reader < 2; reader++) {
            var parity = reader;
            threads.add(Thread.ofPlatform().start(() -> {
                try {
                    start.await();
                    for (var index = parity; index < count; index += 2) {
                        in.receiver.receive(ByteBuffer.wrap(out.sent.get(index).clone()), System.nanoTime());
                    }
                } catch (Throwable throwable) {
                    failures.add(throwable);
                }
            }));
        }
        start.countDown();
        for (var thread : threads) {
            thread.join();
        }
        assertEquals(List.of(), failures);
        var statistics = receiver.statistics();
        assertEquals(0, statistics.authenticationFailures());
        assertEquals(count, delivered.get() + statistics.replayedPackets());
        sender.close();
        receiver.close();
    }

    @Test
    @DisplayName("closes while other threads protect and unprotect, failing them only with ClosedChannelException")
    void closeDuringTraffic() throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
            var failures = new CopyOnWriteArrayList<Throwable>();
            var stop = new java.util.concurrent.atomic.AtomicBoolean();
            var threads = new ArrayList<Thread>();
            for (var sender = 0; sender < 3; sender++) {
                var ssrc = 0x100 + sender;
                threads.add(Thread.ofPlatform().start(() -> {
                    var sequence = 0;
                    while (!stop.get()) {
                        try {
                            pair.left().sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(ssrc, sequence++ & 0xFFFF, 100),
                                    pair.left().protectionOverhead()));
                        } catch (ClosedChannelException closed) {
                            return;
                        } catch (Throwable throwable) {
                            failures.add(throwable);
                            return;
                        }
                    }
                }));
            }
            Thread.sleep(100);
            pair.left().close();
            pair.right().close();
            stop.set(true);
            for (var thread : threads) {
                thread.join(5_000);
            }
            assertEquals(List.of(), failures);
        }
    }

    /// A path whose first send blocks until a second send reaches it, or until a timeout, and records every
    /// datagram's bytes as they are when its send returns.
    static final class Gate implements DatagramTransport {
        final CountDownLatch firstEntered = new CountDownLatch(1);
        final CountDownLatch secondEntered = new CountDownLatch(1);
        final AtomicInteger calls = new AtomicInteger();
        final List<byte[]> sent = new CopyOnWriteArrayList<>();
        volatile boolean overlapped;

        @Override
        public void send(ByteBuffer datagram) throws java.io.InterruptedIOException {
            var call = calls.incrementAndGet();
            if (call == 1) {
                firstEntered.countDown();
                try {
                    overlapped = secondEntered.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException exception) {
                    throw new java.io.InterruptedIOException();
                }
            } else {
                secondEntered.countDown();
            }
            var bytes = new byte[datagram.remaining()];
            datagram.get(bytes);
            sent.add(bytes);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }

    @ParameterizedTest
    @EnumSource(value = SendPath.class)
    @DisplayName("protects and sends a packet while another thread's packet is still in the lower send, both authenticating")
    void sendOutsideProtectLock(SendPath path) throws Exception {
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var keys = SrtpTransportTest.Keys.of(suite, 11);
        var gate = new Gate();
        var failures = new CopyOnWriteArrayList<Throwable>();
        try (var sender = SrtpTransport.sdes(gate, keys.first(suite), keys.second(suite))) {
            var first = Thread.ofPlatform().start(() -> {
                try {
                    path.send(sender, 0x1001);
                } catch (Throwable throwable) {
                    failures.add(throwable);
                }
            });
            assertTrue(gate.firstEntered.await(10, TimeUnit.SECONDS));
            var second = Thread.ofPlatform().start(() -> {
                try {
                    path.send(sender, 0x2002);
                } catch (Throwable throwable) {
                    failures.add(throwable);
                }
            });
            second.join(TimeUnit.SECONDS.toMillis(10));
            first.join(TimeUnit.SECONDS.toMillis(10));
            assertEquals(List.of(), failures);
            assertTrue(gate.overlapped, "the second send waited for the first one's lower send");
        }
        var delivered = new CopyOnWriteArrayList<Long>();
        var in = new Capture();
        try (var receiver = SrtpTransport.sdes(in, keys.second(suite), keys.first(suite))) {
            receiver.setRtpReceiver((packet, arrival) -> delivered.add(packet.getInt(packet.position() + 8) & 0xFFFFFFFFL));
            for (var bytes : gate.sent) {
                in.receiver.receive(ByteBuffer.wrap(bytes), System.nanoTime());
            }
            assertEquals(0, receiver.statistics().authenticationFailures());
        }
        assertEquals(java.util.Set.of(0x1001L, 0x2002L), java.util.Set.copyOf(delivered));
    }

    /// The ways a packet reaches the protection: in place, or through a scratch buffer.
    enum SendPath {
        IN_PLACE {
            @Override
            void send(SrtpTransport sender, long ssrc) throws java.io.IOException {
                sender.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(ssrc, 1, 1000),
                        sender.protectionOverhead()));
            }
        },
        RETAINED {
            @Override
            void send(SrtpTransport sender, long ssrc) throws java.io.IOException {
                sender.sendRetainedRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, 1, 1000)));
            }
        },
        NO_TAILROOM {
            @Override
            void send(SrtpTransport sender, long ssrc) throws java.io.IOException {
                sender.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, 1, 1000)));
            }
        };

        abstract void send(SrtpTransport sender, long ssrc) throws java.io.IOException;
    }
}
