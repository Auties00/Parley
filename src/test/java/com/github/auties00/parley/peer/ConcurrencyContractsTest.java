package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Liveness and atomicity contracts of the connection's public objects under concurrent use: the connection's lock is
/// never held while a TURN server that does not answer is waited for, and a track ends once however many threads
/// stop it.
@DisplayName("concurrency contracts")
class ConcurrencyContractsTest {
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("discards a pool of agents allocating on a silent TURN server without holding the connection's lock")
    void silentTurnPool() throws Exception {
        // A local socket that never answers: every TURN Allocate the pooled agents send stays in flight
        try (var silent = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            var turn = IceServer.of("turn:127.0.0.1:" + silent.getLocalPort() + "?transport=udp", "user", "pass");
            var pc = PeerConnection.create(Configuration.builder().loopbackCandidates(true).tcpCandidates(false)
                    .networkStack(new LoopbackStack()).iceServers(turn).iceCandidatePoolSize(4).build());
            try {
                pc.createDataChannel("chat");
                Thread.sleep(300);
                var offer = pc.createOffer();
                var blocked = new AtomicInteger(-1);
                var watcher = Thread.ofVirtual().start(() -> {
                    try {
                        Thread.sleep(100);
                        var start = System.nanoTime();
                        pc.signalingState();
                        blocked.set((int) TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                });
                var start = System.nanoTime();
                pc.setLocalDescription(offer);
                var took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                watcher.join();
                // Closing one agent waits up to a second for its allocation; three left over took three seconds
                assertTrue(took < 900, "setLocalDescription took " + took + " ms");
                assertTrue(blocked.get() >= 0 && blocked.get() < 900, "a getter waited " + blocked.get() + " ms");
            } finally {
                var start = System.nanoTime();
                pc.close();
                var took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                // The pooled agents and the transport close in parallel, a second or so in all, not one each
                assertTrue(took < 2_500, "close took " + took + " ms");
            }
        }
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("applies an answer that drops transports with allocations on a TURN server gone silent without waiting")
    void silentTurnDroppedTransports() throws Exception {
        try (var server = com.github.auties00.parley.turn.TestTurnServer.start()) {
            var turn = new IceServer(java.util.List.of(server.turnUri(com.github.auties00.parley.turn.TurnTransport.UDP)),
                    java.util.Optional.of(com.github.auties00.parley.turn.TestTurnServer.USERNAME),
                    java.util.Optional.of(com.github.auties00.parley.turn.TestTurnServer.PASSWORD));
            var pc = PeerConnection.create(Configuration.builder().loopbackCandidates(true).tcpCandidates(false)
                    .networkStack(new LoopbackStack()).iceServers(turn).bundlePolicy(BundlePolicy.MAX_COMPAT)
                    .build());
            var answerer = PeerConnection.create(Configuration.builder().loopbackCandidates(true)
                    .tcpCandidates(false).networkStack(new LoopbackStack()).build());
            try {
                pc.addTransceiver(com.github.auties00.parley.media.MediaKind.AUDIO);
                pc.addTransceiver(com.github.auties00.parley.media.MediaKind.VIDEO);
                pc.createDataChannel("chat");
                pc.setLocalDescription(pc.createOffer());
                assertTrue(pc.awaitIceGatheringComplete(java.time.Duration.ofSeconds(20)));
                assertTrue(server.activeAllocations() >= 3, "allocations: " + server.activeAllocations());
                // From now on the server answers nothing: each dropped transport's deallocation waits for its timeout
                server.silent(true);
                answerer.setRemoteDescription(pc.localDescription().orElseThrow());
                var answer = answerer.createAnswer();
                var start = System.nanoTime();
                pc.setRemoteDescription(answer);
                var took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                // the answer bundles the three transports into one; closing the other two one after the other, a
                // second each, took two seconds
                assertTrue(took < 900, "setRemoteDescription took " + took + " ms");
                assertEquals(1, pc.getStats().all(com.github.auties00.parley.stats.TransportStats.class).size());
            } finally {
                answerer.close();
                var start = System.nanoTime();
                pc.close();
                var took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                assertTrue(took < 2_500, "close took " + took + " ms");
            }
        }
    }

    @Test
    @DisplayName("publishes one Ended event when many threads stop a track at once")
    void stopOnce() throws Exception {
        for (var round = 0; round < 2_000; round++) {
            var track = LocalTrack.audio("mic");
            var events = track.events();
            var threads = 4;
            var barrier = new CyclicBarrier(threads);
            var workers = new Thread[threads];
            for (var index = 0; index < threads; index++) {
                workers[index] = Thread.ofPlatform().start(() -> {
                    try {
                        barrier.await();
                    } catch (Exception exception) {
                        throw new AssertionError(exception);
                    }
                    track.stop();
                });
            }
            for (var worker : workers) {
                worker.join();
            }
            var ended = 0;
            // The track stopped, so its stream ended after the events it queued
            for (var event : events) {
                if (event instanceof LocalTrackEvent.Ended) {
                    ended++;
                }
            }
            assertEquals(1, ended, "round " + round);
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("a track listener added without a factory runs on a listener thread of the default runtime")
    void trackListenerThreadName() throws Exception {
        var track = LocalTrack.audio("mic");
        var name = new java.util.concurrent.CompletableFuture<String>();
        try (var _ = track.addListener(_ -> name.complete(Thread.currentThread().getName()))) {
            track.requestKeyFrame(java.util.Optional.empty());
            assertTrue(name.get(20, TimeUnit.SECONDS).startsWith("parley-listener-"), name.getNow(""));
        }
    }
}
