package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalTrackEvent;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.PeerConnectionStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertFrames;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoFrame;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Lifecycle scenarios between peer connections in one JVM: data channels added after media in either direction,
/// closing while the handshake runs, the transport views, and an SFU forwarding a simulcast publisher to a
/// subscriber.
@DisplayName("loopback lifecycle")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class PeerConnectionLifecycleTest {
    @Test
    @DisplayName("opens a data channel the offerer adds to an audio connection by renegotiating")
    void dataChannelAfterAudioOfferer() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.pc.addTrack(LocalTrack.audio("mic"), "s");
            connect(a, b);
            assertTrue(a.pc.sctp().isEmpty(), "no SCTP transport before a data section");
            var channel = a.pc.createDataChannel("late");
            negotiate(a, b);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT), "the late channel opens");
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            channel.send("ping");
            assertEquals(new DataChannelMessage.Text("ping"), remote.receive(Loopback.TIMEOUT).orElseThrow());
            var sctp = a.pc.sctp().orElseThrow();
            assertEquals(SctpTransportState.CONNECTED, sctp.state());
            assertTrue(sctp.maxMessageSize() > 0);
            assertEquals(com.github.auties00.parley.dtls.DtlsState.CONNECTED, sctp.transport().state());
            assertEquals(1, a.pc.getStats().all(PeerConnectionStats.class).getFirst().dataChannelsOpened());
        }
    }

    @Test
    @DisplayName("opens a data channel the answerer adds to an audio connection by renegotiating")
    void dataChannelAfterAudioAnswerer() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.pc.addTrack(LocalTrack.audio("mic"), "s");
            connect(a, b);
            var channel = b.pc.createDataChannel("late");
            negotiate(b, a);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT), "the late channel opens");
            var remote = a.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            remote.send("pong");
            assertEquals(new DataChannelMessage.Text("pong"), channel.receive(Loopback.TIMEOUT).orElseThrow());
        }
    }

    @Test
    @DisplayName("follows a peer that restarts DTLS: new association, media flows again and the data channels carry on")
    void dtlsRestart() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, "s");
            var before = a.pc.createDataChannel("before");
            connect(a, b);
            assertTrue(before.awaitOpen(Loopback.TIMEOUT));
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var oldCertificate = a.pc.getSenders().getFirst().transport().orElseThrow().remoteCertificates();
            // The restarting side's transport object stays the transport: it never reports the terminal CLOSED of
            // the association the restart replaced
            var restarting = b.pc.getReceivers().getFirst().transport().orElseThrow();
            var states = new java.util.concurrent.CopyOnWriteArrayList<com.github.auties00.parley.dtls.DtlsState>();
            var connectionStates = new java.util.concurrent.CopyOnWriteArrayList<PeerConnectionState>();
            var stateSubscription = restarting.addListener(states::add);
            var connectionSubscription = b.pc.addListener(event -> {
                if (event instanceof PeerConnectionEvent.ConnectionStateChanged change) {
                    connectionStates.add(change.state());
                }
            });
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription();
            var restarted = new JsepDescription(offer.type(), offer.sdp().replaceAll("a=tls-id:\\S+",
                    "a=tls-id:restarted0123456789abcdef"));
            assertFalse(restarted.sdp().equals(offer.sdp()), "the offer carries a tls-id");
            b.pc.setRemoteDescription(restarted);
            b.pc.setLocalDescription(b.pc.createAnswer());
            a.pc.setRemoteDescription(b.gatheredDescription());
            // RFC 8841 section 10.5: a new DTLS association leaves the SCTP association and its channels unaffected
            var beforeEcho = b.await(PeerConnectionEvent.RemoteDataChannel.class,
                    event -> event.channel().label().equals("before")).channel();
            before.send("across the restart");
            assertEquals(new DataChannelMessage.Text("across the restart"),
                    beforeEcho.receive(Loopback.TIMEOUT).orElseThrow());
            assertEquals(DataChannelState.OPEN, before.readyState(), "the channel carries on");
            var after = a.pc.createDataChannel("after");
            assertTrue(after.awaitOpen(Loopback.TIMEOUT), "a channel opens over the new association");
            var echo = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> event.channel().label().equals("after"))
                    .channel();
            after.send("again");
            assertEquals(new DataChannelMessage.Text("again"), echo.receive(Loopback.TIMEOUT).orElseThrow());
            try (var _ = PeerConnectionScenariosTest.audioWriter(track)) {
                assertFrames(remote, 10);
            }
            assertTrue(a.pc.awaitConnectionState(PeerConnectionState.CONNECTED, Loopback.TIMEOUT));
            assertEquals(oldCertificate.size(),
                    a.pc.getSenders().getFirst().transport().orElseThrow().remoteCertificates().size());
            stateSubscription.close();
            connectionSubscription.close();
            assertFalse(states.contains(com.github.auties00.parley.dtls.DtlsState.CLOSED),
                    "states of the restarted transport: " + states);
            assertFalse(connectionStates.contains(PeerConnectionState.CLOSED),
                    "connection states: " + connectionStates);
        }
    }

    @Test
    @DisplayName("exposes the DTLS and ICE transports of senders and receivers")
    void transportViews() throws Exception {
        try (var a = peer(); var b = peer()) {
            var sender = a.pc.addTrack(LocalTrack.audio("mic"), "s");
            assertTrue(sender.transport().isEmpty());
            connect(a, b);
            var dtls = sender.transport().orElseThrow();
            assertEquals(com.github.auties00.parley.dtls.DtlsState.CONNECTED, dtls.state());
            assertEquals(1, dtls.remoteCertificates().size());
            var ice = dtls.iceTransport();
            assertTrue(ice.selectedCandidatePair().isPresent());
            assertFalse(ice.localCandidates().isEmpty());
            assertTrue(ice.remoteParameters().isPresent());
            try (var events = dtls.events()) {
                var seen = new ArrayList<com.github.auties00.parley.dtls.DtlsState>();
                for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
                    seen.add(event.get());
                }
                assertTrue(seen.contains(com.github.auties00.parley.dtls.DtlsState.CONNECTED),
                        "the first stream holds the state changes since the transport started: " + seen);
            }
            var receiver = b.pc.getReceivers().getFirst();
            assertTrue(receiver.transport().isPresent());
            assertTrue(a.pc.awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ZERO));
        }
    }

    @Test
    @DisplayName("exposes the transport a local offer proposes before the answer arrives")
    void transportAfterLocalOffer() throws Exception {
        try (var a = peer()) {
            var sender = a.pc.addTrack(LocalTrack.audio("mic"), "s");
            var receiver = a.pc.getTransceivers().getFirst().receiver();
            assertTrue(sender.transport().isEmpty());
            a.pc.setLocalDescription();
            var dtls = sender.transport();
            assertTrue(dtls.isPresent(), "the sender's transport after setLocalDescription(offer)");
            assertTrue(receiver.transport().isPresent());
            assertTrue(dtls.get() == receiver.transport().get(), "one transport object for the section");
        }
    }

    @Test
    @DisplayName("aborts the SCTP association in close without waiting, even with megabytes queued on a channel")
    void closeWithQueuedData() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("bulk");
            connect(a, b);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT), "the channel opens");
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            queue(channel);
            var sctp = a.pc.sctp().orElseThrow();
            var start = System.nanoTime();
            a.pc.close();
            var elapsed = Duration.ofNanos(System.nanoTime() - start);
            // the associations abort, so only the teardown counts; the TURN wait does not apply without a TURN server
            assertTrue(elapsed.compareTo(Duration.ofSeconds(3)) < 0, "close took " + elapsed);
            assertEquals(DataChannelState.CLOSED, channel.readyState());
            assertSame(sctp, a.pc.sctp().orElseThrow(), "the SCTP transport stays once close returns");
            assertEquals(com.github.auties00.parley.datachannel.SctpTransportState.CLOSED, sctp.state());
            assertTrue(remote.awaitClosed(Loopback.TIMEOUT), "the peer's channel closes");
        }
    }

    @Test
    @DisplayName("stops waiting in close on an interrupt, keeping it set, and still closes the connection")
    void closeInterrupted() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("bulk");
            connect(a, b);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT), "the channel opens");
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            queue(channel);
            var elapsed = new AtomicLong();
            var interrupted = new AtomicBoolean();
            var closer = Thread.ofVirtual().unstarted(() -> {
                Thread.currentThread().interrupt();
                var start = System.nanoTime();
                a.pc.close();
                elapsed.set(System.nanoTime() - start);
                interrupted.set(Thread.currentThread().isInterrupted());
            });
            closer.start();
            closer.join();
            assertTrue(interrupted.get(), "the interrupt stays set");
            assertTrue(Duration.ofNanos(elapsed.get()).compareTo(Duration.ofMillis(400)) < 0,
                    "an interrupted close returns at once: " + elapsed.get() / 1_000_000 + " ms");
            assertEquals(PeerConnectionState.CLOSED, a.pc.connectionState());
            assertEquals(DataChannelState.CLOSED, channel.readyState());
            assertTrue(remote.awaitClosed(Loopback.TIMEOUT), "the peer's channel closes");
        }
    }

    /// The bytes [#queue(DataChannel)] leaves waiting on a channel.
    private static final long QUEUED = 8L << 20;

    /// Queues [#QUEUED] bytes on `channel` faster than the association can send them.
    private static void queue(DataChannel channel) throws Exception {
        var chunk = new byte[60_000];
        while (channel.bufferedAmount() < QUEUED) {
            channel.send(ByteBuffer.wrap(chunk));
        }
    }

    @Test
    @DisplayName("leaves no thread of the configured factory running after a close during the handshake")
    void closeDuringHandshake() throws Exception {
        // seed: the delays only spread the closes; twelve peer pairs are too costly to scale with the campaign
        var random = new Random(7);
        var threads = ConcurrentHashMap.<Thread>newKeySet();
        var base = Thread.ofVirtual().name("tracked-", 0).factory();
        ThreadFactory tracking = runnable -> {
            var thread = base.newThread(runnable);
            threads.add(thread);
            return thread;
        };
        for (var round = 0; round < 12; round++) {
            var a = peer(builder -> builder.threadFactory(tracking).networkStack(LoopbackOnlyStack.create(tracking)));
            var b = peer(builder -> builder.threadFactory(tracking).networkStack(LoopbackOnlyStack.create(tracking)));
            a.pc.addTrack(LocalTrack.audio("mic"), "s");
            a.pc.createDataChannel("chat");
            negotiate(a, b);
            Thread.sleep(random.nextInt(200));
            a.pc.close();
            b.pc.close();
            a.pc.close();
        }
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        List<Thread> alive = List.of();
        while (System.nanoTime() < deadline) {
            alive = threads.stream().filter(Thread::isAlive).toList();
            if (alive.isEmpty()) {
                break;
            }
            Thread.sleep(50);
        }
        var stacks = new ArrayList<String>();
        for (var thread : alive) {
            stacks.add(thread.getName() + " " + List.of(thread.getStackTrace()).stream().limit(4).toList());
        }
        assertTrue(alive.isEmpty(), "threads alive 3 s after close: " + stacks);
    }

    @Test
    @DisplayName("forwards a simulcast publisher through an SFU and switches layers on a key frame")
    void sfu() throws Exception {
        try (var publisher = peer();
             var sfuIn = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
             var sfuOut = peer();
             var subscriber = peer()) {
            var camera = LocalTrack.video("camera");
            publisher.pc.addTransceiver(camera, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l")))
                    .build());
            connect(publisher, sfuIn);
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            var forwardedEvents = forwarded.events();
            sfuOut.pc.addTrack(forwarded, "relay");
            connect(sfuOut, subscriber);
            assertTrue(sfuOut.pc.awaitConnectionState(PeerConnectionState.CONNECTED, Loopback.TIMEOUT));
            var incoming = sfuIn.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            var outgoing = subscriber.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var cameraEvents = camera.events();
            var layer = new java.util.concurrent.atomic.AtomicReference<>("l");
            var running = new AtomicBoolean(true);
            var forwarder = Thread.ofVirtual().start(() -> {
                try (var packets = incoming.track().packets()) {
                    while (running.get()) {
                        var packet = packets.next(Duration.ofMillis(100));
                        if (packet.isPresent() && packet.get().rid().equals(Optional.of(layer.get()))) {
                            forwarded.write(packet.get());
                        }
                    }
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            });
            var relay = Thread.ofVirtual().start(() -> {
                for (var event : forwardedEvents) {
                    if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                        incoming.requestKeyFrame(layer.get());
                    }
                }
            });
            var count = new int[1];
            try (var _ = new PeerConnectionScenariosTest.Writer(() -> {
                var keyFrame = count[0] % 60 == 0;
                for (var rid : List.of("h", "l")) {
                    camera.write(videoFrame(count[0] * 3000L, 1500, keyFrame), rid);
                }
                count[0]++;
            }, Duration.ofMillis(33))) {
                assertFrames(outgoing, 10);
                layer.set("h");
                var requested = false;
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (!requested && System.nanoTime() < deadline) {
                    var event = cameraEvents.next(Duration.ofMillis(500));
                    requested = event.isPresent() && event.get()
                            .equals(new LocalTrackEvent.KeyFrameRequested(Optional.of("h")));
                }
                assertTrue(requested, "the switch asks the publisher for a key frame on the new layer");
                assertFrames(outgoing, 10);
            } finally {
                running.set(false);
                forwarder.join(5000);
                forwardedEvents.close();
                relay.join(5000);
                cameraEvents.close();
            }
            assertEquals(1, subscriber.pc.getReceivers().getFirst().getSynchronizationSources().size(),
                    "the subscriber sees one stream across the layer switch");
        }
    }
}
