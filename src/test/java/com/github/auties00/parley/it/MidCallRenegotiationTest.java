package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalTrackEvent;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.peer.RemoteTrackEvent;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.stats.CodecStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertFrames;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Renegotiations during a call over the real loopback stack: hold and resume from either side, a codec change,
/// an encoding that selects another codec, a stopped transceiver, an ICE failure recovered by an ICE restart and the
/// close of a connection whose media flows.
@DisplayName("mid-call renegotiation")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class MidCallRenegotiationTest {
    /// {@return how many frames a remote track delivers within `window`}
    static int frames(RemoteTrack track, Duration window) throws InterruptedException {
        var count = 0;
        var deadline = System.nanoTime() + window.toNanos();
        try (var frames = track.frames()) {
            while (System.nanoTime() < deadline) {
                if (frames.next(Duration.ofMillis(100)).isPresent()) {
                    count++;
                }
            }
        }
        return count;
    }

    /// {@return the payload types of the packets a raw-packet track delivers within `window`, with their counts}
    static java.util.Map<Integer, Long> payloadTypes(RemoteTrack track, Duration window) throws InterruptedException {
        var seen = new ArrayList<Integer>();
        var deadline = System.nanoTime() + window.toNanos();
        try (var packets = track.packets()) {
            while (System.nanoTime() < deadline) {
                packets.next(Duration.ofMillis(100)).ifPresent(packet -> seen.add(packet.packet().payloadType()));
            }
        }
        return seen.stream().collect(Collectors.groupingBy(value -> value, Collectors.counting()));
    }

    @ParameterizedTest(name = "{0} holds with {1}")
    @CsvSource({"offerer, INACTIVE", "offerer, RECVONLY", "answerer, INACTIVE"})
    @DisplayName("holds and resumes a call, the media flowing again")
    void holdResume(String side, TransceiverDirection held) throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(track)) {
                assertFrames(remote, 5);
                var holder = side.equals("offerer") ? a : b;
                var other = holder == a ? b : a;
                var transceiver = holder.pc.getTransceivers().getFirst();
                transceiver.setDirection(held);
                negotiate(holder, other);
                // the frames the jitter buffer held when the sender stopped drain first
                Thread.sleep(1000);
                assertTrue(frames(remote, Duration.ofSeconds(1)) < 10, "frames arrive while held");
                transceiver.setDirection(TransceiverDirection.SENDRECV);
                negotiate(holder, other);
                assertFrames(remote, 10);
                negotiate(holder, other);
                assertFrames(remote, 5);
            }
        }
    }

    @Test
    @DisplayName("keeps a held track muted although packets the sender sent before the answer arrive")
    void heldStaysMuted() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var events = new CopyOnWriteArrayList<RemoteTrackEvent>();
            try (var _ = audioWriter(track); var _ = remote.addListener(events::add)) {
                assertFrames(remote, 5);
                a.pc.getTransceivers().getFirst().setDirection(TransceiverDirection.RECVONLY);
                a.pc.setLocalDescription(a.pc.createOffer());
                b.pc.setRemoteDescription(a.gatheredDescription());
                // the sender keeps sending while the answer is in transit
                Thread.sleep(300);
                b.pc.setLocalDescription(b.pc.createAnswer());
                a.pc.setRemoteDescription(b.gatheredDescription());
                Thread.sleep(1000);
                assertTrue(remote.isMuted(), "the held track unmuted: " + events);
            }
        }
    }

    @Test
    @DisplayName("receives the codec a renegotiation puts first on an existing stream")
    void codecChange() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("s"));
            var transceiver = a.pc.getTransceivers().getFirst();
            transceiver.setCodecPreferences(List.of(Codec.opus()));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(track)) {
                assertTrue(payloadTypes(remote, Duration.ofSeconds(1)).getOrDefault(111, 0L) > 5);
                transceiver.setCodecPreferences(List.of(Codec.pcmu(), Codec.opus()));
                negotiate(a, b);
                var after = payloadTypes(remote, Duration.ofSeconds(2));
                assertTrue(after.getOrDefault(0, 0L) > 10, "packets after the change: " + after);
            }
        }
    }

    @Test
    @DisplayName("plays out the codec a renegotiation puts first on an existing audio stream")
    void codecChangePlayout() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("s"));
            var transceiver = a.pc.getTransceivers().getFirst();
            transceiver.setCodecPreferences(List.of(Codec.opus()));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var step = new java.util.concurrent.atomic.AtomicLong(960);
            var timestamp = new java.util.concurrent.atomic.AtomicLong();
            try (var _ = new PeerConnectionScenariosTest.Writer(() -> track.write(PeerConnectionLoopbackTest
                    .opusFrame(timestamp.getAndAdd(step.get()) & 0xFFFF_FFFFL)), Duration.ofMillis(20))) {
                assertFrames(remote, 5);
                transceiver.setCodecPreferences(List.of(Codec.pcmu(), Codec.opus()));
                negotiate(a, b);
                step.set(160);
                Thread.sleep(500);
                assertFrames(remote, 10);
                var stats = b.pc.getStats();
                var inbound = stats.all(InboundRtpStreamStats.class).getFirst();
                assertEquals("audio/PCMU", stats.get(inbound.codecId().orElseThrow(), CodecStats.class)
                        .orElseThrow().mimeType());
            }
        }
    }

    @Test
    @DisplayName("plays the audio codec an encoding selects, reports it in the statistics and tells the encoder")
    void encodingCodec() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            var trackEvents = track.events();
            var sender = a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            // 20 ms frames, whose timestamp step follows the clock rate of the codec the encoder is told to produce
            var step = new java.util.concurrent.atomic.AtomicLong(960);
            var timestamp = new java.util.concurrent.atomic.AtomicLong();
            try (var _ = new PeerConnectionScenariosTest.Writer(() -> track.write(PeerConnectionLoopbackTest
                    .opusFrame(timestamp.getAndAdd(step.get()) & 0xFFFF_FFFFL)), Duration.ofMillis(20)); trackEvents) {
                assertFrames(remote, 5);
                var parameters = sender.getParameters();
                var pcmu = parameters.codecs().stream()
                        .filter(codec -> codec.codec().mimeType().equalsIgnoreCase("audio/PCMU"))
                        .findFirst().orElseThrow();
                sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                        .map(encoding -> encoding.withCodec(pcmu.codec())).toList()));
                Optional<Codec> announced = Optional.empty();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (announced.isEmpty() && System.nanoTime() < deadline) {
                    var event = trackEvents.next(Duration.ofMillis(200));
                    if (event.isPresent() && event.get() instanceof LocalTrackEvent.EncodingChanged changed
                            && changed.codec().filter(codec -> codec.mimeType().equalsIgnoreCase("audio/PCMU"))
                            .isPresent()) {
                        announced = changed.codec();
                    }
                }
                assertTrue(announced.isPresent(), "the encoder is told to produce PCMU");
                step.set(announced.get().clockRate() / 50);
                Thread.sleep(300);
                assertFrames(remote, 10);
                var stats = b.pc.getStats();
                var inbound = stats.all(InboundRtpStreamStats.class).getFirst();
                var codec = stats.get(inbound.codecId().orElseThrow(), CodecStats.class).orElseThrow();
                assertEquals("audio/PCMU", codec.mimeType());
                var outbound = a.pc.getStats().all(com.github.auties00.parley.stats.OutboundRtpStreamStats.class)
                        .getFirst();
                assertEquals("audio/PCMU", a.pc.getStats().get(outbound.codecId().orElseThrow(), CodecStats.class)
                        .orElseThrow().mimeType());
                assertTrue(stats.all(CodecStats.class).stream().allMatch(stat -> stat.id()
                        .equals(inbound.codecId().orElseThrow())), "only the codec in use is reported");
            }
        }
    }

    @Test
    @DisplayName("drops the frames of the old codec written after a codec switch and asks for a key frame of the new")
    void codecSwitchDropsOldFrames() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            var trackEvents = track.events();
            var sender = a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (trackEvents; var frames = remote.frames()) {
                var parameters = sender.getParameters();
                var vp8 = parameters.codecs().getFirst().codec();
                assertEquals("video/VP8", vp8.mimeType());
                var vp9 = parameters.codecs().stream().map(codec -> codec.codec())
                        .filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP9")).findFirst().orElseThrow();
                var timestamp = 0L;
                Optional<EncodedFrame> received = Optional.empty();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (received.isEmpty() && System.nanoTime() < deadline) {
                    track.write(PeerConnectionScenariosTest.videoFrame(timestamp += 3000, 1200, true).withCodec(vp8));
                    received = frames.next(Duration.ofMillis(100));
                }
                assertEquals(Optional.of("video/VP8"), received.flatMap(EncodedFrame::codec).map(Codec::mimeType),
                        "a received frame names the codec it arrived as");
                sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                        .map(encoding -> encoding.withCodec(vp9)).toList()));
                var announced = false;
                deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (!announced && System.nanoTime() < deadline) {
                    var event = trackEvents.next(Duration.ofMillis(200));
                    announced = event.isPresent() && event.get() instanceof LocalTrackEvent.EncodingChanged changed
                            && changed.codec().filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP9"))
                            .isPresent();
                }
                assertTrue(announced, "the encoder is told to produce VP9");
                var dropped = track.framesDropped();
                // An encoder that has not followed the event yet: a frame that names VP8, and one that names
                // nothing but carries VP8 metadata
                track.write(PeerConnectionScenariosTest.videoFrame(timestamp += 3000, 1200, false).withCodec(vp8));
                track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x11, 1, 2, 3}), timestamp += 3000, false)
                        .withMetadata(com.github.auties00.parley.media.Vp8FrameMetadata.none()));
                assertEquals(dropped + 2, track.framesDropped(), "the frames of the old codec are not sent");
                while (trackEvents.next(Duration.ZERO).isPresent()) {
                    // Discards the events raised so far
                }
                track.write(PeerConnectionScenariosTest.videoFrame(timestamp += 3000, 1200, false).withCodec(vp9));
                // Raised by the write itself, before any picture loss indication of the peer could arrive
                var requested = false;
                for (Optional<LocalTrackEvent> event; !requested && (event = trackEvents.next(Duration.ZERO))
                        .isPresent(); ) {
                    requested = event.get() instanceof LocalTrackEvent.KeyFrameRequested;
                }
                assertTrue(requested, "the first VP9 frame was not a key frame, so one is requested");
                assertEquals(dropped + 2, track.framesDropped());
                var vp9Received = false;
                deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (!vp9Received && System.nanoTime() < deadline) {
                    track.write(PeerConnectionScenariosTest.videoFrame(timestamp += 3000, 1200, true).withCodec(vp9));
                    vp9Received = frames.next(Duration.ofMillis(100)).flatMap(EncodedFrame::codec)
                            .filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP9")).isPresent();
                }
                assertTrue(vp9Received, "the peer receives the new codec");
            }
        }
    }

    @Test
    @DisplayName("delivers every video frame across renegotiations that replace the receive stream")
    void replacedStreamKeepsFrames() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var transceiver = b.pc.getTransceivers().getFirst();
            var all = b.pc.getCapabilities(MediaKind.VIDEO).codecs();
            // Both lists keep VP8 and the RED, ULPFEC and RTX formats the sender uses, so no packet in flight during
            // a renegotiation is of a format the new configuration lacks
            var fewer = all.stream().filter(codec -> !codec.mimeType().equalsIgnoreCase("video/AV1")).toList();
            assertTrue(fewer.size() < all.size(), "AV1 is negotiated");
            var received = new java.util.concurrent.atomic.AtomicLong();
            var readerDropped = new java.util.concurrent.atomic.AtomicLong();
            var reader = Thread.ofVirtual().start(() -> {
                try (var frames = remote.frames()) {
                    while (!Thread.currentThread().isInterrupted()) {
                        if (frames.next(Duration.ofMillis(100)).isPresent()) {
                            received.incrementAndGet();
                        }
                        readerDropped.set(frames.dropped());
                    }
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            });
            var stop = new java.util.concurrent.atomic.AtomicBoolean();
            // Single-packet key frames every 20 ms, so a lost packet is a lost frame no repair brings back
            var writer = Thread.ofVirtual().start(() -> {
                var start = System.nanoTime();
                for (var index = 0; !stop.get(); index++) {
                    track.write(PeerConnectionScenariosTest.videoFrame(index * 1800L, 600, true)
                            .withCodec(Codec.vp8()));
                    var wait = start + (index + 1) * 20_000_000L - System.nanoTime();
                    if (wait > 0) {
                        try {
                            Thread.sleep(Duration.ofNanos(wait));
                        } catch (InterruptedException exception) {
                            return;
                        }
                    }
                }
            });
            try {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (received.get() < 25 && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                assertTrue(received.get() >= 25, "frames before the renegotiations: " + received.get());
                // Each changes the codec list, so the stream is replaced; 6 and 22 of about 410 frames reached
                // no receiver over 30 renegotiations, with no loss, NACK or dropped frame counted
                for (var round = 0; round < 30; round++) {
                    transceiver.setCodecPreferences((round & 1) == 0 ? fewer : all);
                    negotiate(b, a);
                    Thread.sleep(150);
                }
            } finally {
                stop.set(true);
                writer.join();
            }
            // The frames whose packets the sender sent, which leaves out any it lost to the renegotiation itself
            var expected = a.pc.getStats().all(OutboundRtpStreamStats.class).getFirst().framesSent().orElseThrow();
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (received.get() + readerDropped.get() < expected && System.nanoTime() < deadline) {
                Thread.sleep(50);
            }
            reader.interrupt();
            reader.join();
            var inbound = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
            // A frame the reader fell behind on, or whose packet the loaded loopback lost, is counted where it went
            var missing = expected - received.get() - readerDropped.get();
            assertTrue(missing <= inbound.packetsLost(), missing + " of " + expected + " frames sent never reached "
                    + "the track, with " + inbound.packetsLost() + " packets lost and " + inbound.packetsReceived()
                    + " received");
            assertEquals(inbound.framesReceived().orElseThrow(), received.get() + readerDropped.get(),
                    "frames assembled that the track never delivered");
        }
    }

    @Test
    @DisplayName("sends an RTCP BYE when a transceiver stops, before any renegotiation")
    void stopSendsBye() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("s"));
            a.pc.createDataChannel("keep");
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(track)) {
                assertFrames(remote, 5);
                assertTrue(!remote.isMuted());
                a.pc.getTransceivers().getFirst().stop();
                var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
                while (!remote.isMuted() && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                assertTrue(remote.isMuted(), "the BYE mutes the peer's track");
            }
        }
    }

    @Test
    @DisplayName("recovers a connection whose ICE timed out before DTLS by an ICE restart")
    void iceRetry() throws Exception {
        try (var a = peer(builder -> builder.handshakeTimeout(Duration.ofSeconds(2)));
             var b = peer(builder -> builder.handshakeTimeout(Duration.ofSeconds(2)))) {
            a.pc.createDataChannel("chat");
            a.pc.setLocalDescription(a.pc.createOffer());
            b.pc.setRemoteDescription(withoutCandidates(a.gatheredDescription()));
            b.pc.setLocalDescription(b.pc.createAnswer());
            a.pc.setRemoteDescription(withoutCandidates(b.gatheredDescription()));
            a.awaitState(PeerConnectionState.FAILED);
            a.pc.restartIce();
            connect(a, b);
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
        }
    }

    /// {@return the description without its candidates and end of candidates}
    private static JsepDescription withoutCandidates(JsepDescription description) {
        var sdp = description.sdp().lines()
                .filter(line -> !line.startsWith("a=candidate") && !line.startsWith("a=end-of-candidates"))
                .collect(Collectors.joining("\r\n", "", "\r\n"));
        return new JsepDescription(description.type(), sdp);
    }

    @Test
    @DisplayName("ends every thread it started once closed with media flowing")
    void closeEndsThreads() throws Exception {
        var started = new CopyOnWriteArrayList<Thread>();
        ThreadFactory factory = runnable -> {
            var thread = Thread.ofVirtual().unstarted(runnable);
            started.add(thread);
            return thread;
        };
        var a = peer(builder -> builder.threadFactory(factory));
        var b = peer(builder -> builder.threadFactory(factory));
        var audio = LocalTrack.audio("mic");
        var video = LocalTrack.video("cam");
        a.pc.addTrack(audio, List.of("s"));
        a.pc.addTrack(video, List.of("s"));
        connect(a, b);
        try (var _ = audioWriter(audio);
             var _ = PeerConnectionScenariosTest.videoWriter(video, 1200, List.of())) {
            Thread.sleep(500);
            a.close();
            b.close();
        }
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        for (var thread : started) {
            var left = deadline - System.nanoTime();
            if (left > 0) {
                thread.join(Duration.ofNanos(left));
            }
        }
        var alive = started.stream().filter(Thread::isAlive).count();
        assertEquals(0, alive, "threads still running after close");
    }

    @Test
    @DisplayName("tells the encoder the first negotiated codec")
    void negotiatedCodecEvent() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            var events = track.events();
            a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            try (events) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                Optional<Codec> codec = Optional.empty();
                while (codec.isEmpty() && System.nanoTime() < deadline) {
                    var event = events.next(Duration.ofMillis(200));
                    if (event.isPresent() && event.get() instanceof LocalTrackEvent.EncodingChanged changed) {
                        codec = changed.codec();
                    }
                }
                assertEquals(Optional.of(MediaKind.VIDEO), codec.map(value -> value.mimeType().startsWith("video/")
                        ? MediaKind.VIDEO : MediaKind.AUDIO));
                assertEquals(a.pc.getTransceivers().getFirst().sender().getParameters().codecs().getFirst().codec()
                        .mimeType(), codec.orElseThrow().mimeType());
            }
        }
    }
}
