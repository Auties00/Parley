package com.github.auties00.parley.it;

import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.LocalEncodedTrack;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalTrackEvent;
import com.github.auties00.parley.peer.LocalVideoTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.SignalingState;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.TransportStats;
import com.github.auties00.parley.turn.TestCertificates;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// End-to-end scenarios between two peer connections in one JVM: simulcast, renegotiation, glare, ICE restarts,
/// TURN relays over UDP, TCP and TLS, an ICE-lite peer, both DTLS versions, the SRTP profiles, DTMF and a lossy path
/// that exercises NACK, RTX and congestion control.
@DisplayName("loopback scenarios")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class PeerConnectionScenariosTest {
    /// Writes frames to a track on a virtual thread until stopped.
    static final class Writer implements AutoCloseable {
        private final AtomicBoolean running = new AtomicBoolean(true);
        private final Thread thread;

        Writer(Runnable step, Duration interval) {
            thread = Thread.ofVirtual().start(() -> {
                while (running.get()) {
                    step.run();
                    try {
                        Thread.sleep(interval);
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
        }

        /// Stops writing and waits for the writer thread to end.
        void stop() throws InterruptedException {
            running.set(false);
            thread.interrupt();
            thread.join();
        }

        @Override
        public void close() {
            running.set(false);
            thread.interrupt();
        }
    }

    /// {@return a video frame of `size` bytes whose first byte marks a VP8 key frame or not and whose last eight bytes
    /// hold `timestamp`, the writer's, so a receiver can check it arrived intact with [#writtenTimestamp(ByteBuffer)]}
    static EncodedFrame videoFrame(long timestamp, int size, boolean keyFrame) {
        var payload = new byte[size];
        payload[0] = (byte) (keyFrame ? 0x10 : 0x11);
        for (var index = 1; index < size - Long.BYTES; index++) {
            payload[index] = (byte) (index * 31 + timestamp);
        }
        ByteBuffer.wrap(payload).putLong(size - Long.BYTES, timestamp);
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload), timestamp, keyFrame);
    }

    /// {@return the writer's timestamp of a frame [#videoFrame(long, int, boolean)] made, or an empty optional when a
    /// byte differs from what it wrote}
    static OptionalLong writtenTimestamp(ByteBuffer payload) {
        var size = payload.remaining();
        if (size <= Long.BYTES) {
            return OptionalLong.empty();
        }
        var timestamp = payload.getLong(payload.position() + size - Long.BYTES);
        if (timestamp < 0 || timestamp > 0xFFFFFFFFL) {
            return OptionalLong.empty();
        }
        var expected = videoFrame(timestamp, size, (payload.get(payload.position()) & 0xFF) == 0x10).data();
        return expected.equals(payload) ? OptionalLong.of(timestamp) : OptionalLong.empty();
    }

    /// {@return a writer of audio frames every 20 ms}
    static Writer audioWriter(LocalEncodedTrack track) {
        var timestamp = new long[1];
        return new Writer(() -> {
            track.write(PeerConnectionLoopbackTest.opusFrame(timestamp[0]));
            timestamp[0] += 960;
        }, Duration.ofMillis(20));
    }

    /// {@return a writer of video frames of `size` bytes at 30 fps, a key frame every second}
    static Writer videoWriter(LocalVideoTrack track, int size, List<String> rids) {
        var count = new int[1];
        return new Writer(() -> {
            var keyFrame = count[0] % 30 == 0;
            var timestamp = count[0] * 3000L;
            if (rids.isEmpty()) {
                track.write(videoFrame(timestamp, size, keyFrame));
            } else {
                for (var rid : rids) {
                    track.write(videoFrame(timestamp, size, keyFrame), rid);
                }
            }
            count[0]++;
        }, Duration.ofMillis(33));
    }

    /// {@return a writer of video frames at 30 fps, a key frame every second, sized as an encoder following the
    /// track's target bitrate would size them, between 2,000 and 4,000 bytes}
    ///
    /// A writer that ignored the target would outrun the pacer once congestion control lowers it, and the pacer
    /// drops what waits too long, which no repair brings back.
    static Writer adaptiveVideoWriter(LocalVideoTrack track) {
        var count = new int[1];
        return new Writer(() -> {
            var keyFrame = count[0] % 30 == 0;
            var size = (int) Math.clamp(track.targetBitrate().orElse(0) / 8 / 30, 2000, 4000);
            track.write(videoFrame(count[0] * 3000L, size, keyFrame));
            count[0]++;
        }, Duration.ofMillis(33));
    }

    /// Waits until a data channel opened by `a` reaches `b` and echoes one message.
    static void assertDataFlows(Loopback.Peer a, Loopback.Peer b, DataChannel channel) throws Exception {
        var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> event.channel().label()
                .equals(channel.label())).channel();
        channel.awaitOpen(Loopback.TIMEOUT);
        channel.send("ping");
        assertEquals(new DataChannelMessage.Text("ping"), remote.receive(Loopback.TIMEOUT).orElseThrow());
    }

    /// Waits until a remote track delivers `count` frames.
    static void assertFrames(com.github.auties00.parley.peer.RemoteTrack track, int count) throws Exception {
        var received = 0;
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        try (var frames = track.frames()) {
            while (received < count && System.nanoTime() < deadline) {
                if (frames.next(Duration.ofMillis(500)).isPresent()) {
                    received++;
                }
            }
        }
        assertTrue(received >= count, "received " + received + " of " + count + " frames");
    }

    /// {@return the size, stamp and first wrong byte of a frame [#writtenTimestamp(ByteBuffer)] refused}
    static String describe(ByteBuffer payload) {
        var size = payload.remaining();
        if (size <= Long.BYTES) {
            return size + " bytes";
        }
        var timestamp = payload.getLong(size - Long.BYTES);
        if (timestamp < 0 || timestamp > 0xFFFFFFFFL) {
            return size + " bytes, no writer's stamp at the end, first byte 0x"
                    + Integer.toHexString(payload.get(0) & 0xFF) + ", starting " + hex(payload, 0, 24) + ", ending "
                    + hex(payload, size - 24, 24);
        }
        var expected = videoFrame(timestamp, size, (payload.get(0) & 0xFF) == 0x10).data();
        var mismatch = payload.mismatch(expected);
        return size + " bytes, stamp " + timestamp + ", first byte 0x" + Integer.toHexString(payload.get(0) & 0xFF)
                + ", first difference at " + mismatch + ", bytes there " + hex(payload, mismatch - 4, 16)
                + " instead of " + hex(expected, mismatch - 4, 16);
    }

    private static String hex(ByteBuffer buffer, int from, int length) {
        var text = new StringBuilder();
        for (var index = Math.max(0, from); index < Math.min(buffer.limit(), from + length); index++) {
            text.append(String.format("%02x", buffer.get(index) & 0xFF));
        }
        return text.toString();
    }

    /// Reads `count` frames from a track fed by [#videoWriter(LocalVideoTrack, int, List)] over a lossy path and
    /// checks the repair: every frame arrives intact and in the order written, and frames lost for good, the gaps in
    /// the writer's timestamps, stay far below the share of frames the loss alone would break.
    static void assertRepairedFrames(com.github.auties00.parley.peer.RemoteTrack track, int count) throws Exception {
        var timestamps = new ArrayList<Long>();
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        try (var frames = track.frames()) {
            while (timestamps.size() < count && System.nanoTime() < deadline) {
                var frame = frames.next(Duration.ofMillis(500));
                if (frame.isEmpty()) {
                    continue;
                }
                var written = writtenTimestamp(frame.get().data());
                assertTrue(written.isPresent(), "frame " + timestamps.size() + " arrived corrupted: "
                        + describe(frame.get().data()));
                if (!timestamps.isEmpty()) {
                    assertTrue(written.getAsLong() > timestamps.getLast(), "frame " + written.getAsLong()
                            + " arrived after " + timestamps.getLast());
                }
                timestamps.add(written.getAsLong());
            }
        }
        assertTrue(timestamps.size() >= count, "received " + timestamps.size() + " of " + count + " frames");
        var span = (timestamps.getLast() - timestamps.getFirst()) / 3000 + 1;
        var lost = span - timestamps.size();
        // A frame of 2,000 to 4,000 bytes takes two to four packets: at 5% loss 10% to 19% of the frames lose one,
        // so without NACK, RTX and FEC that share of the span would be missing
        assertTrue(lost * 20 <= span, lost + " of " + span + " frames lost for good despite NACK, RTX and FEC");
    }

    @Test
    @DisplayName("forwards three simulcast layers to a raw-packet receiver, each with its rid")
    void simulcast() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                    .build());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var perRid = new HashMap<String, Integer>();
            try (var _ = videoWriter(track, 3000, List.of("h", "m", "l")); var packets = remote.packets()) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (perRid.values().stream().filter(count -> count >= 10).count() < 3
                        && System.nanoTime() < deadline) {
                    var packet = packets.next(Duration.ofMillis(500));
                    packet.ifPresent(value -> perRid.merge(value.rid().orElse("?"), 1, Integer::sum));
                }
            }
            assertEquals(Set.of("h", "m", "l"), perRid.keySet().stream().filter(rid -> perRid.get(rid) >= 10)
                    .collect(java.util.stream.Collectors.toSet()), "packets per rid: " + perRid);
        }
    }

    @Test
    @DisplayName("declares its simulcast layers in the video layers allocation, which the receiver exposes")
    void layersAllocation() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    // the allocator fills a smaller layer to its maximum before it enables the next one, so low
                    // maximums let the largest layer start once the estimate passes about 300 kbit/s
                    .sendEncodings(List.of(Encoding.ofRid("h"),
                            Encoding.ofRid("m").withScaleResolutionDownBy(2).withMaxBitrate(150_000),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4).withMaxBitrate(100_000)))
                    .build());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            com.github.auties00.parley.rtp.extension.VideoLayersAllocation allocation = null;
            try (var _ = videoWriter(track, 3000, List.of("h", "m", "l")); var packets = receiver.track().packets()) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (System.nanoTime() < deadline) {
                    packets.next(Duration.ofMillis(100));
                    allocation = receiver.videoLayersAllocation().orElse(null);
                    if (allocation != null && allocation.activeLayers().size() == 3) {
                        break;
                    }
                }
            }
            assertTrue(allocation != null, "no video layers allocation received");
            assertEquals(List.of(0, 1, 2), allocation.activeLayers().stream()
                    .map(com.github.auties00.parley.rtp.extension.VideoLayersAllocation.SpatialLayer::rtpStreamIndex)
                    .toList(), allocation.toString());
            assertTrue(allocation.activeLayers().stream().allMatch(layer -> layer.spatialId() == 0
                    && layer.targetBitratesKbps().size() == 1 && layer.targetBitratesKbps().getFirst() > 0),
                    allocation.toString());
        }
    }

    @Test
    @DisplayName("receives one simulcast layer on a jitter-buffered track, so its frames form one decodable stream")
    void jitterBufferedSimulcast() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                    .build());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var count = new int[1];
            var sizes = Map.of("h", 1000, "m", 500, "l", 250);
            var seen = new HashMap<Integer, Integer>();
            try (var frames = remote.frames(); var _ = new Writer(() -> {
                var keyFrame = count[0] % 30 == 0;
                for (var rid : List.of("h", "m", "l")) {
                    track.write(videoFrame(count[0] * 3000L, sizes.get(rid), keyFrame), rid);
                }
                count[0]++;
            }, Duration.ofMillis(33))) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (seen.values().stream().mapToInt(Integer::intValue).sum() < 30 && System.nanoTime() < deadline) {
                    frames.next(Duration.ofMillis(200)).ifPresent(frame -> seen.merge(frame.data().remaining(), 1,
                            Integer::sum));
                }
            }
            assertEquals(Set.of(1000), seen.keySet(), "frame sizes received: " + seen);
        }
    }

    @Test
    @DisplayName("carries audio, three simulcast layers and a data channel on one bundled transport")
    void everything() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var audio = LocalTrack.audio("mic");
            var video = LocalTrack.video("cam");
            a.pc.addTrack(audio, List.of("av"));
            a.pc.addTransceiver(video, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .streams(List.of("av"))
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                    .build());
            var channel = a.pc.createDataChannel("control");
            connect(a, b);
            assertDataFlows(a, b, channel);
            var counts = new HashMap<String, Integer>();
            try (var _ = audioWriter(audio); var _ = videoWriter(video, 2000, List.of("h", "m", "l"))) {
                var tracks = new java.util.ArrayList<com.github.auties00.parley.peer.RemoteTrack>();
                tracks.add(b.await(PeerConnectionEvent.Track.class, event -> event.receiver().track().kind()
                        == MediaKind.AUDIO).receiver().track());
                tracks.add(b.await(PeerConnectionEvent.Track.class, event -> event.receiver().track().kind()
                        == MediaKind.VIDEO).receiver().track());
                var streams = tracks.stream().map(com.github.auties00.parley.peer.RemoteTrack::packets).toList();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (counts.values().stream().filter(count -> count >= 10).count() < 4
                        && System.nanoTime() < deadline) {
                    for (var index = 0; index < tracks.size(); index++) {
                        var kind = tracks.get(index).kind();
                        var packet = streams.get(index).next(Duration.ofMillis(50));
                        packet.ifPresent(value -> counts.merge(kind + value.rid().map(rid -> "/" + rid)
                                .orElse(""), 1, Integer::sum));
                    }
                }
                streams.forEach(com.github.auties00.parley.event.EventStream::close);
            }
            assertTrue(counts.getOrDefault("AUDIO", 0) >= 10, "packets: " + counts);
            for (var rid : List.of("h", "m", "l")) {
                assertTrue(counts.getOrDefault("VIDEO/" + rid, 0) >= 10, "packets: " + counts);
            }
            var stats = a.pc.getStats();
            assertEquals(1, stats.all(TransportStats.class).size(), "everything is bundled on one transport");
            assertEquals(4, stats.all(com.github.auties00.parley.stats.OutboundRtpStreamStats.class).size());
            assertTrue(stats.all(com.github.auties00.parley.stats.CodecStats.class).size() >= 2);
            assertTrue(stats.all(com.github.auties00.parley.stats.DataChannelStats.class).stream()
                    .anyMatch(data -> data.messagesSent() > 0));
            assertTrue(stats.all(com.github.auties00.parley.stats.CertificateStats.class).size() >= 2);
            var outbound = a.pc.getSenders().getFirst().getStats();
            assertEquals(1, outbound.all(com.github.auties00.parley.stats.OutboundRtpStreamStats.class).size());
        }
    }

    @Test
    @DisplayName("adds audio to a data-only connection by renegotiating")
    void renegotiation() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("first");
            connect(a, b);
            assertDataFlows(a, b, channel);
            var track = LocalTrack.audio("late-mic");
            a.pc.addTrack(track, List.of());
            a.await(PeerConnectionEvent.NegotiationNeeded.class, event -> true);
            negotiate(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(track)) {
                assertFrames(remote, 10);
            }
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
        }
    }

    @Test
    @DisplayName("resolves glare with perfect negotiation and connects")
    void perfectNegotiation() throws Exception {
        try (var polite = peer(); var impolite = peer()) {
            var politeTrack = LocalTrack.audio("polite");
            var impoliteTrack = LocalTrack.audio("impolite");
            polite.pc.addTrack(politeTrack, List.of());
            impolite.pc.addTrack(impoliteTrack, List.of());
            polite.pc.setLocalDescription();
            impolite.pc.setLocalDescription();
            var impoliteOffer = impolite.gatheredDescription();
            polite.pc.setRemoteDescription(impoliteOffer);
            polite.pc.setLocalDescription();
            impolite.pc.setRemoteDescription(polite.gatheredDescription());
            polite.awaitState(PeerConnectionState.CONNECTED);
            impolite.awaitState(PeerConnectionState.CONNECTED);
            var remote = polite.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(impoliteTrack)) {
                assertFrames(remote, 10);
            }
            assertEquals(SignalingState.STABLE, polite.pc.signalingState());
        }
    }

    @Test
    @DisplayName("restarts ICE without losing the data channel")
    void iceRestart() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("survivor");
            connect(a, b);
            assertDataFlows(a, b, channel);
            var before = a.pc.currentLocalDescription().orElseThrow().sdp();
            a.pc.restartIce();
            negotiate(a, b);
            var after = a.pc.currentLocalDescription().orElseThrow().sdp();
            assertTrue(!ufrag(before).equals(ufrag(after)), "the restart changed the credentials");
            Thread.sleep(500);
            channel.send("after restart");
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            assertEquals(new DataChannelMessage.Text("after restart"), remote.receive(Loopback.TIMEOUT)
                    .orElseThrow());
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
        }
    }

    @Test
    @DisplayName("hands an ICE-lite peer's unchanged candidate lines to the new generation of an ICE restart")
    void iceRestartLite() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.iceLite(true))) {
            var channel = a.pc.createDataChannel("lite");
            liteExchange(a, b);
            a.awaitState(PeerConnectionState.CONNECTED);
            assertDataFlows(a, b, channel);
            var ice = a.pc.sctp().orElseThrow().transport().iceTransport();
            assertFalse(ice.remoteCandidates().isEmpty());
            a.pc.restartIce();
            liteExchange(a, b);
            assertFalse(ice.remoteCandidates().isEmpty(), "the new generation's remote candidates");
            Thread.sleep(500);
            channel.send("after restart");
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            assertEquals(new DataChannelMessage.Text("after restart"), remote.receive(Loopback.TIMEOUT)
                    .orElseThrow());
        }
    }

    /// Runs an exchange in which the answerer writes its candidates without a `ufrag` token, as a lite server such
    /// as mediasoup or Janus does, so its lines are the same in every ICE generation.
    private static void liteExchange(Loopback.Peer offerer, Loopback.Peer answerer) throws Exception {
        offerer.pc.setLocalDescription(offerer.pc.createOffer());
        answerer.pc.setRemoteDescription(offerer.gatheredDescription());
        answerer.pc.setLocalDescription(answerer.pc.createAnswer());
        var answer = answerer.gatheredDescription();
        var lines = answer.sdp().lines().map(line -> line.startsWith("a=candidate:")
                ? line.replaceAll(" ufrag [^ ]+", "") : line).toList();
        offerer.pc.setRemoteDescription(new com.github.auties00.parley.peer.JsepDescription(answer.type(),
                String.join("\r\n", lines) + "\r\n"));
    }

    /// {@return the first ice-ufrag of an SDP}
    static String ufrag(String sdp) {
        return sdp.lines().filter(line -> line.startsWith("a=ice-ufrag:")).findFirst().orElseThrow();
    }

    @Nested
    @DisplayName("TURN")
    class Turn {
        @ParameterizedTest
        @EnumSource(TurnTransport.class)
        @DisplayName("connects two relay-only peers through the test TURN server")
        void relay(TurnTransport transport) throws Exception {
            try (var server = TestTurnServer.start()) {
                var turn = new IceServer(List.of(server.turnUri(transport)), Optional.of(TestTurnServer.USERNAME),
                        Optional.of(TestTurnServer.PASSWORD));
                var context = TestCertificates.clientContext();
                try (var a = peer(builder -> builder.iceServers(List.of(turn))
                        .iceTransportPolicy(IceTransportPolicy.RELAY).networkStack(LoopbackOnlyStack.create(context)));
                     var b = peer(builder -> builder.iceServers(List.of(turn))
                             .iceTransportPolicy(IceTransportPolicy.RELAY)
                             .networkStack(LoopbackOnlyStack.create(context)))) {
                    var channel = a.pc.createDataChannel("relayed");
                    connect(a, b);
                    assertDataFlows(a, b, channel);
                    var stats = a.pc.getStats();
                    var transportStats = stats.all(TransportStats.class).getFirst();
                    var pair = stats.get(transportStats.selectedCandidatePairId().orElseThrow(),
                            com.github.auties00.parley.stats.IceCandidatePairStats.class).orElseThrow();
                    var local = stats.get(pair.localCandidateId(), IceCandidateStats.class).orElseThrow();
                    assertEquals(IceCandidateType.RELAY, local.candidateType());
                    assertEquals(Optional.of(transport.name().toLowerCase(java.util.Locale.ROOT)),
                            local.relayProtocol().map(com.github.auties00.parley.ice.IceProtocol::value),
                            "a local relayed candidate names its TURN protocol");
                    assertTrue(local.url().filter(url -> url.startsWith("turn")).isPresent(),
                            "a local relayed candidate names its TURN server: " + local.url());
                    assertTrue(server.allocations() >= 2);
                }
            }
        }
    }

    /// The scenarios over paths with a round trip, which loopback lacks: each peer's stack delays its datagrams by
    /// half of it, so checks cross, responses arrive after the next `Ta` tick, and handshake flights and SCTP data
    /// wait for their answers as on a real path.
    @Nested
    @DisplayName("over a delayed path")
    class Latency {
        /// {@return a peer whose datagrams take half of `roundTripMillis` to leave}
        private static Loopback.Peer delayed(int roundTripMillis) {
            return peer(builder -> builder.networkStack(DelayingStack.halfRoundTrip(Duration.ofMillis(roundTripMillis))));
        }

        @ParameterizedTest(name = "{0} ms round trip")
        @ValueSource(ints = {0, 50, 150})
        @DisplayName("connects, selects a nominated pair on both sides and echoes a data channel message")
        void connects(int roundTripMillis) throws Exception {
            try (var a = delayed(roundTripMillis); var b = delayed(roundTripMillis)) {
                var channel = a.pc.createDataChannel("delayed");
                connect(a, b);
                assertDataFlows(a, b, channel);
                for (var side : List.of(a, b)) {
                    var stats = side.pc.getStats();
                    var transport = stats.all(TransportStats.class).getFirst();
                    var pair = stats.get(transport.selectedCandidatePairId().orElseThrow(),
                            com.github.auties00.parley.stats.IceCandidatePairStats.class).orElseThrow();
                    assertTrue(pair.nominated(), "the selected pair is nominated: " + pair);
                    if (roundTripMillis > 0) {
                        var rtt = pair.currentRoundTripTime().orElseThrow();
                        assertTrue(rtt >= roundTripMillis / 1000.0 * 0.9, "the path's round trip is measured: " + rtt);
                    }
                }
            }
        }

        @ParameterizedTest(name = "{0} ms round trip")
        @ValueSource(ints = {0, 50, 150})
        @DisplayName("restarts ICE without losing the data channel")
        void iceRestart(int roundTripMillis) throws Exception {
            try (var a = delayed(roundTripMillis); var b = delayed(roundTripMillis)) {
                var channel = a.pc.createDataChannel("survivor");
                connect(a, b);
                assertDataFlows(a, b, channel);
                var before = a.pc.currentLocalDescription().orElseThrow().sdp();
                a.pc.restartIce();
                negotiate(a, b);
                assertFalse(ufrag(before).equals(ufrag(a.pc.currentLocalDescription().orElseThrow().sdp())),
                        "the restart changed the credentials");
                Thread.sleep(500 + 4L * roundTripMillis);
                channel.send("after restart");
                var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
                assertEquals(new DataChannelMessage.Text("after restart"), remote.receive(Loopback.TIMEOUT)
                        .orElseThrow());
                assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
                assertEquals(PeerConnectionState.CONNECTED, b.pc.connectionState());
            }
        }

        @ParameterizedTest(name = "{0} ms round trip")
        @ValueSource(ints = {0, 50, 150})
        @DisplayName("connects two relay-only peers through the test TURN server over UDP")
        void relay(int roundTripMillis) throws Exception {
            try (var server = TestTurnServer.start()) {
                var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)), Optional.of(TestTurnServer.USERNAME),
                        Optional.of(TestTurnServer.PASSWORD));
                // each peer's leg to the server takes half the round trip
                var half = Duration.ofMillis(roundTripMillis).dividedBy(2);
                try (var a = peer(builder -> builder.iceServers(List.of(turn)).iceTransportPolicy(IceTransportPolicy.RELAY)
                        .networkStack(DelayingStack.over(LoopbackOnlyStack.create(), half, Duration.ZERO, 0, 1)));
                     var b = peer(builder -> builder.iceServers(List.of(turn)).iceTransportPolicy(IceTransportPolicy.RELAY)
                             .networkStack(DelayingStack.over(LoopbackOnlyStack.create(), half, Duration.ZERO, 0, 2)))) {
                    var channel = a.pc.createDataChannel("relayed");
                    connect(a, b);
                    assertDataFlows(a, b, channel);
                    var stats = a.pc.getStats();
                    var pair = stats.get(stats.all(TransportStats.class).getFirst().selectedCandidatePairId().orElseThrow(),
                            com.github.auties00.parley.stats.IceCandidatePairStats.class).orElseThrow();
                    assertEquals(IceCandidateType.RELAY, stats.get(pair.localCandidateId(),
                            IceCandidateStats.class).orElseThrow().candidateType());
                }
            }
        }

        @ParameterizedTest(name = "{0} ms round trip")
        @ValueSource(ints = {0, 50, 150})
        @DisplayName("transfers 4 MiB in order on a reliable channel and a 256 KiB message both ways")
        void transfer(int roundTripMillis) throws Exception {
            try (var a = delayed(roundTripMillis); var b = delayed(roundTripMillis)) {
                assertTransfer(a, b, 256);
            }
        }

        @Test
        @DisplayName("connects and transfers 512 KiB over a 100 ms round trip with jitter and 2% loss of every datagram")
        void lossyJitteredPath() throws Exception {
            var half = Duration.ofMillis(50);
            var first = DelayingStack.over(LoopbackOnlyStack.create(), half, Duration.ofMillis(10), 0.02, 11);
            var second = DelayingStack.over(LoopbackOnlyStack.create(), half, Duration.ofMillis(10), 0.02, 12);
            try (var a = peer(builder -> builder.networkStack(first)); var b = peer(builder -> builder.networkStack(second))) {
                assertTransfer(a, b, 32);
                assertTrue(first.dropped() > 0 && second.dropped() > 0, "datagrams were lost: " + first.dropped()
                        + " of " + first.sent() + ", " + second.dropped() + " of " + second.sent());
            }
        }

        /// Connects two peers and checks a reliable ordered channel carries `count` messages of 16 KiB in order, then
        /// a 256 KiB message each way, every byte intact.
        private static void assertTransfer(Loopback.Peer a, Loopback.Peer b, int count) throws Exception {
            var channel = a.pc.createDataChannel("bulk");
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> event.channel().label()
                    .equals("bulk")).channel();
            channel.awaitOpen(Loopback.TIMEOUT);
            var size = 16 * 1024;
            var failure = new java.util.concurrent.atomic.AtomicReference<Exception>();
            var sender = Thread.ofVirtual().start(() -> {
                try {
                    for (var index = 0; index <= count; index++) {
                        var message = new DataChannelMessage.Binary(pattern(index, index == count ? 256 * 1024 : size));
                        if (!channel.send(message, Duration.ofSeconds(60))) {
                            throw new java.util.concurrent.TimeoutException("no room for message " + index);
                        }
                    }
                } catch (Exception exception) {
                    failure.set(exception);
                }
            });
            for (var index = 0; index <= count; index++) {
                var message = remote.receive(Duration.ofSeconds(60)).orElseThrow(() -> new AssertionError(
                        "no message after " + channel.bufferedAmount() + " bytes buffered"));
                var expected = pattern(index, index == count ? 256 * 1024 : size);
                assertEquals(new DataChannelMessage.Binary(expected), message, "message " + index);
            }
            sender.join();
            assertEquals(null, failure.get(), "the sender");
            remote.send(pattern(7, 256 * 1024));
            assertEquals(new DataChannelMessage.Binary(pattern(7, 256 * 1024)),
                    channel.receive(Duration.ofSeconds(60)).orElseThrow());
        }

        /// {@return `size` bytes that start with `index` and follow from it}
        private static ByteBuffer pattern(int index, int size) {
            var bytes = new byte[size];
            for (var offset = 0; offset < size; offset++) {
                bytes[offset] = (byte) (index * 7 + offset);
            }
            ByteBuffer.wrap(bytes).putInt(0, index);
            return ByteBuffer.wrap(bytes);
        }
    }

    @Test
    @DisplayName("connects a full agent to an ICE-lite peer")
    void iceLite() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.iceLite(true))) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            var channel = a.pc.createDataChannel("lite");
            connect(a, b);
            assertDataFlows(a, b, channel);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(track)) {
                assertFrames(remote, 10);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(DtlsVersion.class)
    @DisplayName("handshakes with each DTLS version")
    void dtlsVersions(DtlsVersion version) throws Exception {
        try (var a = peer(builder -> builder.dtlsVersions(Set.of(version)));
             var b = peer(builder -> builder.dtlsVersions(Set.of(version)))) {
            var channel = a.pc.createDataChannel("v");
            a.pc.addTrack(LocalTrack.audio("mic"), List.of());
            connect(a, b);
            assertDataFlows(a, b, channel);
            var transport = a.pc.getStats().all(TransportStats.class).getFirst();
            assertEquals(Optional.of(version == DtlsVersion.DTLS_1_3 ? "FEFC" : "FEFD"), transport.tlsVersion());
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpProfile.class)
    @DisplayName("protects media with each SRTP profile")
    void srtpProfiles(SrtpProfile profile) throws Exception {
        try (var a = peer(builder -> builder.srtpProfiles(List.of(profile)));
             var b = peer(builder -> builder.srtpProfiles(List.of(profile)))) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(track)) {
                assertFrames(remote, 10);
            }
            var transport = a.pc.getStats().all(TransportStats.class).getFirst();
            assertEquals(Optional.of(profile.ianaName()), transport.srtpCipher());
            assertTrue(transport.srtpCipher().orElseThrow().startsWith("SRTP_"));
        }
    }

    @Test
    @DisplayName("sends nothing from a transceiver stopped before the handshake or before a renegotiation re-wires it")
    void stoppedTransceiverStaysSilent() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            var transceiver = a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            var other = LocalTrack.audio("other");
            var kept = a.pc.addTransceiver(other, TransceiverInit.of(TransceiverDirection.SENDONLY));
            negotiate(a, b);
            // Stopped while ICE and DTLS are still to run: the connector wires the transport afterwards
            transceiver.stop();
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            try (var _ = audioWriter(track); var _ = audioWriter(other)) {
                Thread.sleep(600);
                // b's renegotiation is applied by a before the answer that rejects the section
                var offer = b.pc.createOffer();
                b.pc.setLocalDescription(offer);
                a.pc.setRemoteDescription(b.gatheredDescription());
                Thread.sleep(600);
            }
            var outbound = a.pc.getStats().all(com.github.auties00.parley.stats.OutboundRtpStreamStats.class);
            var keptMid = kept.mid().orElseThrow();
            var stoppedMid = transceiver.mid().orElse("");
            assertTrue(outbound.stream().anyMatch(stream -> stream.mid().orElse("").equals(keptMid)
                    && stream.packetsSent() > 0), "the other transceiver sends: " + outbound);
            assertEquals(0, outbound.stream().filter(stream -> stream.mid().orElse("").equals(stoppedMid))
                    .mapToLong(com.github.auties00.parley.stats.OutboundRtpStreamStats::packetsSent).sum(),
                    "packets of the stopped transceiver: " + outbound);
        }
    }

    @Test
    @DisplayName("carries a frame's orientation, color space and content type to the receiver's frames")
    void videoPresentation() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var colorSpace = new com.github.auties00.parley.rtp.extension.ColorSpace(9, 16, 9, 2, 1, 1,
                    Optional.empty());
            var rotated = com.github.auties00.parley.media.VideoPresentation.none()
                    .withOrientation(new com.github.auties00.parley.rtp.extension.VideoOrientation(false, true, 90))
                    .withColorSpace(colorSpace)
                    .withContentType(new com.github.auties00.parley.rtp.extension.VideoContentType(
                            com.github.auties00.parley.rtp.extension.VideoContentType.SCREENSHARE));
            var unset = new AtomicBoolean();
            var count = new int[1];
            try (var frames = remote.frames(); var _ = new Writer(() -> {
                var keyFrame = count[0] % 30 == 0;
                var frame = videoFrame(count[0] * 3000L, 1200, keyFrame);
                track.write(unset.get() ? frame : frame.withPresentation(rotated));
                count[0]++;
            }, Duration.ofMillis(33))) {
                var seen = Optional.<com.github.auties00.parley.media.VideoPresentation>empty();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (seen.isEmpty() && System.nanoTime() < deadline) {
                    seen = frames.next(Duration.ofMillis(500)).map(EncodedFrame::presentation)
                            .filter(presentation -> !presentation.isEmpty());
                }
                assertEquals(Optional.of(rotated), seen, "the receiver sees the sender's presentation");
                unset.set(true);
                var cleared = Optional.<com.github.auties00.parley.media.VideoPresentation>empty();
                while (cleared.isEmpty() && System.nanoTime() < deadline) {
                    cleared = frames.next(Duration.ofMillis(500)).map(EncodedFrame::presentation)
                            .filter(presentation -> presentation.orientation().orElseThrow().rotationDegrees() == 0);
                }
                assertEquals(Optional.of(new com.github.auties00.parley.rtp.extension.VideoOrientation(false, false,
                        0)), cleared.flatMap(com.github.auties00.parley.media.VideoPresentation::orientation),
                        "a frame without an orientation signals no rotation");
                assertEquals(Optional.of(colorSpace), cleared.flatMap(
                        com.github.auties00.parley.media.VideoPresentation::colorSpace));
                assertFalse(cleared.orElseThrow().contentType().orElseThrow().isScreenshare());
            }
        }
    }

    @Test
    @DisplayName("sends DTMF as RFC 4733 events on the audio stream, each tone with a timestamp of its own")
    void dtmf() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var sender = a.pc.addTrack(LocalTrack.audio("mic"), List.of());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var dtmf = sender.dtmf().orElseThrow();
            assertTrue(dtmf.canInsertDtmf());
            dtmf.insertDtmf("123", Duration.ofMillis(100), Duration.ofMillis(50));
            var events = telephoneEvents(remote, telephoneEventPayloadTypes(b), 9);
            assertTrue(events.size() > 9, "events: " + events.size());
            assertEquals(9, events.stream().filter(DtmfPacket::end).count(), "three tones, each ended three times");
            // No audio frame is written, so only the events move the timeline: each tone needs its own onset
            // (RFC 4733 section 2.5.1.2), after the end of the one before
            var starts = events.stream().map(DtmfPacket::timestamp).distinct().toList();
            assertEquals(3, starts.size(), "event timestamps " + starts);
            for (var i = 1; i < starts.size(); i++) {
                var previous = starts.get(i - 1);
                var duration = events.stream().filter(event -> event.timestamp() == previous)
                        .mapToInt(DtmfPacket::duration).max().orElseThrow();
                assertTrue(((starts.get(i) - previous) & 0xFFFF_FFFFL) > duration,
                        "tone " + i + " starts at " + starts.get(i) + ", before the end of " + previous);
            }
        }
    }

    @Test
    @DisplayName("sends DTMF with the telephone-event whose clock rate is that of the audio codec sent")
    void dtmfClockRate() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var transceiver = a.pc.addTransceiver(LocalTrack.audio("mic"),
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            // PCMU first, both telephone-events kept in the catalog's order (48000 before 8000)
            var codecs = a.pc.getCapabilities(MediaKind.AUDIO).codecs();
            var preferences = new ArrayList<Codec>();
            codecs.stream().filter(codec -> codec.name().equalsIgnoreCase("PCMU")).forEach(preferences::add);
            codecs.stream().filter(codec -> codec.name().equalsIgnoreCase("telephone-event"))
                    .forEach(preferences::add);
            transceiver.setCodecPreferences(preferences);
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var parameters = b.pc.getReceivers().getFirst().getParameters().codecs();
            var at8000 = parameters.stream()
                    .filter(codec -> codec.codec().mimeType().equalsIgnoreCase("audio/telephone-event")
                            && codec.codec().clockRate() == 8000)
                    .findFirst().orElseThrow().payloadType();
            assertEquals(2, parameters.stream()
                    .filter(codec -> codec.codec().mimeType().equalsIgnoreCase("audio/telephone-event")).count());
            var dtmf = transceiver.sender().dtmf().orElseThrow();
            assertTrue(dtmf.canInsertDtmf());
            dtmf.insertDtmf("1", Duration.ofMillis(100), Duration.ofMillis(50));
            var events = telephoneEvents(remote, telephoneEventPayloadTypes(b), 3);
            assertEquals(3, events.stream().filter(DtmfPacket::end).count());
            assertEquals(Set.of(at8000), events.stream().map(DtmfPacket::payloadType)
                    .collect(java.util.stream.Collectors.toSet()));
            // 100 ms at 8 kHz, not 48 kHz
            assertEquals(800, events.stream().mapToInt(DtmfPacket::duration).max().orElseThrow());
        }
    }

    @Test
    @DisplayName("drops the queued DTMF tones and raises the final tone change when a renegotiation drops telephone-event")
    void dtmfWithdrawn() throws Exception {
        try (var a = peer(); var b = peer()) {
            var transceiver = a.pc.addTransceiver(LocalTrack.audio("mic"),
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            connect(a, b);
            var dtmf = transceiver.sender().dtmf().orElseThrow();
            try (var events = dtmf.events()) {
                dtmf.insertDtmf("123456789", Duration.ofMillis(500), Duration.ofMillis(50));
                var first = events.next(Loopback.TIMEOUT).orElseThrow();
                assertEquals(Optional.of('1'), first.tone());
                transceiver.setCodecPreferences(a.pc.getCapabilities(MediaKind.AUDIO).codecs().stream()
                        .filter(codec -> !codec.name().equalsIgnoreCase("telephone-event")).toList());
                negotiate(a, b);
                assertFalse(dtmf.canInsertDtmf(), "telephone-event is no longer negotiated");
                var last = Optional.<Character>of('?');
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while (last.isPresent() && System.nanoTime() < deadline) {
                    var change = events.next(Duration.ofMillis(200));
                    if (change.isPresent()) {
                        last = change.get().tone();
                    }
                }
                assertEquals(Optional.empty(), last, "the final tone change is raised");
                assertEquals("", dtmf.toneBuffer(), "the tones not yet played are dropped");
            }
        }
    }

    @Test
    @DisplayName("reports the DTMF tones the peer sends as track events in jitter-buffered mode")
    void dtmfReceived() throws Exception {
        RealtimeTimer.assumeRealtime();
        try (var a = peer(); var b = peer()) {
            var sender = a.pc.addTrack(LocalTrack.audio("mic"), List.of());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var events = remote.events()) {
                sender.dtmf().orElseThrow().insertDtmf("1#9", Duration.ofMillis(100), Duration.ofMillis(50));
                var tones = new StringBuilder();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (tones.length() < 3 && System.nanoTime() < deadline) {
                    var event = events.next(Duration.ofMillis(500));
                    if (event.isPresent() && event.get()
                            instanceof com.github.auties00.parley.peer.RemoteTrackEvent.ToneReceived tone) {
                        tones.append(tone.tone());
                        assertEquals(Duration.ofMillis(100), tone.duration());
                    }
                }
                assertEquals("1#9", tones.toString());
            }
        }
    }

    /// One received RFC 4733 packet.
    record DtmfPacket(int payloadType, long timestamp, boolean end, int duration) {
    }

    /// {@return the payload types the receiver negotiated for telephone-event}
    private static Set<Integer> telephoneEventPayloadTypes(Loopback.Peer peer) {
        return peer.pc.getReceivers().getFirst().getParameters().codecs().stream()
                .filter(codec -> codec.codec().mimeType().equalsIgnoreCase("audio/telephone-event"))
                .map(codec -> codec.payloadType()).collect(java.util.stream.Collectors.toSet());
    }

    /// {@return the telephone-event packets a raw-packet track receives until `ends` end packets arrived}
    private static List<DtmfPacket> telephoneEvents(com.github.auties00.parley.peer.RemoteTrack remote,
                                                    Set<Integer> payloadTypes, int ends) throws Exception {
        var result = new ArrayList<DtmfPacket>();
        var seen = 0;
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        var packets = remote.packets();
        while (seen < ends && System.nanoTime() < deadline) {
            var packet = packets.next(Duration.ofMillis(500));
            if (packet.isEmpty() || !payloadTypes.contains(packet.get().packet().payloadType())) {
                continue;
            }
            var payload = packet.get().packet().payload();
            var end = (payload.get(payload.position() + 1) & 0x80) != 0;
            var duration = payload.getShort(payload.position() + 2) & 0xFFFF;
            result.add(new DtmfPacket(packet.get().packet().payloadType(), packet.get().packet().timestamp(), end,
                    duration));
            if (end) {
                seen++;
            }
        }
        return result;
    }

    @Test
    @DisplayName("recovers lost video packets with NACK and RTX and lowers the target bitrate under heavy loss")
    void lossyPath() throws Exception {
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = adaptiveVideoWriter(track)) {
                assertFrames(remote, 15);
                var rampUp = waitForTarget(track, target -> target > 300_000);
                assertTrue(rampUp > 300_000, "the target rose to " + rampUp);
                stack.setLoss(0.05, 300);
                assertRepairedFrames(remote, 90);
                var inbound = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
                assertTrue(inbound.nackCount() > 0, "NACKs sent: " + inbound.nackCount());
                assertTrue(inbound.retransmittedPacketsReceived() > 0,
                        "retransmissions: " + inbound.retransmittedPacketsReceived());
                assertTrue(inbound.fecPacketsReceived() > 0, "FEC packets: " + inbound.fecPacketsReceived());
                stack.setLoss(0.4, 300);
                var lowered = waitForTarget(track, target -> target < rampUp / 2);
                assertTrue(lowered < rampUp / 2, "the target fell to " + lowered + " from " + rampUp);
                assertTrue(stack.dropped() > 0);
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"video/flexfec-03", "video/flexfec"})
    @DisplayName("signals the FlexFEC source with FEC-FR and repairs lost video with FlexFEC when no ULPFEC is negotiated")
    void flexfec(String mimeType) throws Exception {
        var codecs = new ArrayList<Codec>();
        for (var codec : Configuration.builder().build().codecs()) {
            var subtype = codec.mimeType().toLowerCase(java.util.Locale.ROOT);
            if (!subtype.equals("video/ulpfec") && !subtype.startsWith("video/flexfec")) {
                codecs.add(codec);
            }
        }
        codecs.add(new Codec(mimeType, 90000, java.util.OptionalInt.empty(), java.util.Map.of("repair-window",
                "10000000")));
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack).codecs(codecs));
             var b = peer(builder -> builder.codecs(codecs))) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            var offer = b.pc.remoteDescription().orElseThrow().sdp();
            var name = mimeType.substring("video/".length());
            var payloadType = offer.lines().filter(line -> line.startsWith("a=rtpmap:")
                    && line.endsWith(" " + name + "/90000")).map(line -> line.substring(9, line.indexOf(' ')))
                    .findFirst().orElseThrow(() -> new AssertionError("no " + name + " in the offer:\n" + offer));
            assertTrue(offer.lines().noneMatch(line -> line.matches("a=fmtp:\\d+ apt=" + payloadType)),
                    "FlexFEC got an RTX format:\n" + offer);
            assertTrue(offer.contains("a=ssrc-group:FEC-FR "), "no FEC-FR group in the offer:\n" + offer);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = adaptiveVideoWriter(track)) {
                assertFrames(remote, 15);
                stack.setLoss(0.05, 300);
                assertRepairedFrames(remote, 90);
                var inbound = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
                assertTrue(inbound.fecPacketsReceived() > 0, "FlexFEC packets: " + inbound.fecPacketsReceived());
                assertTrue(inbound.fecSsrc().isPresent(), "no FlexFEC source in the inbound stats");
            }
        }
    }

    @Test
    @DisplayName("lowers the target bitrate below a constrained link's capacity and recovers once it is lifted")
    void constrainedLink() throws Exception {
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = videoWriter(track, 6000, List.of())) {
                assertFrames(remote, 15);
                var rampUp = waitForTarget(track, target -> target > 600_000);
                assertTrue(rampUp > 600_000, "the target rose to " + rampUp);
                stack.setBandwidth(300_000, Duration.ofMillis(300));
                var constrained = waitForTarget(track, target -> target <= 300_000);
                assertTrue(constrained <= 300_000, "the target fell only to " + constrained + " on a 300 kbps link");
                var settled = targetOver(track, Duration.ofSeconds(4));
                assertTrue(settled.mean() <= 330_000, "the target settled at a mean of " + settled.mean()
                        + " bps on a 300 kbps link");
                stack.setBandwidth(0, Duration.ZERO);
                var recovered = waitForTarget(track, target -> target > 600_000);
                assertTrue(recovered > 600_000, "the target rose from " + constrained + " to only " + recovered);
            }
        }
    }

    /// The track's target bitrate over a window: its time-weighted mean and its highest value, in bits per second.
    record TargetWindow(long mean, long max, List<Long> samples) {
    }

    /// Follows the track's target bitrate for `window`, weighting each target by how long it held.
    static TargetWindow targetOver(LocalTrack track, Duration window) throws Exception {
        try (var events = track.events()) {
            var start = System.nanoTime();
            var end = start + window.toNanos();
            var current = track.targetBitrate().orElse(0);
            var since = start;
            var weighted = 0.0;
            var max = current;
            var samples = new ArrayList<Long>();
            samples.add(current);
            for (var now = System.nanoTime(); now < end; now = System.nanoTime()) {
                var event = events.next(Duration.ofNanos(end - now));
                if (event.isPresent() && event.get() instanceof LocalTrackEvent.TargetBitrateChanged changed) {
                    var at = Math.min(System.nanoTime(), end);
                    weighted += (double) current * (at - since);
                    since = at;
                    current = changed.bitsPerSecond();
                    max = Math.max(max, current);
                    samples.add(current);
                }
            }
            weighted += (double) current * (end - since);
            return new TargetWindow(Math.round(weighted / (end - start)), max, samples);
        }
    }

    /// Waits until the track's target bitrate satisfies `condition`, returning the last target.
    static long waitForTarget(LocalTrack track, java.util.function.LongPredicate condition) throws Exception {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        try (var events = track.events()) {
            var last = track.targetBitrate().orElse(0);
            while (!condition.test(last) && System.nanoTime() < deadline) {
                var event = events.next(Duration.ofMillis(500));
                if (event.isPresent() && event.get() instanceof LocalTrackEvent.TargetBitrateChanged changed) {
                    last = changed.bitsPerSecond();
                }
            }
            return last;
        }
    }
}
