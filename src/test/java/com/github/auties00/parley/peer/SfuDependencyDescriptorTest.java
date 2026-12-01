package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An SFU (a Parley connection with a forwarded track) relays two AV1 sources with dependency descriptors to a
/// subscriber over loopback, switching between them mid-stream: the subscriber's frame ids, which its assembler takes
/// from the descriptor's frame numbers, stay continuous and the assembler keeps releasing frames after the switch.
/// The relayed codec, AV1, is not the first video codec the subscriber negotiated, so the test also covers a receiver
/// assembling a payload type other than its first.
@DisplayName("SFU forwarding of AV1 dependency descriptors")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SfuDependencyDescriptorTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    /// The extension id the publisher-side packets use for the descriptor, mapped to its URI by the SFU.
    private static final int DESCRIPTOR_ID = 7;
    /// The output frame number of the first frame of the second source: the first source sends frames 500 to 529.
    private static final int SWITCH_FRAME = 530;
    /// The output frame number of the last frame sent.
    private static final int LAST_FRAME = 559;
    /// The payload type the publisher-side packets use, mapped to the subscriber's by codec.
    private static final int PAYLOAD_TYPE = 45;

    /// One forwarded AV1 source with its own frame numbering and template structure.
    private static final class Source {
        private final long ssrc;
        private final TemplateStructure structure;
        private final com.github.auties00.parley.payload.Packetizer packetizer =
                PayloadFormat.of(Codec.av1()).packetizer(PacketizerConfig.defaults());
        private int frameNumber;
        private int sequence;
        private long timestamp;

        Source(long ssrc, TemplateStructure structure, int firstFrame, int firstSequence) {
            this.ssrc = ssrc;
            this.structure = structure;
            this.frameNumber = firstFrame;
            this.sequence = firstSequence;
            this.timestamp = ssrc * 1000;
        }

        /// {@return the RTP packets of the next frame}
        List<RtpPacket> next(boolean keyFrame) throws Exception {
            var unit = keyFrame
                    ? concat(obu(1, SEQUENCE_HEADER), obu(6, frame(keyFrame)))
                    : obu(6, frame(keyFrame));
            var payloads = packetizer.packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), timestamp,
                    keyFrame));
            var result = new ArrayList<RtpPacket>();
            for (var index = 0; index < payloads.size(); index++) {
                var payload = payloads.get(index);
                var template = DependencyDescriptor.fromTemplate(structure, 0, index == 0,
                        index == payloads.size() - 1, frameNumber, keyFrame && index == 0);
                var plain = new DependencyDescriptor(template.startOfFrame(), template.endOfFrame(),
                        template.templateId(), template.frameNumber(), template.structure(),
                        template.activeDecodeTargets(), template.spatialId(), template.temporalId(),
                        template.decodeTargetIndications(), keyFrame ? List.of() : List.of(1), template.chainDiffs());
                var descriptor = ByteBuffer.allocate(plain.encodedLength(structure));
                plain.writeTo(descriptor, structure);
                var body = new ByteArrayOutputStream();
                body.writeBytes(bytes(payload.header()));
                body.writeBytes(bytes(payload.body()));
                result.add(packet(ssrc, sequence++ & 0xFFFF, timestamp, payload.marker(),
                        descriptor.array(), body.toByteArray()));
            }
            frameNumber = (frameNumber + 1) & 0xFFFF;
            timestamp += 3000;
            return result;
        }
    }

    /// A sequence header declaring a 1280x720 maximum frame size.
    private static final byte[] SEQUENCE_HEADER = {0x00, 0x00, 0x00, 0x42, (byte) 0xA6, 0x7F, (byte) 0xD9,
            (byte) 0xEB, 0x40};

    /// {@return a frame OBU payload whose first byte marks a shown key frame or not}
    private static byte[] frame(boolean key) {
        var data = new byte[200];
        for (var index = 0; index < data.length; index++) {
            data[index] = (byte) (index * 31);
        }
        data[0] = (byte) (key ? 0x10 : 0x30);
        return data;
    }

    /// {@return an OBU with a size field}
    private static byte[] obu(int type, byte[] payload) {
        var out = new ByteArrayOutputStream();
        out.write(type << 3 | 0x02);
        var length = payload.length;
        while (length >= 0x80) {
            out.write((length & 0x7F) | 0x80);
            length >>>= 7;
        }
        out.write(length);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    /// {@return the concatenation of byte arrays}
    private static byte[] concat(byte[]... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /// {@return the bytes between position and limit}
    private static byte[] bytes(ByteBuffer buffer) {
        var result = new byte[buffer.remaining()];
        buffer.duplicate().get(result);
        return result;
    }

    /// {@return an RTP packet carrying the descriptor in a two-byte header extension element}
    private static RtpPacket packet(long ssrc, int sequence, long timestamp, boolean marker, byte[] descriptor,
                                    byte[] payload) throws Exception {
        var element = 2 + descriptor.length;
        var padded = (element + 3) / 4 * 4;
        var buffer = ByteBuffer.allocate(12 + 4 + padded + payload.length);
        buffer.put((byte) 0x90).put((byte) ((marker ? 0x80 : 0) | PAYLOAD_TYPE)).putShort((short) sequence)
                .putInt((int) timestamp).putInt((int) ssrc);
        buffer.putShort((short) 0x1000).putShort((short) (padded / 4));
        buffer.put((byte) DESCRIPTOR_ID).put((byte) descriptor.length).put(descriptor);
        buffer.put(new byte[padded - element]);
        buffer.put(payload);
        return RtpPacket.parse(buffer.flip());
    }

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("keeps the subscriber's frame ids continuous across a source switch and keeps assembling")
    void switchSources() throws Exception {
        try (var sfu = peer(); var subscriber = peer()) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfu.addTrack(forwarded, "relay");
            var tracks = subscriber.events();
            sfu.setLocalDescription(sfu.createOffer());
            assertTrue(sfu.awaitIceGatheringComplete(TIMEOUT));
            subscriber.setRemoteDescription(sfu.localDescription().orElseThrow());
            subscriber.setLocalDescription(subscriber.createAnswer());
            assertTrue(subscriber.awaitIceGatheringComplete(TIMEOUT));
            sfu.setRemoteDescription(subscriber.localDescription().orElseThrow());
            assertTrue(sfu.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(subscriber.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            RemoteTrack remote = null;
            try (tracks) {
                while (remote == null) {
                    if (tracks.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track) {
                        remote = track.receiver().track();
                    }
                }
            }
            var camera = new Source(1111, DependencyDescriptorRewriterTest.L1T1, 500, 100);
            var screen = new Source(2222, DependencyDescriptorRewriterTest.L1T3, 40_000, 9000);
            var extensions = Map.of(DESCRIPTOR_ID, HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);
            var ids = new ArrayList<Long>();
            var keyFrames = new java.util.HashSet<Long>();
            try (var frames = remote.frames()) {
                var reader = Thread.ofVirtual().start(() -> {
                    try {
                        while (true) {
                            var frame = frames.next(TIMEOUT);
                            if (frame.isEmpty()) {
                                return;
                            }
                            var id = frame.get().metadata().frameId().orElse(-1);
                            synchronized (ids) {
                                ids.add(id);
                                if (frame.get().keyFrame()) {
                                    keyFrames.add(id);
                                }
                            }
                            if ((id & 0xFFFF) == LAST_FRAME) {
                                return;
                            }
                        }
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    } catch (java.util.NoSuchElementException ended) {
                        // The stream ended when the test closed it
                    }
                });
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (!forwarded.isSending() && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertTrue(forwarded.isSending(), "the SFU's sender is negotiated to send");
                var requested = new java.util.concurrent.atomic.AtomicBoolean();
                var relay = Thread.ofVirtual().start(() -> {
                    try (var events = forwarded.events()) {
                        for (var event : events) {
                            if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                                requested.set(true);
                            }
                        }
                    }
                });
                for (var index = 0; index < 60; index++) {
                    var current = index < 30 ? camera : screen;
                    var other = index < 30 ? screen : camera;
                    var key = index == 0 || index == 30 || requested.getAndSet(false);
                    for (var packet : current.next(key)) {
                        forwarded.write(new RemoteTrack.Packet(packet, Optional.empty(), 0,
                                Optional.of(Codec.av1()), extensions, true));
                    }
                    for (var packet : other.next(false)) {
                        forwarded.write(new RemoteTrack.Packet(packet, Optional.empty(), 0,
                                Optional.of(Codec.av1()), extensions, true));
                    }
                    Thread.sleep(30);
                }
                forwarded.stop();
                relay.join(TIMEOUT.toMillis());
                reader.join(TIMEOUT.toMillis());
            }
            List<Long> received;
            synchronized (ids) {
                received = List.copyOf(ids);
            }
            assertTrue(received.size() >= 50, "frames released by the subscriber: " + received + "; forwarded "
                    + "packets dropped " + forwarded.framesDropped() + "; sfu "
                    + sfu.getStats().all(com.github.auties00.parley.stats.OutboundRtpStreamStats.class)
                    + "; subscriber "
                    + subscriber.getStats().all(com.github.auties00.parley.stats.InboundRtpStreamStats.class));
            // A frame lost on loopback UDP under load and not repaired in time is skipped by a key frame the
            // subscriber asked for; any other gap is a numbering the rewriter broke
            for (var index = 1; index < received.size(); index++) {
                var id = received.get(index);
                assertTrue(id == received.get(index - 1) + 1 || id > received.get(index - 1)
                                && keyFrames.contains(id),
                        "frame ids continue across the switch: " + received + "; key frames " + keyFrames);
            }
            assertEquals(LAST_FRAME, received.getLast() & 0xFFFF,
                    "the subscriber kept assembling up to the last frame after the switch: " + received);
            assertTrue((received.getFirst() & 0xFFFF) <= SWITCH_FRAME,
                    "frames of both sources were released: " + received);
        }
    }

    @Test
    @DisplayName("asks for one key frame, not one per packet, while a new source waits for a switch point")
    void coalescedKeyFrameRequests() throws Exception {
        try (var sfu = peer(); var subscriber = peer()) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfu.addTrack(forwarded, "relay");
            sfu.setLocalDescription(sfu.createOffer());
            assertTrue(sfu.awaitIceGatheringComplete(TIMEOUT));
            subscriber.setRemoteDescription(sfu.localDescription().orElseThrow());
            subscriber.setLocalDescription(subscriber.createAnswer());
            assertTrue(subscriber.awaitIceGatheringComplete(TIMEOUT));
            sfu.setRemoteDescription(subscriber.localDescription().orElseThrow());
            assertTrue(sfu.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!forwarded.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(forwarded.isSending(), "the SFU's sender is negotiated to send");
            try (var events = forwarded.events()) {
                // The requests the negotiation raised are not the forwarder's
                while (events.next(Duration.ofMillis(500)).isPresent()) {
                    // Drains them
                }
                var camera = new Source(1111, DependencyDescriptorRewriterTest.L1T1, 500, 100);
                var extensions = Map.of(DESCRIPTOR_ID, HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);
                var written = 0;
                while (written < 50) {
                    for (var packet : camera.next(false)) {
                        forwarded.write(new RemoteTrack.Packet(packet, Optional.empty(), 0,
                                Optional.of(Codec.av1()), extensions, true));
                        written++;
                    }
                }
                var requests = 0;
                while (true) {
                    var event = events.next(Duration.ofMillis(200));
                    if (event.isEmpty()) {
                        break;
                    }
                    if (event.get() instanceof LocalTrackEvent.KeyFrameRequested) {
                        requests++;
                    }
                }
                assertEquals(1, requests, "key frame requests for " + written + " packets held back");
            }
        }
    }
}
