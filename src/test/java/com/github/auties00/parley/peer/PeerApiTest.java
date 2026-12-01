package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.PeerConnectionStats;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the object model around the JSEP engine: senders and their parameters, tracks, DTMF, events, the
/// aggregate states, the configuration and the statistics selection, over a fake backend.
@DisplayName("peer API")
class PeerApiTest {
    static EncodedFrame frame(MediaKind kind) {
        return EncodedFrame.of(kind, ByteBuffer.wrap(new byte[]{1, 2, 3}), 1000, true);
    }

    @Test
    @DisplayName("describes connections, senders, receivers and DTMF senders by id, media section and track")
    void descriptions() {
        var a = peer();
        var b = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        negotiate(a, b);
        var receiver = b.pc().getTransceivers().getFirst().receiver();
        assertTrue(a.pc().toString().matches("PeerConnection\\[id=pc-\\d+, signalingState=STABLE, connectionState=.+]"),
                a.pc().toString());
        assertEquals("RtpSender[kind=AUDIO, mid=0, track=mic]", sender.toString());
        assertEquals("RtpReceiver[kind=AUDIO, mid=0, track=" + receiver.track().id() + "]", receiver.toString());
        assertEquals("DtmfSender[mid=0, toneBuffer=]", sender.dtmf().orElseThrow().toString());
        a.pc().close();
        assertTrue(a.pc().toString().endsWith(", closed]"), a.pc().toString());
    }

    @Test
    @DisplayName("describes a transceiver by the tag and direction its accessors report, before negotiation and closed")
    void transceiverDescription() {
        var a = peer();
        var transceiver = a.pc().addTransceiver(MediaKind.AUDIO);
        var sender = transceiver.sender();
        assertEquals("RtpTransceiver[kind=AUDIO, mid=none, direction=SENDRECV]", transceiver.toString());
        assertEquals("RtpSender[kind=AUDIO, mid=none, track=none]", sender.toString());
        assertEquals("RtpReceiver[kind=AUDIO, mid=none, track=" + transceiver.receiver().track().id() + "]",
                transceiver.receiver().toString());
        a.pc().close();
        assertEquals(TransceiverDirection.STOPPED, transceiver.direction());
        assertEquals("RtpTransceiver[kind=AUDIO, mid=none, direction=STOPPED]", transceiver.toString());
    }

    @Nested
    @DisplayName("senders")
    class Senders {
        @Test
        @DisplayName("refuses a second track with an id a sender already announces, so no two sections share an a=msid")
        void uniqueTrackIds() {
            var a = peer();
            var first = a.pc().addTrack(LocalTrack.forwarded("relay", MediaKind.VIDEO), List.of("stream"));
            var second = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            assertThrows(InvalidAccessException.class, () -> a.pc().addTrack(second, List.of("stream")));
            assertThrows(InvalidAccessException.class, () -> a.pc().addTransceiver(second));
            assertEquals(1, a.pc().getTransceivers().size(), "nothing was added");
            a.pc().addTransceiver(first.track().orElseThrow());
            a.pc().removeTrack(first);
            a.pc().getTransceivers().get(1).sender().clearTrack();
            a.pc().addTrack(second, List.of("stream"));
            var relays = Peers.parse(a.pc().createOffer()).media().stream()
                    .flatMap(section -> section.attributes(com.github.auties00.parley.sdp.SdpAttribute.Msid.class)
                            .stream()).filter(msid -> msid.trackId().equals(Optional.of("relay"))).count();
            assertEquals(1, relays, "the id is free again once its track is detached");
        }

        @Test
        @DisplayName("allow changing caps and activity through getParameters and setParameters")
        void setParameters() {
            var a = peer();
            var sender = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l").withScaleResolutionDownBy(4))).build()).sender();
            assertThrows(InvalidStateException.class, () -> sender.setParameters(new RtpSendParameters("x",
                    List.of(), List.of(), new RtcpParameters("c", false), List.of(), Optional.empty())));
            var parameters = sender.getParameters();
            assertEquals(2, parameters.encodings().size());
            var edited = parameters.withEncodings(List.of(parameters.encodings().get(0).withMaxBitrate(1_000_000),
                    parameters.encodings().get(1).withActive(false)));
            sender.setParameters(edited);
            var again = sender.getParameters();
            assertEquals(OptionalLong.of(1_000_000), again.encodings().get(0).maxBitrate());
            assertFalse(again.encodings().get(1).active());
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(edited));
            var fresh = sender.getParameters();
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(
                    fresh.withEncodings(List.of(fresh.encodings().getFirst()))));
            var renamed = sender.getParameters();
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(renamed.withEncodings(
                    List.of(renamed.encodings().get(0).withRid("x"), renamed.encodings().get(1)))));
        }

        @Test
        @DisplayName("reject invalid encodings and simulcast layers without rids")
        void encodings() {
            assertThrows(IllegalArgumentException.class, () -> Encoding.ofRid("a.b"));
            assertThrows(IllegalArgumentException.class, () -> Encoding.defaults().withScaleResolutionDownBy(0.5));
            assertThrows(IllegalArgumentException.class, () -> Encoding.defaults().withMaxBitrate(-1));
            assertThrows(IllegalArgumentException.class, () -> TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.defaults(), Encoding.ofRid("x"))).build());
            assertThrows(IllegalArgumentException.class, () -> TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.ofRid("x"), Encoding.ofRid("x"))).build());
            assertThrows(IllegalArgumentException.class, () -> TransceiverInit.of(TransceiverDirection.STOPPED));
        }

        @Test
        @DisplayName("replace the track without renegotiation and refuse another kind")
        void replaceTrack() {
            var a = peer();
            var first = LocalTrack.audio("first");
            var sender = a.pc().addTrack(first, List.of());
            a.drain();
            var second = LocalTrack.audio("second");
            sender.replaceTrack(second);
            assertSame(second, sender.track().orElseThrow());
            assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class));
            assertThrows(IllegalArgumentException.class, () -> sender.replaceTrack(LocalTrack.video("v")));
            sender.clearTrack();
            assertTrue(sender.track().isEmpty());
            assertSame(sender, a.pc().addTrack(LocalTrack.audio("x"), List.of()),
                    "a sender that never sent is reused once its track is cleared");
            assertThrows(InvalidAccessException.class,
                    () -> a.pc().addTrack(sender.track().orElseThrow(), List.of()));
        }

        @Test
        @DisplayName("stop sending on removeTrack and keep receiving")
        void removeTrack() {
            var a = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().removeTrack(sender);
            assertTrue(sender.track().isEmpty());
            assertEquals(TransceiverDirection.RECVONLY, a.pc().getTransceivers().getFirst().direction());
            assertThrows(InvalidAccessException.class, () -> a.pc().removeTrack(peer().pc()
                    .addTrack(LocalTrack.audio("other"), List.of())));
        }

        @Test
        @DisplayName("report the default capabilities by kind")
        void capabilities() {
            var audio = RtpSender.getCapabilities(MediaKind.AUDIO);
            assertTrue(audio.codecs().stream().allMatch(codec -> codec.mimeType().startsWith("audio/")));
            assertTrue(audio.codecs().stream().anyMatch(codec -> codec.mimeType().equals("audio/opus")));
            var video = RtpReceiver.getCapabilities(MediaKind.VIDEO);
            assertTrue(video.codecs().stream().anyMatch(codec -> codec.mimeType().equals("video/AV1")));
            assertTrue(video.headerExtensions().stream().anyMatch(extension -> extension.uri().toString()
                    .endsWith("rtp-stream-id")));
            assertFalse(audio.headerExtensions().stream().anyMatch(extension -> extension.uri().toString()
                    .endsWith("rtp-stream-id")));
        }

        @Test
        @DisplayName("expose the negotiated codecs and extensions in their parameters")
        void negotiatedParameters() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var parameters = sender.getParameters();
            assertEquals("audio/opus", parameters.codecs().getFirst().codec().mimeType());
            assertFalse(parameters.headerExtensions().isEmpty());
            assertTrue(parameters.rtcp().reducedSize());
            var receive = b.pc().getReceivers().getFirst().getParameters();
            assertEquals("audio/opus", receive.codecs().getFirst().codec().mimeType());
        }
    }

    @Nested
    @DisplayName("tracks")
    class Tracks {
        @Test
        @DisplayName("hand written frames to the attached senders through the transform")
        void localWrite() {
            var a = peer();
            var track = LocalTrack.video("cam");
            var sender = a.pc().addTrack(track, List.of());
            track.write(frame(MediaKind.VIDEO));
            assertEquals(1, track.framesDropped(), "a frame written before negotiation is dropped and counted");
            assertFalse(track.isSending());
            var seen = new CopyOnWriteArrayList<EncodedFrame>();
            sender.setPipeline(new RecordingSink(seen), sender.layers());
            assertTrue(track.isSending());
            track.write(frame(MediaKind.VIDEO));
            assertEquals(1, seen.size());
            sender.setTransform((frame, output) -> output.accept(frame.withData(ByteBuffer.wrap(new byte[]{9}))));
            track.write(frame(MediaKind.VIDEO));
            assertEquals(1, seen.get(1).data().remaining());
            sender.setTransform((frame, output) -> {
                output.accept(frame);
                output.accept(frame);
            });
            track.write(frame(MediaKind.VIDEO));
            assertEquals(4, seen.size(), "a transform may emit several frames");
            sender.setTransform((frame, output) -> {
            });
            track.write(frame(MediaKind.VIDEO));
            assertEquals(4, seen.size(), "a transform may drop a frame");
            sender.setTransform((frame, output) -> {
                throw new IllegalStateException("boom");
            });
            track.write(frame(MediaKind.VIDEO));
            assertEquals(4, seen.size(), "a throwing transform drops the frame");
            assertEquals(1, sender.transformFailures());
            assertEquals(2, track.framesDropped());
            sender.clearTransform();
            track.setEnabled(false);
            track.write(frame(MediaKind.VIDEO));
            assertEquals(3, track.framesDropped());
            assertFalse(track.isSending());
            track.setEnabled(true);
            sender.stopSending();
            track.write(frame(MediaKind.VIDEO));
            assertEquals(4, track.framesDropped(), "a sender that stopped sending drops the frame");
            assertThrows(IllegalArgumentException.class, () -> track.write(frame(MediaKind.AUDIO)));
            track.stop();
            assertThrows(IllegalStateException.class, () -> track.write(frame(MediaKind.VIDEO)));
        }

        @Test
        @DisplayName("drop the frames of an inactive layer")
        void inactiveLayer() {
            var a = peer();
            var track = LocalTrack.video("cam");
            var sender = a.pc().addTransceiver(track, TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l"))).build()).sender();
            var seen = new CopyOnWriteArrayList<EncodedFrame>();
            sender.setPipeline(new RecordingSink(seen, sender), sender.layers());
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().get(0),
                    parameters.encodings().get(1).withActive(false))));
            track.write(frame(MediaKind.VIDEO), "h");
            track.write(frame(MediaKind.VIDEO), "l");
            assertEquals(1, seen.size());
            assertEquals(1, track.framesDropped());
        }

        @Test
        @DisplayName("give a track shared by several connections the lowest of their target bitrates")
        void sharedTargets() throws InterruptedException {
            var track = LocalTrack.video("cam");
            var good = new Object();
            var congested = new Object();
            track.updateTargetBitrate(good, Optional.empty(), 2_500_000);
            track.updateTargetBitrate(congested, Optional.empty(), 300_000);
            track.updateTargetBitrate(good, Optional.empty(), 2_400_000);
            track.updateTargetBitrate(congested, Optional.empty(), 300_000);
            try (var events = track.events()) {
                assertEquals(new LocalTrackEvent.TargetBitrateChanged(Optional.empty(), 300_000), events.next(),
                        "the targets of the two connections do not interleave");
                assertTrue(events.next(Duration.ZERO).isEmpty());
                assertEquals(OptionalLong.of(300_000), track.targetBitrate());
                assertEquals(OptionalLong.of(2_400_000), track.senderTarget(good, ""));
                track.dropTargets(congested);
                assertEquals(new LocalTrackEvent.TargetBitrateChanged(Optional.empty(), 2_400_000), events.next(),
                        "a sender that stops sending no longer holds the encoder down");
                assertEquals(OptionalLong.of(2_400_000), track.targetBitrate());
            }
        }

        @Test
        @DisplayName("raise key frame requests, coalesced target bitrates and encoding changes as events")
        void localEvents() throws InterruptedException {
            var track = LocalTrack.video("cam");
            track.requestKeyFrame(Optional.of("h"));
            var sender = new Object();
            track.updateTargetBitrate(sender, Optional.empty(), 400_000);
            track.updateTargetBitrate(sender, Optional.empty(), 500_000);
            track.updateTargetBitrate(sender, Optional.empty(), 500_000);
            try (var events = track.events()) {
                assertEquals(new LocalTrackEvent.KeyFrameRequested(Optional.of("h")), events.next());
                assertEquals(new LocalTrackEvent.TargetBitrateChanged(Optional.empty(), 500_000), events.next(),
                        "the events raised before the first stream are kept, and a newer bitrate replaces an older");
                assertTrue(events.next(Duration.ZERO).isEmpty(), "an unchanged bitrate raises nothing");
                assertEquals(OptionalLong.of(500_000), track.targetBitrate());
                var sink = new RecordingSink(new CopyOnWriteArrayList<>());
                track.attach(sink, com.github.auties00.parley.net.MonotonicClock.system());
                track.encodingChanged(sink, Optional.of("l"), Encoding.ofRid("l"), Optional.empty(), Optional.empty());
                assertEquals(new LocalTrackEvent.EncodingChanged(Optional.of("l"), Encoding.ofRid("l"),
                        Optional.empty(), Optional.empty()),
                        events.next());
                track.stop();
                assertEquals(new LocalTrackEvent.Ended(), events.next());
                assertThrows(NoSuchElementException.class, () -> events.next(Duration.ofMillis(10)));
                assertTrue(events.isEnded());
            }
            assertThrows(IllegalArgumentException.class, () -> LocalTrack.audio("has space"));
        }

        @Test
        @DisplayName("deliver frames, playout outcomes or packets by mode and end cleanly")
        void remoteRead() throws InterruptedException {
            var track = new RemoteTrack("t", MediaKind.AUDIO, RemoteTrackMode.JITTER_BUFFERED, Thread.ofVirtual().factory(),
                    () -> { });
            assertTrue(track.isMuted());
            var frames = track.frames();
            var playout = track.playout();
            track.received();
            track.deliverPlayout(new AudioPlayout.Silence(Duration.ofMillis(20)));
            track.deliverPlayout(new AudioPlayout.Frame(frame(MediaKind.AUDIO), Duration.ofMillis(20)));
            assertFalse(track.isMuted());
            assertEquals(1000, frames.next().rtpTimestamp(), "frames skip the silence");
            assertTrue(frames.next(Duration.ofMillis(5)).isEmpty());
            assertTrue(playout.next() instanceof AudioPlayout.Silence);
            assertTrue(playout.next() instanceof AudioPlayout.Frame);
            assertThrows(InvalidStateException.class, track::packets);
            track.end();
            assertThrows(NoSuchElementException.class, frames::next);
            assertTrue(frames.isEnded());
            var raw = new RemoteTrack("r", MediaKind.VIDEO, RemoteTrackMode.RAW_PACKETS, Thread.ofVirtual().factory(),
                    () -> { });
            assertThrows(InvalidStateException.class, raw::frames);
            assertThrows(InvalidStateException.class, raw::playout);
            assertTrue(raw.packets().next(Duration.ofMillis(5)).isEmpty());
            var video = new RemoteTrack("v", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED, Thread.ofVirtual().factory(),
                    () -> { });
            assertThrows(InvalidStateException.class, video::playout, "only audio has playout outcomes");
        }

        @Test
        @DisplayName("ask for a key frame, at most once a second, when a video frame reader falls behind and loses frames")
        void overflowKeyFrame() throws InterruptedException {
            var requests = new java.util.concurrent.atomic.AtomicInteger();
            var video = new RemoteTrack("v", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED,
                    Thread.ofVirtual().factory(), requests::incrementAndGet);
            try (var frames = video.frames()) {
                assertEquals(0, requests.get(), "the first stream, with nothing dropped, needs no key frame");
                for (var index = 0; index < com.github.auties00.parley.event.EventSource.DEFAULT_CAPACITY; index++) {
                    video.deliverFrame(frame(MediaKind.VIDEO));
                }
                assertEquals(0, requests.get(), "nothing dropped yet");
                video.deliverFrame(frame(MediaKind.VIDEO));
                assertEquals(1, frames.dropped());
                assertEquals(1, requests.get(), "the reader lost a frame");
                for (var index = 0; index < 10; index++) {
                    video.deliverFrame(frame(MediaKind.VIDEO));
                }
                assertEquals(1, requests.get(), "rate limited");
            }
            video.deliverFrame(frame(MediaKind.VIDEO));
        }

        @Test
        @DisplayName("raise mute, unmute and ended events")
        void remoteEvents() throws InterruptedException {
            var track = new RemoteTrack("t", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED, Thread.ofVirtual().factory(),
                    () -> { });
            track.received();
            track.received();
            track.mute();
            track.mute();
            track.received();
            track.end();
            track.end();
            try (var events = track.events()) {
                assertEquals(List.of(new RemoteTrackEvent.Unmuted(), new RemoteTrackEvent.Muted(),
                        new RemoteTrackEvent.Unmuted(), new RemoteTrackEvent.Ended()), events.stream().toList());
            }
            assertTrue(track.isEnded());
            assertTrue(track.isMuted());
        }

        @Test
        @DisplayName("drop the oldest frame when the reader falls behind")
        void overflow() throws InterruptedException {
            var track = new RemoteTrack("t", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED, Thread.ofVirtual().factory(),
                    () -> { });
            try (var frames = track.frames()) {
                for (var index = 0; index < 1030; index++) {
                    track.deliverFrame(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(1), index, false));
                }
                assertEquals(6, frames.dropped());
                assertEquals(6, frames.next().rtpTimestamp());
            }
        }

        @Test
        @DisplayName("forward packets through a forwarded track, counting those written and those no sender takes")
        void forwarded() {
            var a = peer();
            var track = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            var sender = a.pc().addTrack(track, "s");
            var packet = new RemoteTrack.Packet(rtp(), Optional.of("h"), 0, Optional.empty(), Map.of(), true);
            track.write(packet);
            assertEquals(1, track.framesDropped());
            var forwarded = new CopyOnWriteArrayList<FrameSink.Forwarded>();
            sender.setPipeline(new RecordingSink(new CopyOnWriteArrayList<>(), forwarded), sender.layers());
            track.write(packet);
            track.write(rtp());
            assertEquals(2, forwarded.size());
            assertEquals(Optional.of("h"), forwarded.getFirst().rid());
            assertEquals(Optional.of(Map.of()), forwarded.getFirst().extensions());
            assertEquals(Optional.empty(), forwarded.get(1).extensions(), "a raw packet is in the sender's numbering");
            assertEquals(FrameSink.PayloadType.UNNEGOTIATED, forwarded.getFirst().payloadType(),
                    "a received packet without a codec has a payload type the publisher did not negotiate");
            assertEquals(FrameSink.PayloadType.SENDER_NUMBERING, forwarded.get(1).payloadType());
            assertEquals(1, track.framesDropped());
            assertEquals(3, track.framesWritten(), "every packet written counts, the dropped one included");
            var source = a.pc().getStats().all(com.github.auties00.parley.stats.MediaSourceStats.class).getFirst();
            assertTrue(source.frames().isEmpty(), "a forwarded track has packets, not frames");
            assertTrue(source.framesPerSecond().isEmpty());
        }

        @Test
        @DisplayName("count only the media packets written to a forwarded track, closing those without media")
        void forwardedWithoutMedia() {
            var a = peer();
            var track = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            var sender = a.pc().addTrack(track, "s");
            var forwarded = new CopyOnWriteArrayList<FrameSink.Forwarded>();
            sender.setPipeline(new RecordingSink(new CopyOnWriteArrayList<>(), forwarded), sender.layers());
            // FEC or padding the publisher sent: it reaches the reader without media
            track.write(new RemoteTrack.Packet(rtp(), Optional.empty(), 0, Optional.empty(), Map.of(), false));
            track.write(new RemoteTrack.Packet(rtp(), Optional.empty(), 0, Optional.empty(), Map.of(), false));
            track.write(rtp());
            assertEquals(1, forwarded.size(), "a packet without media is not sent");
            assertEquals(1, track.framesWritten(), "a packet without media is not a written packet");
            assertEquals(0, track.framesDropped(), "a packet without media is closed, not dropped");
        }

        @Test
        @DisplayName("raise the key frame requests of the network once per interval and the application's each time")
        void keyFrameRequests() throws Exception {
            var track = LocalTrack.video("camera");
            try (var events = track.events()) {
                for (var index = 0; index < 50; index++) {
                    track.requestKeyFrameFromNetwork(Optional.empty());
                    var event = events.next(index == 0 ? Duration.ofSeconds(1) : Duration.ZERO);
                    if (index == 0) {
                        assertEquals(new LocalTrackEvent.KeyFrameRequested(Optional.empty()), event.orElseThrow());
                    } else {
                        assertTrue(event.isEmpty(), "request " + index + " was raised within the interval");
                    }
                }
                track.requestKeyFrame(Optional.empty());
                assertEquals(new LocalTrackEvent.KeyFrameRequested(Optional.empty()),
                        events.next(Duration.ofSeconds(1)).orElseThrow(), "an application request is never held back");
            }
        }

        static RtpPacket rtp() {
            try {
                var buffer = ByteBuffer.allocate(13);
                buffer.put((byte) 0x80).put((byte) 96).putShort((short) 1).putInt(1000).putInt(42).put((byte) 7);
                return RtpPacket.parse(buffer.flip());
            } catch (RtpFormatException exception) {
                throw new AssertionError(exception);
            }
        }
    }

    /// A pipeline that records what a sender hands it.
    static final class RecordingSink implements FrameSink {
        private final List<EncodedFrame> frames;
        private final List<FrameSink.Forwarded> packets;
        private final RtpSender sender;

        RecordingSink(List<EncodedFrame> frames) {
            this(frames, new CopyOnWriteArrayList<>(), null);
        }

        RecordingSink(List<EncodedFrame> frames, RtpSender sender) {
            this(frames, new CopyOnWriteArrayList<>(), sender);
        }

        RecordingSink(List<EncodedFrame> frames, List<FrameSink.Forwarded> packets) {
            this(frames, packets, null);
        }

        private RecordingSink(List<EncodedFrame> frames, List<FrameSink.Forwarded> packets, RtpSender sender) {
            this.frames = frames;
            this.packets = packets;
            this.sender = sender;
        }

        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid) {
            if (sender != null && !sender.isLayerActive(rid.orElse(""))) {
                return false;
            }
            frames.add(frame);
            return true;
        }

        @Override
        public boolean forward(FrameSink.Forwarded packet) {
            packets.add(packet);
            return true;
        }

        @Override
        public boolean isSending() {
            return true;
        }
    }

    @Nested
    @DisplayName("DTMF")
    class Dtmf {
        @Test
        @DisplayName("refuses tones, invalid ones included, until telephone-event is negotiated")
        void validation() {
            var a = peer();
            var dtmf = a.pc().addTrack(LocalTrack.audio("mic"), List.of()).dtmf().orElseThrow();
            assertFalse(dtmf.canInsertDtmf());
            assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("1"));
            assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("1x"), "the state is checked before the tones");
            assertTrue(a.pc().addTrack(LocalTrack.video("cam"), List.of()).dtmf().isEmpty());
        }

        @Test
        @DisplayName("plays queued tones with clamped durations and raises tone changes")
        void playout() throws InterruptedException {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            Peers.connected(a);
            var dtmf = sender.dtmf().orElseThrow();
            var played = new CopyOnWriteArrayList<String>();
            var done = new CountDownLatch(1);
            dtmf.setSink((tone, duration) -> played.add(tone + ":" + duration.toMillis()));
            try (var events = dtmf.events()) {
                dtmf.insertDtmf("1a", Duration.ofMillis(10), Duration.ofMillis(1));
                var changes = new ArrayList<Optional<Character>>();
                while (true) {
                    var change = events.next(Duration.ofSeconds(5)).orElseThrow();
                    changes.add(change.tone());
                    if (change.tone().isEmpty()) {
                        done.countDown();
                        break;
                    }
                }
                assertTrue(done.await(1, TimeUnit.SECONDS));
                assertEquals(List.of(Optional.of('1'), Optional.of('A'), Optional.empty()), changes);
            }
            assertEquals(List.of("1:40", "A:40"), played, "durations are raised to 40 ms");
            assertEquals("", dtmf.toneBuffer());
        }
    }

    @Nested
    @DisplayName("events and states")
    class States {
        @Test
        @DisplayName("aggregate ICE and DTLS states into the connection state")
        void aggregate() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var transport = a.backend().last().transports().getFirst().id();
            var listener = a.backend().listener;
            assertEquals(PeerConnectionState.NEW, a.pc().connectionState());
            listener.onIceState(transport, IceTransportState.CHECKING);
            assertEquals(PeerConnectionState.CONNECTING, a.pc().connectionState());
            assertEquals(IceTransportState.CHECKING, a.pc().iceConnectionState());
            listener.onIceState(transport, IceTransportState.CONNECTED);
            listener.onDtlsState(transport, DtlsState.CONNECTING);
            assertEquals(PeerConnectionState.CONNECTING, a.pc().connectionState());
            listener.onDtlsState(transport, DtlsState.CONNECTED);
            assertEquals(PeerConnectionState.CONNECTED, a.pc().connectionState());
            listener.onIceState(transport, IceTransportState.DISCONNECTED);
            assertEquals(PeerConnectionState.DISCONNECTED, a.pc().connectionState());
            listener.onDtlsState(transport, DtlsState.FAILED);
            assertEquals(PeerConnectionState.FAILED, a.pc().connectionState());
            var changes = a.drain().stream().filter(PeerConnectionEvent.ConnectionStateChanged.class::isInstance)
                    .map(event -> ((PeerConnectionEvent.ConnectionStateChanged) event).state()).toList();
            assertEquals(List.of(PeerConnectionState.CONNECTING, PeerConnectionState.CONNECTED,
                    PeerConnectionState.DISCONNECTED, PeerConnectionState.FAILED), changes);
            listener.onIceState("unknown", IceTransportState.FAILED);
            listener.onGatheringState(transport, IceGatheringState.GATHERING);
            assertEquals(IceGatheringState.GATHERING, a.pc().iceGatheringState());
        }

        @Test
        @DisplayName("deliver events to listeners in order until they are closed")
        void listeners() throws Exception {
            var a = peer();
            var received = new CopyOnWriteArrayList<PeerConnectionEvent>();
            var latch = new CountDownLatch(2);
            var subscription = a.pc().addListener(event -> {
                received.add(event);
                latch.countDown();
            });
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().setLocalDescription(a.pc().createOffer());
            assertTrue(latch.await(5, TimeUnit.SECONDS));
            assertTrue(received.getFirst() instanceof PeerConnectionEvent.NegotiationNeeded);
            assertEquals(new PeerConnectionEvent.SignalingStateChanged(SignalingState.HAVE_LOCAL_OFFER),
                    received.get(1));
            subscription.close();
            subscription.close();
        }

        @Test
        @DisplayName("end an event stream's iteration when the connection closes")
        void iteration() throws InterruptedException {
            var a = peer();
            var collected = new CopyOnWriteArrayList<PeerConnectionEvent>();
            var thread = Thread.ofVirtual().start(() -> {
                try (var events = a.pc().events()) {
                    for (var event : events) {
                        collected.add(event);
                    }
                }
            });
            Thread.sleep(50);
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().close();
            thread.join(5000);
            assertFalse(thread.isAlive());
            assertEquals(new PeerConnectionEvent.SignalingStateChanged(SignalingState.CLOSED), collected.getLast());
        }
    }

    @Nested
    @DisplayName("configuration")
    class ConfigurationTests {
        @Test
        @DisplayName("lets the ICE servers and policy change and nothing fixed")
        void setConfiguration() {
            var a = peer();
            var configuration = a.pc().getConfiguration();
            a.pc().setConfiguration(configuration.toBuilder().iceTransportPolicy(IceTransportPolicy.RELAY)
                    .threadFactory(configuration.threadFactory()).clock(configuration.clock()).build());
            assertEquals(IceTransportPolicy.RELAY, a.pc().getConfiguration().iceTransportPolicy());
            assertEquals(IceTransportPolicy.RELAY, a.backend().configuration.iceTransportPolicy(),
                    "the new configuration reaches the transports");
            var updated = a.pc().getConfiguration().toBuilder()
                    .hostCandidatePolicy(com.github.auties00.parley.ice.HostCandidatePolicy.MDNS)
                    .bitrates(new Bitrates(50_000, 400_000, 2_000_000)).handshakeTimeout(Duration.ofSeconds(7))
                    .build();
            a.pc().setConfiguration(updated);
            assertEquals(updated, a.backend().configuration);
            assertThrows(InvalidModificationException.class, () -> a.pc().setConfiguration(a.pc()
                    .getConfiguration().toBuilder().bundlePolicy(BundlePolicy.MAX_BUNDLE).build()));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().setLocalDescription(a.pc().createOffer());
            assertThrows(InvalidModificationException.class, () -> a.pc().setConfiguration(a.pc()
                    .getConfiguration().toBuilder().iceCandidatePoolSize(4).build()));
        }

        @Test
        @DisplayName("takes a configuration built afresh with a new JDK network stack and lower-cased codec types")
        void setConfigurationRebuilt() {
            var threads = Thread.ofVirtual().factory();
            var codecs = List.of(com.github.auties00.parley.media.Codec.opus(),
                    com.github.auties00.parley.media.Codec.of("video/VP8", 90000));
            var a = peer(builder -> builder.networkStack(com.github.auties00.parley.net.NetworkStack.system(threads))
                    .threadFactory(threads).codecs(codecs));
            var servers = List.of(com.github.auties00.parley.ice.IceServer.of("stun:stun.example.org"));
            a.pc().setConfiguration(Configuration.builder()
                    .networkStack(com.github.auties00.parley.net.NetworkStack.system(threads)).threadFactory(threads)
                    .codecs(List.of(com.github.auties00.parley.media.Codec.of("AUDIO/OPUS", 48000, 2),
                            com.github.auties00.parley.media.Codec.of("video/vp8", 90000)))
                    .iceServers(servers).build());
            assertEquals(servers, a.pc().getConfiguration().iceServers());
            assertThrows(InvalidModificationException.class, () -> a.pc().setConfiguration(Configuration.builder()
                    .networkStack(com.github.auties00.parley.net.NetworkStack.system(Thread.ofVirtual().factory()))
                    .threadFactory(threads).codecs(codecs).build()), "another thread factory is another stack");
        }

        @Test
        @DisplayName("takes a configuration built afresh without certificates on a connection created with some")
        void setConfigurationKeepsCertificates() {
            var threads = Thread.ofVirtual().factory();
            var stack = com.github.auties00.parley.net.NetworkStack.system(threads);
            var certificates = List.of(com.github.auties00.parley.dtls.DtlsCertificate.generateEcdsa());
            var a = peer(builder -> builder.networkStack(stack).threadFactory(threads).certificates(certificates));
            var servers = List.of(com.github.auties00.parley.ice.IceServer.of("stun:stun.example.org"));
            a.pc().setConfiguration(Configuration.builder().networkStack(stack).threadFactory(threads)
                    .iceServers(servers).build());
            assertEquals(servers, a.pc().getConfiguration().iceServers());
            assertEquals(certificates, a.pc().getConfiguration().certificates(), "an empty list keeps them");
            assertEquals(certificates, a.backend().configuration.certificates());
            a.pc().setConfiguration(Configuration.builder().networkStack(stack).threadFactory(threads)
                    .certificates(certificates).build());
            assertTrue(a.pc().getConfiguration().iceServers().isEmpty());
            var other = List.of(com.github.auties00.parley.dtls.DtlsCertificate.generateEcdsa());
            assertThrows(InvalidModificationException.class, () -> a.pc().setConfiguration(Configuration.builder()
                    .networkStack(stack).threadFactory(threads).certificates(other).build()));
        }

        @Test
        @DisplayName("gathers the candidate pool before the first local description, which signals its candidates")
        void candidatePool() throws Exception {
            var binds = new java.util.concurrent.atomic.AtomicInteger();
            var stack = countingBinds(new LoopbackStack(), binds);
            try (var pc = PeerConnection.create(Configuration.builder().loopbackCandidates(true).tcpCandidates(false)
                    .networkStack(stack).iceCandidatePoolSize(1).build())) {
                awaitPositive(binds);
                assertTrue(binds.get() > 0, "the pool gathers before any description");
                var pooledBinds = binds.get();
                var events = pc.events();
                pc.createDataChannel("x");
                pc.setLocalDescription(pc.createOffer());
                var candidates = new ArrayList<IceCandidateInit>();
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (System.nanoTime() < deadline) {
                    var event = events.next(Duration.ofMillis(200));
                    if (event.isPresent() && event.get() instanceof PeerConnectionEvent.IceCandidateGathered gathered
                            && !gathered.candidate().isEndOfCandidates()) {
                        candidates.add(gathered.candidate());
                    }
                    if (event.isPresent() && event.get() instanceof PeerConnectionEvent.EndOfCandidates) {
                        break;
                    }
                }
                assertFalse(candidates.isEmpty(), "the pooled candidates are signaled");
                var ufrag = com.github.auties00.parley.sdp.SessionDescription.parse(pc.localDescription()
                        .orElseThrow().sdp()).media().getFirst()
                        .attribute(com.github.auties00.parley.sdp.SdpAttribute.IceUfrag.class).orElseThrow().ufrag();
                assertTrue(candidates.stream().allMatch(candidate -> candidate.usernameFragment()
                        .equals(Optional.of(ufrag))), "with the description's username fragment");
                assertEquals(pooledBinds, binds.get(), "the transport took the pooled agent and its sockets");
            }
            binds.set(0);
            try (var pc = PeerConnection.create(Configuration.builder().loopbackCandidates(true).tcpCandidates(false)
                    .networkStack(stack).build())) {
                Thread.sleep(200);
                assertEquals(0, binds.get(), "no pool, nothing gathered");
                pc.setConfiguration(pc.getConfiguration().toBuilder().iceCandidatePoolSize(1).build());
                awaitPositive(binds);
                assertTrue(binds.get() > 0, "a pool size set before the first description starts the pool");
            }
        }

        /// {@return `stack` with each UDP bind counted in `binds`}
        private static com.github.auties00.parley.net.NetworkStack countingBinds(
                com.github.auties00.parley.net.NetworkStack stack, java.util.concurrent.atomic.AtomicInteger binds) {
            return new com.github.auties00.parley.net.NetworkStack() {
                @Override
                public com.github.auties00.parley.net.DatagramEndpoint bindUdp(java.net.InetSocketAddress local)
                        throws java.io.IOException {
                    binds.incrementAndGet();
                    return stack.bindUdp(local);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTcp(java.net.InetSocketAddress remote,
                                                                                 Duration timeout)
                        throws java.io.IOException {
                    return stack.connectTcp(remote, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTls(java.net.InetSocketAddress remote,
                                                                                 String serverName, Duration timeout)
                        throws java.io.IOException {
                    return stack.connectTls(remote, serverName, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamListener listenTcp(java.net.InetSocketAddress local)
                        throws java.io.IOException {
                    return stack.listenTcp(local);
                }

                @Override
                public List<com.github.auties00.parley.net.NetworkInterfaceAddress> interfaceAddresses()
                        throws java.io.IOException {
                    return stack.interfaceAddresses();
                }

                @Override
                public List<java.net.InetAddress> resolve(String hostName) throws java.io.IOException {
                    return stack.resolve(hostName);
                }

                @Override
                public java.util.concurrent.ThreadFactory threadFactory() {
                    return stack.threadFactory();
                }
            };
        }

        /// Waits up to five seconds for `counter` to become positive.
        private static void awaitPositive(java.util.concurrent.atomic.AtomicInteger counter)
                throws InterruptedException {
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (counter.get() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
        }

        @Test
        @DisplayName("validates its ranges")
        void validation() {
            assertThrows(IllegalArgumentException.class, () -> Configuration.builder().iceCandidatePoolSize(256)
                    .build());
            assertThrows(IllegalArgumentException.class, () -> new Bitrates(10, 5, 20));
            assertThrows(IllegalArgumentException.class, () -> new Bitrates(0, 0, 0));
            assertEquals(new Bitrates(1, 2, 3), Configuration.builder().bitrates(new Bitrates(1, 2, 3)).build()
                    .bitrates());
            assertThrows(IllegalArgumentException.class, () -> Configuration.builder().codecs(List.of()).build());
        }

        @Test
        @DisplayName("refuses an ICE-lite configuration that could signal no candidate: RELAY or no host candidates")
        void liteWithoutCandidates() {
            assertThrows(IllegalArgumentException.class, () -> Configuration.builder().iceLite(true)
                    .iceTransportPolicy(IceTransportPolicy.RELAY)
                    .iceServers(com.github.auties00.parley.ice.IceServer.of("turn:turn.example.org:3478", "u", "p"))
                    .build());
            assertThrows(IllegalArgumentException.class, () -> Configuration.builder().iceLite(true)
                    .hostCandidatePolicy(com.github.auties00.parley.ice.HostCandidatePolicy.NONE).build());
            assertTrue(Configuration.builder().iceLite(true)
                    .hostCandidatePolicy(com.github.auties00.parley.ice.HostCandidatePolicy.MDNS).build().iceLite());
            assertEquals(IceTransportPolicy.RELAY, Configuration.builder().iceTransportPolicy(IceTransportPolicy.RELAY)
                    .build().iceTransportPolicy());
        }

        @Test
        @DisplayName("refuses a negotiated data channel id already in use with an OperationError")
        void negotiatedIdInUse() {
            try (var pc = PeerConnection.create(Configuration.builder()
                    .loopbackCandidates(true)
                    .tcpCandidates(false)
                    .networkStack(new LoopbackStack())
                    .build())) {
                var init = com.github.auties00.parley.datachannel.DataChannelInit.reliable().withNegotiatedId(3);
                pc.createDataChannel("first", init);
                assertThrows(OperationErrorException.class, () -> pc.createDataChannel("second", init));
            }
        }

        @Test
        @DisplayName("reports a closed channel on every statistics call and keeps a bounded number of them")
        void closedChannelStatistics() {
            try (var pc = PeerConnection.create(Configuration.builder()
                    .loopbackCandidates(true)
                    .tcpCandidates(false)
                    .networkStack(new LoopbackStack())
                    .build())) {
                pc.createDataChannel("x").close();
                assertEquals(1, pc.getStats().all(com.github.auties00.parley.stats.DataChannelStats.class).size());
                assertEquals(1, pc.getStats().all(com.github.auties00.parley.stats.DataChannelStats.class).size(),
                        "a second call still reports it");
                for (var index = 0; index < TransportBackend.MAX_CLOSED_CHANNELS + 10; index++) {
                    pc.createDataChannel("churn").close();
                }
                var report = pc.getStats().all(com.github.auties00.parley.stats.DataChannelStats.class);
                assertEquals(TransportBackend.MAX_CLOSED_CHANNELS, report.size(), "the oldest closed channels go");
                assertTrue(report.stream().allMatch(stats -> stats.label().equals("churn")));
            }
        }

        @Test
        @DisplayName("validates data channel options")
        void dataChannelOptions() {
            var a = peer();
            assertThrows(IllegalArgumentException.class, () -> a.pc().createDataChannel("x",
                    new com.github.auties00.parley.datachannel.DataChannelInit(true, OptionalInt.of(1),
                            Optional.of(Duration.ofSeconds(1)), "", false, OptionalInt.empty(),
                            com.github.auties00.parley.media.Priority.LOW)));
            assertThrows(IllegalArgumentException.class, () -> a.pc().createDataChannel("x",
                    new com.github.auties00.parley.datachannel.DataChannelInit(true, OptionalInt.empty(),
                            Optional.empty(), "", true, OptionalInt.empty(),
                            com.github.auties00.parley.media.Priority.LOW)));
            // 21,846 unpaired surrogates are 21,846 bytes to the JDK encoder but 65,538 sent as U+FFFD
            assertThrows(IllegalArgumentException.class, () -> a.pc().createDataChannel("\ud800".repeat(21_846)));
        }

        @Test
        @DisplayName("documents every exception the default-options data channel overload throws")
        void defaultChannelExceptions() throws java.io.IOException {
            var a = peer();
            a.pc().createDataChannel("x".repeat(65535));
            assertThrows(IllegalArgumentException.class, () -> a.pc().createDataChannel("x".repeat(65536)));
            var source = java.nio.file.Files.readString(java.nio.file.Path.of("src", "main", "java", "com", "github",
                    "auties00", "parley", "peer", "PeerConnection.java")).replace("\r\n", "\n");
            // the doc comment of the one-argument overload: from the end of the member before it to its declaration
            var end = source.indexOf("public DataChannel createDataChannel(String label) {");
            var start = source.lastIndexOf("    }\n", end);
            var doc = source.substring(start, end);
            for (var thrown : List.of("IllegalArgumentException", "InvalidStateException", "OperationErrorException")) {
                assertTrue(doc.matches("(?s).*/// @throws " + thrown + "\\s.*"), thrown + " is not documented:\n" + doc);
            }
        }
    }

    @Nested
    @DisplayName("threading contract")
    class ThreadingContract {
        @Test
        @DisplayName("documents that the two public builders are not safe for concurrent use")
        void buildersNotConcurrent() throws java.io.IOException {
            var directory = java.nio.file.Path.of("src", "main", "java", "com", "github", "auties00", "parley", "peer");
            var packageInfo = java.nio.file.Files.readString(directory.resolve("package-info.java"))
                    .replace("\r\n", "\n");
            assertFalse(packageInfo.contains("/// Every public method is safe for concurrent use."),
                    "the package promises every public method is thread-safe");
            for (var file : List.of("Configuration.java", "TransceiverInit.java")) {
                var source = java.nio.file.Files.readString(directory.resolve(file)).replace("\r\n", "\n");
                var end = source.indexOf("public static final class Builder {");
                var doc = source.substring(source.lastIndexOf("    }\n", end), end);
                assertTrue(doc.contains("not safe for concurrent use"), file + " builder says nothing:\n" + doc);
            }
        }
    }

    @Nested
    @DisplayName("statistics")
    class Statistics {
        static TransportStats transport(String id) {
            return new TransportStats(id, Instant.EPOCH, 0, 0, 0, 0, TransportStats.IceRole.CONTROLLING,
                    Optional.empty(), IceTransportState.CONNECTED, DtlsState.CONNECTED,
                    Optional.empty(), 0, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), java.util.OptionalLong.empty(),
                    java.util.OptionalLong.empty());
        }

        static OutboundRtpStreamStats outbound(String id, long ssrc, String transportId) {
            return new OutboundRtpStreamStats(id, Instant.EPOCH, ssrc, MediaKind.AUDIO, transportId, Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), OptionalInt.empty(), 1, 2, 3, 0, 0,
                    OptionalLong.empty(), OptionalLong.empty(), 0, OptionalLong.empty(), OptionalLong.empty(),
                    OptionalLong.empty(), OptionalInt.empty(), OptionalInt.empty(), OptionalDouble.empty(), 0, OptionalLong.empty(),
                    OptionalLong.empty(), true, Optional.empty(), Optional.empty(), java.util.Map.of(), OptionalLong.empty(),
                    OptionalLong.empty(), OptionalLong.empty(), OptionalDouble.empty(), OptionalLong.empty(),
                    Optional.empty());
        }

        @Test
        @DisplayName("report the peer-connection object and select one sender's objects")
        void selection() {
            var a = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var ssrc = sender.layers().getFirst().ssrc();
            a.backend().statistics.addAll(List.<RtcStats>of(transport("T0"), transport("T1"),
                    outbound("OT1", ssrc, "T0"), outbound("OT2", ssrc + 1, "T1")));
            var all = a.pc().getStats();
            assertEquals(6, all.size());
            assertEquals(1, all.all(PeerConnectionStats.class).size());
            assertEquals(1, all.all(com.github.auties00.parley.stats.MediaSourceStats.class).size(),
                    "the attached track has a source before negotiation");
            var selected = sender.getStats();
            assertEquals(List.of("OT1", "T0"), selected.stream(RtcStats.class).map(RtcStats::id).toList());
            assertTrue(a.pc().getReceivers().getFirst().getStats().stream(InboundRtpStreamStats.class).findAny()
                    .isEmpty());
        }
    }
}
