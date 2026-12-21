package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.OpusRtpProfile;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatRegistry;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.AudioLevel;
import com.github.auties00.parley.rtp.extension.FrameCounter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionRegistry;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.RtcpPacketDecoder;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.transport.CustomRtpTransport;
import com.github.auties00.parley.transport.RtpTransportStatistics;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Composes every extension point of the RTP session in one call between two [RtpSession]s over an in-memory datagram
/// pair, with no SDP: an application's own [CustomRtpTransport], streams bound by SSRC alone, a private
/// [ExtensionLayout] with a custom header extension decoded through its registry, a [SendTimeStamper], a constant
/// extension block, a raw stream with its raw route, custom payload formats from a [PayloadFormatRegistry] and Opus on
/// a 16 kHz clock, frame and packet transforms on both sides, custom RTCP decoded through an [RtcpCodecRegistry], a
/// PLI with extra FCI, an [RtcpReportContributor], a custom [RtcpIntervalPolicy], per-source compounds with standalone
/// feedback, and [TransportFeedbackObserver#onRtcp(RtcpPacket, long)].
///
/// The sessions run on real time; the playout buffer and the frame assembler run on a clock the test moves, so their
/// outcomes do not depend on the host's speed.
@Timeout(60)
@DisplayName("RTP session with every extension point composed")
class ExtensionPointsCompositionTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final long WAIT_NANOS = Duration.ofSeconds(15).toNanos();

    /// The private one-byte profile every packet carries, with the extension bit on every packet.
    private static final ExtensionLayout LAYOUT = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE)
            .withAlwaysWriteExtension(true);
    private static final URI STAMP_URI = URI.create("urn:example:params:rtp-hdrext:send-micros");
    /// One element, id 3 and value `01`, under the private profile.
    private static final String CONSTANT_BLOCK = "debe000130010000";

    private static final long VIDEO_SSRC = 0x1000;
    private static final long VIDEO_RTX_SSRC = 0x1001;
    private static final long SPEECH_SSRC = 0x2000;
    private static final long OPUS_SSRC = 0x3000;
    private static final long RAW_SSRC = 0x4000;
    private static final long PEER_SSRC = 0xB0B0;
    /// Outside 64..95, which RFC 5761 keeps apart from the RTCP packet types when the marker bit is set.
    private static final int RAW_PAYLOAD_TYPE = 101;
    private static final byte OPUS_TOC_20_MS = (byte) 0xF8;
    private static final int FRAMES = 10;

    private static final int HINT = RtcpCodecRegistry.identifier("HINT");

    private static final PayloadFormatRegistry FORMATS = PayloadFormatRegistry.builder()
            .register(CustomFormats.SPEECH, CustomFormats.SpeechFormat::new)
            .register(CustomFormats.CHUNK, CustomFormats.ChunkFormat::new)
            .build();

    /// Application-layer feedback a contributor adds to every regular report, carrying the report count.
    record Hint(long senderSsrc, int report) implements CustomRtcp {
        static final RtcpPacketDecoder<Hint> DECODER = (packet, offset, length) -> new Hint(
                packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 16));

        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x8F << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc).putInt(0)
                    .putInt(HINT).putInt(report);
            return 20;
        }
    }

    /// Adds a [Hint] to every regular report, in place.
    static final class HintContributor implements RtcpReportContributor {
        private final AtomicLong current = new AtomicLong();

        @Override
        public int encodedLength(long nowNanos, long reportCount) {
            current.set(reportCount);
            return 20;
        }

        @Override
        public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
            new Hint(senderSsrc, (int) current.get()).writeTo(buffer.duplicate().position(offset));
        }
    }

    /// Writes the send time in microseconds into a four-byte element, recording whether each stamp was for a
    /// retransmission.
    static final class MicrosStamper implements SendTimeStamper {
        final List<Boolean> retransmissions = new CopyOnWriteArrayList<>();

        @Override
        public int reservedLength(boolean frameStart, boolean keyFrame) {
            return 4;
        }

        @Override
        public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
                          boolean retransmission) {
            packet.putInt(offset, (int) Math.max(1, sendNanos / 1_000));
            retransmissions.add(retransmission);
        }
    }

    /// Records the RTCP packets the observer is handed.
    static final class RtcpObserver implements TransportFeedbackObserver {
        final List<RtcpPacket> packets = new CopyOnWriteArrayList<>();

        @Override
        public void onPacketSent(SentPacket packet) {
        }

        @Override
        public void onTransportFeedback(com.github.auties00.parley.rtp.rtcp.TransportFeedback feedback,
                                        long arrivalNanos) {
        }

        @Override
        public void onRemb(com.github.auties00.parley.rtp.rtcp.Remb remb, long arrivalNanos) {
        }

        @Override
        public void onReceptionReports(List<com.github.auties00.parley.rtp.rtcp.ReceptionReport> reports,
                                       long rttNanos, long arrivalNanos) {
        }

        @Override
        public void onRtcp(RtcpPacket packet, long arrivalNanos) {
            packets.add(packet);
        }
    }

    /// A monotonic clock the test moves, readable from any thread.
    static final class SteppedClock implements MonotonicClock {
        private final AtomicLong nanos = new AtomicLong(1_000_000_000L);

        @Override
        public long nanos() {
            return nanos.get();
        }

        void advanceMillis(long millis) {
            nanos.addAndGet(millis * 1_000_000L);
        }
    }

    /// An application's own transport over one end of a datagram link: it masks every byte after the twelfth and
    /// appends a two-byte checksum, in place when the buffer is writable with room for it, and records the RTCP it
    /// sends and receives before protection and after it is removed.
    static final class TrailerTransport implements CustomRtpTransport {
        static final int TRAILER = 2;
        private static final byte MASK = 0x6B;

        private final MemoryLink.Endpoint path;
        private final Set<Long> retired = ConcurrentHashMap.newKeySet();
        private final AtomicLong rtpSent = new AtomicLong();
        private final AtomicLong rtcpSent = new AtomicLong();
        private final AtomicLong rtpReceived = new AtomicLong();
        private final AtomicLong rtcpReceived = new AtomicLong();
        private final AtomicLong failures = new AtomicLong();
        final List<byte[]> rtcpOut = new CopyOnWriteArrayList<>();
        final List<byte[]> rtcpIn = new CopyOnWriteArrayList<>();
        private volatile PacketReceiver rtpReceiver = (_, _) -> { };
        private volatile PacketReceiver rtcpReceiver = (_, _) -> { };
        private volatile boolean closed;

        TrailerTransport(MemoryLink.Endpoint path) {
            this.path = path;
            path.setReceiver(this::onDatagram);
        }

        @Override
        public void sendRtp(ByteBuffer plainRtp) throws IOException {
            send(plainRtp, false, rtpSent);
        }

        @Override
        public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
            send(plainRtp, true, rtpSent);
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
            rtcpOut.add(bytes(plainCompoundRtcp));
            send(plainCompoundRtcp, false, rtcpSent);
        }

        private void send(ByteBuffer plain, boolean retained, AtomicLong counter) throws IOException {
            if (closed) {
                throw new ClosedChannelException();
            }
            if (plain.remaining() >= 12 && (plain.get(plain.position() + 1) & 0xFF) < 192
                    && retired.contains(plain.getInt(plain.position() + 8) & 0xFFFFFFFFL)) {
                throw new IOException("retired SSRC");
            }
            var start = plain.position();
            var length = plain.remaining();
            ByteBuffer wire;
            if (!retained && !plain.isReadOnly() && plain.capacity() - plain.limit() >= TRAILER) {
                wire = plain.duplicate().limit(plain.limit() + TRAILER);
            } else {
                wire = ByteBuffer.allocate(length + TRAILER).put(0, plain, start, length);
                start = 0;
            }
            for (var index = start + 12; index < start + length; index++) {
                wire.put(index, (byte) (wire.get(index) ^ MASK));
            }
            wire.putShort(start + length, checksum(wire, start, length));
            path.send(wire.duplicate().position(start).limit(start + length + TRAILER));
            counter.incrementAndGet();
        }

        private static short checksum(ByteBuffer buffer, int from, int length) {
            var sum = 0xA55A;
            for (var index = from; index < from + length; index++) {
                sum = (sum * 31 + (buffer.get(index) & 0xFF)) & 0xFFFF;
            }
            return (short) sum;
        }

        private void onDatagram(ByteBuffer datagram, long arrivalNanos) {
            var buffer = datagram.isReadOnly() ? ByteBuffer.wrap(bytes(datagram)) : datagram;
            var from = buffer.position();
            var length = buffer.remaining() - TRAILER;
            if (closed || length < 8 || buffer.getShort(from + length) != checksum(buffer, from, length)) {
                failures.incrementAndGet();
                return;
            }
            for (var index = from + 12; index < from + length; index++) {
                buffer.put(index, (byte) (buffer.get(index) ^ MASK));
            }
            buffer.limit(from + length);
            var type = buffer.get(from + 1) & 0xFF;
            if (type >= 192 && type <= 223) {
                rtcpReceived.incrementAndGet();
                rtcpIn.add(bytes(buffer));
                rtcpReceiver.receive(buffer, arrivalNanos);
            } else {
                rtpReceived.incrementAndGet();
                rtpReceiver.receive(buffer, arrivalNanos);
            }
        }

        @Override
        public void setRtpReceiver(PacketReceiver receiver) {
            this.rtpReceiver = receiver;
        }

        @Override
        public void setRtcpReceiver(PacketReceiver receiver) {
            this.rtcpReceiver = receiver;
        }

        @Override
        public void retireSendSource(long ssrc) {
            retired.add(ssrc);
        }

        @Override
        public int protectionOverhead() {
            return TRAILER;
        }

        @Override
        public RtpTransportStatistics statistics() {
            return new RtpTransportStatistics(Optional.empty(), rtpSent.get(), 0, rtcpSent.get(), 0,
                    rtpReceived.get(), 0, rtcpReceived.get(), 0, failures.get(), 0, 0, 0);
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    private static List<List<RtcpPacket>> compounds(List<byte[]> datagrams, RtcpCodecRegistry registry)
            throws Exception {
        var out = new ArrayList<List<RtcpPacket>>();
        for (var datagram : datagrams) {
            out.add(RtcpPacket.parseCompound(ByteBuffer.wrap(datagram), registry));
        }
        return out;
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + WAIT_NANOS;
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, "timed out waiting for " + what);
            Thread.sleep(5);
        }
    }

    /// {@return `packetizer` with one extension added to every payload it makes}
    private static Packetizer adding(Packetizer packetizer, URI uri, java.util.function.Function<EncodedFrame,
            ByteBuffer> value) {
        return frame -> {
            var extension = value.apply(frame);
            var payloads = new ArrayList<PacketizedPayload>();
            for (var payload : packetizer.packetize(frame)) {
                payloads.add(new PacketizedPayload(payload.header(), payload.body(), payload.marker(),
                        Map.of(uri, extension.duplicate())));
            }
            return payloads;
        };
    }

    @Test
    @DisplayName("carries custom formats, extensions, transforms and RTCP over a custom transport, bound by SSRC")
    void composed() throws Exception {
        var counterCodec = new FrameCounter.Codec();
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.AUDIO_LEVEL, 4, STAMP_URI,
                        5, FrameCounter.URI))
                .withLayout(LAYOUT)
                .withRegistry(HeaderExtensionRegistry.of(counterCodec))
                .withStampedUri(STAMP_URI);
        var constant = HeaderExtensionMap.of(Map.of(3, HeaderExtensionUris.AUDIO_LEVEL)).withLayout(LAYOUT)
                .withConstantExtension(ByteBuffer.wrap(HEX.parseHex(CONSTANT_BLOCK)));
        var rtcpCodecs = RtcpCodecRegistry.builder()
                .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, RtcpCodecRegistry.identifier("KEYQ"),
                        CustomRtcpSessionTest.KeyRequest.DECODER)
                .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, HINT, Hint.DECODER)
                .build();
        var intervals = new AtomicInteger();
        var members = new AtomicInteger();
        RtcpIntervalPolicy every100ms = context -> {
            intervals.incrementAndGet();
            members.accumulateAndGet(context.members(), Math::max);
            return Duration.ofMillis(100).toNanos();
        };
        var rtcp = RtcpConfig.webrtc().withIntervalPolicy(every100ms)
                .withCompoundPolicy(RtcpCompoundPolicy.perSource().withStandaloneFeedback(true));

        var link = new MemoryLink();
        var leftTransport = new TrailerTransport(link.left);
        var rightTransport = new TrailerTransport(link.right);
        var leftObserver = new RtcpObserver();
        var rightObserver = new RtcpObserver();
        var left = RtpSession.builder(leftTransport).collisionPolicy(CollisionPolicy.fixedSsrcs())
                .extensions(extensions).rtcp(rtcp).rtcpCodecs(rtcpCodecs).reportContributor(new HintContributor())
                .feedbackObserver(leftObserver).build();
        var right = RtpSession.builder(rightTransport).collisionPolicy(CollisionPolicy.fixedSsrcs())
                .localSsrc(PEER_SSRC).extensions(extensions).rtcp(rtcp).rtcpCodecs(rtcpCodecs)
                .feedbackObserver(rightObserver).build();
        var clock = new SteppedClock();
        try {
            // Video: a custom format with its own payload header, sealed per frame, a custom element on every packet
            // and a stamped send time, retransmitted over RTX after one loss
            var chunkFormat = PayloadFormat.of(Codec.of(CustomFormats.CHUNK, 90_000), FORMATS);
            var stamper = new MicrosStamper();
            var keyFrameRequests = new CopyOnWriteArrayList<KeyFrameRequest>();
            var video = left.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000).extensions(extensions)
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).rtx(VIDEO_RTX_SSRC, 97)
                    .stamper(stamper).keyFrameRequestListener(keyFrameRequests::add).build());
            video.setFrameTransform(new CustomFormats.Seal());
            var assembler = VideoFrameAssembler.create(chunkFormat, VideoAssemblerConfig.defaults().withClock(clock),
                    FeedbackSink.NONE);
            assembler.setFrameTransform(new CustomFormats.Open());
            var counters = new CopyOnWriteArrayList<Integer>();
            var unstamped = new AtomicInteger();
            var videoReceive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .rtxSsrc(VIDEO_RTX_SSRC).rtxPayloadType(97, 96).extensions(extensions)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            videoReceive.setPacketReceiver(packet -> {
                try {
                    extensions.decode(packet, FrameCounter.URI)
                            .ifPresent(value -> counters.add(((FrameCounter) value).value()));
                } catch (com.github.auties00.parley.rtp.RtpFormatException exception) {
                    throw new AssertionError(exception);
                }
                if (packet.extensionCount() == 0 || packet.extensionId(0) != 4
                        || packet.extensionValue(0).getInt(0) == 0) {
                    unstamped.incrementAndGet();
                }
                assembler.insert(packet, clock.nanos());
            });
            var videoPackets = new AtomicInteger();
            var dropped = new AtomicBoolean();
            link.left.dropFilter = datagram -> (datagram[1] & 0x7F) == 96
                    && ByteBuffer.wrap(datagram).getInt(8) == VIDEO_SSRC
                    && videoPackets.incrementAndGet() == 5 && dropped.compareAndSet(false, true);
            var videoPacketizer = adding(chunkFormat.packetizer(), FrameCounter.URI,
                    frame -> new FrameCounter((int) (frame.rtpTimestamp() / 3_000)).encode());

            // Speech: a custom audio format sealed per packet, with an audio level under the private profile that the
            // playout buffer reads after opening it
            var speechFormat = PayloadFormat.of(Codec.of(CustomFormats.SPEECH, 16_000), FORMATS);
            var speech = left.createSendStream(SendStreamConfig.bySsrc(SPEECH_SSRC, 120, 16_000)
                    .extensions(extensions).build());
            speech.setPacketTransform(new CustomFormats.Seal());
            var speechBuffer = AudioPlayoutBuffer.create(speechFormat, AudioPlayoutConfig.defaults().withClock(clock)
                    .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1))
                    .withDepacketizer(DepacketizerConfig.none().withAudioLevelExtensionId(1)));
            speechBuffer.setFrameTransform(new CustomFormats.Open());
            var speechInserted = new AtomicInteger();
            var speechReceive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(SPEECH_SSRC, 120, 16_000)
                    .extensions(extensions).build());
            speechReceive.setPacketReceiver(packet -> {
                speechBuffer.insert(packet, clock.nanos());
                speechInserted.incrementAndGet();
            });
            var speechPacketizer = adding(speechFormat.packetizer(), HeaderExtensionUris.AUDIO_LEVEL,
                    _ -> new AudioLevel(false, 30).encode());

            // Opus on a 16 kHz clock with a constant extension block, sealed per packet and opened by the receive
            // stream before the playout buffer
            var opusProfile = OpusRtpProfile.of(16_000, 1);
            var opusFormat = OpusFormat.of(Codec.of("audio/opus", 16_000, 1), opusProfile);
            var opus = left.createSendStream(SendStreamConfig.bySsrc(OPUS_SSRC, 111, 16_000).extensions(constant)
                    .build());
            opus.setPacketTransform(new CustomFormats.Seal());
            var opusBuffer = AudioPlayoutBuffer.create(opusFormat, AudioPlayoutConfig.defaults().withClock(clock)
                    .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
            var opusPackets = new CopyOnWriteArrayList<RtpPacket>();
            var opusReceive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(OPUS_SSRC, 111, 16_000)
                    .extensions(extensions).build());
            opusReceive.setPacketTransform(new CustomFormats.Open());
            opusReceive.setPacketReceiver(packet -> {
                opusPackets.add(packet.copy());
                opusBuffer.insert(packet, clock.nanos());
            });

            // Raw data on an SSRC of its own, taken by a raw route ahead of every receive stream
            var raw = left.createRawStream(RawStreamConfig.builder(RAW_SSRC).timestamp(7).build());
            var routed = new CopyOnWriteArrayList<byte[]>();
            right.routeRaw(RAW_PAYLOAD_TYPE, (packet, _) -> routed.add(bytes(packet)));

            var sentVideo = new ArrayList<byte[]>();
            var speechPlayed = new ArrayList<AudioPlayout.Frame>();
            var opusPlayed = new ArrayList<AudioPlayout.Frame>();
            var frames = new ArrayList<EncodedFrame>();
            for (var index = 0; index < FRAMES; index++) {
                var speechData = new byte[12];
                speechData[0] = (byte) index;
                speech.send(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(speechData),
                        (long) index * CustomFormats.SpeechFormat.FRAME_TICKS, true), speechPacketizer,
                        OutgoingPacketScheduler.Priority.AUDIO);
                opus.send(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{OPUS_TOC_20_MS, (byte) index,
                        1, 2}), (long) opusProfile.ticks(960) * index, true), opusFormat.packetizer(),
                        OutgoingPacketScheduler.Priority.AUDIO);
                if (index < 6) {
                    var data = new byte[3_000 + index];
                    for (var at = 0; at < data.length; at++) {
                        data[at] = (byte) (index * 31 + at);
                    }
                    sentVideo.add(data);
                    video.send(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3_000L * index, index == 0)
                                    .withMetadata(CustomFormats.ChunkFrameMetadata.of(index % 2)), videoPacketizer,
                            OutgoingPacketScheduler.Priority.VIDEO);
                }
                if (index < 3) {
                    raw.send(RAW_PAYLOAD_TYPE, ByteBuffer.wrap(new byte[]{(byte) index, 9, 9}), index == 2);
                }
                var expected = index + 1;
                await(() -> speechInserted.get() >= expected && opusPackets.size() >= expected, "audio " + index);
                for (var millis = 0; millis < 20; millis++) {
                    clock.advanceMillis(1);
                    speechBuffer.poll().ifPresent(outcome -> {
                        if (outcome instanceof AudioPlayout.Frame frame) {
                            speechPlayed.add(frame);
                        }
                    });
                    opusBuffer.poll().ifPresent(outcome -> {
                        if (outcome instanceof AudioPlayout.Frame frame) {
                            opusPlayed.add(frame);
                        }
                    });
                }
            }
            await(() -> {
                clock.advanceMillis(33);
                assembler.poll().ifPresent(frames::add);
                return frames.size() >= sentVideo.size();
            }, "the video frames");
            for (var millis = 0; millis < 100; millis++) {
                clock.advanceMillis(1);
                speechBuffer.poll().ifPresent(outcome -> {
                    if (outcome instanceof AudioPlayout.Frame frame) {
                        speechPlayed.add(frame);
                    }
                });
            }

            // Video: every frame whole and opened, the lost packet repaired over RTX and stamped again there, the
            // custom element decoded through the registry on every packet
            assertTrue(dropped.get(), "no video packet was dropped");
            for (var index = 0; index < frames.size(); index++) {
                var frame = frames.get(index);
                assertArrayEquals(sentVideo.get(index), bytes(frame.data()), "video frame " + index);
                assertEquals(index == 0, frame.keyFrame());
                var metadata = assertInstanceOf(CustomFormats.ChunkFrameMetadata.class, frame.metadata());
                assertEquals(index % 2, metadata.temporalId());
            }
            assertEquals(new HashSet<>(List.of(0, 1, 2, 3, 4, 5)), new HashSet<>(counters));
            assertTrue(counterCodec.parses >= counters.size());
            assertEquals(0, unstamped.get(), "a video packet arrived without its stamped send time first");
            assertTrue(stamper.retransmissions.contains(true), "the RTX copy was not stamped");
            assertEquals(0, video.transformDrops());

            // Speech: played 20 ms apart as the format says, opened, with the level read under the private profile
            assertTrue(speechPlayed.size() >= FRAMES - 3, "speech played " + speechPlayed.size());
            for (var played : speechPlayed) {
                var frame = played.frame();
                assertEquals(Duration.ofMillis(20), played.duration());
                assertEquals(12, frame.size());
                assertEquals(frame.rtpTimestamp() / CustomFormats.SpeechFormat.FRAME_TICKS,
                        frame.data().get(0) & 0xFF);
                var metadata = assertInstanceOf(AudioFrameMetadata.class, frame.metadata());
                assertEquals(30, metadata.audioLevelDbov().orElse(-1), "the audio level did not survive the transform");
            }

            // Opus: the constant block on every packet, read through the layout after the receive stream opened the
            // payload, and 20 ms frames on the 16 kHz clock
            assertEquals(FRAMES, opusPackets.size());
            for (var index = 0; index < FRAMES; index++) {
                var packet = opusPackets.get(index);
                assertEquals(0xDEBE, packet.extensionProfile());
                assertEquals(1, packet.extensionByte(3, 0));
                assertArrayEquals(new byte[]{OPUS_TOC_20_MS, (byte) index, 1, 2}, bytes(packet.payload()));
            }
            assertTrue(opusPlayed.size() >= FRAMES - 3, "opus played " + opusPlayed.size());
            for (var played : opusPlayed) {
                assertEquals(Duration.ofMillis(20), played.duration());
            }
            assertEquals(0, opusReceive.transformDrops());

            // Raw: routed ahead of every receive stream, at the fixed timestamp
            assertEquals(3, routed.size());
            for (var index = 0; index < routed.size(); index++) {
                var packet = RtpPacket.parse(ByteBuffer.wrap(routed.get(index)));
                assertEquals(RAW_SSRC, packet.ssrc());
                assertEquals(7, packet.timestamp());
                assertArrayEquals(new byte[]{(byte) index, 9, 9}, bytes(packet.payload()));
            }

            // Custom RTCP the other way: a vendor key frame request, then a PLI with extra FCI
            right.sendRtcp(new CustomRtcpSessionTest.KeyRequest(PEER_SSRC, VIDEO_SSRC, 1));
            await(() -> !keyFrameRequests.isEmpty(), "the vendor key frame request");
            assertEquals(KeyFrameMethod.PLI, keyFrameRequests.getFirst().method());
            assertEquals(PEER_SSRC, keyFrameRequests.getFirst().requesterSsrc());
            await(() -> leftObserver.packets.stream().anyMatch(CustomRtcpSessionTest.KeyRequest.class::isInstance),
                    "the observer to see the vendor packet");
            var extra = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
            right.sendRtcp(new PictureLossIndication(PEER_SSRC, VIDEO_SSRC, ByteBuffer.wrap(extra)));
            await(() -> video.statistics().pliCount() >= 2, "the PLI with extra FCI");
            var withFci = compounds(leftTransport.rtcpIn, rtcpCodecs).stream().flatMap(List::stream)
                    .filter(PictureLossIndication.class::isInstance).map(PictureLossIndication.class::cast)
                    .filter(pli -> pli.extraFci().hasRemaining()).toList();
            assertEquals(1, withFci.size());
            assertArrayEquals(extra, bytes(withFci.getFirst().extraFci()));

            // The contributor's packet in the other session's reports, decoded through its registry and handed to
            // its observer; per-source compounds; standalone feedback; the custom interval policy
            await(() -> rightObserver.packets.stream().anyMatch(Hint.class::isInstance), "a contributed hint");
            await(() -> compounds(leftTransport.rtcpOut).stream().flatMap(List::stream)
                    .filter(SenderReport.class::isInstance).map(packet -> ((SenderReport) packet).ssrc())
                    .distinct().count() >= 2, "sender reports of two sources");
            for (var compound : compounds(leftTransport.rtcpOut, RtcpCodecRegistry.empty())) {
                var reports = compound.stream().filter(SenderReport.class::isInstance).count();
                assertTrue(reports <= 1, "a compound packet with " + reports + " sender reports");
                if (reports == 1) {
                    assertInstanceOf(SourceDescription.class, compound.get(1));
                }
                assertFalse(compound.stream().anyMatch(packet -> packet instanceof SenderReport report
                        && report.ssrc() == RAW_SSRC), "a raw stream sent a sender report");
            }
            var nacks = 0;
            for (var compound : compounds(rightTransport.rtcpOut, RtcpCodecRegistry.empty())) {
                if (compound.stream().anyMatch(Nack.class::isInstance)) {
                    nacks++;
                    assertEquals(1, compound.size(), "feedback left in a compound: " + compound);
                }
            }
            assertTrue(nacks >= 1, "no standalone NACK");
            assertTrue(intervals.get() > 0);
            assertTrue(members.get() >= 2, "the policy never saw the peer as a member");
            assertEquals(0, leftTransport.statistics().authenticationFailures());
            assertEquals(0, rightTransport.statistics().authenticationFailures());
        } finally {
            left.close();
            right.close();
            leftTransport.close();
            rightTransport.close();
            link.close();
        }
    }

    /// {@return the compound packets of `datagrams`, read without a registry; a datagram that does not parse fails}
    private static List<List<RtcpPacket>> compounds(List<byte[]> datagrams) {
        try {
            return compounds(datagrams, RtcpCodecRegistry.empty());
        } catch (Exception exception) {
            throw new AssertionError(exception);
        }
    }
}
