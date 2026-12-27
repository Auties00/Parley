package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.CustomFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

/// The round trip of one frame through formats the application defines, as [PayloadBenchmark] measures the built-in
/// ones: a 5,000-byte frame of a [CustomPayloadFormat] whose payloads carry a one-byte header, packetized by its own
/// packetizer and read back by its [FrameDepacketizer] inside a [VideoDepacketizer] (`customVideo`); a 160-byte frame
/// of a custom audio format on the public [AudioPacketizer] and [AudioDepacketizer] (`customAudio`); and a 160-byte
/// Opus frame on a 16 kHz RTP clock through an [OpusRtpProfile] (`opus16k`). Run with `-prof gc`: the allocation is
/// what the format's own code allocates on top of the built-in machinery.
///
/// `depacketizeWithoutEscapeAnalysis` and `assembleWithoutEscapeAnalysis` run `depacketize` and `assemble` with escape
/// analysis off, so their allocation counts every object the paths create, whatever the JIT of a runner removes: the
/// allocation check gates them strictly, where the figures of `depacketize` and `assemble` move with the runner's JIT.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class CustomPayloadBenchmark {
    @Param({"customVideo", "customAudio", "opus16k"})
    public String format;

    private Packetizer packetizer;
    private Depacketizer depacketizer;
    private EncodedFrame frame;
    private List<RtpPacket> packets;
    private List<ParsedPacket> parsed;

    /// The metadata of a chunked frame.
    record ChunkMetadata(OptionalLong frameId, List<Long> dependencies) implements CustomFrameMetadata {
        @Override
        public MediaKind kind() {
            return MediaKind.VIDEO;
        }

        @Override
        public ChunkMetadata withDependencies(long frameId, List<Long> dependencies) {
            return new ChunkMetadata(OptionalLong.of(frameId), List.copyOf(dependencies));
        }
    }

    /// A video format of chunks after a one-byte header: bit 7 starts a frame, bit 6 marks a key frame.
    record ChunkFormat(Codec codec) implements CustomPayloadFormat {
        /// The parsed header every packet shares.
        static final CustomPayloadHeader HEADER = new CustomPayloadHeader() {
        };

        /// The headers of a first chunk, of a first chunk of a key frame, and of a later chunk.
        private static final ByteBuffer START = ByteBuffer.wrap(new byte[]{(byte) 0x80}).asReadOnlyBuffer();
        private static final ByteBuffer KEY_START = ByteBuffer.wrap(new byte[]{(byte) 0xC0}).asReadOnlyBuffer();
        private static final ByteBuffer LATER = ByteBuffer.wrap(new byte[]{0}).asReadOnlyBuffer();

        @Override
        public Packetizer packetizer(PacketizerConfig config) {
            var chunk = config.maxPayloadSize() - 1;
            return frame -> {
                var data = frame.data();
                var result = new ArrayList<PacketizedPayload>((data.remaining() + chunk - 1) / chunk);
                for (var start = 0; start < data.limit(); start += chunk) {
                    var end = Math.min(data.limit(), start + chunk);
                    var header = start == 0 ? frame.keyFrame() ? KEY_START : START : LATER;
                    result.add(PacketizedPayload.of(header, data.slice(start, end - start), end == data.limit()));
                }
                return result;
            };
        }

        @Override
        public Depacketizer depacketizer(DepacketizerConfig config) {
            return VideoDepacketizer.of(new FrameDepacketizer() {
                @Override
                public ParsedPacket parse(RtpPacket packet, DependencyDescriptor descriptor)
                        throws PayloadFormatException {
                    if (packet.payloadLength() < 2) {
                        throw new PayloadFormatException("chunk shorter than its header");
                    }
                    var flags = packet.payloadByte(0);
                    var start = (flags & 0x80) != 0;
                    return ParsedPacket.of(packet, start, packet.marker(), true, start && (flags & 0x40) != 0, 0, 0,
                            descriptor, HEADER);
                }

                @Override
                public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) {
                    var total = 0;
                    for (var index = 0; index < packetsOfOneFrame.size(); index++) {
                        total += packetsOfOneFrame.get(index).packet().payloadLength() - 1;
                    }
                    var data = new byte[total];
                    var at = 0;
                    for (var index = 0; index < packetsOfOneFrame.size(); index++) {
                        var payload = packetsOfOneFrame.get(index).packet().payload();
                        var length = payload.remaining() - 1;
                        payload.get(payload.position() + 1, data, at, length);
                        at += length;
                    }
                    var first = packetsOfOneFrame.getFirst();
                    return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), first.packet().timestamp(),
                            first.keyFrame()).withMetadata(new ChunkMetadata(OptionalLong.empty(), List.of()));
                }
            }, config);
        }

        @Override
        public boolean isKeyFrame(ByteBuffer payload) {
            return payload.hasRemaining() && (payload.get(payload.position()) & 0xC0) == 0xC0;
        }

        @Override
        public OptionalInt timestampDuration(ByteBuffer payload) {
            return OptionalInt.empty();
        }
    }

    /// A speech format at 16 kHz with one frame per payload and a one-byte comfort frame.
    record SpeechFormat(Codec codec) implements CustomPayloadFormat {
        @Override
        public Packetizer packetizer(PacketizerConfig config) {
            return AudioPacketizer.of(this, config);
        }

        @Override
        public Depacketizer depacketizer(DepacketizerConfig config) {
            return AudioDepacketizer.of(codec, config);
        }

        @Override
        public boolean isKeyFrame(ByteBuffer payload) {
            return true;
        }

        @Override
        public OptionalInt timestampDuration(ByteBuffer payload) {
            return OptionalInt.of(320);
        }

        @Override
        public boolean isSilence(ByteBuffer buffer, int offset, int length) {
            return length == 1;
        }
    }

    @Setup
    public void setup() throws RtpFormatException, PayloadFormatException {
        PayloadFormat chosen = switch (format) {
            case "customVideo" -> new ChunkFormat(Codec.of("video/x-chunk", 90_000));
            case "customAudio" -> new SpeechFormat(Codec.of("audio/x-speech", 16_000));
            case "opus16k" -> OpusFormat.of(Codec.of("audio/opus", 16_000, 1), OpusRtpProfile.of(16_000, 1));
            default -> throw new IllegalArgumentException(format);
        };
        var data = PayloadBenchmark.nonZero(format.equals("customVideo") ? 5000 : 160, 9);
        if (format.equals("opus16k")) {
            data[0] = (byte) 0x78;
        }
        frame = EncodedFrame.of(chosen.kind(), ByteBuffer.wrap(data), 3000, true);
        packetizer = chosen.packetizer();
        depacketizer = chosen.depacketizer();
        packets = new ArrayList<>();
        var sequence = 100;
        for (var payload : packetizer.packetize(frame)) {
            var buffer = RtpPacketWriter.into(ByteBuffer.allocate(1500)).payloadType(96).sequence(sequence++)
                    .timestamp(frame.rtpTimestamp()).ssrc(0x11223344L).marker(payload.marker())
                    .payload(payload.payload()).finish();
            packets.add(RtpPacket.parse(buffer));
        }
        parsed = new ArrayList<>();
        for (var packet : packets) {
            parsed.add(depacketizer.parse(packet));
        }
    }

    /// Splits the frame into payloads.
    @Benchmark
    public List<PacketizedPayload> packetize() {
        return packetizer.packetize(frame);
    }

    /// Parses every packet of the frame.
    @Benchmark
    public void parse(Blackhole blackhole) throws PayloadFormatException {
        for (var index = 0; index < packets.size(); index++) {
            blackhole.consume(depacketizer.parse(packets.get(index)));
        }
    }

    /// Parses every packet of the frame and reassembles it.
    @Benchmark
    public EncodedFrame depacketize() throws PayloadFormatException {
        var run = new ArrayList<ParsedPacket>(packets.size());
        for (var index = 0; index < packets.size(); index++) {
            run.add(depacketizer.parse(packets.get(index)));
        }
        return depacketizer.assemble(run);
    }

    /// Reassembles the frame from packets parsed before.
    @Benchmark
    public EncodedFrame assemble() throws PayloadFormatException {
        return depacketizer.assemble(parsed);
    }

    /// Parses every packet of the frame and reassembles it, with escape analysis off.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public EncodedFrame depacketizeWithoutEscapeAnalysis() throws PayloadFormatException {
        return depacketize();
    }

    /// Reassembles the frame from packets parsed before, with escape analysis off.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public EncodedFrame assembleWithoutEscapeAnalysis() throws PayloadFormatException {
        return assemble();
    }
}
