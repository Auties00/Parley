package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// Packetizing and depacketizing one frame: a 160-byte Opus frame, or a 5,000-byte VP8, VP9, H.264 (two slices in
/// Annex B, or a key frame of an SPS, a PPS and an IDR slice) or AV1 (a temporal delimiter and a frame OBU) frame split
/// at the default payload size, or a 12,000-byte H.264 slice sent as ten FU-A fragments. Run with `-prof gc`: the
/// `inspect` case reads every packet's boundaries in place, so its allocation is the boundaries and payload views.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class PayloadBenchmark {
    @Param({"opus", "vp8", "vp9", "h264", "h264key", "h264fu10", "av1"})
    public String codec;

    private Packetizer packetizer;
    private Depacketizer depacketizer;
    private EncodedFrame frame;
    private List<RtpPacket> packets;
    private List<ParsedPacket> parsed;

    static byte[] nonZero(int length, long seed) {
        var bytes = new byte[length];
        new Random(seed).nextBytes(bytes);
        for (var index = 0; index < length; index++) {
            if (bytes[index] == 0) {
                bytes[index] = 1;
            }
        }
        return bytes;
    }

    static void leb128(ByteArrayOutputStream out, int value) {
        do {
            var b = value & 0x7F;
            value >>>= 7;
            out.write(value != 0 ? b | 0x80 : b);
        } while (value != 0);
    }

    @Setup
    public void setup() throws RtpFormatException, PayloadFormatException {
        var format = switch (codec) {
            case "opus" -> PayloadFormat.of(Codec.opus());
            case "vp8" -> PayloadFormat.of(Codec.vp8());
            case "vp9" -> PayloadFormat.of(Codec.vp9());
            case "h264", "h264key", "h264fu10" -> PayloadFormat.of(Codec.h264());
            case "av1" -> PayloadFormat.of(Codec.of("video/AV1", 90_000));
            default -> throw new IllegalArgumentException(codec);
        };
        frame = switch (codec) {
            case "opus" -> {
                var data = nonZero(160, 1);
                data[0] = (byte) 0x78;
                yield EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(data), 960, true);
            }
            case "vp8" -> {
                var data = nonZero(5000, 2);
                data[0] = 0x10;
                yield EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3000, false)
                        .withMetadata(Vp8FrameMetadata.none().withPictureId(7));
            }
            case "vp9" -> {
                var data = nonZero(5000, 7);
                data[0] = (byte) 0x82;
                yield EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3000, false)
                        .withMetadata(Vp9FrameMetadata.ofFlexible(true, java.util.List.of(1)).withPictureId(7));
            }
            case "h264fu10" -> {
                var out = new ByteArrayOutputStream();
                out.writeBytes(new byte[]{0, 0, 0, 1, 0x41});
                out.writeBytes(nonZero(12_000, 8));
                yield EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), 3000, false)
                        .withMetadata(H264FrameMetadata.none());
            }
            case "h264" -> {
                var out = new ByteArrayOutputStream();
                out.writeBytes(new byte[]{0, 0, 0, 1, 0x41});
                out.writeBytes(nonZero(2500, 3));
                out.writeBytes(new byte[]{0, 0, 1, 0x41});
                out.writeBytes(nonZero(2500, 4));
                yield EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), 3000, false)
                        .withMetadata(H264FrameMetadata.none());
            }
            case "h264key" -> {
                // A key frame: a 640x480 Constrained Baseline SPS, a PPS and a fragmented IDR slice, so every
                // depacketized frame repeats the parameter sets the depacketizer remembers
                var out = new ByteArrayOutputStream();
                out.writeBytes(new byte[]{0, 0, 0, 1, 0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8D, 0x68, 0x0A, 0x03,
                        (byte) 0xDA, 0x10, 0x00, 0x00, 0x00, 0x01, 0x68, (byte) 0xCE, 0x3C, (byte) 0x80});
                out.writeBytes(new byte[]{0, 0, 1, 0x65, (byte) 0x88});
                out.writeBytes(nonZero(5000, 6));
                yield EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), 3000, true)
                        .withMetadata(H264FrameMetadata.none());
            }
            case "av1" -> {
                var out = new ByteArrayOutputStream();
                out.write(2 << 3 | 0x02);
                leb128(out, 0);
                var payload = nonZero(5000, 5);
                payload[0] = 0x30;
                out.write(6 << 3 | 0x02);
                leb128(out, payload.length);
                out.writeBytes(payload);
                yield EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), 3000, false)
                        .withMetadata(Av1FrameMetadata.none());
            }
            default -> throw new IllegalArgumentException(codec);
        };
        packetizer = format.packetizer();
        depacketizer = format.depacketizer();
        var payloads = packetizer.packetize(frame);
        packets = new ArrayList<>();
        var sequence = 100;
        for (var payload : payloads) {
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

    /// Parses every packet of the frame, as a jitter buffer does as each one arrives.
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

    /// Reassembles the frame from packets parsed before, as a jitter buffer does once the frame is complete.
    @Benchmark
    public EncodedFrame assemble() throws PayloadFormatException {
        return depacketizer.assemble(parsed);
    }
}
