package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.AudioDepacketizer;
import com.github.auties00.parley.payload.AudioPacketizer;
import com.github.auties00.parley.payload.CustomPayloadFormat;
import com.github.auties00.parley.payload.Depacketizer;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.OpusRtpProfile;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.session.FrameTransform;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;

/// The audio playout buffer of [JitterBenchmark#audioInsertPoll(Blackhole)] on the extension points: one 20 ms packet
/// inserted and the outcomes due after 20 ms polled per operation, for a custom speech format at 16 kHz whose
/// [PayloadFormat#isSilence(ByteBuffer, int, int)] the buffer asks of every frame (`custom`), for Opus on a 16 kHz RTP
/// clock through an [OpusRtpProfile] (`opus16k`), and for the 48 kHz Opus stream of `audioInsertPoll` with a frame
/// transform that checks and strips a one-byte tag in front of every payload (`transformed`). Run with `-prof gc`.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class CustomFormatPlayoutBenchmark {
    private static final long FRAME_NANOS = 20_000_000L;

    @Param({"custom", "opus16k", "transformed"})
    public String format;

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

    /// Checks and strips the one-byte tag in front of a payload.
    static final class Untag implements FrameTransform {
        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            return length > 1 && buffer.get(offset) == 0x5A ? FrameTransform.range(offset + 1, length - 1) : DROP;
        }
    }

    private long now = 1_000_000_000L;
    private final MonotonicClock clock = () -> now;
    private AudioPlayoutBuffer buffer;
    private ByteBuffer packet;
    private ByteBuffer payload;
    private int step;
    private int sequence;

    @Setup
    public void setup() {
        PayloadFormat chosen = switch (format) {
            case "custom" -> new SpeechFormat(Codec.of("audio/x-speech", 16_000));
            case "opus16k" -> OpusFormat.of(Codec.of("audio/opus", 16_000, 1), OpusRtpProfile.of(16_000, 1));
            case "transformed" -> OpusFormat.defaults();
            default -> throw new IllegalArgumentException(format);
        };
        step = format.equals("transformed") ? 960 : 320;
        buffer = AudioPlayoutBuffer.create(chosen, AudioPlayoutConfig.defaults().withClock(clock));
        if (format.equals("transformed")) {
            buffer.setFrameTransform(new Untag());
            payload = ByteBuffer.wrap(new byte[]{0x5A, (byte) 0xF8, 1, 2, 3, 4, 5, 6, 7});
        } else {
            payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3, 4, 5, 6, 7});
        }
        packet = ByteBuffer.allocate(200);
    }

    /// Inserts one packet and polls the playout outcomes due after 20 ms.
    @Benchmark
    public void insertPoll(Blackhole blackhole) throws RtpFormatException {
        var current = sequence++;
        packet.clear();
        var written = RtpPacketWriter.into(packet).payloadType(111).sequence(current & 0xFFFF)
                .timestamp((long) current * step & 0xFFFFFFFFL).ssrc(0x1234L).marker(false)
                .payload(payload.duplicate()).finish();
        buffer.insert(RtpPacket.parse(written), now);
        now += FRAME_NANOS;
        Optional<AudioPlayout> outcome;
        while ((outcome = buffer.poll()).isPresent()) {
            blackhole.consume(outcome.get());
        }
    }
}
