package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/// The jitter buffers on a manual clock: the audio playout buffer fed one 20 ms Opus packet per operation (of 8
/// bytes, or of 1,000 bytes, where the copies of the payload dominate) and polled as the clock advances 20 ms, and the video frame assembler fed the five packets of a 5,000-byte VP8 frame
/// and polled for the frame. `timedAudioInsertPollWithoutEscapeAnalysis` is the 8-byte audio case on a stream that
/// negotiated `abs-capture-time` and `playout-delay` and carries the capture time on one packet in 50, once a second,
/// with escape analysis off: the packets that carry neither must cost what they cost without the extensions
/// negotiated.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class JitterBenchmark {
    private static final long FRAME_NANOS = 20_000_000L;

    /// The extension id of `abs-capture-time` on the timed stream.
    private static final int ABS_CAPTURE_TIME_ID = 5;

    /// The extension id of `playout-delay` on the timed stream.
    private static final int PLAYOUT_DELAY_ID = 6;

    /// The packets from one carrying an `abs-capture-time` to the next on the timed stream.
    private static final int TIMED_INTERVAL = 50;

    private long now = 1_000_000_000L;
    private final MonotonicClock clock = () -> now;
    private AudioPlayoutBuffer audio;
    private AudioPlayoutBuffer largeAudio;
    private AudioPlayoutBuffer timedAudio;
    private ByteBuffer timedAudioPacket;
    private ByteBuffer captureTime;
    private int timedAudioSequence;
    private VideoFrameAssembler video;
    private ByteBuffer audioPacket;
    private ByteBuffer audioPayload;
    private ByteBuffer largeAudioPacket;
    private ByteBuffer largeAudioPayload;
    private ByteBuffer[] videoPackets;
    private int audioSequence;
    private int largeAudioSequence;
    private int videoSequence;
    private long videoTimestamp;
    private int pictureId;

    @Setup
    public void setup() {
        audio = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock));
        video = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults()
                .withClock(clock), FeedbackSink.NONE);
        audioPacket = ByteBuffer.allocate(200);
        audioPayload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3, 4, 5, 6, 7});
        largeAudio = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock));
        largeAudioPacket = ByteBuffer.allocate(1200);
        var large = new byte[1000];
        large[0] = (byte) 0xF8;
        largeAudioPayload = ByteBuffer.wrap(large);
        timedAudio = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock).withDepacketizer(DepacketizerConfig.none()
                        .withAbsCaptureTimeExtensionId(ABS_CAPTURE_TIME_ID)
                        .withPlayoutDelayExtensionId(PLAYOUT_DELAY_ID)));
        timedAudioPacket = ByteBuffer.allocate(200);
        captureTime = ByteBuffer.allocate(8).putLong(0, 0x0123456789ABCDEFL);
        videoPackets = new ByteBuffer[5];
        for (var index = 0; index < videoPackets.length; index++) {
            videoPackets[index] = ByteBuffer.allocate(1500);
        }
    }

    /// Inserts one Opus packet and polls the playout outcomes due after 20 ms.
    @Benchmark
    public void audioInsertPoll(Blackhole blackhole) throws RtpFormatException {
        var sequence = audioSequence++;
        audioPacket.clear();
        var packet = RtpPacketWriter.into(audioPacket).payloadType(111).sequence(sequence & 0xFFFF)
                .timestamp(sequence * 960L & 0xFFFFFFFFL).ssrc(0x1234L).marker(false)
                .payload(audioPayload.duplicate()).finish();
        audio.insert(RtpPacket.parse(packet), now);
        now += FRAME_NANOS;
        Optional<AudioPlayout> outcome;
        while ((outcome = audio.poll()).isPresent()) {
            blackhole.consume(outcome.get());
        }
    }

    /// Inserts one Opus packet of a stream that negotiated the timing extensions and polls the playout outcomes due
    /// after 20 ms, with escape analysis off.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public void timedAudioInsertPollWithoutEscapeAnalysis(Blackhole blackhole) throws RtpFormatException {
        var sequence = timedAudioSequence++;
        timedAudioPacket.clear();
        var writer = RtpPacketWriter.into(timedAudioPacket).payloadType(111).sequence(sequence & 0xFFFF)
                .timestamp(sequence * 960L & 0xFFFFFFFFL).ssrc(0x1234L).marker(false);
        if (sequence % TIMED_INTERVAL == 0) {
            writer.extension(ABS_CAPTURE_TIME_ID, captureTime.duplicate());
        }
        var packet = writer.payload(audioPayload.duplicate()).finish();
        timedAudio.insert(RtpPacket.parse(packet), now);
        now += FRAME_NANOS;
        Optional<AudioPlayout> outcome;
        while ((outcome = timedAudio.poll()).isPresent()) {
            blackhole.consume(outcome.get());
        }
    }

    /// Inserts one 1,000-byte Opus packet and polls the playout outcomes due after 20 ms.
    @Benchmark
    public void largeAudioInsertPoll(Blackhole blackhole) throws RtpFormatException {
        var sequence = largeAudioSequence++;
        largeAudioPacket.clear();
        var packet = RtpPacketWriter.into(largeAudioPacket).payloadType(111).sequence(sequence & 0xFFFF)
                .timestamp(sequence * 960L & 0xFFFFFFFFL).ssrc(0x1234L).marker(false)
                .payload(largeAudioPayload.duplicate()).finish();
        largeAudio.insert(RtpPacket.parse(packet), now);
        now += FRAME_NANOS;
        Optional<AudioPlayout> outcome;
        while ((outcome = largeAudio.poll()).isPresent()) {
            blackhole.consume(outcome.get());
        }
    }

    /// Inserts the five packets of a VP8 frame and polls the assembled frame.
    @Benchmark
    public void videoInsertPoll(Blackhole blackhole) throws RtpFormatException {
        var id = pictureId++ & 0x7FFF;
        videoTimestamp += 3000;
        for (var index = 0; index < 5; index++) {
            var buffer = videoPackets[index].clear();
            buffer.put((byte) 0x80).put((byte) (index == 4 ? 0x80 | 96 : 96)).putShort((short) videoSequence++)
                    .putInt((int) videoTimestamp).putInt(0x5678);
            // VP8 descriptor: X, and S on the first packet; I with a 15-bit picture id
            buffer.put((byte) (index == 0 ? 0x90 : 0x80)).put((byte) 0x80).put((byte) (0x80 | id >>> 8))
                    .put((byte) id);
            if (index == 0) {
                buffer.put((byte) (id == 0 ? 0x10 : 0x11));
            }
            buffer.position(1012);
            video.insert(RtpPacket.parse(buffer.flip()), now);
        }
        now += 33_000_000L;
        Optional<EncodedFrame> frame;
        while ((frame = video.poll()).isPresent()) {
            blackhole.consume(frame.get());
        }
    }
}
