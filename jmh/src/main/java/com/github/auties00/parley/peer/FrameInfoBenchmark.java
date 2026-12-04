package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.rtp.session.RtpSendStream;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/// What a send pipeline records of every frame a sender takes before it hands the frame's packets to the send stream:
/// the frame information of the statistics and, for a frame whose metadata names a picture size, the layer's last
/// size. For audio one frame is one packet, so this runs once per audio packet sent.
///
/// - `audio`: an Opus frame, whose metadata names no size; the allocation must be the frame information alone.
/// - `video`: a VP8 key frame of 1280x720; the allocation must be the frame information and its two sizes.
///
/// The fork runs without escape analysis, so every object the code creates is counted, as on the send path, where a
/// JFR recording of the loopback benchmark found the lambdas this step once handed to the metadata's `Optional` (one
/// per frame for `ifPresent` and two for `map` and `orElseGet`, about 56 bytes) still allocated. The allocation check
/// gates both strictly.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
public class FrameInfoBenchmark {
    private final Map<String, Resolution> resolutions = new ConcurrentHashMap<>();
    private EncodedFrame audio;
    private EncodedFrame video;

    @Setup
    public void setup() {
        audio = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(160), 960, true);
        var metadata = new Vp8FrameMetadata(OptionalInt.of(1), 15, OptionalInt.empty(), OptionalInt.empty(), false,
                OptionalInt.empty(), false, Optional.of(new Resolution(1280, 720)), OptionalLong.empty(), List.of());
        video = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(5000), 3000, true).withMetadata(metadata);
        resolutions.put("", new Resolution(1280, 720));
    }

    @Benchmark
    public RtpSendStream.FrameInfo audio() {
        return TransportBackend.frameInfo(audio, "", resolutions);
    }

    @Benchmark
    public RtpSendStream.FrameInfo video() {
        return TransportBackend.frameInfo(video, "", resolutions);
    }
}
