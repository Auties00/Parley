package com.github.auties00.parley.media;

import org.openjdk.jmh.annotations.*;

import java.util.List;
import java.util.concurrent.TimeUnit;

/// Building the frame metadata a packetizer and a depacketizer build once per frame: a VP8 and a flexible-mode VP9
/// record with a picture id, then with the dependencies the frame assembler adds. Run with `-prof gc`: the allocation
/// must be the records and their `OptionalInt` and `OptionalLong` values only, not the exception messages of checks
/// that pass (with them, about 750 bytes per VP8 operation and 1,200 per VP9 one).
///
/// The fork runs without escape analysis, so every allocation the code makes is counted. A short benchmark lets C2
/// inline a record's checks and drop their unused messages, which it does not do on the media paths, where the records
/// are built at the bottom of deep call chains (a JFR recording of the loopback benchmark found them there).
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
public class FrameMetadataBenchmark {
    /// The dependencies of every frame.
    private static final List<Long> DEPENDENCIES = List.of(1L);

    /// The reference differences of every VP9 frame.
    private static final List<Integer> REFERENCES = List.of(1);

    /// The next picture id.
    private int pictureId;

    /// {@return a VP8 record with a picture id and dependencies}
    @Benchmark
    public Vp8FrameMetadata vp8() {
        var id = pictureId = pictureId + 1 & 0x7FFF;
        return Vp8FrameMetadata.none().withPictureId(id).withDependencies(id + 2L, DEPENDENCIES);
    }

    /// {@return a VP9 record with a picture id and dependencies}
    @Benchmark
    public Vp9FrameMetadata vp9() {
        var id = pictureId = pictureId + 1 & 0x7FFF;
        return Vp9FrameMetadata.ofFlexible(true, REFERENCES).withPictureId(id).withDependencies(id + 2L, DEPENDENCIES);
    }
}
