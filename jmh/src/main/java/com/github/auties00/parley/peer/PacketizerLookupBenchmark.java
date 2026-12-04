package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import org.openjdk.jmh.annotations.*;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/// The packetizer lookup a send pipeline makes for every frame a track writes, 50 a second per audio sender and 30 to
/// 60 per video layer: [LayerPacketizers] against the string key and capturing lambda it replaced, which allocated a
/// `StringBuilder`, a `String` and a lambda per frame. Run with `-prof gc`: the lookup must allocate nothing.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class PacketizerLookupBenchmark {
    private final Codec vp8 = Codec.vp8();
    private final LayerPacketizers layers = new LayerPacketizers(Set.of("h", "m", "l"),
            codec -> PayloadFormat.of(codec).packetizer(PacketizerConfig.defaults()), Map.of());
    private final Map<String, Packetizer> byString = new ConcurrentHashMap<>();
    private String rid = "m";
    private int payloadType = 96;

    @Benchmark
    public Packetizer layerPacketizers() {
        return layers.packetizerOf(rid, payloadType, vp8);
    }

    @Benchmark
    public Packetizer stringKey() {
        var codec = vp8;
        return byString.computeIfAbsent(rid + "/" + payloadType,
                ignored -> PayloadFormat.of(codec).packetizer(PacketizerConfig.defaults()));
    }
}
