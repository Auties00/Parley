package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/// What a remote peer that trickles candidates without end costs: `addIceCandidate` once the section's generation
/// holds all the candidates it keeps, cycling through 4096 candidates it does not hold, and the remote description
/// written with that full generation. Both must stay flat however many candidates were trickled before.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class TrickleBenchmark {
    private static final int CYCLE = 4096;

    private PeerConnection offerer;
    private PeerConnection answerer;
    private IceCandidateInit[] candidates;
    private int next;

    @Setup
    public void setup() {
        offerer = PeerConnection.create();
        offerer.addTransceiver(MediaKind.AUDIO);
        answerer = PeerConnection.create();
        answerer.setRemoteDescription(offerer.createOffer());
        for (var i = 0; i < JsepEngine.MAX_TRICKLED_CANDIDATES; i++) {
            answerer.addIceCandidate(candidate(i));
        }
        candidates = new IceCandidateInit[CYCLE];
        for (var i = 0; i < CYCLE; i++) {
            candidates[i] = candidate(JsepEngine.MAX_TRICKLED_CANDIDATES + i);
        }
    }

    private static IceCandidateInit candidate(int i) {
        return IceCandidateInit.of("candidate:" + i + " 1 udp 2122260223 10." + (i >>> 16) + "." + ((i >>> 8) & 0xFF)
                + "." + (i & 0xFF) + " 4000 typ host", "0");
    }

    @TearDown
    public void tearDown() {
        answerer.close();
        offerer.close();
    }

    @Benchmark
    public void addToFullGeneration() {
        answerer.addIceCandidate(candidates[next]);
        next = (next + 1) & (CYCLE - 1);
    }

    @Benchmark
    public Object remoteDescription() {
        return answerer.remoteDescription();
    }
}
