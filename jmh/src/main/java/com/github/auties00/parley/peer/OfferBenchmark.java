package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;

import java.util.concurrent.TimeUnit;

/// What a subsequent offer of many bundled sections costs: `createOffer` once a first exchange bundled every section,
/// so each section repeats the group's transport attributes, ICE credentials included. The time and allocation per
/// section must stay flat from 250 to 1000 sections.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class OfferBenchmark {
    @Param({"250", "1000"})
    public int sections;

    private PeerConnection offerer;
    private PeerConnection answerer;

    @Setup
    public void setup() {
        offerer = PeerConnection.create();
        for (var index = 0; index < sections; index++) {
            offerer.addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.RECVONLY));
        }
        answerer = PeerConnection.create();
        answerer.setRemoteDescription(offerer.setLocalDescription());
        offerer.setRemoteDescription(answerer.setLocalDescription());
    }

    @TearDown
    public void tearDown() {
        answerer.close();
        offerer.close();
    }

    @Benchmark
    public Object createOffer() {
        return offerer.createOffer();
    }
}
