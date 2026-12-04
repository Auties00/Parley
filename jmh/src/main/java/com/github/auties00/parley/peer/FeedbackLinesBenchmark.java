package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/// What answering a remote offer whose video section lists many distinct wildcard `a=rtcp-fb` lines costs: each
/// line applies to every codec of the section, so the time per line must stay flat from 1000 to 8000 lines.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class FeedbackLinesBenchmark {
    @Param({"1000", "8000"})
    public int lines;

    private PeerConnection answerer;

    @Setup
    public void setup() {
        var offerer = PeerConnection.create();
        offerer.addTransceiver(MediaKind.VIDEO);
        var offer = offerer.createOffer().sdp();
        offerer.close();
        var feedback = new StringBuilder();
        for (var index = 0; index < lines; index++) {
            feedback.append("a=rtcp-fb:* x").append(index).append("\r\n");
        }
        var end = offer.indexOf("\r\n", offer.indexOf("m=video")) + 2;
        answerer = PeerConnection.create();
        answerer.setRemoteDescription(JsepDescription.offer(offer.substring(0, end) + feedback + offer.substring(end)));
    }

    @TearDown
    public void tearDown() {
        answerer.close();
    }

    @Benchmark
    public Object createAnswer() {
        return answerer.createAnswer();
    }
}
