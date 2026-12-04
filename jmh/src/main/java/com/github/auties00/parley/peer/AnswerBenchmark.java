package com.github.auties00.parley.peer;

import org.openjdk.jmh.annotations.*;

import java.util.Collections;
import java.util.concurrent.TimeUnit;

/// What answering a remote offer of many bundled sections costs: `createAnswer` for an offer in the RFC 9143 tagged
/// form, whose bundled sections after the first carry no transport attributes and read them from the tagged one. The
/// time per section must stay flat from 250 to 1000 sections.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class AnswerBenchmark {
    @Param({"250", "1000"})
    public int sections;

    private PeerConnection answerer;

    @Setup
    public void setup() {
        answerer = PeerConnection.create();
        answerer.setRemoteDescription(JsepDescription.offer(taggedOffer(sections)));
    }

    /// {@return an offer of `count` bundled audio sections in which only the first carries the transport}
    private static String taggedOffer(int count) {
        var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE");
        for (var index = 0; index < count; index++) {
            builder.append(' ').append(index);
        }
        builder.append("\r\n");
        for (var index = 0; index < count; index++) {
            if (index == 0) {
                builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\n")
                        .append("a=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 ")
                        .append(String.join(":", Collections.nCopies(32, "AB"))).append("\r\na=setup:actpass\r\n");
            } else {
                builder.append("m=audio 0 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n");
            }
            builder.append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                    .append("a=rtpmap:111 opus/48000/2\r\n");
        }
        return builder.toString();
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
