package com.github.auties00.parley.sdp;

import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// Parsing and serializing a Chrome offer (audio, video with RTX, a data channel; 109 lines), and reading the payload
/// formats of its video section and of a section a hostile peer inflates with 2,000 repeated formats and 2,000 lines.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SdpBenchmark {
    private String text;
    private SessionDescription parsed;
    private MediaDescription video;
    private MediaDescription hostile;

    @Setup
    public void setup() throws IOException, SdpFormatException {
        try (var input = SdpBenchmark.class.getResourceAsStream("/chrome-offer.sdp")) {
            text = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        parsed = SessionDescription.parse(text);
        video = parsed.media().stream().filter(section -> section.media().equals("video")).findFirst().orElseThrow();
        var inflated = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF");
        for (var index = 0; index < 2_000; index++) {
            inflated.append(" 96");
        }
        inflated.append("\r\na=rtpmap:96 opus/48000/2\r\n");
        for (var index = 0; index < 2_000; index++) {
            inflated.append("a=x-filler:").append(index).append("\r\n");
        }
        hostile = SessionDescription.parse(inflated.toString()).media().getFirst();
    }

    @Benchmark
    public SessionDescription parse() throws SdpFormatException {
        return SessionDescription.parse(text);
    }

    @Benchmark
    public String serialize() {
        return parsed.encode();
    }

    @Benchmark
    public List<RtpCodec> videoCodecs() {
        return RtpCodec.of(video);
    }

    @Benchmark
    public List<RtpCodec> hostileCodecs() {
        return RtpCodec.of(hostile);
    }
}
