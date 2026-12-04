package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/// The BUNDLE demultiplexer with three m-sections: routing a packet whose SSRC is already bound and that still
/// carries its MID (`demuxWithMid`, what a sender that never stops writing the MID costs every packet), and one
/// without the MID (`demuxBound`).
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DemuxBenchmark {
    private RtpDemuxer<String> demuxer;
    private RtpPacket withMid;
    private RtpPacket withoutMid;

    @Setup
    public void setup() throws RtpFormatException {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        demuxer = RtpDemuxer.create(extensions, List.of(
                new RtpDemuxer.Route<>("audio", Optional.of("0"), Optional.empty(), Set.of(), Set.of(111)),
                new RtpDemuxer.Route<>("video", Optional.of("1"), Optional.empty(), Set.of(), Set.of(96, 97)),
                new RtpDemuxer.Route<>("data", Optional.of("2"), Optional.empty(), Set.of(), Set.of(98))));
        withMid = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96).ssrc(0x11223344L)
                .sequence(1).timestamp(3000).extension(1, new Mid("1").encode())
                .payload(ByteBuffer.allocate(1000)).finish());
        withoutMid = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96)
                .ssrc(0x11223344L).sequence(2).timestamp(3000).payload(ByteBuffer.allocate(1000)).finish());
        demuxer.route(withMid);
    }

    /// Routes a packet of a bound SSRC that carries its MID.
    @Benchmark
    public RtpDemuxer.Result<String> demuxWithMid() {
        return demuxer.route(withMid);
    }

    /// Routes a packet of a bound SSRC without a MID.
    @Benchmark
    public RtpDemuxer.Result<String> demuxBound() {
        return demuxer.route(withoutMid);
    }
}
