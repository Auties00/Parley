package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.extension.RtpStreamId;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/// The BUNDLE demultiplexer of an SFU leg with many receive m-sections: routing a packet of a bound SSRC that
/// carries the MID of the last route (`demuxWithMid`), and one that also carries a RID (`demuxWithMidAndRid`), at
/// `routes` routes. With the binding checked first both cost the same at every route count.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DemuxRoutesBenchmark {
    @Param({"2", "16", "64"})
    public int routes;

    private RtpDemuxer<String> demuxer;
    private RtpPacket withMid;
    private RtpPacket withMidAndRid;

    @Setup
    public void setup() throws RtpFormatException {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 2,
                HeaderExtensionUris.RTP_STREAM_ID));
        var list = new ArrayList<RtpDemuxer.Route<String>>();
        for (var index = 0; index < routes; index++) {
            list.add(new RtpDemuxer.Route<>("m" + index, Optional.of(Integer.toString(index)), Optional.of("h"),
                    Set.of(), Set.of(96)));
        }
        demuxer = RtpDemuxer.create(extensions, list);
        var last = Integer.toString(routes - 1);
        withMid = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96).ssrc(0x11223344L)
                .sequence(1).timestamp(3000).extension(1, new Mid(last).encode())
                .extension(2, new RtpStreamId("h").encode()).payload(ByteBuffer.allocate(1000)).finish());
        withMidAndRid = withMid;
        withMid = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96).ssrc(0x55667788L)
                .sequence(1).timestamp(3000).extension(1, new Mid(last).encode())
                .payload(ByteBuffer.allocate(1000)).finish());
        demuxer.route(withMidAndRid);
        demuxer.route(withMid);
    }

    /// Routes a packet of a bound SSRC that carries the MID of its route.
    @Benchmark
    public RtpDemuxer.Result<String> demuxWithMid() {
        return demuxer.route(withMid);
    }

    /// Routes a packet of a bound SSRC that carries the MID and RID of its route.
    @Benchmark
    public RtpDemuxer.Result<String> demuxWithMidAndRid() {
        return demuxer.route(withMidAndRid);
    }
}
