package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [RtpDemuxer] documents that routing a packet whose SSRC is already bound to the route its MID names reads the
/// identifiers in place and allocates nothing: the path of every packet of a stream that keeps sending its MID.
/// When the RID extensions are negotiated too, as browsers negotiate them for video, each such route allocates a
/// read-only slice of the MID value and the `Optional` wrapping it, 56 bytes a packet once compiled.
@DisplayName("routing a bound packet that carries its MID")
class DemuxBoundRouteAllocationTest {
    @Test
    @DisplayName("allocates nothing once the SSRC is bound")
    void boundRouteAllocatesNothing() throws Exception {
        // The extensions a browser negotiates for video: the MID, the RID and the repaired RID
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 2,
                HeaderExtensionUris.RTP_STREAM_ID, 3, HeaderExtensionUris.REPAIRED_RTP_STREAM_ID));
        var demuxer = RtpDemuxer.create(extensions, List.of(
                new RtpDemuxer.Route<>("audio", Optional.of("0"), Optional.empty(), Set.<Long>of(), Set.of(111)),
                new RtpDemuxer.Route<>("video", Optional.of("1"), Optional.empty(), Set.<Long>of(), Set.of(96))));
        var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(200)).ssrc(5).payloadType(96)
                .sequence(1).timestamp(1).extension(1, new Mid("1").encode())
                .payload(ByteBuffer.wrap(new byte[100])).finish());
        assertEquals(new RtpDemuxer.Result.Matched<>("video"), demuxer.route(packet));
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var thread = Thread.currentThread().threadId();
        var routes = 1_000_000;
        var perRoute = Double.MAX_VALUE;
        // Several rounds, so the route is compiled and only steady-state allocation is measured
        for (var round = 0; round < 8; round++) {
            var before = bean.getThreadAllocatedBytes(thread);
            for (var index = 0; index < routes; index++) {
                demuxer.route(packet);
            }
            perRoute = Math.min(perRoute, (double) (bean.getThreadAllocatedBytes(thread) - before) / routes);
        }
        assertTrue(perRoute < 1, "routing a bound packet allocates " + perRoute + " bytes");
    }
}
