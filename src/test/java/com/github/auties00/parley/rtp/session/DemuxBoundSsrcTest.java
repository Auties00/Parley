package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.extension.RtpStreamId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the demultiplexer's path for a packet whose SSRC is bound: identifiers that name the bound route take it
/// at once, and a MID or RID that names another route still moves the SSRC.
@DisplayName("demultiplexing a bound SSRC")
class DemuxBoundSsrcTest {
    private static final HeaderExtensionMap IDS = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 2,
            HeaderExtensionUris.RTP_STREAM_ID));

    private static RtpPacket packet(long ssrc, String mid, String rid) throws Exception {
        var writer = RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(ssrc).payloadType(96).sequence(1)
                .timestamp(0).extension(1, new Mid(mid).encode());
        if (rid != null) {
            writer.extension(2, new RtpStreamId(rid).encode());
        }
        return RtpPacket.parse(writer.payload(ByteBuffer.wrap(new byte[]{1})).finish());
    }

    @Test
    @DisplayName("still lets the MID and RID prevail over the binding of the SSRC")
    void identifiersPrevail() throws Exception {
        var routes = new ArrayList<RtpDemuxer.Route<String>>();
        for (var index = 0; index < 32; index++) {
            routes.add(new RtpDemuxer.Route<>("m" + index, Optional.of(Integer.toString(index)),
                    Optional.empty(), Set.of(), Set.of(96)));
        }
        routes.add(new RtpDemuxer.Route<>("s-h", Optional.of("s"), Optional.of("h"), Set.of(), Set.of(96)));
        routes.add(new RtpDemuxer.Route<>("s-l", Optional.of("s"), Optional.of("l"), Set.of(), Set.of(96)));
        var demuxer = RtpDemuxer.create(IDS, routes);
        assertEquals(new RtpDemuxer.Result.Matched<>("m31"), demuxer.route(packet(7, "31", null)));
        assertEquals(new RtpDemuxer.Result.Matched<>("m31"), demuxer.route(packet(7, "31", null)));
        assertEquals(new RtpDemuxer.Result.Matched<>("m2"), demuxer.route(packet(7, "2", null)),
                "a new MID moves the SSRC");
        assertEquals(Optional.of("m2"), demuxer.boundTarget(7));
        assertEquals(new RtpDemuxer.Result.Matched<>("s-h"), demuxer.route(packet(9, "s", "h")));
        assertEquals(new RtpDemuxer.Result.Matched<>("s-h"), demuxer.route(packet(9, "s", null)));
        assertEquals(new RtpDemuxer.Result.Matched<>("s-l"), demuxer.route(packet(9, "s", "l")),
                "a new RID moves the SSRC");
        assertTrue(demuxer.route(packet(9, "zz", null)) instanceof RtpDemuxer.Result.Unmatched<String>,
                "an unknown MID is unmatched even for a bound SSRC");
    }
}
