package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [RtpSession] changes a stream's SSRC at most once every 5 seconds, whichever of the stream's media, RTX and
/// FlexFEC SSRCs a peer collides with.
@DisplayName("SSRC changes of one stream")
class StreamSsrcChangeRateTest {
    private static ByteBuffer rtp(long ssrc, int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).ssrc(ssrc).payload(ByteBuffer.wrap(new byte[]{1, 2, 3})).finish();
    }

    @Test
    @DisplayName("happen at most once every 5 seconds, whichever of its SSRCs collides")
    void onceEveryFiveSeconds() {
        var net = new TestNetwork();
        var changes = new ArrayList<SsrcChange>();
        var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
        session.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).rtx(2222, 97)
                .fec(new FecConfig.Flexfec(98, 3333, false, 20)).build());
        net.left.rtpReceiver.receive(rtp(1111, 1), net.clock.nanos());
        net.clock.advanceMillis(1_000);
        net.left.rtpReceiver.receive(rtp(2222, 1), net.clock.nanos());
        net.clock.advanceMillis(1_000);
        net.left.rtpReceiver.receive(rtp(3333, 1), net.clock.nanos());
        assertEquals(1, changes.size(), "SSRC changes of the stream within two seconds: " + changes);
        net.clock.advanceMillis(4_000);
        net.left.rtpReceiver.receive(rtp(2222, 2), net.clock.nanos());
        assertEquals(2, changes.size(), "SSRC changes of the stream after the hold-off: " + changes);
        assertEquals(2222, changes.get(1).oldSsrc());
    }
}
