package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// An SSRC collision detected while a frame is being built moves the stream once the frame is out, so the frame keeps
/// one SSRC. The collision is delivered deterministically while the second packet of a three-packet frame is written.
@DisplayName("an SSRC collision while a frame is being built")
class CollisionDuringFrameTest {
    @Test
    @DisplayName("sends the whole frame on one SSRC and moves the stream after it")
    void frameStaysOnOneSsrc() throws Exception {
        var net = new TestNetwork();
        var calls = new int[]{-1};
        var transport = new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) throws IOException {
                net.left.sendRtp(plainRtp);
            }

            @Override
            public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
                net.left.sendRetainedRtp(plainRtp);
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
                net.left.sendRtcp(plainCompoundRtcp);
            }

            @Override
            public void setRtpReceiver(PacketReceiver receiver) {
                net.left.setRtpReceiver(receiver);
            }

            @Override
            public void setRtcpReceiver(PacketReceiver receiver) {
                net.left.setRtcpReceiver(receiver);
            }

            @Override
            public int protectionOverhead() {
                // Asked once per packet written; the second packet of the armed frame meets a colliding packet that
                // the reader thread delivers at that moment
                if (calls[0] >= 0 && ++calls[0] == 2) {
                    calls[0] = -1;
                    net.left.rtpReceiver.receive(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96)
                            .sequence(7).timestamp(7).ssrc(1111).payload(ByteBuffer.wrap(new byte[]{9})).finish(),
                            net.clock.nanos());
                }
                return net.left.protectionOverhead();
            }
        };
        var left = RtpSession.builder(transport).clock(net.clock).wallClock(net.clock).manualTimers()
                // seed: the replacement SSRCs only have to differ from 1111; a fixed seed keeps them reproducible
                .random(new java.util.SplittableRandom(10)).localSsrc(10).cname("left").build();
        var stream = left.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).build());
        calls[0] = 0;
        stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{1}), false),
                        PacketizedPayload.of(ByteBuffer.wrap(new byte[]{2}), false),
                        PacketizedPayload.of(ByteBuffer.wrap(new byte[]{3}), true)),
                90_000, OutgoingPacketScheduler.Priority.VIDEO);
        Set<Long> ssrcs = net.left.sentRtp.stream().filter(packet -> packet.timestamp() == 90_000)
                .map(RtpPacket::ssrc).collect(Collectors.toSet());
        assertEquals(Set.of(1111L), ssrcs, "the frame went out on SSRCs " + ssrcs);
        assertNotEquals(1111L, stream.config().ssrc(), "the collision moved the stream after the frame");
    }
}
