package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An SSRC collision met while a built frame's packets are being handed to the transport is deferred until they
/// are all sent: the frame leaves whole on the old SSRC, then the BYE, and nothing of the old SSRC follows the BYE
/// (RFC 3550 sections 6.6 and 8.2), as an SRTP transport, which refuses a retired SSRC, requires.
@DisplayName("an SSRC collision while a built frame is being sent")
class CollisionWhileFrameSendsTest {
    @Test
    @DisplayName("sends nothing of the old SSRC after its BYE and keeps the frame whole")
    void nothingAfterBye() throws Exception {
        var net = new TestNetwork();
        var armed = new boolean[1];
        var wire = new ArrayList<String>();
        var retired = new ArrayList<Long>();
        var transport = new SessionTransport() {
            private void send(ByteBuffer plainRtp, boolean retained) throws IOException {
                var packet = RtpPacket.parse(plainRtp.duplicate()).copy();
                if (armed[0]) {
                    armed[0] = false;
                    // the reader thread meets a packet carrying the stream's SSRC while this one is protected
                    net.left.rtpReceiver.receive(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96)
                            .sequence(7).timestamp(7).ssrc(1111).payload(ByteBuffer.wrap(new byte[]{9})).finish(),
                            net.clock.nanos());
                }
                // as SrtpTransport does for an SSRC it retired
                if (retired.contains(packet.ssrc())) {
                    throw new IOException("SSRC " + packet.ssrc() + " was retired and sends nothing more");
                }
                wire.add("RTP ssrc=" + packet.ssrc() + " seq=" + packet.sequence() + " ts=" + packet.timestamp());
                if (retained) {
                    net.left.sendRetainedRtp(plainRtp);
                } else {
                    net.left.sendRtp(plainRtp);
                }
            }

            @Override
            public void sendRtp(ByteBuffer plainRtp) throws IOException {
                send(plainRtp, false);
            }

            @Override
            public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
                send(plainRtp, true);
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
                try {
                    for (var packet : RtcpPacket.parseCompound(plainCompoundRtcp.duplicate())) {
                        if (packet instanceof Bye bye) {
                            wire.add("BYE " + bye.ssrcs());
                        }
                    }
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
                net.left.sendRtcp(plainCompoundRtcp);
            }

            @Override
            public void retireSendSource(long ssrc) {
                retired.add(ssrc);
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
                return net.left.protectionOverhead();
            }
        };
        var left = RtpSession.builder(transport).clock(net.clock).wallClock(net.clock).manualTimers()
                // seed: the replacement SSRC only has to differ from 1111; a fixed seed keeps it reproducible
                .random(new java.util.SplittableRandom(10)).localSsrc(10).cname("left").build();
        var stream = left.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).build());
        stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{0}), true)), 0,
                OutgoingPacketScheduler.Priority.VIDEO);
        armed[0] = true;
        IOException failure = null;
        try {
            stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{1}), false),
                            PacketizedPayload.of(ByteBuffer.wrap(new byte[]{2}), false),
                            PacketizedPayload.of(ByteBuffer.wrap(new byte[]{3}), true)),
                    90_000, OutgoingPacketScheduler.Priority.VIDEO);
        } catch (IOException exception) {
            failure = exception;
        }
        var bye = wire.indexOf("BYE [1111]");
        assertTrue(bye >= 0, "no BYE for the colliding SSRC: " + wire);
        var after = wire.subList(bye + 1, wire.size()).stream().filter(entry -> entry.startsWith("RTP ssrc=1111 "))
                .toList();
        assertTrue(after.isEmpty() && failure == null, "wire order " + wire + "; send failed with " + failure);
        assertEquals(3, wire.stream().filter(entry -> entry.endsWith("ts=90000")).count(),
                "the frame's packets on the wire: " + wire);
    }
}
