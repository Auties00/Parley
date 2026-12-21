package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Bounds the allocation of a NACK round: a receive stream missing every second packet of a window, ticked once a
/// round trip later, sends one NACK naming every missing packet. The tracker writes the numbers into an array it
/// reuses and the NACK packs them once, so a round costs the session's fixed work (about 1.7 KB) plus about 4 bytes
/// per number; boxing each number twice and packing the NACK three times cost about 71 bytes per number (round 26
/// perf probe NackProbe).
@DisplayName("NACK generation allocation")
class NackGenerationAllocationTest {
    private static final long SSRC = 0x11223344L;

    @ParameterizedTest
    @ValueSource(ints = {100, 800})
    @DisplayName("sends a NACK round with a few bytes per missing packet, not a boxed Long and Integer each")
    void perRound(int missing) {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        var receiver = new PacketReceiver[1];
        var nacks = new int[1];
        var items = new int[1];
        var transport = new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) {
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
                // Walks the common headers rather than parsing, so the check allocates nothing
                for (var at = plainCompoundRtcp.position(); at < plainCompoundRtcp.limit(); ) {
                    var words = plainCompoundRtcp.getShort(at + 2) & 0xFFFF;
                    if ((plainCompoundRtcp.get(at) & 0x1F) == Nack.FORMAT
                            && (plainCompoundRtcp.get(at + 1) & 0xFF) == RtcpPacket.TRANSPORT_FEEDBACK) {
                        nacks[0]++;
                        items[0] = words - 2;
                    }
                    at += 4 * (words + 1);
                }
            }

            @Override
            public void setRtpReceiver(PacketReceiver packetReceiver) {
                receiver[0] = packetReceiver;
            }

            @Override
            public void setRtcpReceiver(PacketReceiver packetReceiver) {
            }

            @Override
            public int protectionOverhead() {
                return 0;
            }
        };
        var now = new long[]{1_000_000_000L};
        // seed: the session's own SSRC and sequence choices are irrelevant to the allocation measured
        var random = new SplittableRandom(1);
        var session = RtpSession.builder(transport).clock(() -> now[0]).manualTimers()
                .random(random).localSsrc(0x2000).cname("receiver").extensions(extensions).build();
        try {
            session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).mid("0").extensions(extensions)
                    .feedback(Set.of(FeedbackMechanism.NACK)).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(255)).build());
            var packet = ByteBuffer.allocate(1200);
            var payload = ByteBuffer.wrap(new byte[100]);
            var mid = new Mid("0").encode();
            var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            var thread = Thread.currentThread().threadId();
            var sequence = 0;
            var ticks = 200;
            var perTick = 0.0;
            for (var round = 0; round < 12; round++) {
                // A jump past the tracked window forgets the previous round's packets, then every second packet of
                // the new window is lost
                sequence += 2 * NackTracker.MAX_MISSING + 7;
                for (var index = 0; index <= 2 * missing; index += 2) {
                    now[0] += 1_000_000L;
                    var current = (sequence + index) & 0xFFFF;
                    var written = RtpPacketWriter.into(packet.clear()).ssrc(SSRC).payloadType(96).sequence(current)
                            .timestamp(3000L * current).extension(1, mid.duplicate()).payload(payload.duplicate())
                            .finish();
                    receiver[0].receive(written, now[0]);
                }
                sequence += 2 * missing + 1;
                session.tick();
                nacks[0] = 0;
                var before = bean.getThreadAllocatedBytes(thread);
                for (var tick = 0; tick < ticks; tick++) {
                    now[0] += 150_000_000L;
                    session.tick();
                }
                perTick = (double) (bean.getThreadAllocatedBytes(thread) - before) / ticks;
                assertEquals(ticks, nacks[0], "one NACK per round trip");
                // Every second number of the window: one PID/BLP pair covers nine of them
                assertEquals((missing + 8) / 9, items[0]);
            }
            var limit = 2_200 + 8.0 * missing;
            assertTrue(perTick < limit, "a NACK round naming " + missing + " packets allocates " + perTick
                    + " bytes, more than " + limit);
        } finally {
            session.close();
        }
    }
}
