package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.Map;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A source packet the network duplicated on its way to a forwarder is forwarded, and fed to the FEC encoder, twice:
/// the repair payload XORs it twice, which cancels it, while its mask still lists it, so the receiver rebuilds a
/// lost packet from the wrong parity and delivers a corrupt packet as media.
@DisplayName("FEC of a forwarded frame with a duplicated packet")
class ForwardedDuplicateFecTest {
    private static final long SOURCE_SSRC = 7777;

    private static int size(int sequence, boolean sameSize) {
        return sameSize ? 40 : 40 + 10 * (sequence % 3);
    }

    private static RtpPacket source(int sequence, boolean marker, boolean sameSize) throws Exception {
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(128)).ssrc(SOURCE_SSRC).payloadType(96)
                .sequence(sequence).timestamp(90_000).marker(marker)
                .payload(RtpSessionTest.patterned(sequence, size(sequence, sameSize))).finish());
    }

    @ParameterizedTest(name = "ulpfec={0}, same-size payloads={1}")
    @CsvSource({"false,false", "true,false", "false,true", "true,true"})
    @DisplayName("recovers the frame's last packet, lost after the forwarder, and delivers no corrupt packet")
    void duplicateInFrame(boolean ulpfec, boolean sameSize) throws Exception {
        var pair = new Pair();
        // 1% asks for one repair payload per frame, which protects every packet of it
        FecConfig sent = ulpfec ? new FecConfig.Ulpfec(100, 101, 1) : new FecConfig.Flexfec(98, 3333, false, 1);
        FecConfig received = ulpfec ? new FecConfig.Ulpfec(100, 101, 0) : new FecConfig.Flexfec(98, 3333, false, 0);
        var stream = pair.left.createSendStream(RtpSessionTest.video().fec(sent).build());
        pair.receive(RtpSessionTest.videoReceiver().fec(received).build());
        var lost = new int[1];
        pair.net.left.dropRtp = packet -> {
            var media = ulpfec ? packet.payloadType() == 100 && packet.payload().get(0) == 96
                    && packet.payload().get(1) == 12 : packet.payloadType() == 96 && packet.payload().get(0) == 12;
            lost[0] += media ? 1 : 0;
            return media;
        };
        var now = pair.net.clock.nanos();
        stream.forward(source(10, false, sameSize), 96, Map.of(), true, now);
        stream.forward(source(11, false, sameSize), 96, Map.of(), false, now);
        // the network duplicated 11 on its way to the forwarder
        stream.forward(source(11, false, sameSize), 96, Map.of(), false, now);
        stream.forward(source(12, true, sameSize), 96, Map.of(), false, now);
        pair.net.deliver();
        assertEquals(1, lost[0], "the packet of value 12 is lost after the forwarder");
        for (var packet : pair.received) {
            assertEquals(96, packet.payloadType(), "payload type of " + packet);
            var value = RtpSessionTest.valueOf(packet);
            assertEquals(RtpSessionTest.patterned(value, size(value, sameSize)), packet.payload(), "payload of " + packet);
        }
        assertTrue(pair.received.stream().anyMatch(packet -> RtpSessionTest.valueOf(packet) == 12),
                "the lost packet was not recovered");
    }
}
