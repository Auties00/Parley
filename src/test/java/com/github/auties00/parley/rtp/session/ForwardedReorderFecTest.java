package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// A forwarding stream keeps the sequence number of a packet its source reordered, so the frame reaches the FEC
/// encoder out of sequence order. A repair payload whose first protected packet (in arrival order) is not its lowest
/// numbered one makes the encoder throw, and the batch it never cleared makes every later frame throw too.
@DisplayName("FEC of a reordered forwarded frame")
class ForwardedReorderFecTest {
    private static final long SOURCE_SSRC = 7777;

    private static RtpPacket source(int sequence, boolean marker) throws Exception {
        var payload = RtpSessionTest.patterned(sequence, 40);
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(128)).ssrc(SOURCE_SSRC).payloadType(96)
                .sequence(sequence).timestamp(90_000).marker(marker).payload(payload).finish());
    }

    @ParameterizedTest(name = "ulpfec={0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("forwards and protects a frame whose packets arrive as 10, 12, 11, 13, and the frame after it")
    void reorderedFrame(boolean ulpfec) throws Exception {
        var pair = new Pair();
        FecConfig sent = ulpfec ? new FecConfig.Ulpfec(100, 101, 50) : new FecConfig.Flexfec(98, 3333, false, 50);
        FecConfig received = ulpfec ? new FecConfig.Ulpfec(100, 101, 0) : new FecConfig.Flexfec(98, 3333, false, 0);
        var stream = pair.left.createSendStream(RtpSessionTest.video().fec(sent).build());
        pair.receive(RtpSessionTest.videoReceiver().fec(received).build());
        var now = pair.net.clock.nanos();
        stream.forward(source(10, false), 96, Map.of(), true, now);
        stream.forward(source(12, false), 96, Map.of(), false, now);
        // 11 arrives late, after 12, and keeps the number of its gap
        stream.forward(source(11, false), 96, Map.of(), false, now);
        Throwable first = null;
        try {
            stream.forward(source(13, true), 96, Map.of(), false, now);
        } catch (IllegalArgumentException exception) {
            first = exception;
        }
        // the next frame arrives in order
        Throwable second = null;
        try {
            stream.forward(source(14, false), 96, Map.of(), false, now);
            stream.forward(source(15, true), 96, Map.of(), false, now);
        } catch (IllegalArgumentException exception) {
            second = exception;
        }
        assertNull(first, "forwarding the reordered frame's marker packet");
        assertNull(second, "forwarding the next frame, in order");
        pair.net.deliver();
        var repairs = pair.net.left.sentRtp.stream()
                .filter(packet -> ulpfec ? packet.payloadType() == 100 && (packet.payload().get(0) & 0x7F) == 101
                        : packet.ssrc() == 3333)
                .count();
        assertEquals(3, repairs, "two repair packets for the first frame, one for the second");
        var values = new TreeSet<Integer>();
        for (var packet : pair.received) {
            values.add(RtpSessionTest.valueOf(packet));
        }
        assertEquals(new TreeSet<>(List.of(10, 11, 12, 13, 14, 15)), values);
    }
}
