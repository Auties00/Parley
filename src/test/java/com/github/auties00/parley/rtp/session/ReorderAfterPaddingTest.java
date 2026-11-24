package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// A receive stream with a reorder delay holds a packet only while an earlier one is missing: a padding-only packet
/// that arrives before the media packet preceding it is not waited for once that media packet arrives.
@DisplayName("reordering around a padding-only packet")
class ReorderAfterPaddingTest {
    private static ByteBuffer media(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(100).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).extension(1, new Mid("v").encode())
                .payload(ByteBuffer.wrap(new byte[]{(byte) sequence})).finish();
    }

    private static ByteBuffer padding(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(300)).ssrc(100).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).extension(1, new Mid("v").encode()).padding(200).finish();
    }

    @Test
    @DisplayName("delivers the packets after a reordered padding-only packet at once when no packet is missing")
    void noHoldWithoutGap() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
        var stream = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(500)).build());
        var delivered = Collections.synchronizedList(new ArrayList<Integer>());
        stream.setPacketReceiver(packet -> delivered.add(packet.sequence()));
        var receiver = net.right.rtpReceiver;
        receiver.receive(media(10), net.clock.nanos());
        receiver.receive(padding(12), net.clock.nanos());
        receiver.receive(media(11), net.clock.nanos());
        receiver.receive(media(13), net.clock.nanos());
        receiver.receive(media(14), net.clock.nanos());
        assertEquals(List.of(10, 11, 13, 14), delivered, "sequence 12 was padding and 11 arrived: nothing is missing");
    }
}
