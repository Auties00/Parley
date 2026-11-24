package com.github.auties00.parley.rtp.session;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.valueOf;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 2198 names a redundant block by its timestamp offset only, and the receive stream turns the offset into a
/// sequence number with the timestamp step of the last two consecutive packets. After a pause in the audio (the
/// timestamps jump while the sequence numbers stay consecutive), the redundant copy of the frame before the pause
/// is taken for a frame many packets earlier, and delivered under that frame's sequence number when that one was
/// lost.
@DisplayName("RED block across a timestamp gap")
class RedTimestampGapTest {
    @Test
    @DisplayName("never delivers a redundant block under the sequence number of another frame")
    void redundantBlockAfterPause() throws Exception {
        var pair = new Pair();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                .extensions(EXTENSIONS).red(new RedConfig(63, 1)).build());
        pair.receive(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                .extensions(EXTENSIONS).build());
        var sent = new int[1];
        // Frames 11 and 12 are lost; 13 repeats 12, so 11 alone stays missing
        pair.net.left.dropRtp = packet -> {
            var index = sent[0]++;
            return index == 11 || index == 12;
        };
        for (var i = 0; i <= 20; i++) {
            send(stream, List.of(payload(i)), 960L * i, false, Map.of(), AUDIO);
            pair.net.deliver();
        }
        // After 200 ms of silence the next frame repeats frame 20, 9600 ticks (ten 20 ms frames) earlier
        send(stream, List.of(payload(21)), 960L * 20 + 9600, false, Map.of(), AUDIO);
        pair.net.deliver();
        var first = pair.received.getFirst().sequence();
        for (var packet : pair.received) {
            var frame = (packet.sequence() - first) & 0xFFFF;
            assertEquals(frame, valueOf(packet), "the packet delivered as sequence number " + packet.sequence()
                    + " (frame " + frame + ") carries frame " + valueOf(packet));
        }
    }
}
