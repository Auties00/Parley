package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.RTX_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.patterned;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.valueOf;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the framing of received packets when the session's extension map and a receive stream's name different
/// layouts: the session's frames every packet, those the stream rebuilds from RTX, FEC and its packet transform
/// included, so a rebuilt packet exposes the elements its original would have, and a layout the session changes to
/// frames the packets FEC recovers from then on.
@DisplayName("receive framing")
class ReceiveLayoutTest {
    private static final ExtensionLayout PRIVATE = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE);
    private static final int MEDIA_PT = 96;
    private static final int RED_PT = 100;
    private static final int ULPFEC_PT = 101;
    private static final int FLEXFEC_PT = 98;
    private static final long FLEXFEC_SSRC = 3333;

    /// The ids every test sends with, the transport-wide sequence number the sending session stamps on each packet.
    private static final HeaderExtensionMap IDS =
            HeaderExtensionMap.of(Map.of(4, HeaderExtensionUris.TRANSPORT_WIDE_CC));
    /// The same ids under the private profile.
    private static final HeaderExtensionMap WRITTEN = IDS.withLayout(PRIVATE);

    private static FecConfig fec(boolean ulpfec, int percent) {
        return ulpfec ? new FecConfig.Ulpfec(RED_PT, ULPFEC_PT, percent)
                : new FecConfig.Flexfec(FLEXFEC_PT, FLEXFEC_SSRC, true, percent);
    }

    /// {@return whether `packet` is the media packet carrying patterned payload `value`, plain or in RED}
    private static boolean carries(RtpPacket packet, boolean ulpfec, int value) {
        if (packet.ssrc() != VIDEO_SSRC) {
            return false;
        }
        var payload = packet.payload();
        return ulpfec ? packet.payloadType() == RED_PT && payload.get(0) == MEDIA_PT && payload.get(1) == value
                : packet.payloadType() == MEDIA_PT && payload.get(0) == value;
    }

    /// Sends a frame of the patterned payloads `first` and `first + 1`, losing the first, which the receiver recovers
    /// from the FEC packet protecting both.
    private static void sendLosingFirst(TestNetwork net, RtpSendStream stream, boolean ulpfec, int first)
            throws Exception {
        net.left.dropRtp = packet -> carries(packet, ulpfec, first);
        send(stream, List.of(patterned(first, 120), patterned(first + 1, 120)), 3000L * first, true, Map.of(),
                VIDEO);
        net.deliver();
    }

    @ParameterizedTest(name = "session reads the private profile: {0}")
    @ValueSource(booleans = {true, false})
    @DisplayName("reads a packet restored from RTX with the session's layout, as the packets received directly")
    void restoredAsReceived(boolean sessionReadsPrivate) throws Exception {
        var ids = HeaderExtensionMap.of(Map.of(4, HeaderExtensionUris.TRANSPORT_WIDE_CC));
        var written = ids.withLayout(PRIVATE);
        var sessionMap = sessionReadsPrivate ? written : ids;
        var streamMap = sessionReadsPrivate ? ids : written;
        var net = new TestNetwork();
        var left = net.session(net.left, 10).extensions(written).build();
        var right = net.session(net.right, 20).extensions(sessionMap).build();
        var stream = left.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000).rtx(RTX_SSRC, 97)
                .extensions(written).feedback(Set.of(FeedbackMechanism.NACK)).build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                .rtxPayloadType(97, 96).extensions(streamMap).feedback(Set.of(FeedbackMechanism.NACK)).build());
        var direct = new ArrayList<Boolean>();
        var restored = new ArrayList<Boolean>();
        receive.setPacketReceiver(packet -> (valueOf(packet) == 5 ? restored : direct)
                .add(packet.extension(4).isPresent()));
        var dropped = new HashSet<Integer>();
        net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && valueOf(packet) == 5 && dropped.add(5);
        for (var index = 0; index < 12; index++) {
            send(stream, List.of(payload(index)), 3000L * index, true, Map.of(), VIDEO);
            net.deliver();
        }
        assertTrue(net.left.sentRtp.stream().anyMatch(packet -> packet.ssrc() == RTX_SSRC), "no retransmission");
        assertEquals(List.of(sessionReadsPrivate), restored);
        assertEquals(11, direct.size());
        assertTrue(direct.stream().allMatch(present -> present == sessionReadsPrivate), direct.toString());
        left.close();
        right.close();
    }

    @ParameterizedTest(name = "{0}, session reads the private profile: {1}")
    @CsvSource({"ulpfec, true", "ulpfec, false", "flexfec-03, true", "flexfec-03, false"})
    @DisplayName("reads a packet recovered from FEC with the session's layout, as the packets received directly")
    void recoveredAsReceived(String format, boolean sessionReadsPrivate) throws Exception {
        var ulpfec = format.equals("ulpfec");
        var net = new TestNetwork();
        var left = net.session(net.left, 10).extensions(WRITTEN).build();
        var right = net.session(net.right, 20).extensions(sessionReadsPrivate ? WRITTEN : IDS).build();
        var stream = left.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, MEDIA_PT, 90_000).extensions(WRITTEN)
                .fec(fec(ulpfec, 50)).build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, MEDIA_PT, 90_000)
                .extensions(sessionReadsPrivate ? IDS : WRITTEN).fec(fec(ulpfec, 0)).build());
        var present = new TreeMap<Integer, Boolean>();
        receive.setPacketReceiver(packet -> present.put(valueOf(packet), packet.extension(4).isPresent()));
        sendLosingFirst(net, stream, ulpfec, 0);
        assertEquals(1, receive.statistics().packetsRecovered(), "packets recovered");
        assertEquals(Map.of(0, sessionReadsPrivate, 1, sessionReadsPrivate), present);
        left.close();
        right.close();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"ulpfec", "flexfec-03"})
    @DisplayName("replaces the FEC decoder when the routes change the session's layout, so the packets it recovers "
            + "are read with the new one")
    void layoutChangeReplacesFecDecoder(String format) throws Exception {
        var ulpfec = format.equals("ulpfec");
        var net = new TestNetwork();
        var left = net.session(net.left, 10).extensions(WRITTEN).build();
        var right = net.session(net.right, 20).extensions(IDS).build();
        var stream = left.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, MEDIA_PT, 90_000).extensions(WRITTEN)
                .fec(fec(ulpfec, 50)).build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, MEDIA_PT, 90_000)
                .extensions(WRITTEN).fec(fec(ulpfec, 0)).build());
        var present = new TreeMap<Integer, Boolean>();
        receive.setPacketReceiver(packet -> present.put(valueOf(packet), packet.extension(4).isPresent()));
        sendLosingFirst(net, stream, ulpfec, 0);
        assertEquals(Map.of(0, false, 1, false), present, "under the standard layout");
        right.updateRoutes(RtpRoutingTable.of(WRITTEN, List.of(receive)));
        present.clear();
        sendLosingFirst(net, stream, ulpfec, 2);
        assertEquals(2, receive.statistics().packetsRecovered(), "packets recovered");
        assertEquals(Map.of(2, true, 3, true), present, "under the private layout");
        left.close();
        right.close();
    }

    /// Moves each payload two bytes into the headroom, so the stream rebuilds every packet it delivers.
    private static final class Shift implements FrameTransform {
        @Override
        public int headroom() {
            return 2;
        }

        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            for (var index = 0; index < length; index++) {
                buffer.put(offset - 2 + index, buffer.get(offset + index));
            }
            return FrameTransform.range(offset - 2, length);
        }
    }

    @ParameterizedTest(name = "session reads the private profile: {0}")
    @ValueSource(booleans = {true, false})
    @DisplayName("reads a packet its transform rebuilt with the session's layout, as it was received")
    void transformedAsReceived(boolean sessionReadsPrivate) throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).extensions(WRITTEN).build();
        var right = net.session(net.right, 20).extensions(sessionReadsPrivate ? WRITTEN : IDS).build();
        var stream = left.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, MEDIA_PT, 90_000).extensions(WRITTEN)
                .build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, MEDIA_PT, 90_000)
                .extensions(sessionReadsPrivate ? IDS : WRITTEN).build());
        receive.setPacketTransform(new Shift());
        var present = new ArrayList<Boolean>();
        var payloads = new ArrayList<byte[]>();
        receive.setPacketReceiver(packet -> {
            present.add(packet.extension(4).isPresent());
            var bytes = new byte[packet.payloadLength()];
            packet.payload().get(bytes);
            payloads.add(bytes);
        });
        for (var index = 0; index < 3; index++) {
            send(stream, List.of(patterned(index, 40)), 3000L * index, true, Map.of(), VIDEO);
            net.deliver();
        }
        assertEquals(List.of(sessionReadsPrivate, sessionReadsPrivate, sessionReadsPrivate), present);
        for (var index = 0; index < 3; index++) {
            assertArrayEquals(patterned(index, 40).array(), payloads.get(index), "payload " + index);
        }
        left.close();
        right.close();
    }
}
