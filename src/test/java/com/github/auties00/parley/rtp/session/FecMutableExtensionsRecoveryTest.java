package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.fec.FecEncoder;
import com.github.auties00.parley.rtp.fec.FecFormat;
import com.github.auties00.parley.rtp.fec.Red;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A libwebrtc sender (Chrome) computes its ULPFEC and FlexFEC parity before its pacer writes the transmission time
/// offset (`toffset`) and the pacer exit and network fields of `video-timing`, as it does the transport-wide
/// sequence number and the absolute send time; its receivers zero all of them in every media packet before decoding
/// (`RtpPacket::ZeroMutableExtensions`). The receive stream zeroes only the transport-wide sequence number and the
/// absolute send time, so with `toffset` or `video-timing` negotiated a packet recovered from such FEC is corrupt:
/// the stamped bytes of the packets it is rebuilt from are XORed into it, into its payload when their header is
/// longer, as `video-timing` on the last packet of a timing frame makes it. A sender of this library protects the
/// same fields as zero, whatever values the application writes, so either receiver rebuilds its packets intact.
@DisplayName("FEC recovery with the mutable header extensions libwebrtc stamps after protecting")
class FecMutableExtensionsRecoveryTest {
    private static final long SSRC = 7;
    private static final int MEDIA_PT = 96;
    private static final int RED_PT = 100;
    private static final int ULPFEC_PT = 101;
    private static final int FLEXFEC_PT = 98;
    private static final long FLEXFEC_SSRC = 3333;
    private static final int TOFFSET_ID = 6;
    private static final int VIDEO_TIMING_ID = 7;
    /// The offset of the pacer exit delta in a 13-byte `video-timing` value: flags, encode start, encode finish and
    /// packetization finish come first; libwebrtc zeroes from there to the end.
    private static final int PACER_EXIT_OFFSET = RtpReceiveStream.VIDEO_TIMING_PACER_EXIT_OFFSET;

    private static HeaderExtensionMap extensions() {
        var map = new HashMap<>(RtpSessionTest.EXTENSIONS.entries());
        map.put(TOFFSET_ID, HeaderExtensionUris.TOFFSET);
        map.put(VIDEO_TIMING_ID, HeaderExtensionUris.VIDEO_TIMING);
        return HeaderExtensionMap.of(map);
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    /// The media packet as the libwebrtc packetizer leaves it, before its pacer: `toffset` reserved as zeros and, on
    /// the last packet of the frame (a timing frame), `video-timing` with its encoder fields set and the rest zero.
    private static byte[] unstamped(int sequence, boolean last) {
        var payload = new byte[120];
        for (var i = 0; i < payload.length; i++) {
            payload[i] = (byte) (sequence * 31 + i);
        }
        var writer = RtpPacketWriter.into(ByteBuffer.allocate(512)).ssrc(SSRC).payloadType(MEDIA_PT)
                .sequence(sequence).timestamp(90_000).marker(last)
                .extension(TOFFSET_ID, ByteBuffer.wrap(new byte[3]));
        if (last) {
            var timing = new byte[13];
            timing[0] = 1;
            timing[2] = 3;
            timing[4] = 9;
            timing[6] = 12;
            writer.extension(VIDEO_TIMING_ID, ByteBuffer.wrap(timing));
        }
        return bytes(writer.payload(ByteBuffer.wrap(payload)).finish());
    }

    /// Writes what the libwebrtc pacer stamps after the FEC was computed: a `toffset` and the pacer exit and
    /// network deltas of `video-timing`.
    private static void stamp(byte[] packet, int sequence) throws Exception {
        var parsed = RtpPacket.parse(ByteBuffer.wrap(packet));
        var toffset = parsed.extensionOffset(TOFFSET_ID).orElseThrow();
        packet[toffset] = 0;
        packet[toffset + 1] = (byte) (0x10 + sequence);
        packet[toffset + 2] = (byte) (0x40 + 3 * sequence);
        var timing = parsed.extensionOffset(VIDEO_TIMING_ID);
        if (timing.isPresent()) {
            for (var i = PACER_EXIT_OFFSET; i < 13; i++) {
                packet[timing.getAsInt() + i] = (byte) (0x5A + i);
            }
        }
    }

    /// Wraps a media packet in RED with a primary block only, as libwebrtc sends ULPFEC-protected video.
    private static byte[] red(byte[] plain) throws Exception {
        var parsed = RtpPacket.parse(ByteBuffer.wrap(plain));
        var header = parsed.headerLength();
        var out = new byte[plain.length + 1];
        System.arraycopy(plain, 0, out, 0, header);
        out[1] = (byte) ((plain[1] & 0x80) | RED_PT);
        out[header] = (byte) MEDIA_PT;
        System.arraycopy(plain, header, out, header + 1, plain.length - header);
        return out;
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"ulpfec", "flexfec-03"})
    @DisplayName("rebuilds the lost packet exactly as it was protected, its payload intact")
    void recoveredPayloadIntact(String format) throws Exception {
        var ulpfec = format.equals("ulpfec");
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(extensions()).build();
        var fec = ulpfec ? new FecConfig.Ulpfec(RED_PT, ULPFEC_PT, 0)
                : new FecConfig.Flexfec(FLEXFEC_PT, FLEXFEC_SSRC, true, 0);
        var rx = session.createReceiveStream(ReceiveStreamConfig.builder(MEDIA_PT, 90_000).ssrc(SSRC).fec(fec)
                .extensions(extensions()).build());
        var delivered = new TreeMap<Integer, byte[]>();
        rx.setPacketReceiver(packet -> delivered.put(packet.sequence(), bytes(packet.payload())));
        // One frame of four packets, the last one of a timing frame; the FEC packet protects all four
        var first = 1000;
        var media = new ArrayList<byte[]>();
        var encoder = FecEncoder.create(ulpfec ? FecFormat.ULPFEC : FecFormat.FLEXFEC_03, SSRC, 25);
        for (var i = 0; i < 4; i++) {
            var packet = unstamped(first + i, i == 3);
            media.add(packet);
            encoder.add(ByteBuffer.wrap(packet.clone()));
        }
        var repair = encoder.flush();
        assertEquals(1, repair.size());
        var lost = 1;
        var originalPayload = bytes(RtpPacket.parse(ByteBuffer.wrap(media.get(lost))).payload());
        for (var i = 0; i < 4; i++) {
            if (i == lost) {
                continue;
            }
            var wire = media.get(i).clone();
            stamp(wire, i);
            net.right.rtpReceiver.receive(ByteBuffer.wrap(ulpfec ? red(wire) : wire), net.clock.nanos());
        }
        ByteBuffer fecPacket;
        if (ulpfec) {
            fecPacket = RtpPacketWriter.into(ByteBuffer.allocate(1024)).ssrc(SSRC).payloadType(RED_PT)
                    .sequence(first + 4).timestamp(90_000).extension(TOFFSET_ID, ByteBuffer.wrap(new byte[]{0, 1, 2}))
                    .payload(Red.encode(List.of(), ULPFEC_PT, repair.getFirst())).finish();
        } else {
            fecPacket = RtpPacketWriter.into(ByteBuffer.allocate(1024)).ssrc(FLEXFEC_SSRC).payloadType(FLEXFEC_PT)
                    .sequence(5).timestamp(90_000).payload(repair.getFirst()).finish();
        }
        net.right.rtpReceiver.receive(fecPacket, net.clock.nanos());
        assertEquals(1, rx.statistics().packetsRecovered(), "packets recovered");
        assertTrue(delivered.containsKey(first + lost), "the lost packet was not delivered: " + delivered.keySet());
        var recovered = delivered.get(first + lost);
        assertArrayEquals(originalPayload, recovered, "the recovered payload differs:\n  sent      "
                + HexFormat.of().formatHex(originalPayload) + "\n  recovered " + HexFormat.of().formatHex(recovered));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"ulpfec", "flexfec-03"})
    @DisplayName("protects the toffset and video-timing values an application writes as zero when sending")
    void sentParityIgnoresMutableValues(String format) throws Exception {
        var ulpfec = format.equals("ulpfec");
        var net = new TestNetwork();
        var left = net.session(net.left, 10).extensions(extensions()).build();
        var right = net.session(net.right, 20).extensions(extensions()).build();
        var stream = left.createSendStream(SendStreamConfig.builder("v", SSRC, MEDIA_PT, 90_000)
                .extensions(extensions()).fec(ulpfec ? new FecConfig.Ulpfec(RED_PT, ULPFEC_PT, 50)
                        : new FecConfig.Flexfec(FLEXFEC_PT, FLEXFEC_SSRC, true, 50)).build());
        var rx = right.createReceiveStream(ReceiveStreamConfig.builder(MEDIA_PT, 90_000).mid("v").ssrc(SSRC)
                .fec(ulpfec ? new FecConfig.Ulpfec(RED_PT, ULPFEC_PT, 0)
                        : new FecConfig.Flexfec(FLEXFEC_PT, FLEXFEC_SSRC, true, 0))
                .extensions(extensions()).build());
        var delivered = new TreeMap<Integer, byte[]>();
        rx.setPacketReceiver(packet -> delivered.put(RtpSessionTest.valueOf(packet), bytes(packet.payload())));
        // A frame of two packets, the first lost, the second carrying video-timing and so a longer header; one FEC
        // packet protects both. Patterned payloads start with their index
        net.left.dropRtp = packet -> packet.ssrc() == SSRC && (ulpfec
                ? packet.payloadType() == RED_PT && packet.payload().get(0) == MEDIA_PT && packet.payload().get(1) == 0
                : packet.payloadType() == MEDIA_PT && packet.payload().get(0) == 0);
        var sent = new HashMap<Integer, byte[]>();
        var payloads = new ArrayList<PacketizedPayload>();
        for (var i = 0; i < 2; i++) {
            var body = RtpSessionTest.patterned(i, 120);
            sent.put(i, bytes(body));
            var values = new HashMap<URI, ByteBuffer>();
            values.put(HeaderExtensionUris.TOFFSET, ByteBuffer.wrap(new byte[]{0, (byte) (0x10 + i), (byte) (3 * i)}));
            if (i == 1) {
                var timing = new byte[13];
                for (var j = 0; j < timing.length; j++) {
                    timing[j] = (byte) (0x5A + j);
                }
                values.put(HeaderExtensionUris.VIDEO_TIMING, ByteBuffer.wrap(timing));
            }
            payloads.add(new PacketizedPayload(body, i == 1, Map.copyOf(values)));
        }
        stream.send(payloads, 0, OutgoingPacketScheduler.Priority.VIDEO);
        net.deliver();
        assertEquals(1, rx.statistics().packetsRecovered(), "packets recovered");
        assertEquals(sent.keySet(), delivered.keySet());
        for (var entry : sent.entrySet()) {
            assertArrayEquals(entry.getValue(), delivered.get(entry.getKey()), "payload " + entry.getKey());
        }
    }
}
