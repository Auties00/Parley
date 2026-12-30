package com.github.auties00.parley.net;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/// The fuzz target of the RFC 7983 demultiplexer, which classifies every datagram of a shared transport address before
/// anything else reads it (`tools/fuzz/README.md`).
class NetFuzzTargets {
    /// The classes of RFC 7983 section 7, by first byte: STUN 0 to 3, ZRTP 16 to 19, DTLS 20 to 63, TURN channel data
    /// 64 to 79, RTP and RTCP 128 to 191; every other first byte, and an empty datagram, matches none.
    private static int rfc7983(byte[] datagram) {
        if (datagram.length == 0) {
            return PacketClassifier.UNMATCHED;
        }
        var first = datagram[0] & 0xFF;
        if (first <= 3) {
            return PacketClassifier.STUN;
        }
        if (first >= 16 && first <= 19) {
            return PacketClassifier.ZRTP;
        }
        if (first >= 20 && first <= 63) {
            return PacketClassifier.DTLS;
        }
        if (first >= 64 && first <= 79) {
            return PacketClassifier.TURN_CHANNEL;
        }
        if (first >= 128 && first <= 191) {
            return PacketClassifier.RTP_RTCP;
        }
        return PacketClassifier.UNMATCHED;
    }

    /// A transport below the demultiplexer that hands it the fuzz input and sends nothing anywhere.
    private static final class Below implements DatagramTransport {
        private PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 65535;
        }

        @Override
        public void close() {
        }
    }

    /// Classifies each packet of the input through [PacketClassifier#RFC7983], by its first byte, by a buffer at its
    /// position and by an offset into a larger buffer, and delivers it through a [DatagramDemux] over
    /// [PacketClassifier#RFC7983]: every answer must be the class of RFC 7983 section 7, and the datagram must reach
    /// the route of that class, or the unmatched receiver, exactly once and unchanged.
    @FuzzTest
    void demux(byte[] data) throws Exception {
        var run = Fuzz.start();
        var classes = new int[]{PacketClassifier.STUN, PacketClassifier.ZRTP, PacketClassifier.DTLS,
                PacketClassifier.TURN_CHANNEL, PacketClassifier.RTP_RTCP};
        var below = new Below();
        var demux = DatagramDemux.over(below, PacketClassifier.RFC7983);
        var deliveries = new ArrayList<int[]>();
        var delivered = new ArrayList<byte[]>();
        try {
            for (var classId : classes) {
                demux.route(classId).setReceiver((packet, arrivalNanos) -> {
                    var copy = new byte[packet.remaining()];
                    packet.duplicate().get(copy);
                    deliveries.add(new int[]{classId});
                    delivered.add(copy);
                });
            }
            demux.setUnmatchedReceiver((packet, arrivalNanos) -> {
                var copy = new byte[packet.remaining()];
                packet.duplicate().get(copy);
                deliveries.add(new int[]{PacketClassifier.UNMATCHED});
                delivered.add(copy);
            });
            for (var datagram : FuzzBytes.of(data).packets()) {
                var expected = rfc7983(datagram);
                var byBuffer = PacketClassifier.RFC7983.classify(ByteBuffer.wrap(datagram));
                run.require(byBuffer == expected, () -> "classified " + Arrays.toString(Arrays.copyOf(datagram,
                        Math.min(1, datagram.length))) + " as " + byBuffer + ", RFC 7983 section 7 reads " + expected);
                if (datagram.length > 0) {
                    var byByte = PacketClassifier.RFC7983.classify(datagram[0]);
                    run.require(byByte == expected, () -> "classified the first byte " + (datagram[0] & 0xFF) + " as "
                            + byByte + ", RFC 7983 section 7 reads " + expected);
                }
                var framed = ByteBuffer.allocate(datagram.length + 6);
                framed.position(3).put(datagram);
                var byOffset = PacketClassifier.RFC7983.classify(framed, 3, datagram.length);
                run.require(byOffset == expected, () -> "classified at an offset as " + byOffset + ", RFC 7983 reads "
                        + expected);
                deliveries.clear();
                delivered.clear();
                below.receiver.receive(ByteBuffer.wrap(datagram), 0);
                run.require(deliveries.size() == 1, () -> "a datagram of class " + expected + " reached "
                        + deliveries.size() + " receivers");
                var reached = deliveries.getFirst()[0];
                run.require(reached == expected, () -> "a datagram of class " + expected + " reached the route of "
                        + reached);
                run.require(Arrays.equals(delivered.getFirst(), datagram), () -> "a datagram changed on its route");
                run.accept();
                run.output("Demux");
            }
            run.require(demux.unmatchedPackets() == 0, () -> "the unmatched receiver was set, yet "
                    + demux.unmatchedPackets() + " datagrams were dropped as unmatched");
        } finally {
            demux.close();
        }
    }

    /// {@return the seeds: one datagram of each class of RFC 7983 section 7 at both ends of its range, an empty one,
    /// and first bytes between the ranges}
    static FuzzSeeds seeds() {
        var packets = new ArrayList<byte[]>();
        for (var first : List.of(0, 3, 16, 19, 20, 63, 64, 79, 128, 191)) {
            packets.add(FuzzSeeds.concat(FuzzSeeds.u8(first), FuzzSeeds.utf8("payload")));
        }
        var unmatched = new ArrayList<byte[]>();
        for (var first : List.of(4, 15, 80, 127, 192, 255)) {
            unmatched.add(FuzzSeeds.concat(FuzzSeeds.u8(first), FuzzSeeds.utf8("between")));
        }
        unmatched.add(new byte[0]);
        return new FuzzSeeds()
                .add("demux", "valid-Demux-ranges.bin", FuzzBytes.join(packets))
                .add("demux", "valid-Demux-unmatched.bin", FuzzBytes.join(unmatched));
    }
}
