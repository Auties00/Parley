package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;

/// The RTP and RTCP packets the matrix protects, written from RFC 3550, RFC 4585 and RFC 5506 without Parley's
/// packet classes, and a datagram path that records what a transport sends and hands it what a test injects.
final class MatrixPackets {
    private MatrixPackets() {
    }

    /// The RTP payload type of the matrix's packets, dynamic (RFC 3551 section 3).
    static final int PAYLOAD_TYPE = 96;

    /// The shapes of RTP header the generator varies over.
    enum HeaderShape {
        /// The fixed 12-octet header.
        PLAIN,
        /// Two CSRCs.
        CSRCS,
        /// A one-byte header extension (RFC 8285 section 4.2) of one element.
        EXTENSION,
        /// One CSRC and a two-byte header extension (RFC 8285 section 4.3).
        BOTH
    }

    /// {@return an RTP packet (RFC 3550 section 5.1) of `payloadLength` random octets}
    static byte[] rtp(long ssrc, int sequence, long timestamp, HeaderShape shape, int payloadLength, Random random) {
        var csrcs = shape == HeaderShape.CSRCS ? 2 : shape == HeaderShape.BOTH ? 1 : 0;
        var extension = shape == HeaderShape.EXTENSION || shape == HeaderShape.BOTH;
        var header = new ArrayList<byte[]>();
        header.add(new byte[]{(byte) (0x80 | (extension ? 0x10 : 0) | csrcs), (byte) PAYLOAD_TYPE});
        header.add(ReferenceSrtp.bigEndian(sequence, 2));
        header.add(ReferenceSrtp.bigEndian(timestamp, 4));
        header.add(ReferenceSrtp.bigEndian(ssrc, 4));
        for (var csrc = 0; csrc < csrcs; csrc++) {
            header.add(ReferenceSrtp.bigEndian(0x10203040L + csrc, 4));
        }
        if (shape == HeaderShape.EXTENSION) {
            // 0xBEDE, one word: element id 1 of one octet, then padding
            header.add(new byte[]{(byte) 0xBE, (byte) 0xDE, 0, 1, 0x10, (byte) random.nextInt(256), 0, 0});
        } else if (shape == HeaderShape.BOTH) {
            // 0x1000, one word: element id 2 of two octets
            header.add(new byte[]{0x10, 0x00, 0, 1, 2, 2, (byte) random.nextInt(256), (byte) random.nextInt(256)});
        }
        var payload = new byte[payloadLength];
        random.nextBytes(payload);
        header.add(payload);
        return ReferenceSrtp.concat(header.toArray(byte[][]::new));
    }

    /// {@return a sender report (RFC 3550 section 6.4.1) without report blocks}
    static byte[] senderReport(long ssrc, Random random) {
        var info = new byte[20];
        random.nextBytes(info);
        return ReferenceSrtp.concat(new byte[]{(byte) 0x80, (byte) 200, 0, 6}, ReferenceSrtp.bigEndian(ssrc, 4),
                info);
    }

    /// {@return a compound RTCP packet: a sender report, an SDES CNAME and a BYE (RFC 3550 sections 6.1, 6.5, 6.6)}
    static byte[] compound(long ssrc, Random random) {
        // SDES: one chunk of the SSRC, a CNAME item "m@x" (5 octets), END and padding to a word: 16 octets
        var sdes = ReferenceSrtp.concat(new byte[]{(byte) 0x81, (byte) 202, 0, 3}, ReferenceSrtp.bigEndian(ssrc, 4),
                new byte[]{1, 3, 'm', '@', 'x', 0, 0, 0});
        var bye = ReferenceSrtp.concat(new byte[]{(byte) 0x81, (byte) 203, 0, 1}, ReferenceSrtp.bigEndian(ssrc, 4));
        return ReferenceSrtp.concat(senderReport(ssrc, random), sdes, bye);
    }

    /// {@return a reduced-size RTCP packet (RFC 5506 section 3): one generic NACK (RFC 4585 section 6.2.1) alone}
    static byte[] reducedSize(long ssrc, long mediaSsrc, int lostSequence) {
        return ReferenceSrtp.concat(new byte[]{(byte) 0x81, (byte) 205, 0, 3}, ReferenceSrtp.bigEndian(ssrc, 4),
                ReferenceSrtp.bigEndian(mediaSsrc, 4), ReferenceSrtp.bigEndian(lostSequence, 2), new byte[]{0, 5});
    }

    /// {@return the bytes between a buffer's position and limit}
    static byte[] bytes(ByteBuffer buffer) {
        var copy = new byte[buffer.remaining()];
        buffer.duplicate().get(copy);
        return copy;
    }

    /// A datagram path that keeps every datagram sent on it and delivers injected ones to its receiver on the
    /// injecting thread.
    static final class Capture implements DatagramTransport {
        /// The datagrams sent, in order.
        final List<byte[]> sent = new CopyOnWriteArrayList<>();

        /// The receiver the transport above set.
        private volatile PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
            sent.add(bytes(datagram));
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 65507;
        }

        @Override
        public void close() {
        }

        /// Hands a copy of `datagram` to the receiver.
        void inject(byte[] datagram) {
            receiver.receive(ByteBuffer.wrap(datagram.clone()), System.nanoTime());
        }
    }

    /// A receiver that keeps a copy of each packet.
    static final class Collector implements PacketReceiver {
        final List<byte[]> packets = new CopyOnWriteArrayList<>();

        @Override
        public void receive(ByteBuffer packet, long arrivalNanos) {
            packets.add(bytes(packet));
        }
    }
}
