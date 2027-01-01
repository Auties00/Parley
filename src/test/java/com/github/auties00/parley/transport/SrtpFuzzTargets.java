package com.github.auties00.parley.transport;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzRun;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/// The fuzz target of the SRTP and SRTCP receive path of [SrtpTransport], around the srtp library: the RTP and RTCP
/// header and SSRC reads, the cryptex profile, the estimate of the rollover counter and index, and the SRTCP `E` bit
/// and index (`tools/fuzz/README.md`).
///
/// A sender transport protects packets the input describes and a receiver transport keyed for it unprotects what the
/// input makes of them. The judge is RFC 3711: a packet protected once unprotects once, to the bytes that were
/// protected (section 3.3), when the index the receiver estimates for it is the one the sender used; which under
/// cryptex a packet with CSRCs and no header extension receives with the zero-length extension block RFC 9335 sections
/// 5.1 and 5.2 let it keep; when the estimate is another index, the packet never unprotects, since the sender's index
/// enters its authentication ([ReceiverIndex]); a packet with any byte changed never
/// unprotects, since the tag covers the header and the encrypted payload (section 3.4); a packet received again is
/// dropped as a replay (section 3.3.2); and bytes the sender never protected never unprotect. The keys are fixed: the
/// master key and salt of RFC 3711 appendix B.3 for the counter-mode suite and those of RFC 7714 section 16.1 for
/// AES-GCM, so an input reproduces.
class SrtpFuzzTargets {
    /// The suites the target runs, as signalling names them (RFC 4568, RFC 7714).
    private static final List<SrtpCryptoSuite> SUITES = List.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
            SrtpCryptoSuite.AEAD_AES_128_GCM);

    /// The master key and salt the sender protects with, by suite: RFC 3711 appendix B.3, and RFC 7714 section 16.1.
    private static final List<byte[]> SENDER_KEYS = List.of(
            HexFormat.of().parseHex("e1f97a0d3e018be0d64fa32c06de4139" + "0ec675ad498afeebb6960b3aabe6"),
            HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f" + "517569642070726f2071756f"));

    /// The SSRCs of the streams an input sends on.
    private static final long[] SSRCS = {0x1234_5678L, 0xCAFE_BABEL, 0x0000_0001L};

    /// The first sequence number of every stream, close to the wrap so that an input reaches the rollover counter.
    private static final int FIRST_SEQUENCE = 65_530;

    /// A transport below the sender or the receiver that keeps what it was given to send.
    private static final class Below implements DatagramTransport {
        private final List<byte[]> sent = new ArrayList<>();
        private PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
            var copy = new byte[datagram.remaining()];
            datagram.get(copy);
            sent.add(copy);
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

    /// The first byte chooses the suite and whether the sender uses cryptex (RFC 9335); then packets, each an
    /// operation byte and its fields: a new RTP packet delivered as protected, the same with one byte changed, the last
    /// protected RTP packet again, raw bytes, a new RTCP packet, or the same with one byte changed.
    @FuzzTest
    void unprotect(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var choice = input.choice(4);
        var suite = SUITES.get(choice & 1);
        var cryptex = (choice & 2) != 0;
        var senderKey = SENDER_KEYS.get(choice & 1);
        var receiverKey = senderKey.clone();
        for (var i = 0; i < receiverKey.length; i++) {
            receiverKey[i] ^= 0x5A;
        }
        var options = SrtpOptions.DEFAULT.withCryptex(cryptex);
        var senderBelow = new Below();
        var receiverBelow = new Below();
        var sender = SrtpTransport.sdes(senderBelow, new SdesCrypto(1, suite, senderKey),
                new SdesCrypto(1, suite, receiverKey), options);
        var receiver = SrtpTransport.sdes(receiverBelow, new SdesCrypto(1, suite, receiverKey),
                new SdesCrypto(1, suite, senderKey), options);
        var rtp = new ArrayList<byte[]>();
        var rtcp = new ArrayList<byte[]>();
        receiver.setRtpReceiver((packet, arrivalNanos) -> rtp.add(copy(packet)));
        receiver.setRtcpReceiver((packet, arrivalNanos) -> rtcp.add(copy(packet)));
        receiver.setOtherReceiver((packet, arrivalNanos) -> {
        });
        var sequences = new int[SSRCS.length];
        Arrays.fill(sequences, FIRST_SEQUENCE - 1);
        var senders = new SenderIndex[SSRCS.length];
        var receivers = new ReceiverIndex[SSRCS.length];
        for (var i = 0; i < SSRCS.length; i++) {
            senders[i] = new SenderIndex();
            receivers[i] = new ReceiverIndex();
        }
        byte[] lastProtected = null;
        try {
            for (var part : input.packets()) {
                if (part.length == 0) {
                    continue;
                }
                var operation = (part[0] & 0xFF) % 6;
                var fields = Arrays.copyOfRange(part, 1, part.length);
                rtp.clear();
                rtcp.clear();
                switch (operation) {
                    case 0, 1 -> {
                        var stream = fields.length > 0 ? (fields[0] & 0xFF) % SSRCS.length : 0;
                        sequences[stream] = (sequences[stream] + 1 + (fields.length > 1 ? (fields[1] & 0xFF) % 100 : 0))
                                & 0xFFFF;
                        var plain = rtpPacket(fields, SSRCS[stream], sequences[stream]);
                        var wire = protect(run, senderBelow, () -> sender.sendRtp(ByteBuffer.wrap(plain.clone())));
                        if (wire == null) {
                            continue;
                        }
                        var index = senders[stream].send(sequences[stream]);
                        if (operation == 0) {
                            receiverBelow.receiver.receive(ByteBuffer.wrap(wire.clone()), 0);
                            var estimate = receivers[stream].estimate(sequences[stream]);
                            if (estimate != index) {
                                run.require(rtp.isEmpty() && rtcp.isEmpty(), () -> "a protected RTP packet of index "
                                        + index + " unprotected, where the receiver estimates index " + estimate
                                        + " from the packets it authenticated (RFC 3711 section 3.3.1)");
                                run.reject("RTP packet of an index the receiver cannot estimate refused");
                                continue;
                            }
                            run.require(rtp.size() == 1 && rtcp.isEmpty(), () -> "a protected RTP packet unprotected "
                                    + rtp.size() + " times (RFC 3711 section 3.3)");
                            receivers[stream].authenticated(sequences[stream], estimate);
                            run.require(unprotectedAs(rtp.getFirst(), plain, cryptex), () -> "a protected RTP packet "
                                    + "unprotected to other bytes than were protected (RFC 3711 section 3.3)");
                            lastProtected = wire;
                            run.output("Unprotected");
                        } else {
                            var forged = change(wire, fields);
                            receiverBelow.receiver.receive(ByteBuffer.wrap(forged), 0);
                            run.require(rtp.isEmpty() && rtcp.isEmpty(), () -> "an RTP packet with a byte changed "
                                    + "unprotected (RFC 3711 section 3.4)");
                            run.reject("forged RTP refused");
                        }
                    }
                    case 2 -> {
                        if (lastProtected == null) {
                            continue;
                        }
                        receiverBelow.receiver.receive(ByteBuffer.wrap(lastProtected.clone()), 0);
                        run.require(rtp.isEmpty() && rtcp.isEmpty(), () -> "an RTP packet received again unprotected"
                                + " (RFC 3711 section 3.3.2)");
                        run.reject("replay refused");
                    }
                    case 3 -> {
                        receiverBelow.receiver.receive(ByteBuffer.wrap(fields), 0);
                        run.require(rtp.isEmpty() && rtcp.isEmpty(), () -> "bytes the sender never protected "
                                + "unprotected");
                        run.reject("raw bytes refused");
                    }
                    default -> {
                        var stream = fields.length > 0 ? (fields[0] & 0xFF) % SSRCS.length : 0;
                        var plain = rtcpPacket(SSRCS[stream]);
                        var wire = protect(run, senderBelow, () -> sender.sendRtcp(ByteBuffer.wrap(plain.clone())));
                        if (wire == null) {
                            continue;
                        }
                        if (operation == 4) {
                            receiverBelow.receiver.receive(ByteBuffer.wrap(wire.clone()), 0);
                            run.require(rtcp.size() == 1 && rtp.isEmpty(), () -> "a protected RTCP packet unprotected "
                                    + rtcp.size() + " times (RFC 3711 section 3.4)");
                            run.require(Arrays.equals(rtcp.getFirst(), plain), () -> "a protected RTCP packet "
                                    + "unprotected to other bytes than were protected");
                            run.output("UnprotectedRtcp");
                        } else {
                            receiverBelow.receiver.receive(ByteBuffer.wrap(change(wire, fields)), 0);
                            run.require(rtp.isEmpty() && rtcp.isEmpty(), () -> "an RTCP packet with a byte changed "
                                    + "unprotected (RFC 3711 section 3.4)");
                            run.reject("forged RTCP refused");
                        }
                    }
                }
            }
        } finally {
            sender.close();
            receiver.close();
        }
    }

    /// A send that protects one packet.
    @FunctionalInterface
    private interface Send {
        void run() throws Exception;
    }

    /// The packet index of RFC 3711 section 3.3.1 a sender gives the packets of one stream: its rollover counter
    /// starts at zero and grows by one each time the sequence number wraps.
    private static final class SenderIndex {
        private long rollover;
        private int last = -1;

        /// {@return the index of the packet of sequence number `sequence` this stream protects next}
        long send(int sequence) {
            if (last >= 0 && sequence < last) {
                rollover++;
            }
            last = sequence;
            return rollover << 16 | sequence;
        }
    }

    /// The index a receiver estimates for a packet of one stream, by RFC 3711 section 3.3.1 and the pseudocode of its
    /// appendix A: the rollover counter starts at zero, since no signalling gives it (a receiver joining a session
    /// MUST be told it out of band), `s_l` is the sequence number of the first packet, and the estimate takes
    /// `v` from `ROC - 1`, `ROC` and `ROC + 1` so that the index is the closest to `2^16 * ROC + s_l`. Only an
    /// authenticated packet updates them (section 3.3.1: after the packet has been processed and authenticated), so a
    /// packet with a byte changed leaves them as they were. A packet estimated at another index than the sender's
    /// never authenticates: the rollover counter is part of the authenticated input of the HMAC suites (RFC 3711
    /// section 4.2) and of the IV of AES-GCM (RFC 7714 section 8.1).
    private static final class ReceiverIndex {
        private boolean started;
        private long rollover;
        private int highest;

        /// {@return the index the receiver estimates for a packet of sequence number `sequence`}
        long estimate(int sequence) {
            if (!started) {
                return sequence;
            }
            var v = rollover;
            if (highest < 32_768) {
                if (sequence - highest > 32_768) {
                    v = rollover - 1;
                }
            } else if (highest - 32_768 > sequence) {
                v = rollover + 1;
            }
            return v < 0 ? -1 : v << 16 | sequence;
        }

        /// Updates the rollover counter and `s_l` after a packet of sequence number `sequence` and index `index`
        /// authenticated.
        void authenticated(int sequence, long index) {
            var v = index >>> 16;
            if (!started || v == rollover + 1) {
                started = true;
                rollover = v;
                highest = sequence;
            } else if (v == rollover && sequence > highest) {
                highest = sequence;
            }
        }
    }

    /// {@return the one datagram a send put on the wire, or `null` when the send refused its packet}
    private static byte[] protect(FuzzRun run, Below below, Send send) throws Exception {
        var before = below.sent.size();
        if (!run.step("protect", java.io.IOException.class, send::run)) {
            return null;
        }
        var count = below.sent.size() - before;
        run.require(count == 1, () -> "one send put " + count + " datagrams on the wire");
        return below.sent.getLast();
    }

    /// {@return whether `received` is what RFC 3711 section 3.3 lets the receiver deliver for the protected packet
    /// `plain`: `plain` itself, or, under cryptex, for a packet with CSRCs and no header extension, `plain` with the
    /// zero-length extension block RFC 9335 section 5.1 makes the sender add, which section 5.2 lets the receiver leave
    /// in, under its `0xC0DE` profile or the `0xBEDE` one section 6.3 lets decryption restore}
    private static boolean unprotectedAs(byte[] received, byte[] plain, boolean cryptex) {
        if (Arrays.equals(received, plain)) {
            return true;
        }
        var csrcs = plain[0] & 0x0F;
        if (!cryptex || csrcs == 0 || (plain[0] & 0x10) != 0 || received.length != plain.length + 4) {
            return false;
        }
        var end = 12 + 4 * csrcs;
        var profile = (received[end] & 0xFF) << 8 | received[end + 1] & 0xFF;
        return received[0] == (byte) (plain[0] | 0x10) && Arrays.equals(received, 1, end, plain, 1, end)
                && (profile == 0xC0DE || profile == 0xBEDE) && received[end + 2] == 0 && received[end + 3] == 0
                && Arrays.equals(received, end + 4, received.length, plain, end, plain.length);
    }

    /// {@return `wire` with one byte changed: the fields after the stream give its index and a nonzero mask}
    private static byte[] change(byte[] wire, byte[] fields) {
        var forged = wire.clone();
        var index = fields.length > 3 ? ((fields[2] & 0xFF) << 8 | fields[3] & 0xFF) % forged.length : forged.length - 1;
        var mask = fields.length > 4 && fields[4] != 0 ? fields[4] : 1;
        forged[index] ^= mask;
        return forged;
    }

    /// {@return an RTP packet of RFC 3550 section 5.1 the fields describe: a payload type of 96 to 127 (none of
    /// RFC 5761's RTCP range), the marker, up to two CSRCs, an optional one-byte header extension (RFC 8285 section
    /// 4.2), and the payload}
    private static byte[] rtpPacket(byte[] fields, long ssrc, int sequence) {
        var flags = fields.length > 2 ? fields[2] & 0xFF : 0;
        var csrcs = flags % 3;
        var extension = (flags & 0x04) != 0;
        var marker = (flags & 0x08) != 0;
        var payloadType = 96 + (flags >>> 4 & 0x1F);
        var payload = fields.length > 5 ? Arrays.copyOfRange(fields, 5, fields.length) : new byte[]{1, 2, 3};
        var buffer = ByteBuffer.allocate(12 + 4 * csrcs + (extension ? 8 : 0) + payload.length);
        buffer.put((byte) (0x80 | (extension ? 0x10 : 0) | csrcs));
        buffer.put((byte) ((marker ? 0x80 : 0) | payloadType));
        buffer.putShort((short) sequence);
        buffer.putInt(sequence * 960);
        buffer.putInt((int) ssrc);
        for (var i = 0; i < csrcs; i++) {
            buffer.putInt(0x1000 + i);
        }
        if (extension) {
            // one element of id 1 and two bytes, padded to a word
            buffer.putShort((short) 0xBEDE).putShort((short) 1).put((byte) 0x11).put((byte) 0xAB).put((byte) 0xCD)
                    .put((byte) 0);
        }
        buffer.put(payload);
        return buffer.array();
    }

    /// {@return a receiver report of RFC 3550 section 6.4.2 without report blocks}
    private static byte[] rtcpPacket(long ssrc) {
        return ByteBuffer.allocate(8).put((byte) 0x80).put((byte) 201).putShort((short) 1).putInt((int) ssrc).array();
    }

    private static byte[] copy(ByteBuffer packet) {
        var copy = new byte[packet.remaining()];
        packet.duplicate().get(copy);
        return copy;
    }

    /// {@return the seeds: for each suite, with and without cryptex, a stream across the sequence wrap and RTCP on
    /// every stream, all of which must unprotect; and inputs that change a byte, replay a packet or hand raw bytes over,
    /// none of which may}
    static FuzzSeeds seeds() {
        var seeds = new FuzzSeeds();
        for (var choice = 0; choice < 4; choice++) {
            var stream = new ArrayList<byte[]>();
            for (var i = 0; i < 10; i++) {
                // a new packet on stream 0, sequence step 1; flags 0x05: two CSRCs and the extension, 0x0d the marker too
                stream.add(FuzzSeeds.hex("00 00 00 " + (i == 9 ? "0d" : "05") + " 0000 6d656469612d3" + i));
            }
            seeds.add("unprotect", "valid-Unprotected-" + choice + ".bin",
                    FuzzSeeds.concat(FuzzSeeds.u8(choice), FuzzBytes.join(stream)));
            seeds.add("unprotect", "valid-UnprotectedRtcp-" + choice + ".bin", FuzzSeeds.concat(FuzzSeeds.u8(choice),
                    FuzzBytes.join(List.of(FuzzSeeds.hex("04 00"), FuzzSeeds.hex("04 01"), FuzzSeeds.hex("04 02")))));
            seeds.add("unprotect", "forged-" + choice + ".bin", FuzzSeeds.concat(FuzzSeeds.u8(choice), FuzzBytes.join(List.of(
                    FuzzSeeds.hex("00 01 00 05 0000 aa"),
                    // the same stream, then a changed byte at index 0x0503 modulo the length, mask 0x80
                    FuzzSeeds.hex("01 01 00 05 03 80 deadbeef"),
                    FuzzSeeds.hex("02"),
                    FuzzSeeds.hex("03 80600001000000011234567800000000000000000000"),
                    FuzzSeeds.hex("05 00 00 00 04 01")))));
        }
        return seeds;
    }
}
