package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.kernel.ByteKernels;

import java.nio.ByteBuffer;
import java.util.Arrays;

/// A custom FEC scheme for the benchmarks, the one the tests drive: one parity packet per frame, the XOR of the frame's whole RTP packets behind a
/// six-byte header (the first sequence number protected, how many follow it, a reserved byte, the XOR of their
/// lengths), so one lost packet of a frame is rebuilt byte for byte, header included. The encoder and the decoder
/// reuse every buffer, and both XOR through [ByteKernels].
final class XorParityScheme implements FecScheme {
    static final int HEADER = 6;
    static final int MAX_PACKET = 2048;
    /// The media packets a decoder keeps, by the low bits of their sequence number.
    static final int KEPT = 64;
    /// The parity packets a decoder holds while more than one of their packets is missing.
    static final int PENDING = 8;

    int encoders;
    int decoders;
    int flushes;
    boolean lastBursty;

    @Override
    public Encoder newEncoder(long protectedSsrc, int protectionPercent) {
        encoders++;
        return new ParityEncoder();
    }

    @Override
    public Decoder newDecoder(long protectedSsrc) {
        decoders++;
        return new ParityDecoder();
    }

    private static int sequenceOf(ByteBuffer packet, int offset) {
        return packet.getShort(offset + 2) & 0xFFFF;
    }

    private final class ParityEncoder implements Encoder {
        private final byte[] repair = new byte[HEADER + MAX_PACKET];
        private final ByteBuffer repairView = ByteBuffer.wrap(repair);
        private int base = -1;
        private int count;
        private int longest;
        private int lengths;

        @Override
        public void add(ByteBuffer packet, int offset, int length) {
            if (length > MAX_PACKET || count == 255) {
                return;
            }
            if (count == 0) {
                base = sequenceOf(packet, offset);
            }
            ByteKernels.xor(repair, HEADER, packet, offset, length);
            longest = Math.max(longest, length);
            lengths ^= length;
            count++;
        }

        @Override
        public void flush(Sink sink) {
            flushes++;
            if (count == 0) {
                return;
            }
            repair[0] = (byte) (base >>> 8);
            repair[1] = (byte) base;
            repair[2] = (byte) count;
            repair[3] = 0;
            repair[4] = (byte) (lengths >>> 8);
            repair[5] = (byte) lengths;
            sink.accept(repairView, 0, HEADER + longest);
            Arrays.fill(repair, HEADER, HEADER + longest, (byte) 0);
            count = 0;
            longest = 0;
            lengths = 0;
        }

        @Override
        public void lossPattern(boolean bursty) {
            lastBursty = bursty;
        }
    }

    private static final class ParityDecoder implements Decoder {
        private final byte[][] media = new byte[KEPT][MAX_PACKET];
        private final int[] mediaSequence = new int[KEPT];
        private final int[] mediaLength = new int[KEPT];
        private final byte[][] parity = new byte[PENDING][HEADER + MAX_PACKET];
        private final int[] parityLength = new int[PENDING];
        private final byte[] rebuilt = new byte[MAX_PACKET];
        private final ByteBuffer rebuiltView = ByteBuffer.wrap(rebuilt);
        private int nextPending;

        ParityDecoder() {
            Arrays.fill(mediaSequence, -1);
        }

        @Override
        public void addMedia(ByteBuffer packet, int offset, int length, Sink recovered) {
            if (length > MAX_PACKET) {
                return;
            }
            store(sequenceOf(packet, offset), packet, offset, length);
            for (var slot = 0; slot < PENDING; slot++) {
                if (parityLength[slot] > 0) {
                    tryRecover(slot, recovered);
                }
            }
        }

        @Override
        public void addRepair(ByteBuffer packet, int offset, int length, Sink recovered) {
            if (length < HEADER || length > HEADER + MAX_PACKET) {
                return;
            }
            var slot = nextPending;
            nextPending = (nextPending + 1) % PENDING;
            packet.get(offset, parity[slot], 0, length);
            parityLength[slot] = length;
            tryRecover(slot, recovered);
        }

        private void store(int sequence, ByteBuffer packet, int offset, int length) {
            var slot = sequence % KEPT;
            packet.get(offset, media[slot], 0, length);
            mediaSequence[slot] = sequence;
            mediaLength[slot] = length;
        }

        private boolean holds(int sequence) {
            return mediaSequence[sequence % KEPT] == sequence;
        }

        /// Rebuilds the one packet a parity packet's frame misses, and drops the parity packet once nothing of its
        /// frame is missing.
        private void tryRecover(int slot, Sink recovered) {
            var bytes = parity[slot];
            var base = (bytes[0] & 0xFF) << 8 | bytes[1] & 0xFF;
            var count = bytes[2] & 0xFF;
            var missing = -1;
            for (var index = 0; index < count; index++) {
                var sequence = (base + index) & 0xFFFF;
                if (!holds(sequence)) {
                    if (missing >= 0) {
                        return;
                    }
                    missing = sequence;
                }
            }
            if (missing < 0) {
                parityLength[slot] = 0;
                return;
            }
            var bodyLength = parityLength[slot] - HEADER;
            System.arraycopy(bytes, HEADER, rebuilt, 0, bodyLength);
            var length = (bytes[4] & 0xFF) << 8 | bytes[5] & 0xFF;
            for (var index = 0; index < count; index++) {
                var sequence = (base + index) & 0xFFFF;
                if (sequence != missing) {
                    var kept = sequence % KEPT;
                    ByteKernels.xor(rebuilt, 0, media[kept], 0, mediaLength[kept]);
                    length ^= mediaLength[kept];
                }
            }
            parityLength[slot] = 0;
            if (length > 0 && length <= bodyLength) {
                store(missing, rebuiltView, 0, length);
                recovered.accept(rebuiltView, 0, length);
            }
        }
    }
}
