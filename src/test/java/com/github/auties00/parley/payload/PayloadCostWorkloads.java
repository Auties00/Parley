package com.github.auties00.parley.payload;

import com.github.auties00.parley.harness.cost.CostWorkload;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static com.github.auties00.parley.payload.NalParameterSetIdTest.h264Idr;
import static com.github.auties00.parley.payload.NalParameterSetIdTest.h264Pps;
import static com.github.auties00.parley.payload.NalParameterSetIdTest.h265Idr;
import static com.github.auties00.parley.payload.NalParameterSetIdTest.h265Pps;
import static com.github.auties00.parley.payload.NalPayloadTest.annexB;

/// The cost workloads of the payload formats: access units that flood parameter sets (H.264, RFC 6184; H.265, RFC
/// 7798), built on the receive path and packetized on the send path, and the H.265 de-packetization buffer full of
/// one-unit access units. Every flood is drawn from a fixed seed, so the input at a size is the same in every run.
public final class PayloadCostWorkloads {
    private PayloadCostWorkloads() {
        throw new AssertionError();
    }

    /// {@return the NAL units of an access unit: `units / 2` PPS of random ids naming SPS 0, then as many random access
    /// slices naming random PPS ids; no SPS, so no slice resolves}
    private static List<ByteBuffer> flood(boolean h265, int units) {
        // seed: the same flood at every size of every run
        var random = new Random(0x4E41_4C46L);
        var nals = new ArrayList<ByteBuffer>(units);
        var maxId = h265 ? 64 : 256;
        for (var index = 0; index < units / 2; index++) {
            var id = random.nextInt(maxId);
            nals.add(ByteBuffer.wrap(h265 ? h265Pps(id, 0) : h264Pps(id, 0)));
        }
        for (var index = units / 2; index < units; index++) {
            var id = random.nextInt(maxId);
            nals.add(ByteBuffer.wrap(h265 ? h265Idr(id) : h264Idr(id)));
        }
        return nals;
    }

    /// {@return the steps that build a flooded access unit of `size` units}
    private static CostWorkload.Run build(boolean h265, int size) {
        NalDepacketizer depacketizer = h265 ? new H265Depacketizer(Codec.h265(), List.of(), false)
                : new H264Depacketizer(Codec.h264(), List.of());
        var nals = flood(h265, size);
        return new CostWorkload.Run(nals.size(), List.of(new CostWorkload.Step("frame", () -> {
            if (depacketizer.frame(nals, 0).keyFrame()) {
                throw new IllegalStateException("no SPS was sent, so the picture is incomplete");
            }
        })));
    }

    /// An H.264 access unit of `size` NAL units built by the depacketizer.
    public static final class H264Flood implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return build(false, size);
        }
    }

    /// An H.265 access unit of `size` NAL units built by the depacketizer.
    public static final class H265Flood implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return build(true, size);
        }
    }

    /// An H.264 frame of `size` NAL units packetized.
    public static final class H264Packetize implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var nals = flood(false, size);
            var frame = EncodedFrame.of(MediaKind.VIDEO, annexB(nals.stream().map(ByteBuffer::array)
                    .toArray(byte[][]::new)), 0, true).withMetadata(H264FrameMetadata.none());
            var packetizer = new H264Format(Codec.h264()).packetizer();
            return new Run(nals.size(), List.of(new Step("packetize", () -> packetizer.packetize(frame))));
        }
    }

    /// {@return a single NAL unit packet with a DONL: a TRAIL_R slice of one byte at its own timestamp}
    private static RtpPacket donlPacket(int sequence, int don, long timestamp) {
        var nal = new byte[]{0x02, 0x01, 0x55};
        return TestPackets.packet(98, false, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL,
                ByteBuffer.wrap(InterleavedH265.withDonl(nal, don & 0xFFFF)));
    }

    /// An H.265 de-packetization buffer declared and filled to `size` one-unit access units (RFC 7798
    /// `sprop-depack-buf-nalus` and `sprop-max-don-diff`), then `size` more packets and `size` losses: the work per
    /// packet and per loss is the same whatever the buffer holds, so the steps grow with the packets alone.
    public static final class H265Deinterleave implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var deinterleaver = InterleavedH265.format(size, size, 0).deinterleaver(DepacketizerConfig.none())
                    .orElseThrow();
            var packets = new RtpPacket[2 * size];
            for (var index = 0; index < packets.length; index++) {
                packets[index] = donlPacket(index, index, 3000L * index);
            }
            for (var index = 0; index < size; index++) {
                TestPackets.add(deinterleaver, packets[index]);
            }
            var garbage = TestPackets.packet(98, false, 0, 0, ByteBuffer.wrap(new byte[]{0x7E, 0x01}));
            return new Run(size, List.of(
                    new Step("packets", () -> {
                        for (var index = size; index < 2 * size; index++) {
                            TestPackets.add(deinterleaver, packets[index]);
                        }
                    }),
                    new Step("losses", () -> {
                        for (var index = 0; index < size; index++) {
                            if ((index & 1) == 0) {
                                deinterleaver.skip();
                            } else {
                                TestPackets.add(deinterleaver, garbage);
                            }
                        }
                    })));
        }
    }
}
