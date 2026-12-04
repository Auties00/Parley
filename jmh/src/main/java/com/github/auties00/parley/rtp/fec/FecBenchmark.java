package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// ULPFEC and FlexFEC over a block of ten 1,100-byte media packets at 50% protection: encoding the repair packets,
/// and recovering one lost packet from them; the RFC 8627 row and column scheme with `L = 10, D = 10`, one media
/// packet per operation (`rowColumn`); and one media packet reaching a decoder that holds 64 repair payloads waiting
/// for other packets (`addMediaWithPendingParity`), the per-packet cost of the receive path under loss; and one repair
/// payload reaching a decoder that holds every packet it protects (`addFecNothingMissing`), the per-payload cost of
/// the receive path without loss.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class FecBenchmark {
    private static final long SSRC = 0x55667788L;

    @Param({"ULPFEC", "FLEXFEC"})
    public String format;

    private FecFormat fecFormat;
    private List<RtpPacket> media;
    private List<ByteBuffer> repairs;
    private FecEncoder rowColumn;
    private ByteBuffer[] block;
    private int blockIndex;
    private List<ByteBuffer> pendingRepairs;
    private FecDecoder pendingDecoder;
    private byte[][] arrivals;
    private int arrivalIndex;
    private FecDecoder completeDecoder;
    private int repairIndex;

    @Setup
    public void setup() throws RtpFormatException {
        fecFormat = FecFormat.valueOf(format);
        media = new ArrayList<>();
        var random = new Random(9);
        for (var sequence = 0; sequence < 10; sequence++) {
            var payload = new byte[1100 - sequence * 3];
            random.nextBytes(payload);
            media.add(RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96).ssrc(SSRC)
                    .sequence(sequence).timestamp(3000L * (sequence / 5)).marker(sequence % 5 == 4)
                    .payload(ByteBuffer.wrap(payload)).finish()));
        }
        repairs = encodeBlock();
        rowColumn = FecEncoder.rowColumn(SSRC, 10, 10, true);
        block = new ByteBuffer[100];
        for (var sequence = 0; sequence < block.length; sequence++) {
            var payload = new byte[1100];
            random.nextBytes(payload);
            block[sequence] = RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96).ssrc(SSRC)
                    .sequence(sequence).timestamp(3000L * (sequence / 5)).payload(ByteBuffer.wrap(payload)).finish();
        }
        // 64 payloads that each protect two of packets 0..19, none of which arrives
        var protecting = new ArrayList<ByteBuffer>();
        var encoder = FecEncoder.create(fecFormat, SSRC, 50);
        encoder.setMaskType(FecMaskType.BURSTY);
        while (protecting.size() < FecDecoder.FEC_WINDOW) {
            for (var sequence = 0; sequence < 20; sequence++) {
                encoder.add(block[sequence]);
            }
            protecting.addAll(encoder.flush());
        }
        pendingRepairs = protecting.subList(0, FecDecoder.FEC_WINDOW);
        arrivals = new byte[480][];
        for (var index = 0; index < arrivals.length; index++) {
            var payload = new byte[1100];
            random.nextBytes(payload);
            var packet = RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96).ssrc(SSRC)
                    .sequence(20 + index).timestamp(3000L * index).payload(ByteBuffer.wrap(payload)).finish();
            arrivals[index] = new byte[packet.remaining()];
            packet.get(packet.position(), arrivals[index]);
        }
        resetPendingDecoder();
        completeDecoder = new FecDecoder(fecFormat, SSRC);
        for (var packet : media) {
            completeDecoder.addMedia(packet);
        }
    }

    private void resetPendingDecoder() throws RtpFormatException {
        pendingDecoder = new FecDecoder(fecFormat, SSRC);
        for (var repair : pendingRepairs) {
            pendingDecoder.addFec(repair.duplicate());
        }
        arrivalIndex = 0;
    }

    /// Adds one packet of a 10 by 10 block to a row and column encoder, flushing at the end of each block.
    @Benchmark
    public List<ByteBuffer> rowColumn() {
        rowColumn.addOwned(block[blockIndex]);
        blockIndex = (blockIndex + 1) % block.length;
        return blockIndex == 0 ? rowColumn.flush() : List.of();
    }

    /// Hands one media packet to a decoder holding 64 pending repair payloads that it does not complete; a new
    /// decoder is set up every 480 packets.
    @Benchmark
    public List<RtpPacket> addMediaWithPendingParity() throws RtpFormatException {
        if (arrivalIndex == arrivals.length) {
            resetPendingDecoder();
        }
        return pendingDecoder.addOwned(arrivals[arrivalIndex++].clone());
    }

    /// Hands one repair payload of the block to a decoder that holds all ten media packets, so it recovers nothing.
    @Benchmark
    public List<RtpPacket> addFecNothingMissing() throws RtpFormatException {
        var repair = repairs.get(repairIndex);
        repairIndex = (repairIndex + 1) % repairs.size();
        return completeDecoder.addFec(repair);
    }

    private List<ByteBuffer> encodeBlock() {
        var encoder = FecEncoder.create(fecFormat, SSRC, 50);
        for (var index = 0; index < media.size(); index++) {
            encoder.add(media.get(index));
        }
        return encoder.flush();
    }

    /// Encodes the repair packets of the block.
    @Benchmark
    public List<ByteBuffer> encode() {
        return encodeBlock();
    }

    /// Recovers the third packet of the block from the other nine and the repair packets.
    @Benchmark
    public void recover(Blackhole blackhole) throws RtpFormatException {
        var decoder = new FecDecoder(fecFormat, SSRC);
        for (var index = 0; index < media.size(); index++) {
            if (index != 2) {
                blackhole.consume(decoder.addMedia(media.get(index)));
            }
        }
        for (var index = 0; index < repairs.size(); index++) {
            blackhole.consume(decoder.addFec(repairs.get(index).duplicate()));
        }
    }
}
