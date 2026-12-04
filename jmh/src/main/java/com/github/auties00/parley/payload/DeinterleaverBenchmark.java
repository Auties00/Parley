package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.openjdk.jmh.annotations.*;

import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/// Adding one packet to an H.265 de-interleaver whose buffer is full of one-unit access units, each at its own
/// timestamp, so every packet passes one unit on and finishes one access unit: the cost must not grow with
/// `sprop-depack-buf-nalus`, which the remote peer chooses up to 32767.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DeinterleaverBenchmark {
    /// The packets cycled through: one per decoding order number, so the numbers wrap as a real stream's do.
    private static final int PACKETS = 65_536;

    @Param({"16", "32767"})
    public int bufferUnits;

    private Deinterleaver deinterleaver;
    private ParsedPacket[] packets;
    private int next;

    /// {@return a single NAL unit packet with a DONL: a one-byte TRAIL_R slice at its own timestamp}
    private static RtpPacket packet(int index) throws RtpFormatException {
        var timestamp = 3000L * index;
        return RtpPacket.parseOwned(new byte[]{
                (byte) 0x80, 98, (byte) (index >>> 8), (byte) index,
                (byte) (timestamp >>> 24), (byte) (timestamp >>> 16), (byte) (timestamp >>> 8), (byte) timestamp,
                0x12, 0x34, 0x56, 0x78,
                0x02, 0x01, (byte) (index >>> 8), (byte) index, 0x55});
    }

    @Setup
    public void setup() throws RtpFormatException, PayloadFormatException {
        var format = new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "32767",
                "sprop-depack-buf-nalus", Integer.toString(bufferUnits))));
        deinterleaver = format.deinterleaver(DepacketizerConfig.none()).orElseThrow();
        var depacketizer = format.depacketizer();
        packets = new ParsedPacket[PACKETS];
        for (var index = 0; index < PACKETS; index++) {
            packets[index] = depacketizer.parse(packet(index));
        }
        for (var index = 0; index < bufferUnits; index++) {
            deinterleaver.add(packets[index]);
        }
        next = bufferUnits;
    }

    @Benchmark
    public List<EncodedFrame> addFullBuffer() {
        var packet = packets[next];
        next = (next + 1) & (PACKETS - 1);
        return deinterleaver.add(packet);
    }
}
