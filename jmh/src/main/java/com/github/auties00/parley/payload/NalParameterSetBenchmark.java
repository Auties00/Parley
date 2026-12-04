package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// Assembling an H.264 access unit that floods parameter sets: 64 STAP-A packets, the first half each holding 295
/// two-byte PPS units, the second half 295 two-byte IDR slices naming them, and no SPS, so every slice names a set the
/// access unit lacks (18,880 NAL units, about 75 KB). Resolving the slices' sets must cost time linear in the units; a
/// scan of the access unit's sets per slice made this case about fifty times slower.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class NalParameterSetBenchmark {
    private Depacketizer depacketizer;
    private List<ParsedPacket> parsed;

    @Setup
    public void setup() throws RtpFormatException, PayloadFormatException {
        depacketizer = PayloadFormat.of(Codec.h264()).depacketizer();
        byte[] pps = {0x68, (byte) 0xC0};
        byte[] idr = {0x65, (byte) 0xE0};
        var packets = 64;
        parsed = new ArrayList<>(packets);
        for (var index = 0; index < packets; index++) {
            var nal = index < packets / 2 ? pps : idr;
            var count = 295;
            var buffer = ByteBuffer.allocate(12 + 1 + count * (2 + nal.length));
            buffer.put((byte) 0x80).put((byte) ((index == packets - 1 ? 0x80 : 0) | 96)).putShort((short) index)
                    .putInt(1000).putInt(0x1234);
            buffer.put((byte) 0x18);
            for (var unit = 0; unit < count; unit++) {
                buffer.putShort((short) nal.length).put(nal);
            }
            parsed.add(depacketizer.parse(RtpPacket.parse(buffer.flip())));
        }
    }

    @Benchmark
    public EncodedFrame assembleFlood() throws PayloadFormatException {
        return depacketizer.assemble(parsed);
    }
}
