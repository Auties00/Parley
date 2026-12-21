package com.github.auties00.parley.rtp.rtcp;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// RTCP packets of a format Parley does not model, decoded through an [RtcpCodecRegistry] by an application's
/// [RtcpPacketDecoder]: a lone 20-byte application-layer feedback packet keyed by its identifier, as a receiver of
/// vendor feedback parses many, and the same packet after a receiver report and a source description, among five
/// other registered keys.
///
/// With `-prof gc` the allocation per operation is what the parse of the same bytes as an [UnknownRtcp] costs, less
/// the copy of the body, plus the decoded record: resolving the decoder allocates nothing.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RtcpCustomBenchmark {
    private static final int HINT = RtcpCodecRegistry.identifier("HINT");

    /// Application-layer feedback carrying a value.
    record Hint(long senderSsrc, long mediaSsrc, int value) implements CustomRtcp {
        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x8F << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc)
                    .putInt((int) mediaSsrc).putInt(HINT).putInt(value);
            return 20;
        }
    }

    private RtcpCodecRegistry registry;
    private ByteBuffer alone;
    private ByteBuffer compound;

    @Setup
    public void setup() {
        RtcpPacketDecoder<Hint> decoder = (packet, offset, length) -> {
            if (length != 20) {
                throw new RtcpFormatException("hint of " + length + " bytes");
            }
            return new Hint(packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 8) & 0xFFFFFFFFL,
                    packet.getInt(offset + 16));
        };
        var builder = RtcpCodecRegistry.builder();
        for (var other = 0; other < 4; other++) {
            builder.decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, HINT + 1 + other, decoder);
        }
        registry = builder.decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, HINT, decoder)
                .decoder(RtcpPacket.TRANSPORT_FEEDBACK, 9, decoder)
                .build();
        var hint = new Hint(0x33333333L, 0x1111, 7);
        alone = RtcpPacket.encodeCompound(List.of(hint), 0);
        compound = RtcpPacket.encodeCompound(List.of(new ReceiverReport(0x33333333L, List.of()),
                SourceDescription.ofCname(0x33333333L, "abcdefghijklmnop"), hint), 0);
    }

    /// Decodes the lone feedback packet.
    @Benchmark
    public List<RtcpPacket> decode() throws RtcpFormatException {
        return RtcpPacket.parseCompound(alone, registry);
    }

    /// Decodes the compound packet that carries the feedback after a report and a source description.
    @Benchmark
    public List<RtcpPacket> decodeInCompound() throws RtcpFormatException {
        return RtcpPacket.parseCompound(compound, registry);
    }
}
