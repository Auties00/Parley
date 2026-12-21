package com.github.auties00.parley.rtp;

import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/// RTP packet parsing and writing under an [ExtensionLayout] other than RFC 8285's: four one-byte elements under a
/// private profile that the layout aliases, as [RtpBenchmark] measures them under `0xBEDE`; the alias must cost the
/// parse no allocation and only the comparisons of its profile.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ExtensionLayoutBenchmark {
    private final ExtensionLayout layout = ExtensionLayout.RFC8285.withOneByteProfile(0x4321)
            .withAlwaysWriteExtension(true);
    private ByteBuffer payload;
    private ByteBuffer destination;
    private ByteBuffer encoded;
    private ByteBuffer mid;
    private ByteBuffer rid;
    private ByteBuffer twcc;
    private ByteBuffer absSendTime;
    private int sequence;

    @Setup
    public void setup() {
        payload = ByteBuffer.allocate(1100);
        destination = ByteBuffer.allocate(1500);
        mid = ByteBuffer.wrap("0".getBytes(StandardCharsets.US_ASCII));
        rid = ByteBuffer.wrap("hi".getBytes(StandardCharsets.US_ASCII));
        twcc = ByteBuffer.allocate(2);
        absSendTime = ByteBuffer.allocate(3);
        encoded = write();
        encoded = ByteBuffer.allocate(encoded.remaining()).put(encoded.duplicate()).flip();
    }

    private ByteBuffer write() {
        destination.clear();
        return RtpPacketWriter.into(destination).layout(layout).payloadType(96).marker(true)
                .sequence(sequence++ & 0xFFFF).timestamp(90_000).ssrc(0x11223344L).extension(1, mid.duplicate())
                .extension(2, rid.duplicate()).extension(3, twcc.duplicate())
                .extension(4, absSendTime.duplicate()).payload(payload.duplicate()).finish();
    }

    /// Writes a packet with four extensions under the private profile into a reused buffer.
    @Benchmark
    public ByteBuffer writeWithLayout() {
        return write();
    }

    /// Parses a packet with four extensions under the private profile, which the layout reads as elements.
    @Benchmark
    public RtpPacket parseAliased() throws RtpFormatException {
        return RtpPacket.parse(encoded, layout);
    }

    /// Parses an aliased packet and reads its header fields and two extensions.
    @Benchmark
    public void parseAliasedAndReadExtensions(Blackhole blackhole) throws RtpFormatException {
        var packet = RtpPacket.parse(encoded, layout);
        blackhole.consume(packet.sequence());
        blackhole.consume(packet.timestamp());
        blackhole.consume(packet.ssrc());
        blackhole.consume(packet.extensionOffset(3));
        blackhole.consume(packet.extension(1));
        blackhole.consume(packet.payloadLength());
    }
}
