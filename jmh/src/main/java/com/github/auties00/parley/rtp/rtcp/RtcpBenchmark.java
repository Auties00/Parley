package com.github.auties00.parley.rtp.rtcp;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

/// RTCP compound packets as a video sender and receiver exchange them: a sender report with two reception reports,
/// SDES CNAME, a NACK and a transport-wide feedback of 50 packets; and the 28-byte transport-wide feedback a hostile
/// peer can send, five run-length chunks naming 32,767 lost packets, whose parse must allocate in proportion to its
/// bytes; and a lone 20-byte NACK, as a receiver under loss sends many, whose parse must too; and a 1,212-byte NACK of
/// 300 items with every `BLP` bit set, naming 5,100 numbers, whose parse must cost one `int` per number and no box.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RtcpBenchmark {
    private List<RtcpPacket> packets;
    private ByteBuffer encoded;
    private ByteBuffer lostRuns;
    private ByteBuffer nack;
    private ByteBuffer fullNack;

    @Setup
    public void setup() {
        var reports = List.of(new ReceptionReport(0x1111, 3, 10, 70_000, 40, 0x12345678L, 6000),
                new ReceptionReport(0x2222, 0, 0, 80_000, 12, 0x12345678L, 6000));
        var results = new ArrayList<TransportFeedback.PacketResult>();
        for (var index = 0; index < 50; index++) {
            results.add(new TransportFeedback.PacketResult(1000 + index, index % 10 == 9 ? OptionalLong.empty()
                    : OptionalLong.of(index * 250L)));
        }
        packets = List.of(
                new SenderReport(0x33333333L, 0xE1234567_89ABCDEFL, 123456, 1000, 1_000_000, reports),
                SourceDescription.ofCname(0x33333333L, "abcdefghijklmnop"),
                new Nack(0x33333333L, 0x1111, List.of(100, 101, 102, 140)),
                new TransportFeedback(0x33333333L, 0x1111, 1000, 12345, 7, results));
        encoded = RtcpPacket.encodeCompound(packets, 0);
        lostRuns = ByteBuffer.allocate(32).put((byte) 0x8F).put((byte) 205).putShort((short) 7).putInt(1).putInt(2)
                .putShort((short) 0).putShort((short) TransportFeedback.MAX_STATUS_COUNT).putInt(0);
        for (var chunk = 0; chunk < 5; chunk++) {
            lostRuns.putShort((short) 0x1FFF);
        }
        lostRuns.putShort((short) 0).flip();
        nack = RtcpPacket.encodeCompound(List.of(new Nack(0x33333333L, 0x1111, List.of(100, 101, 102, 140))), 0);
        fullNack = ByteBuffer.allocate(12 + 4 * 300).put((byte) 0x81).put((byte) 205).putShort((short) (2 + 300))
                .putInt(0x33333333).putInt(0x1111);
        for (var item = 0; item < 300; item++) {
            fullNack.putShort((short) (1000 + 17 * item)).putShort((short) 0xFFFF);
        }
        fullNack.flip();
    }

    /// Parses a NACK of four sequence numbers in two items.
    @Benchmark
    public List<RtcpPacket> parseNack() throws RtcpFormatException {
        return RtcpPacket.parseCompound(nack.duplicate());
    }

    /// Parses a NACK of 300 items naming 5,100 sequence numbers.
    @Benchmark
    public List<RtcpPacket> parseNackFull() throws RtcpFormatException {
        return RtcpPacket.parseCompound(fullNack.duplicate());
    }

    /// Parses the transport-wide feedback of 32,767 lost packets.
    @Benchmark
    public List<RtcpPacket> parseLostRuns() throws RtcpFormatException {
        return RtcpPacket.parseCompound(lostRuns.duplicate());
    }

    /// Encodes the compound packet.
    @Benchmark
    public ByteBuffer encode() {
        return RtcpPacket.encodeCompound(packets, 0);
    }

    /// Parses the compound packet.
    @Benchmark
    public List<RtcpPacket> parse() throws RtcpFormatException {
        return RtcpPacket.parseCompound(encoded);
    }
}
