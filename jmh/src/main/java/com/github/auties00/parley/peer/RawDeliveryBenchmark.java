package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/// What a `RAW_PACKETS` receive stream does with every packet it delivers, the path an SFU receives each publisher
/// on: a 1,200-byte VP8 packet, an H.264 packet (whose upper-case media subtype a case-folding classification would
/// copy) and an RTX packet, each recorded on the receiver and handed to the track with its codec. The packets reach
/// the track's backlog, which no reader drains, so the backlog's bounded ring keeps its size. Beyond the packet copy
/// and the delivered record, a packet must not allocate: its codec and whether it carries media are fixed per payload
/// type when the stream is bound.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RawDeliveryBenchmark {
    private PeerConnection connection;
    private RawPacketDelivery delivery;
    private RtpPacket vp8;
    private RtpPacket h264;
    private RtpPacket rtx;

    @Setup
    public void setup() throws RtpFormatException {
        connection = PeerConnection.create();
        var receiver = connection.addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                .direction(TransceiverDirection.RECVONLY)
                .remoteTrackMode(RemoteTrackMode.RAW_PACKETS)
                .build()).receiver();
        var rtxCodec = Codec.of("video/rtx", 90_000);
        var codecs = Map.of(96, Codec.vp8(), 97, rtxCodec.withFormatParameters(Map.of("apt", "96")),
                102, Codec.h264(), 103, rtxCodec.withFormatParameters(Map.of("apt", "102")), 111, Codec.opus());
        delivery = new RawPacketDelivery(receiver, Optional.empty(), codecs, Map.of(), -1, -1, -1,
                new AtomicInteger(96), new TransportBackend.SourceTracker(), MonotonicClock.system(),
                OptionalLong.of(0x11223344L), 96);
        vp8 = packet(96, 1200);
        h264 = packet(102, 1200);
        rtx = packet(97, 1202);
    }

    private static RtpPacket packet(int payloadType, int length) throws RtpFormatException {
        var packet = ByteBuffer.allocate(length);
        packet.put((byte) 0x80).put((byte) payloadType).putShort((short) 1).putInt(3000).putInt(0x11223344);
        while (packet.hasRemaining()) {
            packet.put((byte) packet.position());
        }
        return RtpPacket.parse(packet.flip());
    }

    @TearDown
    public void tearDown() {
        connection.close();
    }

    @Benchmark
    public void vp8() {
        delivery.packet(vp8);
    }

    @Benchmark
    public void h264() {
        delivery.packet(h264);
    }

    @Benchmark
    public void rtx() {
        delivery.packet(rtx);
    }
}
