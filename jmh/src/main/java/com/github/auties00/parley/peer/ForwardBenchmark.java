package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.DecodeTargetIndication;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.FrameDependencyTemplate;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;
import org.openjdk.jmh.annotations.*;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;

/// The per-packet work an SFU does before handing a forwarded VP8 packet to its send stream: renumbering the picture
/// id of a 1,200-byte packet in the forwarder's reused buffer, passing an Opus packet through, and resolving a
/// packet's codec entry, switch point and header extension values (a MID the stream writes itself, which is
/// dropped, and an `abs-capture-time` value, which is kept) as the forwarder does before every send; leaving out a
/// header-only packet (a number spent on FEC or padding) after a lookup by payload type; rewriting the AV1
/// dependency descriptor of one non-key L1T3 packet for each of four subscribers; and the switch point check alone
/// on a 1,100-byte H.265 packet, with and without decoding order numbers, which reads the payload header in place.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ForwardBenchmark {
    private final ForwardedPayloadRewriter rewriter = new ForwardedPayloadRewriter();
    private final Codec vp8 = Codec.vp8();
    private final Codec opus = Codec.opus();
    private final FrameSink.PayloadType vp8Source = new FrameSink.PayloadType.Received(vp8);
    private final Map<Integer, URI> extensionIds = Map.of(1, CodecCatalog.MID, 4, CodecCatalog.ABS_CAPTURE_TIME);
    private final ForwardedPacketResolver resolver = new ForwardedPacketResolver(List.of(
            new Negotiated.CodecEntry(96, vp8, List.of(), OptionalInt.of(97)),
            new Negotiated.CodecEntry(98, Codec.vp9(), List.of(), OptionalInt.of(99))), List.of(),
            com.github.auties00.parley.media.MediaKind.VIDEO, extensionIds);
    private final Optional<Map<Integer, URI>> sourceIds = Optional.of(extensionIds);
    private final Negotiated.CodecEntry h265 = new Negotiated.CodecEntry(100, Codec.h265(), List.of(),
            OptionalInt.empty());
    private final Negotiated.CodecEntry h265Don = new Negotiated.CodecEntry(102, Codec.h265()
            .withFormatParameters(Map.of("sprop-max-don-diff", "2")), List.of(), OptionalInt.empty());
    private final ForwardedPacketResolver h265Resolver = new ForwardedPacketResolver(List.of(h265), List.of(),
            com.github.auties00.parley.media.MediaKind.VIDEO, Map.of());
    private final ForwardedPacketResolver h265DonResolver = new ForwardedPacketResolver(List.of(h265Don), List.of(),
            com.github.auties00.parley.media.MediaKind.VIDEO, Map.of());
    private RtpPacket h265Packet;
    private RtpPacket h265DonPacket;
    private RtpPacket video;
    private RtpPacket extended;
    private RtpPacket audio;
    private RtpPacket headerOnly;
    private int picture;
    private final DependencyDescriptorRewriter[] subscribers = new DependencyDescriptorRewriter[4];
    private ByteBuffer descriptor;

    @Setup
    public void setup() throws RtpFormatException {
        var packet = ByteBuffer.allocate(1200);
        packet.put((byte) 0x80).put((byte) 96).putShort((short) 1).putInt(3000).putInt(0x11223344);
        packet.put((byte) 0x90).put((byte) 0x80).put((byte) 0x80).put((byte) 0x01);
        while (packet.hasRemaining()) {
            packet.put((byte) packet.position());
        }
        video = RtpPacket.parse(packet.flip());
        var withExtensions = ByteBuffer.allocate(1200);
        withExtensions.put((byte) 0x90).put((byte) 96).putShort((short) 1).putInt(3000).putInt(0x11223344);
        // one-byte header extension: MID "0" (id 1, length 1) and an 8-byte abs-capture-time (id 4), padded to 12
        withExtensions.putShort((short) 0xBEDE).putShort((short) 3);
        withExtensions.put((byte) 0x10).put((byte) '0');
        withExtensions.put((byte) 0x47).putLong(0x0102030405060708L);
        withExtensions.put((byte) 0);
        withExtensions.put((byte) 0x90).put((byte) 0x80).put((byte) 0x80).put((byte) 0x01);
        while (withExtensions.hasRemaining()) {
            withExtensions.put((byte) withExtensions.position());
        }
        extended = RtpPacket.parse(withExtensions.flip());
        var opusPacket = ByteBuffer.allocate(120);
        opusPacket.put((byte) 0x80).put((byte) 111).putShort((short) 1).putInt(960).putInt(0x55667788);
        audio = RtpPacket.parse(opusPacket.position(120).flip());
        var empty = ByteBuffer.allocate(12);
        empty.put((byte) 0x80).put((byte) 96).putShort((short) 2).putInt(6000).putInt(0x11223344);
        headerOnly = RtpPacket.parse(empty.flip());
        var dti = List.of(DecodeTargetIndication.SWITCH, DecodeTargetIndication.SWITCH, DecodeTargetIndication.SWITCH);
        var l1t3 = new TemplateStructure(0, 3, List.of(
                new FrameDependencyTemplate(0, 0, dti, List.of(), List.of()),
                new FrameDependencyTemplate(0, 1, List.of(DecodeTargetIndication.NOT_PRESENT,
                        DecodeTargetIndication.DISCARDABLE, DecodeTargetIndication.REQUIRED), List.of(1), List.of()),
                new FrameDependencyTemplate(0, 2, List.of(DecodeTargetIndication.NOT_PRESENT,
                        DecodeTargetIndication.NOT_PRESENT, DecodeTargetIndication.DISCARDABLE), List.of(1),
                        List.of())), 0, List.of(), List.of());
        var key = encoded(DependencyDescriptor.fromTemplate(l1t3, 0, true, true, 100, true), l1t3);
        var keyParse = new DependencyDescriptorParse();
        for (var index = 0; index < subscribers.length; index++) {
            subscribers[index] = new DependencyDescriptorRewriter();
            subscribers[index].rewrite(1, key.duplicate(), keyParse);
        }
        descriptor = encoded(DependencyDescriptor.fromTemplate(l1t3, 2, true, true, 101, false), l1t3);
        h265Packet = h265Packet(100, false);
        h265DonPacket = h265Packet(102, true);
    }

    private static ByteBuffer encoded(DependencyDescriptor value, TemplateStructure structure) {
        var buffer = ByteBuffer.allocate(value.encodedLength(structure));
        value.writeTo(buffer, structure);
        return buffer.flip();
    }

    /// {@return a 1,100-byte single NAL unit packet of a `TRAIL_R` slice, its NAL unit header followed by a DONL
    /// when `decodingOrderNumber` is set}
    private static RtpPacket h265Packet(int payloadType, boolean decodingOrderNumber) throws RtpFormatException {
        var packet = ByteBuffer.allocate(12 + 1100);
        packet.put((byte) 0x80).put((byte) payloadType).putShort((short) 1).putInt(3000).putInt(0x11223344);
        packet.put((byte) (1 << 1)).put((byte) 1);
        if (decodingOrderNumber) {
            packet.putShort((short) 7);
        }
        while (packet.hasRemaining()) {
            packet.put((byte) packet.position());
        }
        return RtpPacket.parse(packet.flip());
    }

    @Benchmark
    public RtpPacket vp8() throws PayloadFormatException {
        if ((++picture & 1023) == 0) {
            rewriter.switchSource();
        }
        return rewriter.rewrite(vp8, video);
    }

    @Benchmark
    public RtpPacket opus() throws PayloadFormatException {
        return rewriter.rewrite(opus, audio);
    }

    @Benchmark
    public int resolve() {
        var entry = resolver.entryOf(vp8Source, extended.payloadType()).orElseThrow();
        var switchPoint = resolver.isSwitchPoint(entry, extended);
        var extensions = resolver.extensionsOf(extended, sourceIds);
        return entry.payloadType() + extensions.size() + (switchPoint ? 1 : 0);
    }

    @Benchmark
    public int dropHeaderOnly() throws PayloadFormatException {
        var entry = resolver.entryOf(FrameSink.PayloadType.SENDER_NUMBERING, headerOnly.payloadType()).orElseThrow();
        rewriter.drop(entry.codec(), headerOnly);
        return resolver.entryOf(vp8Source, video.payloadType()).orElseThrow().payloadType();
    }

    @Benchmark
    public int descriptorFanOut() {
        var parse = new DependencyDescriptorParse();
        var sent = 0;
        for (var subscriber : subscribers) {
            if (subscriber.rewrite(1, descriptor, parse) instanceof DependencyDescriptorRewriter.Outcome.Send send) {
                sent += send.value().remaining();
            }
        }
        return sent;
    }

    @Benchmark
    public boolean h265SwitchPoint() {
        return h265Resolver.isSwitchPoint(h265, h265Packet);
    }

    @Benchmark
    public boolean h265DonSwitchPoint() {
        return h265DonResolver.isSwitchPoint(h265Don, h265DonPacket);
    }
}
