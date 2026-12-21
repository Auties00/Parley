package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.transport.CustomRtpTransport;
import com.github.auties00.parley.transport.RtpTransportStatistics;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// One audio packet through two RTP sessions over an application's own transport, on one thread, with one extension
/// point of the session in use and a custom implementation of it. With `-prof gc`, the allocation per operation is
/// the allocation per packet of the whole path, so a point that allocates per packet shows against `transport`.
///
/// - `transport`: a [CustomRtpTransport] that tags every packet in place, as protection would; every other case
///   runs over it too.
/// - `layout`: an [ExtensionLayout] with a private one-byte profile and the extension bit on every packet, the packet
///   carrying one element, which the receiver reads in place.
/// - `constant`: a constant extension written on every packet in place of the stream's elements.
/// - `stamper`: a [SendTimeStamper] that writes a 4-byte send time into its element at egress.
/// - `raw`: a raw stream's packet, taken on the receiving side by a raw route ahead of every receive stream.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ExtensionPointsBenchmark {
    @Param({"transport", "layout", "constant", "stamper", "raw"})
    public String point;

    /// The URI of the element the `layout` and `stamper` cases write.
    private static final URI ELEMENT = URI.create("urn:example:params:rtp-hdrext:benchmark");

    /// A synchronous in-memory transport that appends a 4-byte tag in place and strips it on receipt.
    static final class TagTransport implements CustomRtpTransport {
        TagTransport peer;
        private PacketReceiver rtpReceiver = (_, _) -> { };
        private PacketReceiver rtcpReceiver = (_, _) -> { };
        private boolean closed;
        private long sent;

        @Override
        public void sendRtp(ByteBuffer plainRtp) throws IOException {
            deliver(plainRtp, false);
        }

        @Override
        public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
            var copy = ByteBuffer.allocate(plainRtp.remaining() + 4);
            copy.put(0, plainRtp, plainRtp.position(), plainRtp.remaining()).limit(plainRtp.remaining());
            deliver(copy, false);
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
            deliver(plainCompoundRtcp, true);
        }

        private void deliver(ByteBuffer plain, boolean rtcp) throws IOException {
            if (closed) {
                throw new ClosedChannelException();
            }
            var end = plain.limit();
            if (plain.isReadOnly() || plain.capacity() - end < 4) {
                throw new IOException("no tailroom");
            }
            var wire = plain.duplicate().limit(end + 4);
            wire.putInt(end, 0x7A6B5C4D ^ end);
            sent++;
            var target = peer;
            if (wire.getInt(end) != (0x7A6B5C4D ^ end)) {
                throw new IOException("bad tag");
            }
            wire.limit(end);
            (rtcp ? target.rtcpReceiver : target.rtpReceiver).receive(wire, 0);
        }

        @Override
        public void setRtpReceiver(PacketReceiver receiver) {
            this.rtpReceiver = receiver;
        }

        @Override
        public void setRtcpReceiver(PacketReceiver receiver) {
            this.rtcpReceiver = receiver;
        }

        @Override
        public void retireSendSource(long ssrc) {
        }

        @Override
        public int protectionOverhead() {
            return 4;
        }

        @Override
        public RtpTransportStatistics statistics() {
            return new RtpTransportStatistics(Optional.empty(), sent, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    /// The stamper of `stamper`: the send time in microseconds, written in place.
    static final class MicrosStamper implements SendTimeStamper {
        @Override
        public int reservedLength(boolean frameStart, boolean keyFrame) {
            return 4;
        }

        @Override
        public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
                          boolean retransmission) {
            packet.putInt(offset, (int) (sendNanos / 1_000));
        }
    }

    private RtpSession sender;
    private RtpSession receiver;
    private RtpSendStream stream;
    private RtpRawStream raw;
    private List<PacketizedPayload> payloads;
    private ByteBuffer rawPayload;
    private long timestamp;
    private long received;
    private long now = 1_000_000_000L;

    @Setup
    public void setup() {
        var left = new TagTransport();
        var right = new TagTransport();
        left.peer = right;
        right.peer = left;
        var extensions = switch (point) {
            case "layout" -> HeaderExtensionMap.of(Map.of(5, ELEMENT)).withLayout(ExtensionLayout.RFC8285
                    .withOneByteProfile(0x4321).withAlwaysWriteExtension(true));
            case "constant" -> HeaderExtensionMap.of(Map.of(3, HeaderExtensionUris.AUDIO_LEVEL))
                    .withLayout(ExtensionLayout.RFC8285.withOneByteProfile(0x4321))
                    .withConstantExtension(ByteBuffer.wrap(new byte[]{0x43, 0x21, 0, 1, 0x30, 1, 0, 0}));
            case "stamper" -> HeaderExtensionMap.of(Map.of(6, ELEMENT)).withStampedUri(ELEMENT);
            default -> HeaderExtensionMap.empty();
        };
        sender = RtpSession.builder(left).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x1000).cname("sender").collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
        receiver = RtpSession.builder(right).clock(() -> now).manualTimers().random(new SplittableRandom(2))
                .localSsrc(0x2000).cname("receiver").extensions(extensions).build();
        var data = new byte[160];
        new SplittableRandom(3).nextBytes(data);
        if (point.equals("raw")) {
            raw = sender.createRawStream(RawStreamConfig.builder(0x11223344L).build());
            rawPayload = ByteBuffer.wrap(data);
            receiver.routeRaw(95, (packet, _) -> received += packet.remaining());
            return;
        }
        var config = SendStreamConfig.bySsrc(0x11223344L, 111, 48_000).extensions(extensions);
        if (point.equals("stamper")) {
            config.stamper(new MicrosStamper());
        }
        stream = sender.createSendStream(config.build());
        var receiveStream = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(0x11223344L, 111, 48_000)
                .extensions(extensions).build());
        if (point.equals("layout")) {
            receiveStream.setPacketReceiver(packet -> received += packet.extensionByte(5, 0));
        } else {
            receiveStream.setPacketReceiver(_ -> received++);
        }
        var element = Map.of(ELEMENT, ByteBuffer.wrap(new byte[]{7, 8}));
        payloads = List.of(new PacketizedPayload(ByteBuffer.wrap(data), true,
                point.equals("layout") ? element : Map.of()));
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
    }

    /// Sends one packet through both sessions.
    @Benchmark
    public long sendReceive() throws IOException {
        now += 20_000_000L;
        if (raw != null) {
            raw.send(95, rawPayload, true);
        } else {
            timestamp += 960;
            stream.send(payloads, timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.AUDIO);
        }
        return received;
    }
}
