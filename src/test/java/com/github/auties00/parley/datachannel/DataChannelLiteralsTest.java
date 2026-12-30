package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.harness.literals.CapProbe;
import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.sctp.PacketTransport;
import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SctpSocket;
import com.github.auties00.sctp.StreamId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;
import java.util.stream.Stream;

/// The literals of RFC 8831, RFC 8832, RFC 8841 and the W3C priority mapping a data channel must put on the wire,
/// and the caps the documentation names, each driven to one below, at, one above and ten times the cap.
///
/// Wire values are read from the SCTP packets Parley sends, with a reader of this class written from RFC 9260
/// section 3 and RFC 8260 section 2.1, never through [DcepMessage]. The peer is the `sctp` library's own socket,
/// driven by hand, so it never answers a stream reset unless told to.
///
/// The caps are counted from what the peer and the API see, never from Parley's own counters: a refused OPEN is a
/// stream the peer saw reset, a dropped message is one the channel created later for its stream never delivers.
@DisplayName("data channel literals")
@Timeout(600)
class DataChannelLiteralsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// A string of three characters, so a non-empty message is never mistaken for an empty one.
    private static final String TEXT = "abc";

    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(DataChannelLiteralsTest.class, Probes.of()
                .value("dcep.ppid", () -> firstOpen(DataChannelInit.reliable()).ppid())
                .value("dcep.open.type", () -> firstOpen(DataChannelInit.reliable()).payload()[0] & 0xFF)
                .value("dcep.ack.type", DataChannelLiteralsTest::ackType)
                .value("dcep.ack.ppid", DataChannelLiteralsTest::ackPpid)
                .value("dcep.channel-type.reliable", () -> channelType(DataChannelInit.reliable()))
                .value("dcep.channel-type.reliable-unordered", () -> channelType(DataChannelInit.reliable().withOrdered(false)))
                .value("dcep.channel-type.rexmit", () -> channelType(DataChannelInit.reliable().withMaxRetransmits(7)))
                .value("dcep.channel-type.rexmit-unordered", () -> channelType(DataChannelInit.reliable().withMaxRetransmits(7).withOrdered(false)))
                .value("dcep.channel-type.timed", () -> channelType(DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(1500))))
                .value("dcep.channel-type.timed-unordered", () -> channelType(DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(1500)).withOrdered(false)))
                .value("dcep.reliability.reliable", () -> reliability(DataChannelInit.reliable()))
                .value("dcep.reliability.rexmit", () -> reliability(DataChannelInit.reliable().withMaxRetransmits(7)))
                .value("dcep.reliability.timed", () -> reliability(DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(1500))))
                .value("dcep.priority.very-low", () -> priority(Priority.VERY_LOW))
                .value("dcep.priority.low", () -> priority(Priority.LOW))
                .value("dcep.priority.medium", () -> priority(Priority.MEDIUM))
                .value("dcep.priority.high", () -> priority(Priority.HIGH))
                .value("dcep.priority.default", () -> priority(null))
                .value("dcep.priority.in-0", () -> incomingPriority(0))
                .value("dcep.priority.in-128", () -> incomingPriority(128))
                .value("dcep.priority.in-129", () -> incomingPriority(129))
                .value("dcep.priority.in-256", () -> incomingPriority(256))
                .value("dcep.priority.in-257", () -> incomingPriority(257))
                .value("dcep.priority.in-512", () -> incomingPriority(512))
                .value("dcep.priority.in-513", () -> incomingPriority(513))
                .value("dcep.priority.in-65535", () -> incomingPriority(65535))
                .value("ppid.string", () -> message(channel -> channel.send(TEXT)).ppid())
                .value("ppid.binary", () -> message(channel -> channel.send(ByteBuffer.wrap(new byte[]{1, 2, 3}))).ppid())
                .value("ppid.string-empty", () -> message(channel -> channel.send("")).ppid())
                .value("ppid.binary-empty", () -> message(channel -> channel.send(ByteBuffer.allocate(0))).ppid())
                .value("empty.length", () -> List.of(message(channel -> channel.send("")).payload().length,
                        message(channel -> channel.send(ByteBuffer.allocate(0))).payload().length))
                .value("empty.byte", () -> List.of(message(channel -> channel.send("")).payload()[0],
                        message(channel -> channel.send(ByteBuffer.allocate(0))).payload()[0]))
                .value("sctp.u-bit.ordered", () -> message(channel -> channel.send(TEXT)).unordered() ? 1 : 0)
                .value("sctp.u-bit.unordered", DataChannelLiteralsTest::unorderedBit)
                .value("sctp.streams.announced", DataChannelLiteralsTest::announcedStreams)
                .value("datachannel.stream-parity.client", () -> parities(DtlsRole.CLIENT))
                .value("datachannel.stream-parity.server", () -> parities(DtlsRole.SERVER))
                .value("datachannel.id.max", DataChannelLiteralsTest::largestNegotiatedId)
                .value("datachannel.max-retransmits.max", () -> DataChannelInit.reliable().withMaxRetransmits(Integer.MAX_VALUE).maxRetransmits())
                .value("datachannel.max-packet-lifetime.max", () -> DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofDays(1)).maxPacketLifeTime())
                .value("sdp.max-message-size.absent", DataChannelLiteralsTest::absentMaxMessageSize)
                .value("datachannel.max-buffered-amount.default", () -> SctpConfig.defaults().maxBufferedAmount())
                .value("datachannel.max-receive-buffered.default", () -> SctpConfig.defaults().maxReceiveBufferedBytes())
                .cap("datachannel.cap.pending-incoming", DataChannelLiteralsTest::pendingIncoming)
                .cap("datachannel.cap.unanswered-refusals", DataChannelLiteralsTest::unansweredRefusals)
                .cap("datachannel.cap.unclaimed-streams", DataChannelLiteralsTest::unclaimedStreams)
                .cap("datachannel.cap.unclaimed-messages", DataChannelLiteralsTest::unclaimedMessages)
                .cap("datachannel.cap.unclaimed-bytes", DataChannelLiteralsTest::unclaimedBytes)
                .value("datachannel.remote-reset-timeout", DataChannelLiteralsTest::remoteResetTimeout));
    }

    /// {@return the `DATA_CHANNEL_OPEN` Parley sends for a channel created with `init`, read from the wire}
    private static Chunk firstOpen(DataChannelInit init) throws Exception {
        try (var pair = RawPair.connect()) {
            pair.parley.createDataChannel("literal", init);
            return pair.tap.await(chunk -> chunk.ppid() == 50 && chunk.payload().length > 0 && chunk.payload()[0] == 0x03);
        }
    }

    private static int channelType(DataChannelInit init) throws Exception {
        return firstOpen(init).payload()[1] & 0xFF;
    }

    private static int priority(Priority priority) throws Exception {
        var init = priority == null ? DataChannelInit.reliable() : DataChannelInit.reliable().withPriority(priority);
        var open = firstOpen(init).payload();
        return ((open[2] & 0xFF) << 8) | (open[3] & 0xFF);
    }

    private static long reliability(DataChannelInit init) throws Exception {
        return ByteBuffer.wrap(firstOpen(init).payload(), 4, 4).getInt() & 0xFFFF_FFFFL;
    }

    /// {@return the DCEP message Parley sends back for an OPEN the peer sent, read from the wire}
    private static Chunk ack() throws Exception {
        try (var pair = RawPair.connect()) {
            pair.sendDcep(1, new DcepMessage.Open(0x00, 256, 0, "peer", "").encode());
            pair.parley.acceptDataChannel(TIMEOUT).orElseThrow();
            return pair.tap.await(chunk -> chunk.stream() == 1 && chunk.ppid() == 50);
        }
    }

    private static int ackType() throws Exception {
        return ack().payload()[0] & 0xFF;
    }

    private static long ackPpid() throws Exception {
        return ack().ppid();
    }

    /// {@return the W3C priority Parley gives a channel the peer opened with the wire priority `value`}
    private static String incomingPriority(int value) throws Exception {
        try (var pair = RawPair.connect()) {
            pair.sendDcep(1, new DcepMessage.Open(0x00, value, 0, "peer", "").encode());
            return pair.parley.acceptDataChannel(TIMEOUT).orElseThrow().priority().value();
        }
    }

    /// {@return the DATA chunk of the first user message `send` puts on an open, acknowledged channel}
    private static Chunk message(ThrowingConsumer<DataChannel> send) throws Exception {
        try (var pair = RawPair.connect()) {
            var channel = pair.openAcknowledged(DataChannelInit.reliable());
            var stream = channel.id().orElseThrow();
            var before = pair.tap.chunks().size();
            send.accept(channel);
            return pair.tap.await(before, chunk -> chunk.stream() == stream && chunk.ppid() != 50);
        }
    }

    private static int unorderedBit() throws Exception {
        try (var pair = RawPair.connect()) {
            var channel = pair.openAcknowledged(DataChannelInit.reliable().withOrdered(false));
            var stream = channel.id().orElseThrow();
            var before = pair.tap.chunks().size();
            channel.send(TEXT);
            return pair.tap.await(before, chunk -> chunk.stream() == stream && chunk.ppid() != 50).unordered() ? 1 : 0;
        }
    }

    /// {@return the outbound and inbound stream counts of the INIT or INIT ACK chunk Parley sent}
    private static List<Integer> announcedStreams() throws Exception {
        try (var pair = RawPair.connect()) {
            var init = pair.tap.awaitInit();
            return List.of(init[0], init[1]);
        }
    }

    /// {@return the parities of the stream ids four in-band channels of a transport in `role` get}
    private static Set<Integer> parities(DtlsRole role) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        try (client; server) {
            var failure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            thread.join();
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            var transport = role == DtlsRole.CLIENT ? client : server;
            var parities = new TreeSet<Integer>();
            for (var index = 0; index < 4; index++) {
                parities.add(transport.createDataChannel("parity" + index, DataChannelInit.reliable()).id().orElseThrow() % 2);
            }
            return parities;
        }
    }

    /// {@return the largest stream id a negotiated channel may be given}
    private static int largestNegotiatedId() {
        var largest = -1;
        for (var id = 65_500; id <= 65_540; id++) {
            try {
                DataChannelInit.reliable().withNegotiatedId(id);
                largest = id;
            } catch (IllegalArgumentException _) {
                // beyond the range
            }
        }
        return largest;
    }

    /// {@return the `maxMessageSize` the answerer of two real peer connections reports when no description carries
    /// `a=max-message-size`, where the value of the absent attribute flows: through the peer connection's own transport
    /// set-up, not an `SctpTransport` negotiated on its own}
    private static long absentMaxMessageSize() throws Exception {
        var views = com.github.auties00.parley.it.MaxMessageSizeProbe.absent();
        if (views[0] != views[1]) {
            throw new AssertionError("the answerer reads " + views[0] + " and the offerer " + views[1]
                    + " for the same absent attribute");
        }
        return views[0];
    }

    /// The peer opens `units` channels on fresh streams and Parley takes none: the channels that wait to be taken
    /// are accepted, every later OPEN is refused. The peer answers each reset (RFC 8831 section 6.7), so the bound of
    /// unanswered refusals, a cap of its own, never decides what this one does: past the cap each OPEN waits for the
    /// reset of the one before, so at most one refusal is unanswered at a time. An OPEN whose reset never comes ends
    /// the pacing, and the rest are sent at once.
    private static CapProbe.Outcome pendingIncoming(int units) throws Exception {
        try (var pair = RawPair.connect(true)) {
            var paced = true;
            for (var index = 0; index < units; index++) {
                var stream = 2 * index + 1;
                pair.sendDcep(stream, new DcepMessage.Open(0x00, 256, 0, "p" + index, "").encode());
                if (paced && index >= 256) {
                    var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
                    while (!pair.resets.contains(stream) && System.nanoTime() < deadline) {
                        Thread.sleep(1);
                    }
                    paced = pair.resets.contains(stream);
                }
            }
            pair.awaitQuiet(() -> pair.resets.size() * 1_000_000L + pair.tap.count(chunk -> chunk.ppid() == 50
                    && chunk.payload().length == 1 && chunk.payload()[0] == 0x02));
            var retained = 0;
            while (pair.parley.acceptDataChannel(Duration.ofMillis(50)).isPresent()) {
                retained++;
            }
            // RFC 8831 section 6.7: a channel is refused by resetting its stream, which the peer sees
            var refused = new TreeSet<Integer>();
            for (var index = 0; index < units; index++) {
                if (pair.resets.contains(2 * index + 1)) {
                    refused.add(2 * index + 1);
                }
            }
            return new CapProbe.Outcome(retained, refused.size(), retained);
        }
    }

    /// The peer sends `units` OPENs that cannot be parsed and never answers a reset: Parley resets the stream of
    /// each until that many resets wait for an answer, and drops the later OPENs without one.
    private static CapProbe.Outcome unansweredRefusals(int units) throws Exception {
        try (var pair = RawPair.connect()) {
            for (var index = 0; index < units; index++) {
                pair.sendDcep(2 * index + 1, ByteBuffer.wrap(new byte[]{0x03, 0x00, 0x01}));
            }
            pair.awaitQuiet(() -> pair.parley.refusedChannels() * 1_000_000L + pair.resets.size());
            var reset = new TreeSet<>(pair.resets).size();
            return new CapProbe.Outcome(reset, units - reset, reset);
        }
    }

    /// The peer sends one message on each of `units` streams no channel uses: Parley keeps the messages of the
    /// first streams and drops the others, and hands a kept message to the channel created later for its stream.
    private static CapProbe.Outcome unclaimedStreams(int units) throws Exception {
        try (var pair = RawPair.connect()) {
            for (var index = 0; index < units; index++) {
                pair.sendText(2 * index + 1, TEXT);
            }
            // the counters only tell when the transport settled; the outcome is counted from what the channels deliver
            pair.awaitQuiet(() -> pair.progress());
            var retained = 0;
            for (var index = 0; index < units; index++) {
                var channel = pair.parley.createDataChannel("n" + index, DataChannelInit.reliable().withNegotiatedId(2 * index + 1));
                if (channel.receive(Duration.ofMillis(20)).isPresent()) {
                    retained++;
                }
            }
            return new CapProbe.Outcome(retained, units - retained, retained);
        }
    }

    /// The peer sends `units` messages on one stream no channel uses: Parley keeps the first ones and drops the
    /// rest, and hands the kept ones to the channel created later for the stream.
    private static CapProbe.Outcome unclaimedMessages(int units) throws Exception {
        try (var pair = RawPair.connect()) {
            for (var index = 0; index < units; index++) {
                pair.sendText(1, "m" + index);
            }
            // the counters only tell when the transport settled; the outcome is counted from what the channels deliver
            pair.awaitQuiet(() -> pair.progress());
            var channel = pair.parley.createDataChannel("n", DataChannelInit.reliable().withNegotiatedId(1));
            var retained = 0;
            while (channel.receive(Duration.ofMillis(100)).isPresent()) {
                retained++;
            }
            return new CapProbe.Outcome(retained, units - retained, retained);
        }
    }

    /// The size of each message of [#unclaimedBytes(int)]: an eighth of the default `a=max-message-size` of 256 KiB,
    /// so the 64-message cap is never what refuses one.
    private static final int UNCLAIMED_CHUNK = 32 * 1024;

    /// The peer sends `units` bytes, as messages of [#UNCLAIMED_CHUNK] bytes and one of the rest, on one stream no
    /// channel uses: Parley keeps the first bytes and drops the rest, and hands the kept ones to the channel created
    /// later for the stream. A unit is one byte of message payload.
    private static CapProbe.Outcome unclaimedBytes(int units) throws Exception {
        try (var pair = RawPair.connect()) {
            var left = units;
            var messages = 0;
            while (left > 0) {
                var size = Math.min(left, UNCLAIMED_CHUNK);
                pair.peer.selectStream(StreamId.of(1)).prepareSend(PayloadProtocolId.of(53))
                        .send(ByteBuffer.allocate(size));
                left -= size;
                messages++;
            }
            // the counters only tell when the transport settled; the outcome is counted from what the channels deliver
            pair.awaitQuiet(() -> pair.progress());
            var channel = pair.parley.createDataChannel("n", DataChannelInit.reliable().withNegotiatedId(1));
            var retained = 0L;
            for (var message = channel.receive(Duration.ofMillis(200)); message.isPresent();
                 message = channel.receive(Duration.ofMillis(200))) {
                retained += switch (message.get()) {
                    case DataChannelMessage.Binary binary -> binary.value().remaining();
                    case DataChannelMessage.Text text -> text.value().getBytes(StandardCharsets.UTF_8).length;
                };
            }
            if (messages == 0) {
                throw new AssertionError("no message was sent");
            }
            return new CapProbe.Outcome(retained, units - retained, retained);
        }
    }

    /// {@return how long a channel this side closed waits for a peer that never resets its stream before it closes}
    ///
    /// The peer never answers the reset, so the channel ends only once the wait ran out; the probe gives up after a
    /// minute, so a channel that waits forever fails here rather than hanging the run.
    private static Duration remoteResetTimeout() throws Exception {
        try (var pair = RawPair.connect()) {
            var channel = pair.openAcknowledged(DataChannelInit.reliable());
            var started = System.nanoTime();
            channel.close();
            var deadline = started + Duration.ofMinutes(1).toNanos();
            while (channel.readyState() != DataChannelState.CLOSED) {
                if (System.nanoTime() > deadline) {
                    throw new AssertionError("the channel was still " + channel.readyState() + " a minute after close()");
                }
                Thread.sleep(5);
            }
            return Duration.ofNanos(System.nanoTime() - started);
        }
    }

    @FunctionalInterface
    private interface ThrowingConsumer<T> {
        void accept(T value) throws Exception;
    }

    /// A chunk Parley sent: its type, flags, stream, payload protocol and user data (for DATA and the first
    /// fragment of I-DATA), or the outbound and inbound stream counts (for INIT and INIT ACK, in `payload` as two
    /// 16-bit values).
    private record Chunk(int type, int flags, int stream, long ppid, byte[] payload) {
        boolean unordered() {
            return (flags & 0x04) != 0;
        }
    }

    /// Reads the SCTP packets one end sends: a 12-byte common header, then chunks of a type, flags and 16-bit length
    /// (RFC 9260 section 3), each padded to four bytes. A DATA chunk (type 0) carries a TSN, the stream, the stream
    /// sequence number and the payload protocol before its data; an I-DATA chunk (type 64, RFC 8260 section 2.1) a
    /// TSN, the stream, two reserved bytes, the message id, then the payload protocol in its first fragment.
    private static final class Tap {
        private final List<Chunk> chunks = new CopyOnWriteArrayList<>();

        void record(ByteBuffer packet) {
            var buffer = packet.duplicate();
            var start = buffer.position();
            var offset = start + 12;
            while (offset + 4 <= buffer.limit()) {
                var type = buffer.get(offset) & 0xFF;
                var flags = buffer.get(offset + 1) & 0xFF;
                var length = buffer.getShort(offset + 2) & 0xFFFF;
                if (length < 4 || offset + length > buffer.limit()) {
                    return;
                }
                switch (type) {
                    case 0 -> {
                        var stream = buffer.getShort(offset + 8) & 0xFFFF;
                        var ppid = buffer.getInt(offset + 12) & 0xFFFF_FFFFL;
                        chunks.add(new Chunk(type, flags, stream, ppid, bytes(buffer, offset + 16, length - 16)));
                    }
                    case 64 -> {
                        var stream = buffer.getShort(offset + 8) & 0xFFFF;
                        if ((flags & 0x02) != 0) {
                            var ppid = buffer.getInt(offset + 16) & 0xFFFF_FFFFL;
                            chunks.add(new Chunk(type, flags, stream, ppid, bytes(buffer, offset + 20, length - 20)));
                        }
                    }
                    case 1, 2 -> {
                        var outbound = buffer.getShort(offset + 12) & 0xFFFF;
                        var inbound = buffer.getShort(offset + 14) & 0xFFFF;
                        chunks.add(new Chunk(type, flags, -1, -1, new byte[]{(byte) (outbound >>> 8), (byte) outbound,
                                (byte) (inbound >>> 8), (byte) inbound}));
                    }
                    default -> {
                        // a chunk these checks do not read
                    }
                }
                offset += (length + 3) & ~3;
            }
        }

        private static byte[] bytes(ByteBuffer buffer, int offset, int length) {
            var bytes = new byte[length];
            buffer.get(offset, bytes);
            return bytes;
        }

        List<Chunk> chunks() {
            return chunks;
        }

        long count(Predicate<Chunk> filter) {
            return chunks.stream().filter(chunk -> chunk.type() == 0 || chunk.type() == 64).filter(filter).count();
        }

        Chunk await(Predicate<Chunk> filter) throws InterruptedException {
            return await(0, filter);
        }

        Chunk await(int from, Predicate<Chunk> filter) throws InterruptedException {
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline) {
                var snapshot = chunks;
                for (var index = from; index < snapshot.size(); index++) {
                    var chunk = snapshot.get(index);
                    if ((chunk.type() == 0 || chunk.type() == 64) && filter.test(chunk)) {
                        return chunk;
                    }
                }
                Thread.sleep(5);
            }
            throw new AssertionError("Parley sent no such chunk; it sent " + chunks.size());
        }

        int[] awaitInit() throws InterruptedException {
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline) {
                for (var chunk : chunks) {
                    if (chunk.type() == 1 || chunk.type() == 2) {
                        var bytes = chunk.payload();
                        return new int[]{((bytes[0] & 0xFF) << 8) | (bytes[1] & 0xFF), ((bytes[2] & 0xFF) << 8) | (bytes[3] & 0xFF)};
                    }
                }
                Thread.sleep(5);
            }
            throw new AssertionError("Parley sent no INIT or INIT ACK");
        }
    }

    /// A Parley transport (the DTLS client) and the `sctp` library's socket as the peer, over a loopback whose
    /// Parley end is tapped.
    private static final class RawPair implements AutoCloseable {
        private final SctpTransport parley;
        private final SctpSocket peer;
        private final Tap tap;
        private final List<Integer> resets;

        private RawPair(SctpTransport parley, SctpSocket peer, Tap tap, List<Integer> resets) {
            this.parley = parley;
            this.peer = peer;
            this.tap = tap;
            this.resets = resets;
        }

        static RawPair connect() throws Exception {
            return connect(false);
        }

        /// {@return a connected pair whose peer, when `answerResets`, answers each stream reset Parley starts by
        /// resetting its own outgoing stream of the same id, as RFC 8831 section 6.7 requires}
        static RawPair connect(boolean answerResets) throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var tap = new Tap();
            pipe[0].setDatagramDrop((_, datagram) -> {
                tap.record(datagram);
                return false;
            });
            var resets = new CopyOnWriteArrayList<Integer>();
            var peer = new AtomicReference<SctpSocket>();
            var parley = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
            var builder = SctpSocket.builder(new LoopbackPackets(pipe[1]))
                    // seed: the peer stack's own tags and TSNs, not input to the stack under test
                    .random(new Random(7))
                    .announcedMaximumIncomingStreams(65535)
                    .announcedMaximumOutgoingStreams(65535)
                    .heartbeatInterval(Duration.ZERO)
                    .onIncomingStreamsReset(streams -> {
                        var ids = new java.util.ArrayList<StreamId>();
                        streams.forEach(stream -> {
                            resets.add(stream.id().value());
                            ids.add(stream.id());
                        });
                        if (answerResets) {
                            // off the peer's own receive thread, which delivers this callback
                            Thread.ofVirtual().start(() -> {
                                try {
                                    peer.get().resetStreams(ids);
                                } catch (Exception exception) {
                                    // the association is closing
                                }
                            });
                        }
                    });
            var failure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    peer.set(builder.connect(TIMEOUT));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            parley.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            thread.join();
            if (failure.get() != null) {
                parley.close();
                throw new AssertionError(failure.get());
            }
            return new RawPair(parley, peer.get(), tap, resets);
        }

        void sendDcep(int stream, ByteBuffer message) throws Exception {
            peer.selectStream(StreamId.of(stream)).prepareSend(PayloadProtocolId.of(50)).send(message);
        }

        void sendText(int stream, String text) throws Exception {
            peer.selectStream(StreamId.of(stream)).prepareSend(PayloadProtocolId.of(51))
                    .send(ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)));
        }

        /// {@return a channel Parley opened in band, once the peer acknowledged it}
        DataChannel openAcknowledged(DataChannelInit init) throws Exception {
            var channel = parley.createDataChannel("literal", init);
            var stream = channel.id().orElseThrow();
            var open = peer.receive(TIMEOUT);
            if (open.streamId().value() != stream) {
                throw new AssertionError("the OPEN came on stream " + open.streamId().value() + ", not " + stream);
            }
            sendDcep(stream, ByteBuffer.wrap(new byte[]{0x02}));
            // the ACK has no answer of its own: give it time to arrive before the message under test is sent
            Thread.sleep(200);
            return channel;
        }

        /// {@return a figure that moves while the transport still handles what the peer sent: the bytes it holds, the
        /// messages it dropped and the chunks it sent}
        long progress() {
            return parley.receiveBufferedAmount() + parley.unclaimedMessagesDropped() * 1_000_000_000L
                    + tap.chunks().size() * 1_000_000_000_000L;
        }

        /// Waits until `progress` stops changing for half a second, so every message the peer sent was handled.
        void awaitQuiet(java.util.function.LongSupplier progress) throws InterruptedException {
            var deadline = System.nanoTime() + Duration.ofSeconds(120).toNanos();
            var last = progress.getAsLong();
            var stableSince = System.nanoTime();
            while (System.nanoTime() < deadline) {
                Thread.sleep(50);
                var now = progress.getAsLong();
                if (now != last) {
                    last = now;
                    stableSince = System.nanoTime();
                } else if (System.nanoTime() - stableSince > Duration.ofMillis(500).toNanos()) {
                    return;
                }
            }
            throw new AssertionError("the transport never settled");
        }

        @Override
        public void close() {
            peer.close();
            parley.close();
        }
    }

    /// A packet transport over one end of a loopback, for the peer.
    private static final class LoopbackPackets implements PacketTransport {
        private static final ByteBuffer END = ByteBuffer.allocate(0);
        private final LoopbackDatagramTransport end;
        private final LinkedBlockingQueue<ByteBuffer> inbox = new LinkedBlockingQueue<>();

        LoopbackPackets(LoopbackDatagramTransport end) {
            this.end = end;
            end.setReceiver((packet, _) -> {
                var copy = new byte[packet.remaining()];
                packet.duplicate().get(copy);
                inbox.offer(ByteBuffer.wrap(copy));
            });
        }

        @Override
        public ByteBuffer receive() {
            try {
                var next = inbox.take();
                if (next == END) {
                    inbox.offer(END);
                    return null;
                }
                return next;
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return null;
            }
        }

        @Override
        public void send(ByteBuffer packet) throws IOException {
            end.send(packet);
        }

        @Override
        public void close() {
            inbox.offer(END);
        }
    }
}
