package com.github.auties00.parley.mdns;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.stream.Stream;

/// The literals of RFC 6762 a responder must put on the wire: the time to live of its answers, the legacy unicast
/// rules and the spacing of its announcements.
///
/// Every value is read from the datagrams the responder sends, with a DNS reader of this class written from RFC 1035
/// section 4.1, never through [MdnsMessage], so a mistake made by both the encoder and the decoder still shows. The
/// spacing of the announcements is taken when the responder hands each datagram to its channel.
@DisplayName("mDNS literals")
@Timeout(60)
class MdnsLiteralsTest {
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("mdns-literals-", 0).factory();

    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(MdnsLiteralsTest.class, Probes.of()
                .value("mdns.ttl.announcement", () -> announcements(1).getFirst().firstAnswer().ttl())
                .value("mdns.ttl.multicast-answer", MdnsLiteralsTest::multicastAnswerTtl)
                .value("mdns.legacy.ttl", () -> legacyAnswer().firstAnswer().ttl())
                .value("mdns.legacy.cache-flush", () -> legacyAnswer().firstAnswer().cacheFlush() ? 1 : 0)
                .value("mdns.legacy.query-id", () -> legacyAnswer().id())
                .value("mdns.announce.count", () -> announcements(2).size())
                .value("mdns.announce.gap", () -> {
                    var sent = announcements(2);
                    return Duration.ofNanos(sent.get(1).sentAt() - sent.get(0).sentAt());
                })
                .value("mdns.group.ipv4", () -> MdnsChannel.IPV4_GROUP.getAddress().getHostAddress())
                .value("mdns.group.ipv6", () -> MdnsChannel.IPV6_GROUP.getAddress().getHostAddress())
                .value("mdns.port", () -> List.of(MdnsChannel.IPV4_GROUP.getPort(), MdnsChannel.IPV6_GROUP.getPort())));
    }

    /// {@return the first `count` announcements of a newly registered name, as the responder sent them}
    private static List<Sent> announcements(int count) throws Exception {
        var hub = new MemoryMdnsLink();
        var recorder = new Recorder(hub.channel("10.0.0.2", 5353));
        try (var responder = new MdnsResponder(recorder, THREADS)) {
            responder.register(InetAddress.ofLiteral("192.168.1.5"));
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (recorder.responses().size() < count && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var responses = recorder.responses();
            if (responses.size() < count) {
                throw new AssertionError("the responder sent " + responses.size() + " announcements in 10 seconds");
            }
            return responses.subList(0, count);
        }
    }

    /// {@return the time to live of the answer to a query asked from port 5353}
    private static long multicastAnswerTtl() throws Exception {
        var hub = new MemoryMdnsLink();
        var recorder = new Recorder(hub.channel("10.0.0.2", 5353));
        try (var responder = new MdnsResponder(recorder, THREADS)) {
            var name = responder.register(InetAddress.ofLiteral("192.168.1.5"));
            waitFor(recorder, 2);
            var querier = hub.channel("10.0.0.9", 5353);
            var query = new MdnsMessage(0, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, false)), List.of());
            querier.send(query.encode(), MdnsChannel.IPV4_GROUP);
            waitFor(recorder, 3);
            querier.close();
            return recorder.responses().get(2).firstAnswer().ttl();
        }
    }

    /// {@return the answer to a query asked from a port other than 5353, a legacy unicast query}
    private static Dns legacyAnswer() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var name = responder.register(InetAddress.ofLiteral("192.168.1.5"));
            var querier = hub.channel("10.0.0.9", 40000);
            var query = new MdnsMessage(0x1234, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, false)), List.of());
            querier.send(query.encode(), MdnsChannel.IPV4_GROUP);
            var buffer = ByteBuffer.allocate(9000);
            querier.receive(buffer);
            querier.close();
            return Dns.read(buffer.flip());
        }
    }

    private static void waitFor(Recorder recorder, int responses) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (recorder.responses().size() < responses && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        if (recorder.responses().size() < responses) {
            throw new AssertionError("the responder sent " + recorder.responses().size() + " responses, not " + responses);
        }
    }

    /// A response the responder sent, read from its bytes.
    private record Sent(long sentAt, Dns message) {
        Answer firstAnswer() {
            return message.firstAnswer();
        }
    }

    /// A channel that records every response handed to it, with the time it was handed over.
    private static final class Recorder implements MdnsChannel {
        private final MdnsChannel channel;
        private final List<Sent> sent = new ArrayList<>();

        private Recorder(MdnsChannel channel) {
            this.channel = channel;
        }

        @Override
        public InetSocketAddress group() {
            return channel.group();
        }

        @Override
        public void send(ByteBuffer message, InetSocketAddress target) throws IOException {
            var at = System.nanoTime();
            var copy = message.duplicate();
            var dns = Dns.read(copy);
            if (dns.response()) {
                synchronized (sent) {
                    sent.add(new Sent(at, dns));
                }
            }
            channel.send(message, target);
        }

        private List<Sent> responses() {
            synchronized (sent) {
                return List.copyOf(sent);
            }
        }

        @Override
        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
            return channel.receive(destination);
        }

        @Override
        public int localPort() {
            return channel.localPort();
        }

        @Override
        public void close() {
            channel.close();
        }
    }

    /// A resource record of the answer section.
    private record Answer(int type, boolean cacheFlush, long ttl) {
    }

    /// The parts of a DNS message these checks read, laid out as RFC 1035 section 4.1 defines them: a 12-byte
    /// header (id, flags with QR as the top bit, then the four section counts), the questions (name, type, class)
    /// and the records (name, type, class, a 32-bit TTL, the data length and the data).
    private record Dns(int id, boolean response, List<Answer> answers) {
        static Dns read(ByteBuffer buffer) {
            var start = buffer.position();
            var id = buffer.getShort(start) & 0xFFFF;
            var flags = buffer.getShort(start + 2) & 0xFFFF;
            var questions = buffer.getShort(start + 4) & 0xFFFF;
            var answerCount = buffer.getShort(start + 6) & 0xFFFF;
            var offset = start + 12;
            for (var index = 0; index < questions; index++) {
                offset = skipName(buffer, offset) + 4;
            }
            var answers = new ArrayList<Answer>();
            for (var index = 0; index < answerCount; index++) {
                offset = skipName(buffer, offset);
                var type = buffer.getShort(offset) & 0xFFFF;
                var recordClass = buffer.getShort(offset + 2) & 0xFFFF;
                var ttl = buffer.getInt(offset + 4) & 0xFFFF_FFFFL;
                var length = buffer.getShort(offset + 8) & 0xFFFF;
                answers.add(new Answer(type, (recordClass & 0x8000) != 0, ttl));
                offset += 10 + length;
            }
            return new Dns(id, (flags & 0x8000) != 0, answers);
        }

        Answer firstAnswer() {
            if (answers.isEmpty()) {
                throw new AssertionError("a response without an answer");
            }
            return answers.getFirst();
        }

        /// {@return the offset after a name: labels ending in a zero byte, or a two-byte compression pointer}
        private static int skipName(ByteBuffer buffer, int offset) {
            while (true) {
                var length = buffer.get(offset) & 0xFF;
                if (length == 0) {
                    return offset + 1;
                }
                if ((length & 0xC0) == 0xC0) {
                    return offset + 2;
                }
                offset += 1 + length;
            }
        }
    }
}
