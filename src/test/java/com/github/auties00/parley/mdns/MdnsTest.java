package com.github.auties00.parley.mdns;

import com.github.auties00.parley.fuzz.FuzzInputs;
import static org.junit.jupiter.api.Assertions.assertThrows;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.MemoryNetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the DNS codec (with compression pointers and fuzzing) and the responder and resolver over an in-memory
/// multicast link.
@DisplayName("mDNS")
class MdnsTest {
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("mdns-test-", 0).factory();

    @Test
    @DisplayName("round-trips questions and address records")
    void codecRoundTrip() throws MdnsFormatException {
        var address = InetAddress.ofLiteral("192.168.1.20");
        var message = new MdnsMessage(7, true,
                List.of(new MdnsMessage.Question("abc.local", MdnsMessage.TYPE_A, true)),
                List.of(MdnsMessage.Answer.address("abc.local", address, 120, true)));
        var decoded = MdnsMessage.decode(message.encode());
        assertEquals(message, decoded);
        assertEquals(address, decoded.answers().getFirst().address().orElseThrow());
    }

    @Test
    @DisplayName("follows name compression pointers and rejects pointer loops")
    void compression() throws MdnsFormatException {
        var buffer = ByteBuffer.allocate(64);
        buffer.putShort((short) 0).putShort((short) 0x8400).putShort((short) 1).putShort((short) 1).putInt(0);
        buffer.put((byte) 3).put("abc".getBytes()).put((byte) 5).put("local".getBytes()).put((byte) 0);
        buffer.putShort((short) 1).putShort((short) 1);
        buffer.putShort((short) 0xC00C).putShort((short) 1).putShort((short) 0x8001).putInt(120).putShort((short) 4).put(new byte[]{10, 0, 0, 1});
        var decoded = MdnsMessage.decode(buffer.flip());
        assertEquals("abc.local", decoded.answers().getFirst().name());
        assertTrue(decoded.answers().getFirst().cacheFlush());
        var loop = ByteBuffer.allocate(20);
        loop.putShort((short) 0).putShort((short) 0).putShort((short) 1).putShort((short) 0).putInt(0);
        loop.putShort((short) 0xC00C).putShort((short) 1).putShort((short) 1).flip();
        assertThrowsFormat(loop);
    }

    @Test
    @DisplayName("keeps the class of every record, and reads an address only from an IN-class record, for mutated classes")
    void fuzzRecordClass() throws Exception {
        var random = FuzzInputs.random(23);
        var valid = new MdnsMessage(1, true, List.of(),
                List.of(MdnsMessage.Answer.address("x.local", InetAddress.ofLiteral("10.0.0.1"), 120, true))).encode();
        // The answer's class field follows the 12-byte header, the 9-byte name and the 2-byte type.
        var classOffset = 12 + 9 + 2;
        for (var i = 0; i < FuzzInputs.iterations(2_000); i++) {
            var buffer = ByteBuffer.allocate(valid.remaining()).put(valid.duplicate()).flip();
            var field = random.nextInt(0x10000);
            buffer.putShort(classOffset, (short) field);
            var answer = MdnsMessage.decode(buffer).answers().getFirst();
            assertEquals(field & 0x7FFF, answer.recordClass());
            assertEquals((field & 0x8000) != 0, answer.cacheFlush());
            assertEquals((field & 0x7FFF) == MdnsMessage.CLASS_IN, answer.address().isPresent());
            assertEquals(answer, MdnsMessage.decode(new MdnsMessage(1, true, List.of(), List.of(answer)).encode()).answers().getFirst());
        }
    }

    @Test
    @DisplayName("decodes a message only when its OPCODE and RCODE are zero, for mutated header flags (RFC 6762 sections 18.3, 18.11)")
    void fuzzHeaderFlags() throws Exception {
        var random = FuzzInputs.random(29);
        var valid = new MdnsMessage(1, true, List.of(new MdnsMessage.Question("x.local", 1, false)),
                List.of(MdnsMessage.Answer.address("x.local", InetAddress.ofLiteral("10.0.0.1"), 120, true))).encode();
        for (var i = 0; i < FuzzInputs.iterations(2_000); i++) {
            var buffer = ByteBuffer.allocate(valid.remaining()).put(valid.duplicate()).flip();
            var flags = random.nextInt(0x10000);
            buffer.putShort(2, (short) flags);
            if ((flags & 0x7800) != 0 || (flags & 0x000F) != 0) {
                assertThrowsFormat(buffer);
            } else {
                var message = MdnsMessage.decode(buffer);
                assertEquals((flags & 0x8000) != 0, message.response());
                assertEquals(1, message.answers().size());
            }
        }
    }

    @Test
    @DisplayName("throws only MdnsFormatException for random and mutated messages")
    void fuzz() {
        var random = FuzzInputs.random(11);
        var valid = new MdnsMessage(1, true, List.of(new MdnsMessage.Question("x.local", 1, false)),
                List.of(MdnsMessage.Answer.address("x.local", InetAddress.ofLiteral("10.0.0.1"), 120, true))).encode();
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            ByteBuffer buffer;
            if (random.nextBoolean()) {
                var bytes = new byte[random.nextInt(80)];
                random.nextBytes(bytes);
                buffer = ByteBuffer.wrap(bytes);
            } else {
                buffer = ByteBuffer.allocate(valid.remaining()).put(valid.duplicate()).flip();
                buffer.put(random.nextInt(buffer.remaining()), (byte) random.nextInt(256));
            }
            try {
                MdnsMessage.decode(buffer).answers().forEach(MdnsMessage.Answer::address);
            } catch (MdnsFormatException expected) {
                // Malformed input fails this way only.
            }
        }
    }

    @Test
    @DisplayName("resolves a registered name through the responder, with the unicast-response bit")
    void resolvesRegisteredName() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS);
             var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            var address = InetAddress.ofLiteral("192.168.1.44");
            var name = responder.register(address);
            assertTrue(MdnsResolver.isIceName(name));
            assertEquals(name, responder.register(address));
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
            assertEquals(Optional.of(address), resolver.resolve(name.toUpperCase(), Duration.ofMillis(10)));
        }
    }

    @Test
    @DisplayName("resolves through a responder and a resolver an application builds over its own sockets and runtime")
    void publicConstruction() throws Exception {
        var hub = new MemoryMdnsLink();
        var created = new java.util.concurrent.atomic.AtomicInteger();
        var runtime = com.github.auties00.parley.net.ParleyRuntime.builder().threads(task -> {
            created.incrementAndGet();
            return THREADS.newThread(task);
        }).build();
        java.util.function.Predicate<InetAddress> onLink = InetAddress::isSiteLocalAddress;
        try (var responder = new MdnsResponder(java.util.List.of(hub.channel("10.0.0.2", 5353)), onLink, runtime);
             var resolver = new MdnsResolver(java.util.List.of(hub.channel("10.0.0.3", 50000)), java.util.List.of(),
                     onLink, runtime)) {
            var address = InetAddress.ofLiteral("192.168.1.45");
            var name = responder.register(address);
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
            assertTrue(created.get() >= 2, "the sockets were not read on the runtime's threads");
        }
        // the constructors over raw thread factories and the protocol constants stay inside the package
        for (var type : java.util.List.of(MdnsResponder.class, MdnsResolver.class)) {
            assertEquals(1, type.getConstructors().length, type + " has more than one public constructor");
            assertEquals(com.github.auties00.parley.net.ParleyRuntime.class,
                    type.getConstructors()[0].getParameterTypes()[type.getConstructors()[0].getParameterCount() - 1]);
            for (var method : type.getMethods()) {
                for (var parameter : method.getParameterTypes()) {
                    assertTrue(parameter != ThreadFactory.class
                                    && parameter != com.github.auties00.parley.net.MonotonicClock.class,
                            method + " takes a raw thread factory or clock");
                }
            }
        }
        for (var field : MdnsResponder.class.getFields()) {
            assertTrue(!field.getName().equals("TTL") && !field.getName().startsWith("ANNOUNCE"),
                    "the constant " + field.getName() + " is public");
        }
    }

    @Test
    @DisplayName("resolves an IPv6 registration with an AAAA record")
    void resolvesIpv6() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS);
             var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            var address = InetAddress.ofLiteral("fd00::44");
            var name = responder.register(address);
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
        }
    }

    @Test
    @DisplayName("announces a new name twice, one second apart, from a second after registration, withdraws it on close and sends nothing more (RFC 6762 8.3, 10.1)")
    void announcesTwice() throws Exception {
        var hub = new MemoryMdnsLink();
        var listener = hub.channel("10.0.0.9", 5353);
        var address = InetAddress.ofLiteral("192.168.1.5");
        String name;
        String other;
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var registeredAt = System.nanoTime();
            name = responder.register(address);
            var first = receiveAnnouncement(listener, Duration.ofSeconds(3));
            var firstAt = System.nanoTime();
            assertTrue(Duration.ofNanos(firstAt - registeredAt).compareTo(Duration.ofMillis(800)) >= 0,
                    "the first announcement waits about a second");
            assertEquals(name, first.answers().getFirst().name());
            var second = receiveAnnouncement(listener, Duration.ofSeconds(3));
            var gap = Duration.ofNanos(System.nanoTime() - firstAt);
            assertEquals(name, second.answers().getFirst().name());
            assertEquals(Optional.of(address), second.answers().getFirst().address());
            assertTrue(gap.compareTo(Duration.ofMillis(800)) >= 0, "the second announcement waits about a second: " + gap);
            other = responder.register(InetAddress.ofLiteral("192.168.1.6"));
            assertEquals(other, receiveAnnouncement(listener, Duration.ofSeconds(3)).answers().getFirst().name());
        }
        // RFC 6762 section 10.1: closing withdraws every name with a goodbye, a time to live of zero
        var goodbye = receiveAnnouncement(listener, Duration.ofSeconds(2));
        assertTrue(goodbye.answers().stream().allMatch(MdnsMessage.Answer::goodbye), "not a goodbye: " + goodbye);
        assertTrue(goodbye.answers().stream().allMatch(MdnsMessage.Answer::cacheFlush));
        assertEquals(java.util.Set.of(name, other), goodbye.answers().stream().map(MdnsMessage.Answer::name)
                .collect(java.util.stream.Collectors.toSet()));
        assertTrue(goodbye.answers().stream().anyMatch(answer -> answer.address().equals(Optional.of(address))));
        assertEquals(Optional.empty(), receiveAnnouncementOrEmpty(listener, Duration.ofMillis(1_500)),
                "a responder closed before the repeat sends nothing more");
        listener.close();
    }

    @Test
    @DisplayName("answers a peer that resolves a name just after its registration at once, not after the rate limit's second")
    void answersRightAfterRegistration() throws Exception {
        for (var round = 0; round < 5; round++) {
            var hub = new MemoryMdnsLink();
            try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS);
                 var resolver = new MdnsResolver(hub.channel("10.0.0.3", 5353), THREADS)) {
                var address = InetAddress.ofLiteral("192.168.1." + (round + 5));
                var name = responder.register(address);
                Thread.sleep(100);
                var start = System.nanoTime();
                assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
                var took = Duration.ofNanos(System.nanoTime() - start);
                assertTrue(took.compareTo(Duration.ofMillis(500)) < 0, "round " + round + ": resolved after " + took);
            }
        }
    }

    @Test
    @DisplayName("answers a unicast-response question from port 5353 on the group, which every stack of the host hears")
    void unicastQuestionOnGroup() throws Exception {
        var hub = new MemoryMdnsLink();
        var bystander = hub.channel("10.0.0.8", 5353);
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var name = responder.register(InetAddress.ofLiteral("192.168.1.5"));
            receiveAnnouncement(bystander, Duration.ofSeconds(3));
            receiveAnnouncement(bystander, Duration.ofSeconds(3));
            var querier = hub.channel("10.0.0.9", 5353);
            var query = new MdnsMessage(0, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, true)), List.of());
            querier.send(query.encode(), MdnsChannel.IPV4_GROUP);
            var answer = receiveAnnouncement(bystander, Duration.ofSeconds(2));
            assertEquals(name, answer.answers().getFirst().name());
            // RFC 6762 section 10: a host name record lives 120 seconds
            assertEquals(120, answer.answers().getFirst().ttl());
            querier.close();
        }
        bystander.close();
    }

    @Test
    @DisplayName("does not multicast an answer the query lists as known with at least half its time to live (RFC 6762 7.1)")
    void knownAnswerSuppression() throws Exception {
        var hub = new MemoryMdnsLink();
        var bystander = hub.channel("10.0.0.8", 5353);
        var address = InetAddress.ofLiteral("192.168.1.5");
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var name = responder.register(address);
            receiveAnnouncement(bystander, Duration.ofSeconds(3));
            receiveAnnouncement(bystander, Duration.ofSeconds(3));
            var querier = hub.channel("10.0.0.9", 5353);
            var question = List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, false));
            // a response held back by the rate limit leaves within a second, so two seconds of silence is suppression
            var known = new MdnsMessage(0, false, question, List.of(MdnsMessage.Answer.address(name, address, MdnsResponder.TTL / 2, false)));
            querier.send(known.encode(), MdnsChannel.IPV4_GROUP);
            assertTrue(receiveAnnouncementOrEmpty(bystander, Duration.ofSeconds(2)).isEmpty(), "a known answer was multicast");
            var knownNsec = new MdnsMessage(0, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_AAAA, false)),
                    List.of(MdnsMessage.Answer.nsec(name, MdnsMessage.TYPE_A, MdnsResponder.TTL, true)));
            querier.send(knownNsec.encode(), MdnsChannel.IPV4_GROUP);
            assertTrue(receiveAnnouncementOrEmpty(bystander, Duration.ofSeconds(2)).isEmpty(), "a known NSEC record was multicast");
            var other = new MdnsMessage(0, false, question,
                    List.of(MdnsMessage.Answer.address(name, InetAddress.ofLiteral("192.168.1.6"), MdnsResponder.TTL, false)));
            querier.send(other.encode(), MdnsChannel.IPV4_GROUP);
            assertEquals(MdnsMessage.Answer.address(name, address, 120, true),
                    receiveAnnouncement(bystander, Duration.ofSeconds(2)).answers().getFirst());
            var stale = new MdnsMessage(0, false, question,
                    List.of(MdnsMessage.Answer.address(name, address, MdnsResponder.TTL / 2 - 1, false)));
            querier.send(stale.encode(), MdnsChannel.IPV4_GROUP);
            assertEquals(MdnsMessage.Answer.address(name, address, 120, true),
                    receiveAnnouncement(bystander, Duration.ofSeconds(3)).answers().getFirst());
            querier.close();
        }
        bystander.close();
    }

    /// {@return the next response a channel receives within a timeout, failing when none arrives}
    private static MdnsMessage receiveAnnouncement(MdnsChannel channel, Duration timeout) throws Exception {
        return receiveAnnouncementOrEmpty(channel, timeout).orElseThrow(() -> new AssertionError("no announcement"));
    }

    /// {@return the next response a channel receives within a timeout, or an empty optional}
    private static Optional<MdnsMessage> receiveAnnouncementOrEmpty(MdnsChannel channel, Duration timeout) throws Exception {
        var received = new java.util.concurrent.SynchronousQueue<MdnsMessage>();
        var reader = Thread.ofVirtual().start(() -> {
            var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
            try {
                while (true) {
                    buffer.clear();
                    channel.receive(buffer);
                    var message = MdnsMessage.decode(buffer.flip());
                    if (message.response()) {
                        received.put(message);
                        return;
                    }
                }
            } catch (Exception exception) {
                // the channel closed or the wait was interrupted
            }
        });
        var message = received.poll(timeout.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS);
        reader.interrupt();
        reader.join();
        return Optional.ofNullable(message);
    }

    @Test
    @DisplayName("answers a legacy unicast query with the query id and question echoed")
    void legacyUnicast() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var name = responder.register(InetAddress.ofLiteral("192.168.1.5"));
            var querier = hub.channel("10.0.0.9", 40000);
            var query = new MdnsMessage(0x1234, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, false)), List.of());
            querier.send(query.encode(), MdnsChannel.IPV4_GROUP);
            var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
            querier.receive(buffer);
            var response = MdnsMessage.decode(buffer.flip());
            assertEquals(0x1234, response.id());
            assertEquals(name, response.questions().getFirst().name());
            assertEquals(MdnsResponder.LEGACY_TTL, response.answers().getFirst().ttl());
            assertFalse(response.answers().getFirst().cacheFlush());
        }
    }

    @Test
    @DisplayName("ignores names that are not UUID .local names and unanswered names")
    void ignoresOtherNames() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            assertEquals(Optional.empty(), resolver.resolve("printer.local", Duration.ofMillis(100)));
            assertEquals(Optional.empty(), resolver.resolve("6b7e9d1c-6c5b-4a36-9a8c-2f2d1c1e3f40.local", Duration.ofMillis(200)));
        }
    }

    @Test
    @DisplayName("resolves nothing when two responders claim one name with different addresses")
    void conflictingAnswers() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = "6b7e9d1c-6c5b-4a36-9a8c-2f2d1c1e3f40.local";
        try (var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            var liar = hub.channel("10.0.0.7", 5353);
            Thread.ofVirtual().start(() -> {
                try {
                    var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
                    var source = liar.receive(buffer);
                    var answer = new MdnsMessage(0, true, List.of(), List.of(
                            MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.0.0.1"), 120, true),
                            MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.0.0.2"), 120, true)));
                    liar.send(answer.encode(), source);
                } catch (IOException exception) {
                    // The test ended.
                }
            });
            assertEquals(Optional.empty(), resolver.resolve(name, Duration.ofSeconds(2)));
        }
    }

    private static void assertThrowsFormat(ByteBuffer buffer) {
        try {
            MdnsMessage.decode(buffer);
            throw new AssertionError("decoded a malformed message");
        } catch (MdnsFormatException expected) {
            // Expected.
        }
    }

    @Test
    @DisplayName("answers and resolves through NetworkStack.bindMulticast and bindUdp, so a stack carries mDNS too")
    void throughNetworkStack() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var responderStack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                InetAddress.ofLiteral("10.1.0.1"), 24, false, false, false)));
        var resolverStack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                InetAddress.ofLiteral("10.1.0.2"), 24, false, false, false)));
        try (var responder = MdnsResponder.open(responderStack); var resolver = MdnsResolver.open(resolverStack)) {
            var hidden = InetAddress.ofLiteral("10.1.0.1");
            var name = responder.register(hidden);
            assertEquals(Optional.of(hidden), resolver.resolve(name, Duration.ofSeconds(5)));
            assertTrue(network.sent().stream().anyMatch(sent -> sent.to().equals(MdnsChannel.IPV4_GROUP)),
                    "the query and the announcement went to the group through the stack");
        }
    }

    @Test
    @DisplayName("fails to open a responder when the stack refuses multicast on both families")
    void stackRefusesMulticast() {
        var network = new MemoryNetworkStack.Network();
        var stack = new MemoryNetworkStack(network, List.of());
        assertThrows(IOException.class, () -> MdnsResponder.open(stack));
    }
}
