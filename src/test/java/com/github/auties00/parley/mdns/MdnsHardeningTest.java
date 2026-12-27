package com.github.auties00.parley.mdns;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression tests for answers a resolver must not trust (unsolicited, off-link) and the bound of its cache, and for
/// resolution over the IPv6 group.
@DisplayName("mDNS hardening")
class MdnsHardeningTest {
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("mdns-hardening-", 0).factory();

    /// Sends an unsolicited multicast answer for a name from a channel.
    private static void announce(MdnsChannel channel, String name, String address) throws Exception {
        var answer = new MdnsMessage(0, true, List.of(), List.of(
                MdnsMessage.Answer.address(name, InetAddress.ofLiteral(address), 120, true)));
        channel.send(answer.encode(), MdnsChannel.IPV4_GROUP);
    }

    @Test
    @DisplayName("ignores unsolicited answers for names nobody looks up, so they are never cached")
    void unsolicitedAnswers() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var resolver = new MdnsResolver(hub.channel("10.0.0.3", 5353), THREADS)) {
            var attacker = hub.channel("10.0.0.66", 5353);
            for (var index = 0; index < 50; index++) {
                announce(attacker, UUID.randomUUID() + ".local", "10.6.6.6");
            }
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (resolver.rejectedAnswers() < 50 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(50, resolver.rejectedAnswers());
            assertEquals(0, resolver.cachedNames());
        }
    }

    @Test
    @DisplayName("resolves a name for a caller still waiting after another caller of the same name timed out")
    void sharedLookupOutlivesShorterTimeout() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = UUID.randomUUID() + ".local";
        try (var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            var responder = hub.channel("10.0.0.7", 5353);
            var shortResult = new java.util.concurrent.atomic.AtomicReference<Optional<InetAddress>>();
            var longResult = new java.util.concurrent.atomic.AtomicReference<Optional<InetAddress>>();
            var shortCaller = Thread.ofVirtual().start(() -> {
                try {
                    shortResult.set(resolver.resolve(name, Duration.ofMillis(300)));
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            });
            Thread.sleep(50);
            var started = System.nanoTime();
            var longCaller = Thread.ofVirtual().start(() -> {
                try {
                    longResult.set(resolver.resolve(name, Duration.ofSeconds(4)));
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            });
            shortCaller.join();
            assertEquals(Optional.empty(), shortResult.get());
            Thread.sleep(200);
            var answer = new MdnsMessage(0, true, List.of(), List.of(
                    MdnsMessage.Answer.address(name, InetAddress.ofLiteral("192.168.1.20"), 120, true)));
            responder.send(answer.encode(), new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.3"), 50000));
            longCaller.join();
            assertEquals(Optional.of(InetAddress.ofLiteral("192.168.1.20")), longResult.get());
            assertTrue(Duration.ofNanos(System.nanoTime() - started).compareTo(Duration.ofSeconds(2)) < 0,
                    "the answer ends the wait, not the timeout");
            assertEquals(0, resolver.rejectedAnswers());
        }
    }

    @Test
    @DisplayName("answers each registered name once however often a compressed query repeats it, for random queries")
    void repeatedQuestionsAnsweredOnce() throws Exception {
        var hub = new MemoryMdnsLink();
        var random = FuzzInputs.random(0x6D646E73L);
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var names = List.of(responder.register(InetAddress.ofLiteral("192.168.1.5")),
                    responder.register(InetAddress.ofLiteral("192.168.1.6")), UUID.randomUUID() + ".local");
            for (var round = 0; round < FuzzInputs.iterations(300); round++) {
                var legacy = random.nextBoolean();
                var sent = new ArrayList<ByteBuffer>();
                var capture = new MdnsChannel() {
                    @Override
                    public void send(ByteBuffer message, java.net.InetSocketAddress target) {
                        sent.add(ByteBuffer.allocate(message.remaining()).put(message).flip());
                    }

                    @Override
                    public java.net.InetSocketAddress receive(ByteBuffer destination) {
                        throw new UnsupportedOperationException();
                    }

                    @Override
                    public int localPort() {
                        return 5353;
                    }

                    @Override
                    public void close() {
                    }
                };
                // the first question of each name is spelled out, every repeat is a two-byte pointer to it
                var count = 1 + random.nextInt(84);
                var raw = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
                raw.putShort((short) 0x4242).putShort((short) 0).putShort((short) count).putShort((short) 0)
                        .putShort((short) 0).putShort((short) 0);
                var offsets = new java.util.HashMap<String, Integer>();
                var asked = new java.util.HashSet<String>();
                for (var index = 0; index < count; index++) {
                    var name = names.get(random.nextInt(names.size()));
                    var offset = offsets.get(name);
                    if (offset == null) {
                        offsets.put(name, raw.position());
                        for (var label : name.split("[.]")) {
                            raw.put((byte) label.length()).put(label.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                        }
                        raw.put((byte) 0);
                    } else {
                        raw.putShort((short) (0xC000 | offset));
                    }
                    var type = random.nextBoolean() ? MdnsMessage.TYPE_A : MdnsMessage.TYPE_ANY;
                    raw.putShort((short) type).putShort((short) 1);
                    if (names.indexOf(name) < 2) {
                        asked.add(name);
                    }
                }
                var query = MdnsMessage.decode(raw.flip());
                var source = new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.9"), legacy ? 40000 : 5353);
                responder.answer(capture, query, source);
                if (asked.isEmpty()) {
                    assertTrue(sent.isEmpty());
                    continue;
                }
                assertEquals(1, sent.size());
                var response = MdnsMessage.decode(sent.getFirst());
                assertEquals(asked, new java.util.HashSet<>(response.answers().stream().map(MdnsMessage.Answer::name).toList()));
                assertEquals(asked.size(), response.answers().size(), "one answer per distinct name");
                assertEquals(legacy ? asked.size() : 0, response.questions().size(), "one echoed question per name");
            }
        }
    }

    @Test
    @DisplayName("multicasts each record at most once a second however fast an on-link host repeats its query (RFC 6762 6)")
    void multicastRateLimit() throws Exception {
        var hub = new MemoryMdnsLink();
        var random = FuzzInputs.random(0x51A7E);
        try (var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS)) {
            var v4 = responder.register(InetAddress.ofLiteral("192.168.1.5"));
            var v6 = responder.register(InetAddress.ofLiteral("fd00::5"));
            // per record (name and type), the times it was multicast
            var multicasts = new java.util.concurrent.ConcurrentHashMap<String, List<Long>>();
            var unicasts = new java.util.concurrent.atomic.AtomicInteger();
            var capture = new MdnsChannel() {
                @Override
                public void send(ByteBuffer message, java.net.InetSocketAddress target) {
                    var at = System.nanoTime();
                    // a decoded message keeps no additional records: each is the NSEC of an address answer
                    var withAdditionals = message.getShort(message.position() + 10) != 0;
                    try {
                        var response = MdnsMessage.decode(message);
                        if (!target.equals(MdnsChannel.IPV4_GROUP)) {
                            unicasts.incrementAndGet();
                            return;
                        }
                        for (var answer : response.answers()) {
                            multicasts.computeIfAbsent(answer.name() + "/" + answer.type(),
                                    _ -> java.util.Collections.synchronizedList(new ArrayList<>())).add(at);
                        }
                        for (var answer : response.answers()) {
                            if (withAdditionals && answer.type() != MdnsMessage.TYPE_NSEC) {
                                multicasts.computeIfAbsent(answer.name() + "/" + MdnsMessage.TYPE_NSEC,
                                        _ -> java.util.Collections.synchronizedList(new ArrayList<>())).add(at);
                            }
                        }
                    } catch (MdnsFormatException exception) {
                        throw new AssertionError(exception);
                    }
                }

                @Override
                public java.net.InetSocketAddress receive(ByteBuffer destination) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public int localPort() {
                    return 5353;
                }

                @Override
                public void close() {
                }
            };
            var source = new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.9"), 5353);
            var types = new int[]{MdnsMessage.TYPE_A, MdnsMessage.TYPE_AAAA, MdnsMessage.TYPE_ANY};
            var start = System.nanoTime();
            for (var round = 0; round < 2; round++) {
                for (var query = 0; query < 1_000; query++) {
                    var name = random.nextBoolean() ? v4 : v6;
                    var question = new MdnsMessage.Question(name, types[random.nextInt(types.length)], random.nextBoolean());
                    responder.answer(capture, new MdnsMessage(0, false, List.of(question), List.of()), source);
                }
                Thread.sleep(1_500);
            }
            var elapsed = Duration.ofNanos(System.nanoTime() - start);
            assertEquals(0, unicasts.get(), "a question from port 5353 is answered on the group");
            // A, AAAA, and the NSEC of each name, asked for both as an answer and as additional data
            assertEquals(java.util.Set.of(v4 + "/1", v4 + "/47", v6 + "/28", v6 + "/47"), multicasts.keySet());
            var bound = elapsed.toSeconds() + 1;
            multicasts.forEach((record, times) -> {
                assertTrue(times.size() >= 2, record + " is multicast at once and once more after the burst");
                assertTrue(times.size() <= bound, record + " multicast " + times.size() + " times in " + elapsed);
                for (var index = 1; index < times.size(); index++) {
                    var gap = Duration.ofNanos(times.get(index) - times.get(index - 1));
                    // RFC 6762 section 6: a record is multicast again only after at least one second
                    assertTrue(gap.compareTo(Duration.ofSeconds(1).minusMillis(50)) >= 0,
                            record + " multicast again after " + gap);
                }
            });
            // a legacy querier still gets its unicast answer at once, every time
            var legacy = new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.9"), 40000);
            for (var query = 0; query < 3; query++) {
                responder.answer(capture, new MdnsMessage(7, false,
                        List.of(new MdnsMessage.Question(v4, MdnsMessage.TYPE_A, false)), List.of()), legacy);
            }
            assertEquals(3, unicasts.get());
        }
    }

    @Test
    @DisplayName("asserts with NSEC that an IPv4 name has no AAAA record, alone for AAAA and beside the A answer (RFC 6762 6.1)")
    void negativeAnswers() throws Exception {
        var hub = new MemoryMdnsLink();
        var now = new java.util.concurrent.atomic.AtomicLong();
        try (var responder = new MdnsResponder(List.of(hub.channel("10.0.0.2", 5353)), THREADS, OnLink.PRIVATE_SCOPE,
                now::get)) {
            var name = responder.register(InetAddress.ofLiteral("192.168.1.5"));
            var sent = new ArrayList<ByteBuffer>();
            var capture = new MdnsChannel() {
                @Override
                public void send(ByteBuffer message, java.net.InetSocketAddress target) {
                    sent.add(ByteBuffer.allocate(message.remaining()).put(message).flip());
                }

                @Override
                public java.net.InetSocketAddress receive(ByteBuffer destination) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public int localPort() {
                    return 5353;
                }

                @Override
                public void close() {
                }
            };
            var source = new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.9"), 5353);
            var expectedNsec = MdnsMessage.Answer.nsec(name, MdnsMessage.TYPE_A, MdnsResponder.TTL, true);
            // the NSEC data is the name itself, then window 0 with a one-byte bitmap holding only type 1 (A)
            var nameLength = name.length() + 2;
            assertEquals(nameLength + 3, expectedNsec.data().length);
            assertEquals(List.of((byte) 0, (byte) 1, (byte) 0x40), List.of(expectedNsec.data()[nameLength],
                    expectedNsec.data()[nameLength + 1], expectedNsec.data()[nameLength + 2]));

            responder.answer(capture, new MdnsMessage(0, false,
                    List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_AAAA, false)), List.of()), source);
            var negative = sent.removeFirst();
            assertEquals(1, negative.getShort(6), "one answer");
            assertEquals(0, negative.getShort(10), "no additional record");
            assertEquals(List.of(expectedNsec), MdnsMessage.decode(negative).answers());

            now.addAndGet(MdnsResponder.MULTICAST_INTERVAL.toNanos());
            responder.answer(capture, new MdnsMessage(0, false, List.of(
                    new MdnsMessage.Question(name, MdnsMessage.TYPE_AAAA, false),
                    new MdnsMessage.Question(name, MdnsMessage.TYPE_A, false)), List.of()), source);
            var positive = sent.removeFirst();
            assertEquals(1, positive.getShort(6), "the A answer only");
            assertEquals(1, positive.getShort(10), "the NSEC as additional data");
            assertEquals(Optional.of(InetAddress.ofLiteral("192.168.1.5")),
                    MdnsMessage.decode(positive).answers().getFirst().address());
            var encoded = new MdnsMessage(0, true, List.of(),
                    List.of(MdnsMessage.Answer.address(name, InetAddress.ofLiteral("192.168.1.5"), MdnsResponder.TTL, true)),
                    List.of(expectedNsec)).encode();
            assertEquals(encoded, positive);

            responder.answer(capture, new MdnsMessage(0, false,
                    List.of(new MdnsMessage.Question(UUID.randomUUID() + ".local", MdnsMessage.TYPE_AAAA, false)), List.of()), source);
            assertTrue(sent.isEmpty(), "a name it does not own gets no answer");
        }
    }

    @Test
    @DisplayName("ignores answers from sources that are not on the local link")
    void offLinkAnswers() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = UUID.randomUUID() + ".local";
        var channel = hub.channel("10.0.0.3", 50000);
        try (var resolver = new MdnsResolver(List.of(channel), THREADS, address -> !address.equals(InetAddress.ofLiteral("10.0.0.66")))) {
            var attacker = hub.channel("10.0.0.66", 5353);
            Thread.ofVirtual().start(() -> {
                try {
                    var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
                    var source = attacker.receive(buffer);
                    var answer = new MdnsMessage(0, true, List.of(), List.of(
                            MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.6.6.6"), 120, true)));
                    attacker.send(answer.encode(), source);
                } catch (Exception exception) {
                    // The test ended.
                }
            });
            assertEquals(Optional.empty(), resolver.resolve(name, Duration.ofMillis(600)));
            assertTrue(resolver.rejectedAnswers() >= 1);
        }
    }

    @Test
    @DisplayName("ignores answers whose source port is not 5353, from on-link senders too (RFC 6762 section 6)")
    void foreignSourcePort() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = UUID.randomUUID() + ".local";
        try (var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            var attacker = hub.channel("10.0.0.66", 40000);
            Thread.ofVirtual().start(() -> {
                try {
                    var answer = new MdnsMessage(0, true, List.of(), List.of(
                            MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.6.6.6"), 120, true)));
                    for (var index = 0; index < 20; index++) {
                        attacker.send(answer.encode(), new InetSocketAddress(InetAddress.ofLiteral("10.0.0.3"), 50000));
                        Thread.sleep(25);
                    }
                } catch (Exception exception) {
                    // The test ended.
                }
            });
            assertEquals(Optional.empty(), resolver.resolve(name, Duration.ofMillis(600)));
            assertTrue(resolver.rejectedAnswers() >= 1);
            assertEquals(0, resolver.cachedNames());
        }
    }

    @Test
    @DisplayName("caches at most 256 names, evicting the least recently used")
    void boundedCache() throws Exception {
        var hub = new MemoryMdnsLink();
        var responderChannel = hub.channel("10.0.0.2", 5353);
        try (var responder = new MdnsResponder(responderChannel, THREADS);
             var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            var names = new ArrayList<String>();
            for (var index = 0; index < MdnsResolver.CACHE_CAPACITY + 20; index++) {
                names.add(responder.register(InetAddress.ofLiteral("192.168." + (index / 250) + "." + (index % 250 + 1))));
            }
            for (var name : names) {
                assertTrue(resolver.resolve(name, Duration.ofSeconds(3)).isPresent(), name);
            }
            assertEquals(MdnsResolver.CACHE_CAPACITY, resolver.cachedNames());
        }
    }

    @Test
    @DisplayName("resolves a name over the IPv6 group when the responder answers there")
    void ipv6Group() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(List.of(hub.channel("10.0.0.2", 5353),
                hub.channel("fe80::2", 5353, MdnsChannel.IPV6_GROUP)), THREADS, OnLink.PRIVATE_SCOPE);
             var resolver = new MdnsResolver(List.of(hub.channel("fe80::3", 50000, MdnsChannel.IPV6_GROUP)), THREADS,
                     InetAddress::isLinkLocalAddress)) {
            var address = InetAddress.ofLiteral("fd00::44");
            var name = responder.register(address);
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
        }
    }

    @Test
    @DisplayName("answers a query from an on-link source and ignores the same query from off the link")
    void offLinkQueries() throws Exception {
        var hub = new MemoryMdnsLink();
        var onLinkSource = InetAddress.ofLiteral("10.0.0.3");
        try (var responder = new MdnsResponder(List.of(hub.channel("10.0.0.2", 5353)), THREADS, onLinkSource::equals)) {
            var name = responder.register(InetAddress.ofLiteral("10.0.0.2"));
            for (var source : List.of("203.0.113.9", "10.0.0.3")) {
                var asker = hub.channel(source, 40000);
                var query = new MdnsMessage(17, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, true)), List.of());
                asker.send(query.encode(), new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 5353));
                var answered = new java.util.concurrent.LinkedBlockingQueue<MdnsMessage>();
                var reader = Thread.ofVirtual().start(() -> {
                    try {
                        var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
                        asker.receive(buffer);
                        answered.add(MdnsMessage.decode(buffer.flip()));
                    } catch (Exception _) {
                        // Closed without an answer.
                    }
                });
                var answer = answered.poll(500, java.util.concurrent.TimeUnit.MILLISECONDS);
                asker.close();
                reader.join(Duration.ofSeconds(2));
                if (source.equals("10.0.0.3")) {
                    assertEquals(17, answer.id());
                    assertEquals(InetAddress.ofLiteral("10.0.0.2"), answer.answers().getFirst().address().orElseThrow());
                } else {
                    assertEquals(null, answer, "an off-link query learns nothing");
                }
            }
        }
    }

    /// Answers every query for `name` with `address` on the IPv4 group rather than to the querier, as Chrome's
    /// responder does for the names of its host candidates, until `channel` closes.
    private static Thread groupOnlyResponder(MdnsChannel channel, String name, InetAddress address) {
        return THREADS.newThread(() -> {
            var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
            while (true) {
                buffer.clear();
                try {
                    channel.receive(buffer);
                    var query = MdnsMessage.decode(buffer.flip());
                    if (!query.response() && query.questions().stream().anyMatch(question -> question.name().equals(name))) {
                        var answer = new MdnsMessage(0, true, List.of(),
                                List.of(MdnsMessage.Answer.address(name, address, 120, true)));
                        channel.send(answer.encode(), MdnsChannel.IPV4_GROUP);
                    }
                } catch (MdnsFormatException _) {
                    // not a message
                } catch (java.io.IOException _) {
                    return;
                }
            }
        });
    }

    @Test
    @DisplayName("resolves a name whose responder answers on the group, not to the querier's port")
    void groupAnswers() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = UUID.randomUUID() + ".local";
        var address = InetAddress.ofLiteral("10.0.0.9");
        var responderChannel = hub.channel("10.0.0.9", 5353);
        groupOnlyResponder(responderChannel, name, address).start();
        try (responderChannel) {
            try (var unicastOnly = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
                assertEquals(Optional.empty(), unicastOnly.resolve(name, Duration.ofMillis(1500)),
                        "a resolver that does not listen on the group misses the answer");
            }
            try (var resolver = new MdnsResolver(List.of(hub.channel("10.0.0.4", 50001)),
                    List.of(hub.channel("10.0.0.4", 5353)), THREADS, OnLink.PRIVATE_SCOPE)) {
                assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
            }
        }
    }

    /// Answers every query for `name` with `answers`, sent back to the querier, until `channel` closes.
    private static Thread scriptedResponder(MdnsChannel channel, String name, List<MdnsMessage.Answer> answers) {
        return scriptedResponder(channel, name, answers, 0x8400);
    }

    /// Answers every query for `name` with `answers` under the header flags word `flags`, sent back to the querier,
    /// until `channel` closes.
    private static Thread scriptedResponder(MdnsChannel channel, String name, List<MdnsMessage.Answer> answers, int flags) {
        return THREADS.newThread(() -> {
            var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
            while (true) {
                buffer.clear();
                try {
                    var source = channel.receive(buffer);
                    var query = MdnsMessage.decode(buffer.flip());
                    if (!query.response() && query.questions().stream().anyMatch(question -> question.name().equals(name))) {
                        channel.send(withFlags(new MdnsMessage(0, true, List.of(), answers).encode(), flags), source);
                    }
                } catch (MdnsFormatException _) {
                    // not a message
                } catch (java.io.IOException _) {
                    return;
                }
            }
        });
    }

    /// {@return `message` with its header flags word replaced by `flags`}
    private static ByteBuffer withFlags(ByteBuffer message, int flags) {
        return message.putShort(message.position() + 2, (short) flags);
    }

    /// {@return what a resolver on `hub` resolves `name` to while a responder answers it with `answers`}
    private static Optional<InetAddress> resolveAgainst(String name, List<MdnsMessage.Answer> answers) throws Exception {
        return resolveAgainst(name, answers, 0x8400);
    }

    /// {@return what a resolver on `hub` resolves `name` to while a responder answers it with `answers` under the
    /// header flags word `flags`}
    private static Optional<InetAddress> resolveAgainst(String name, List<MdnsMessage.Answer> answers, int flags) throws Exception {
        var hub = new MemoryMdnsLink();
        var responderChannel = hub.channel("10.0.0.9", 5353);
        scriptedResponder(responderChannel, name, answers, flags).start();
        try (responderChannel; var resolver = new MdnsResolver(hub.channel("10.0.0.3", 50000), THREADS)) {
            return resolver.resolve(name, Duration.ofMillis(1500));
        }
    }

    @Test
    @DisplayName("never resolves a name to the address of a goodbye record (TTL 0)")
    void goodbyeIsNoAnswer() throws Exception {
        var name = UUID.randomUUID() + ".local";
        var goodbye = MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.0.0.9"), 0, true);
        assertEquals(Optional.empty(), resolveAgainst(name, List.of(goodbye)));
    }

    @Test
    @DisplayName("resolves to the live address when a response withdraws another one in the same message")
    void goodbyeBesideLiveAnswer() throws Exception {
        var name = UUID.randomUUID() + ".local";
        var goodbye = MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.0.0.9"), 0, true);
        var live = MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.0.0.10"), 120, true);
        assertEquals(Optional.of(InetAddress.ofLiteral("10.0.0.10")), resolveAgainst(name, List.of(goodbye, live)));
    }

    @Test
    @DisplayName("ignores address records of a class other than IN")
    void otherClassIsNoAnswer() throws Exception {
        var name = UUID.randomUUID() + ".local";
        var chaos = new MdnsMessage.Answer(name, MdnsMessage.TYPE_A, 3, true, 120, new byte[]{10, 0, 0, 9});
        assertEquals(Optional.empty(), resolveAgainst(name, List.of(chaos)));
    }

    @Test
    @DisplayName("drops a cached address once its owner sends a goodbye for it")
    void goodbyeEvictsCache() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = UUID.randomUUID() + ".local";
        var address = InetAddress.ofLiteral("10.0.0.9");
        var responderChannel = hub.channel("10.0.0.9", 5353);
        scriptedResponder(responderChannel, name, List.of(MdnsMessage.Answer.address(name, address, 120, true))).start();
        try (responderChannel; var resolver = new MdnsResolver(List.of(hub.channel("10.0.0.3", 50000)),
                List.of(hub.channel("10.0.0.3", 5353)), THREADS, OnLink.PRIVATE_SCOPE)) {
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
            assertEquals(1, resolver.cachedNames());
            var goodbye = new MdnsMessage(0, true, List.of(), List.of(MdnsMessage.Answer.address(name, address, 0, true)));
            responderChannel.send(goodbye.encode(), MdnsChannel.IPV4_GROUP);
            var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (resolver.cachedNames() != 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(0, resolver.cachedNames());
        }
    }

    @Test
    @DisplayName("does not answer a question of a class other than IN or ANY")
    void responderIgnoresOtherClass() throws Exception {
        var hub = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(List.of(hub.channel("10.0.0.2", 5353)), THREADS, OnLink.PRIVATE_SCOPE)) {
            var name = responder.register(InetAddress.ofLiteral("10.0.0.2"));
            for (var questionClass : List.of(3, MdnsMessage.CLASS_ANY)) {
                var asker = hub.channel("10.0.0.3", 40000 + questionClass);
                var query = new MdnsMessage(17, false,
                        List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, questionClass, true)), List.of());
                asker.send(query.encode(), new java.net.InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 5353));
                var answered = new java.util.concurrent.LinkedBlockingQueue<MdnsMessage>();
                var reader = Thread.ofVirtual().start(() -> {
                    try {
                        var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
                        asker.receive(buffer);
                        answered.add(MdnsMessage.decode(buffer.flip()));
                    } catch (Exception _) {
                        // Closed without an answer.
                    }
                });
                var answer = answered.poll(500, java.util.concurrent.TimeUnit.MILLISECONDS);
                asker.close();
                reader.join(Duration.ofSeconds(2));
                if (questionClass == MdnsMessage.CLASS_ANY) {
                    assertEquals(InetAddress.ofLiteral("10.0.0.2"), answer.answers().getFirst().address().orElseThrow());
                } else {
                    assertEquals(null, answer, "a CHAOS-class question is not about the registered name");
                }
            }
        }
    }

    @ParameterizedTest(name = "flags 0x{0}")
    @ValueSource(strings = {"8402", "8403", "8C00", "AC00", "8401"})
    @DisplayName("ignores a response whose OPCODE or RCODE is not zero (RFC 6762 sections 18.3, 18.11)")
    void responseWithNonZeroOpcodeOrRcode(String flags) throws Exception {
        var name = UUID.randomUUID() + ".local";
        var live = MdnsMessage.Answer.address(name, InetAddress.ofLiteral("10.0.0.10"), 120, true);
        assertEquals(Optional.empty(), resolveAgainst(name, List.of(live), Integer.parseInt(flags, 16)));
        assertEquals(Optional.of(InetAddress.ofLiteral("10.0.0.10")), resolveAgainst(name, List.of(live), 0x8400),
                "the same response with OPCODE and RCODE zero resolves");
    }

    @Test
    @DisplayName("keeps a cached address when a goodbye for it arrives in a response with a non-zero RCODE")
    void goodbyeWithNonZeroRcode() throws Exception {
        var hub = new MemoryMdnsLink();
        var name = UUID.randomUUID() + ".local";
        var address = InetAddress.ofLiteral("10.0.0.9");
        var responderChannel = hub.channel("10.0.0.9", 5353);
        scriptedResponder(responderChannel, name, List.of(MdnsMessage.Answer.address(name, address, 120, true))).start();
        try (responderChannel; var resolver = new MdnsResolver(List.of(hub.channel("10.0.0.3", 50000)),
                List.of(hub.channel("10.0.0.3", 5353)), THREADS, OnLink.PRIVATE_SCOPE)) {
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(3)));
            var goodbye = new MdnsMessage(0, true, List.of(), List.of(MdnsMessage.Answer.address(name, address, 0, true)));
            responderChannel.send(withFlags(goodbye.encode(), 0x8403), MdnsChannel.IPV4_GROUP);
            Thread.sleep(300);
            assertEquals(1, resolver.cachedNames(), "an NXDOMAIN goodbye withdraws nothing");
            responderChannel.send(goodbye.encode(), MdnsChannel.IPV4_GROUP);
            var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (resolver.cachedNames() != 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(0, resolver.cachedNames(), "the same goodbye with RCODE zero withdraws the address");
        }
    }

    @ParameterizedTest(name = "flags 0x{0}")
    @ValueSource(strings = {"0000", "2800", "2000", "0800", "0003", "0002"})
    @DisplayName("answers a query only when its OPCODE and RCODE are zero (RFC 6762 sections 18.3, 18.11)")
    void queryWithNonZeroOpcodeOrRcode(String flags) throws Exception {
        var hub = new MemoryMdnsLink();
        var value = Integer.parseInt(flags, 16);
        try (var responder = new MdnsResponder(List.of(hub.channel("10.0.0.2", 5353)), THREADS, OnLink.PRIVATE_SCOPE)) {
            var name = responder.register(InetAddress.ofLiteral("10.0.0.2"));
            var asker = hub.channel("10.0.0.3", 40000);
            var query = new MdnsMessage(17, false, List.of(new MdnsMessage.Question(name, MdnsMessage.TYPE_A, true)), List.of());
            asker.send(withFlags(query.encode(), value), new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 5353));
            var answered = new java.util.concurrent.LinkedBlockingQueue<MdnsMessage>();
            var reader = Thread.ofVirtual().start(() -> {
                try {
                    var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
                    asker.receive(buffer);
                    answered.add(MdnsMessage.decode(buffer.flip()));
                } catch (Exception _) {
                    // Closed without an answer.
                }
            });
            var answer = answered.poll(value == 0 ? 3000 : 500, java.util.concurrent.TimeUnit.MILLISECONDS);
            asker.close();
            reader.join(Duration.ofSeconds(2));
            if (value == 0) {
                assertEquals(InetAddress.ofLiteral("10.0.0.2"), answer.answers().getFirst().address().orElseThrow());
            } else {
                assertEquals(null, answer, "a query with a non-zero OPCODE or RCODE is silently ignored");
            }
        }
    }
}
