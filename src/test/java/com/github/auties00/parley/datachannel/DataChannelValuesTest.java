package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the data channel value types and the datagram adapter the SCTP socket runs over.
@DisplayName("Data channel values")
class DataChannelValuesTest {
    /// {@return the bytes the current thread allocates running `task` `times` times}
    private static long allocatedBy(int times, Runnable task) {
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 0; i < times; i++) {
            task.run();
        }
        return threads.getCurrentThreadAllocatedBytes() - before;
    }

    @Nested
    @DisplayName("messages")
    class Messages {
        /// {@return `text` encoded as UTF-8 by the JDK encoder set to write U+FFFD for an unpaired surrogate, the
        /// WebIDL `USVString` conversion, an oracle independent of the code under test}
        private static byte[] usvUtf8(String text) {
            try {
                var encoded = StandardCharsets.UTF_8.newEncoder()
                        .onMalformedInput(CodingErrorAction.REPLACE)
                        .onUnmappableCharacter(CodingErrorAction.REPLACE)
                        .replaceWith(new byte[]{(byte) 0xEF, (byte) 0xBF, (byte) 0xBD})
                        .encode(CharBuffer.wrap(text));
                var bytes = new byte[encoded.remaining()];
                encoded.get(bytes);
                return bytes;
            } catch (CharacterCodingException exception) {
                throw new AssertionError(exception);
            }
        }

        @Test
        @DisplayName("counts and encodes any text as its USVString, an unpaired surrogate as U+FFFD")
        void textSizeBytesFuzz() {
            var random = FuzzInputs.random(8831);
            char[] pool = {'a', '~', '?', '\u00e9', '\u07ff', '\u0800', '\u20ac', '\ufffd', '\uffff', '\ud83d', '\ude00',
                    '\udbff', '\udc00'};
            for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
                var chars = new char[random.nextInt(12)];
                for (var i = 0; i < chars.length; i++) {
                    chars[i] = random.nextInt(4) == 0 ? (char) random.nextInt(0x10000) : pool[random.nextInt(pool.length)];
                }
                var text = new String(chars);
                var expected = usvUtf8(text);
                var message = new DataChannelMessage.Text(text);
                assertEquals(expected.length, message.sizeBytes(),
                        () -> "size for " + text.chars().mapToObj(Integer::toHexString).toList());
                var encoded = DataChannel.encode(message);
                assertEquals(expected.length, encoded.size());
                var payload = encoded.payload();
                var wire = new byte[payload.remaining()];
                payload.get(payload.position(), wire);
                assertArrayEquals(expected.length == 0 ? new byte[1] : expected, wire,
                        () -> "bytes for " + text.chars().mapToObj(Integer::toHexString).toList());
            }
        }

        @Test
        @DisplayName("sends an unpaired surrogate as U+FFFD, never as a question mark")
        void unpairedSurrogateIsReplacementCharacter() {
            var replacement = new byte[]{(byte) 0xEF, (byte) 0xBF, (byte) 0xBD};
            for (var text : new String[]{"\ud800", "\udc00", "\udbff\udbff", "\ude00\ud83d"}) {
                var encoded = DataChannel.encode(new DataChannelMessage.Text(text));
                var wire = new byte[encoded.payload().remaining()];
                encoded.payload().get(0, wire);
                var expected = new byte[replacement.length * text.length()];
                for (var i = 0; i < text.length(); i++) {
                    System.arraycopy(replacement, 0, expected, i * replacement.length, replacement.length);
                }
                assertArrayEquals(expected, wire, text);
                assertEquals(expected.length, new DataChannelMessage.Text(text).sizeBytes());
            }
            var mixed = DataChannel.encode(new DataChannelMessage.Text("a\ud800b\ud83d\ude00"));
            assertEquals("a\ufffdb\ud83d\ude00", StandardCharsets.UTF_8.decode(mixed.payload()).toString());
        }

        @Test
        @DisplayName("measures a text message without encoding it again")
        void textSizeBytesAllocatesNothing() {
            var message = new DataChannelMessage.Text("x".repeat(16_384) + "\u20ac");
            assertEquals(16_387, message.sizeBytes());
            allocatedBy(1_000, message::sizeBytes);
            var allocated = allocatedBy(100, message::sizeBytes);
            assertTrue(allocated < 16_384, "100 sizes of a 16 KiB text allocated " + allocated + " bytes");
        }

        @Test
        @DisplayName("adopts a received payload with no allocation beyond its view and the message")
        void adoptAllocatesOnlyTheMessage() {
            var payload = ByteBuffer.wrap(new byte[1000]).asReadOnlyBuffer();
            var adopted = new DataChannelMessage.Binary[1];
            var views = new ByteBuffer[1];
            for (var round = 0; round < 3; round++) {
                allocatedBy(200_000, () -> adopted[0] = DataChannelMessage.Binary.adopt(payload));
                allocatedBy(200_000, () -> views[0] = payload.slice());
            }
            var adopt = allocatedBy(100_000, () -> adopted[0] = DataChannelMessage.Binary.adopt(payload)) / 100_000;
            var slice = allocatedBy(100_000, () -> views[0] = payload.slice()) / 100_000;
            // Beyond the view it wraps, an adoption allocates the message alone: a 16 to 24 byte record
            assertTrue(adopt - slice <= 32, "an adoption allocated " + adopt + " bytes, its view " + slice);
            assertEquals(1000, adopted[0].sizeBytes());
            assertTrue(adopted[0].value().equals(payload), "the message holds the payload's bytes");
        }

        @Test
        @DisplayName("copies a caller's buffer even while another thread adopts one")
        void constructorCopiesDuringAdoption() throws Exception {
            var stop = new java.util.concurrent.atomic.AtomicBoolean();
            var payload = ByteBuffer.wrap(new byte[16]).asReadOnlyBuffer();
            var adopter = Thread.ofPlatform().start(() -> {
                while (!stop.get()) {
                    DataChannelMessage.Binary.adopt(payload);
                }
            });
            try {
                for (var i = 0; i < 200_000; i++) {
                    var bytes = new byte[]{1, 2, 3};
                    var message = new DataChannelMessage.Binary(ByteBuffer.wrap(bytes));
                    bytes[0] = 9;
                    assertEquals(1, message.value().get(0), "the message kept the caller's array");
                }
            } finally {
                stop.set(true);
                adopter.join();
            }
        }

        @Test
        @DisplayName("hands the association the binary message's own exact array, so it is not copied again")
        void binaryWireIsExactArray() {
            var message = new DataChannelMessage.Binary(ByteBuffer.wrap(new byte[]{1, 2, 3, 4, 5}, 1, 3));
            var first = DataChannel.encode(message).payload();
            var second = DataChannel.encode(message).payload();
            assertTrue(first.hasArray(), "the association sends only an accessible array without copying it");
            assertEquals(0, first.arrayOffset());
            assertEquals(0, first.position());
            assertEquals(3, first.array().length);
            assertTrue(first.array() == second.array(), "no copy per send");
            assertArrayEquals(new byte[]{2, 3, 4}, first.array());
            assertTrue(message.value().isReadOnly(), "the record still lends only read-only views");
            assertEquals(message, new DataChannelMessage.Binary(ByteBuffer.wrap(new byte[]{2, 3, 4})));
        }

        @Test
        @DisplayName("charges a received message its heap size plus a fixed overhead, never nothing")
        void receivedMessageCost() {
            var transport = SctpTransport.overDatagrams(LoopbackDatagramTransport.pair()[0], SctpConfig.defaults());
            for (var ppid : new long[]{PayloadProtocol.STRING_EMPTY, PayloadProtocol.BINARY_EMPTY}) {
                var empty = transport.decode(ppid, ByteBuffer.wrap(new byte[1]), 0);
                assertEquals(0, empty.size());
                assertEquals(ReceivedMessage.OVERHEAD, empty.cost());
            }
            var ascii = transport.decode(PayloadProtocol.STRING, ByteBuffer.wrap("abcd".getBytes(StandardCharsets.UTF_8)),
                    0);
            assertEquals(4 + ReceivedMessage.OVERHEAD, ascii.cost());
            // One character outside Latin-1 stores all five in two bytes each: 10 bytes, against 7 in UTF-8
            var wide = transport.decode(PayloadProtocol.STRING,
                    ByteBuffer.wrap("\u4e2dabcd".getBytes(StandardCharsets.UTF_8)), 0);
            assertEquals(7, wide.size());
            assertEquals(10 + ReceivedMessage.OVERHEAD, wide.cost());
            var binary = transport.decode(PayloadProtocol.BINARY, ByteBuffer.wrap(new byte[3]), 0);
            assertEquals(3 + ReceivedMessage.OVERHEAD, binary.cost());
            assertFalse(binary.foreign());
            // an identifier no pulled channel takes is kept as binary with the identifier and arrival it came with
            var foreign = transport.decode(1234, ByteBuffer.wrap(new byte[5]), 77);
            assertTrue(foreign.foreign());
            assertEquals(1234, foreign.ppid());
            assertEquals(77, foreign.arrivalNanos());
            assertEquals(5 + ReceivedMessage.OVERHEAD, foreign.cost());
        }

        @Test
        @DisplayName("keeps a received binary payload, which the association hands over, without copying it")
        void binaryDecodeAdoptsPayload() {
            var size = 65_536;
            var bytes = new byte[size];
            bytes[0] = 1;
            var payload = ByteBuffer.wrap(bytes).asReadOnlyBuffer();
            var transport = SctpTransport.overDatagrams(LoopbackDatagramTransport.pair()[0], SctpConfig.defaults());
            try (transport) {
                var decoded = transport.decode(PayloadProtocol.BINARY, payload, 0);
                var message = assertInstanceOf(DataChannelMessage.Binary.class, decoded.message());
                assertEquals(size, decoded.size());
                assertEquals(0, payload.position(), "the received buffer is not moved");
                // The association never writes to a delivered payload; doing so here shows the message holds it
                bytes[0] = 9;
                assertEquals(9, message.value().get(0), "the received payload was copied");
                assertTrue(message.value().isReadOnly());
                assertEquals(size, message.wire().remaining());
                allocatedBy(200, () -> transport.decode(PayloadProtocol.BINARY, payload, 0));
                var perMessage = allocatedBy(50, () -> transport.decode(PayloadProtocol.BINARY, payload, 0)) / 50;
                assertTrue(perMessage < 1_024, "a 64 KiB binary message allocated " + perMessage + " bytes to decode");
            }
            var source = ByteBuffer.wrap(new byte[]{1, 2, 3});
            var copied = new DataChannelMessage.Binary(source);
            source.put(0, (byte) 7);
            assertEquals(1, copied.value().get(0), "the public constructor stopped copying");
        }

        @Test
        @DisplayName("still copies a binary message built by the application, even from a read-only buffer")
        void binaryConstructorCopies() {
            var bytes = new byte[]{1, 2, 3};
            var message = new DataChannelMessage.Binary(ByteBuffer.wrap(bytes).asReadOnlyBuffer());
            bytes[0] = 9;
            assertArrayEquals(new byte[]{1, 2, 3}, message.toByteArray());
        }

        @Test
        @DisplayName("decodes a received text message up to the reused buffer's size with one copy, its own")
        void textDecodeCopiesOnce() {
            var size = SctpTransport.MAX_TEXT_SCRATCH;
            var bytes = "y".repeat(size).getBytes(StandardCharsets.UTF_8);
            var payload = ByteBuffer.wrap(bytes).asReadOnlyBuffer();
            var transport = SctpTransport.overDatagrams(LoopbackDatagramTransport.pair()[0], SctpConfig.defaults());
            try (transport) {
                var decoded = transport.decode(PayloadProtocol.STRING, payload, 0);
                assertEquals(new DataChannelMessage.Text("y".repeat(size)), decoded.message());
                assertEquals(size, decoded.size());
                assertEquals(0, payload.position(), "the lent buffer is not moved");
                allocatedBy(200, () -> transport.decode(PayloadProtocol.STRING, payload, 0));
                var perMessage = allocatedBy(50, () -> transport.decode(PayloadProtocol.STRING, payload, 0)) / 50;
                assertTrue(perMessage < size * 3L / 2, "a 16 KiB text allocated " + perMessage + " bytes to decode");
            }
        }

        @Test
        @DisplayName("decodes a large received text message without keeping its size allocated on the transport")
        void largeTextDecodeRetainsNothing() {
            var transport = SctpTransport.overDatagrams(LoopbackDatagramTransport.pair()[0], SctpConfig.defaults());
            try (transport) {
                var small = "s".repeat(1_000);
                transport.decode(PayloadProtocol.STRING,
                        ByteBuffer.wrap(small.getBytes(StandardCharsets.UTF_8)).asReadOnlyBuffer(), 0);
                for (var size : new int[]{(int) SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, 1024 * 1024}) {
                    var text = "z".repeat(size - 3) + "\u20ac";
                    var payload = ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)).asReadOnlyBuffer();
                    var decoded = transport.decode(PayloadProtocol.STRING, payload, 0);
                    assertEquals(new DataChannelMessage.Text(text), decoded.message());
                    assertEquals(size, decoded.size());
                    // 16 KiB, the size browsers chunk large transfers into
                    assertTrue(transport.retainedTextScratch() <= 16 * 1024,
                            "a " + size + "-byte text left " + transport.retainedTextScratch()
                                    + " bytes of scratch on the transport");
                }
                // a text of one byte per character takes one transient copy plus the string's own
                var size = (int) SctpConfig.DEFAULT_MAX_MESSAGE_SIZE;
                var payload = ByteBuffer.wrap("w".repeat(size).getBytes(StandardCharsets.UTF_8)).asReadOnlyBuffer();
                allocatedBy(20, () -> transport.decode(PayloadProtocol.STRING, payload, 0));
                var perMessage = allocatedBy(20, () -> transport.decode(PayloadProtocol.STRING, payload, 0)) / 20;
                assertTrue(perMessage < size * 5L / 2, "a 256 KiB text allocated " + perMessage + " bytes to decode");
                var after = transport.decode(PayloadProtocol.STRING,
                        ByteBuffer.wrap(small.getBytes(StandardCharsets.UTF_8)).asReadOnlyBuffer(), 0);
                assertEquals(new DataChannelMessage.Text(small), after.message());
            }
        }
    }

    @Nested
    @DisplayName("DataChannelInit")
    class Init {
        @Test
        @DisplayName("defaults to the W3C ordered, reliable, in-band channel")
        void defaults() {
            var init = DataChannelInit.reliable();
            assertTrue(init.ordered());
            assertTrue(init.reliableDelivery());
            assertFalse(init.negotiated());
            assertEquals(Priority.LOW, init.priority());
            assertEquals("", init.protocol());
        }

        @Test
        @DisplayName("clamps a packet lifetime too long for toMillis() to 65,535 ms instead of overflowing")
        void foreverLifetime() {
            var forever = java.time.temporal.ChronoUnit.FOREVER.getDuration();
            assertEquals(Optional.of(Duration.ofMillis(DataChannelInit.MAX_RELIABILITY_VALUE)),
                    DataChannelInit.reliable().withMaxPacketLifeTime(forever).maxPacketLifeTime());
            assertEquals(Optional.of(Duration.ofMillis(DataChannelInit.MAX_RELIABILITY_VALUE)),
                    DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(65_536)).maxPacketLifeTime());
            assertEquals(Optional.of(Duration.ofMillis(65_535)),
                    DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(65_535)).maxPacketLifeTime());
        }

        @Test
        @DisplayName("rejects both reliability limits, negative values, and an id without negotiation")
        void validation() {
            assertThrows(IllegalArgumentException.class, () -> new DataChannelInit(true, OptionalInt.of(1),
                    Optional.of(Duration.ofSeconds(1)), "", false, OptionalInt.empty(), Priority.LOW));
            assertThrows(IllegalArgumentException.class, () -> DataChannelInit.reliable().withMaxRetransmits(-1));
            assertThrows(IllegalArgumentException.class,
                    () -> DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(-1)));
            assertThrows(IllegalArgumentException.class, () -> new DataChannelInit(true, OptionalInt.empty(),
                    Optional.empty(), "", false, OptionalInt.of(3), Priority.LOW));
            assertThrows(IllegalArgumentException.class, () -> new DataChannelInit(true, OptionalInt.empty(),
                    Optional.empty(), "", true, OptionalInt.empty(), Priority.LOW));
            assertThrows(IllegalArgumentException.class, () -> DataChannelInit.reliable().withNegotiatedId(65535));
            assertThrows(IllegalArgumentException.class, () -> DataChannelInit.reliable().withProtocol("p".repeat(70_000)));
        }

        @Test
        @DisplayName("clamps limits to the 16-bit range and makes the two limits exclusive")
        void clamping() {
            assertEquals(Duration.ofMillis(65535),
                    DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofHours(1)).maxPacketLifeTime().orElseThrow());
            assertEquals(65535, DataChannelInit.reliable().withMaxRetransmits(1_000_000).maxRetransmits().getAsInt());
            // the documented ceiling: kept at the bound, clamped one above it and through the canonical constructor
            assertEquals(OptionalInt.of(DataChannelInit.MAX_RELIABILITY_VALUE),
                    DataChannelInit.reliable().withMaxRetransmits(DataChannelInit.MAX_RELIABILITY_VALUE).maxRetransmits());
            assertEquals(OptionalInt.of(DataChannelInit.MAX_RELIABILITY_VALUE),
                    DataChannelInit.reliable().withMaxRetransmits(70_000).maxRetransmits());
            assertEquals(OptionalInt.of(DataChannelInit.MAX_RELIABILITY_VALUE), new DataChannelInit(true,
                    OptionalInt.of(65_536), Optional.empty(), "", false, OptionalInt.empty(), Priority.LOW).maxRetransmits());
            var swapped = DataChannelInit.reliable().withMaxRetransmits(2).withMaxPacketLifeTime(Duration.ofMillis(10));
            assertTrue(swapped.maxRetransmits().isEmpty());
            assertFalse(swapped.reliableDelivery());
        }
    }

    @ParameterizedTest
    @CsvSource({"0,VERY_LOW", "128,VERY_LOW", "129,LOW", "256,LOW", "300,MEDIUM", "512,MEDIUM", "513,HIGH",
            "1024,HIGH", "65535,HIGH"})
    @DisplayName("maps wire priorities to the W3C priority ranges")
    void priorities(int wire, Priority expected) {
        assertEquals(expected, Priority.ofWireValue(wire));
        assertEquals(expected, Priority.ofWireValue(expected.wireValue()));
    }

    @Test
    @DisplayName("copies binary messages so they stay immutable")
    void binaryImmutable() {
        var source = ByteBuffer.wrap(new byte[]{1, 2, 3});
        var message = new DataChannelMessage.Binary(source);
        source.put(0, (byte) 9);
        assertArrayEquals(new byte[]{1, 2, 3}, message.toByteArray());
        assertTrue(message.value().isReadOnly());
        message.value().get();
        assertEquals(3, message.value().remaining());
        assertEquals(message, new DataChannelMessage.Binary(ByteBuffer.wrap(new byte[]{1, 2, 3})));
        assertNotEquals(message, new DataChannelMessage.Binary(ByteBuffer.wrap(new byte[]{1, 2})));
        assertEquals(6, new DataChannelMessage.Text("\u00e9\u00e9\u00e9").sizeBytes());
    }

    @Test
    @DisplayName("rejects invalid configurations")
    void config() {
        assertThrows(IllegalArgumentException.class, () -> SctpConfig.defaults().withLocalPort(0));
        assertThrows(IllegalArgumentException.class, () -> SctpConfig.defaults().withMaxMessageSize(0));
        assertThrows(IllegalArgumentException.class, () -> SctpConfig.defaults().withMaxSendBufferSize(-1));
        assertEquals(5001, SctpConfig.defaults().withLocalPort(5001).localPort());
        assertThrows(IllegalArgumentException.class, () -> new DataChannelStatistics("", "", OptionalInt.empty(),
                DataChannelState.OPEN, -1, 0, 0, 0, 0));
        assertThrows(IllegalArgumentException.class, () -> new DataChannelStatistics("", "", OptionalInt.empty(),
                DataChannelState.OPEN, 0, 0, 0, 0, -1));
    }

    @Nested
    @DisplayName("DatagramChannelAdapter")
    class Adapter {
        /// What an adapter pushed into the socket's receiver.
        private static final class Recorder implements com.github.auties00.sctp.PacketReceiver {
            final java.util.List<ByteBuffer> datagrams = new java.util.concurrent.CopyOnWriteArrayList<>();
            final java.util.List<Thread> threads = new java.util.concurrent.CopyOnWriteArrayList<>();
            final java.util.concurrent.atomic.AtomicInteger ends = new java.util.concurrent.atomic.AtomicInteger();

            @Override
            public void receive(ByteBuffer packet) {
                datagrams.add(packet);
                threads.add(Thread.currentThread());
            }

            @Override
            public void end() {
                ends.incrementAndGet();
            }

            @Override
            public void fail(java.io.IOException cause) {
                throw new AssertionError(cause);
            }
        }

        @Test
        @DisplayName("pushes each received datagram whole, on the sending thread, in an array that is exactly the datagram")
        void datagrams() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var a = new DatagramChannelAdapter(pipe[0]);
            var b = new DatagramChannelAdapter(pipe[1]);
            var received = new Recorder();
            b.start(received);
            assertTrue(b.sendsWithoutBlocking());
            a.send(ByteBuffer.wrap(new byte[]{1, 2, 3, 4, 5}));
            a.send(ByteBuffer.wrap(new byte[]{6}));
            a.send(ByteBuffer.allocate(0));
            assertEquals(2, received.datagrams.size());
            var first = received.datagrams.getFirst();
            assertTrue(first.hasArray());
            assertEquals(0, first.position());
            assertEquals(first.array().length, first.limit());
            assertArrayEquals(new byte[]{1, 2, 3, 4, 5}, first.array());
            assertArrayEquals(new byte[]{6}, received.datagrams.get(1).array());
            assertTrue(received.threads.stream().allMatch(thread -> thread == Thread.currentThread()));
        }

        @Test
        @DisplayName("pushes the datagrams that arrived before the socket started first, in order")
        void early() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var adapter = new DatagramChannelAdapter(pipe[1]);
            pipe[0].send(ByteBuffer.wrap(new byte[]{1}));
            pipe[0].send(ByteBuffer.wrap(new byte[]{2}));
            var received = new Recorder();
            adapter.start(received);
            pipe[0].send(ByteBuffer.wrap(new byte[]{3}));
            assertEquals(3, received.datagrams.size());
            for (var index = 0; index < 3; index++) {
                assertEquals(index + 1, received.datagrams.get(index).get(0));
            }
            assertThrows(IllegalStateException.class, () -> adapter.start(new Recorder()));
        }

        @Test
        @DisplayName("tells the socket the transport ended at close, once, and leaves the transport open")
        void close() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var adapter = new DatagramChannelAdapter(pipe[1]);
            var received = new Recorder();
            adapter.start(received);
            adapter.close();
            adapter.close();
            assertEquals(1, received.ends.get());
            assertThrows(java.nio.channels.ClosedChannelException.class, () -> adapter.send(ByteBuffer.allocate(1)));
            pipe[0].send(ByteBuffer.allocate(1));
            assertEquals(0, received.datagrams.size());
            var late = new DatagramChannelAdapter(LoopbackDatagramTransport.pair()[1]);
            late.close();
            var lateReceiver = new Recorder();
            late.start(lateReceiver);
            assertEquals(1, lateReceiver.ends.get(), "a socket started over a closed adapter learns its end");
        }

        @Test
        @DisplayName("starts two adapters over a synchronous pipe at once while each socket answers its early datagram")
        void concurrentStart() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var a = new DatagramChannelAdapter(pipe[0]);
            var b = new DatagramChannelAdapter(pipe[1]);
            pipe[1].send(ByteBuffer.wrap(new byte[]{1}));
            pipe[0].send(ByteBuffer.wrap(new byte[]{2}));
            // Both sockets answer their early datagram only once both are inside start, the order in which each
            // start pushed its kept datagrams with the lock held while the answer went into the other one.
            var inside = new java.util.concurrent.CountDownLatch(2);
            var aReceived = new AnsweringRecorder(a, inside);
            var bReceived = new AnsweringRecorder(b, inside);
            var first = Thread.ofPlatform().start(() -> a.start(aReceived));
            var second = Thread.ofPlatform().start(() -> b.start(bReceived));
            first.join(Duration.ofSeconds(10));
            second.join(Duration.ofSeconds(10));
            assertFalse(first.isAlive() || second.isAlive(), "the two starts deadlocked");
            assertEquals(java.util.List.of(1, 2), aReceived.values);
            assertEquals(java.util.List.of(2, 1), bReceived.values);
        }

        /// Answers the first datagram it receives through `adapter` once `inside` reaches zero.
        private static final class AnsweringRecorder implements com.github.auties00.sctp.PacketReceiver {
            final java.util.List<Integer> values = new java.util.concurrent.CopyOnWriteArrayList<>();
            private final DatagramChannelAdapter adapter;
            private final java.util.concurrent.CountDownLatch inside;

            AnsweringRecorder(DatagramChannelAdapter adapter, java.util.concurrent.CountDownLatch inside) {
                this.adapter = adapter;
                this.inside = inside;
            }

            @Override
            public void receive(ByteBuffer packet) {
                values.add((int) packet.get(0));
                if (values.size() > 1) {
                    return;
                }
                inside.countDown();
                try {
                    if (!inside.await(5, java.util.concurrent.TimeUnit.SECONDS)) {
                        throw new AssertionError("the other start never pushed its early datagram");
                    }
                    adapter.send(ByteBuffer.wrap(new byte[]{packet.get(0)}));
                } catch (InterruptedException | java.io.IOException exception) {
                    throw new AssertionError(exception);
                }
            }

            @Override
            public void end() {
            }

            @Override
            public void fail(java.io.IOException cause) {
                throw new AssertionError(cause);
            }
        }

        @Test
        @DisplayName("drops the datagrams beyond its early capacity that arrive before the socket starts")
        void overflow() throws Exception {
            var pipe = LoopbackDatagramTransport.pair();
            var adapter = new DatagramChannelAdapter(pipe[1]);
            for (var index = 0; index < DatagramChannelAdapter.EARLY_CAPACITY + 10; index++) {
                pipe[0].send(ByteBuffer.allocate(1));
            }
            assertEquals(10, adapter.droppedDatagrams());
            var received = new Recorder();
            adapter.start(received);
            assertEquals(DatagramChannelAdapter.EARLY_CAPACITY, received.datagrams.size());
        }
    }
}
