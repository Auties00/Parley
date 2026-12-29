package com.github.auties00.parley.stacks;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The stacks harness itself, without any stack: the independent STUN reading against the RFC 5769 vectors and the
/// RFC 8489 type layout, the SDP facts, the payloads, the pin table and the driver protocol against a fake driver.
/// These run in every build, so a broken harness does not wait for the CI job that installs the stacks.
@DisplayName("The stacks harness")
class StackHarnessTest {
    @Nested
    @DisplayName("reads STUN")
    class Stun {
        // RFC 5769 section 2.1, the sample request
        private static final String SAMPLE_REQUEST = "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74"
                + "002400046e0001ff80290008932ff9b151263b36000600096576746a3a6836765920202000080014"
                + "9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf";

        // RFC 5769 section 2.2, the sample IPv4 response
        private static final String SAMPLE_IPV4_RESPONSE = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f722000200008"
                + "0001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96";

        // RFC 5769 section 2.3, the sample IPv6 response
        private static final String SAMPLE_IPV6_RESPONSE = "010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f722000200014"
                + "0002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c97c8292c275"
                + "bfe3ed4180280004c8fb0b4c";

        @Test
        @DisplayName("reads the RFC 5769 sample request's method, class, transaction and attributes")
        void sampleRequest() {
            var message = StunReading.parse(HexFormat.of().parseHex(SAMPLE_REQUEST)).orElseThrow();
            assertTrue(message.is(StunReading.BINDING, StunReading.REQUEST));
            assertEquals("b7e7a701bc34d686fa87dfae", message.transactionId());
            assertEquals(Optional.of("STUN test client"), message.text(StunReading.SOFTWARE));
            assertEquals(Optional.of("evtj:h6vY"), message.text(StunReading.USERNAME));
            assertTrue(message.attribute(StunReading.MESSAGE_INTEGRITY).isPresent());
            assertTrue(message.attribute(StunReading.FINGERPRINT).isPresent());
        }

        @Test
        @DisplayName("decodes the XOR-MAPPED-ADDRESS of the RFC 5769 IPv4 and IPv6 responses")
        void xorAddresses() throws IOException {
            var ipv4 = StunReading.parse(HexFormat.of().parseHex(SAMPLE_IPV4_RESPONSE)).orElseThrow();
            assertTrue(ipv4.is(StunReading.BINDING, StunReading.SUCCESS));
            assertEquals(Optional.of(new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 32853)),
                    ipv4.xorAddress(StunReading.XOR_MAPPED_ADDRESS));
            var ipv6 = StunReading.parse(HexFormat.of().parseHex(SAMPLE_IPV6_RESPONSE)).orElseThrow();
            assertEquals(Optional.of(new InetSocketAddress(
                            InetAddress.ofLiteral("2001:db8:1234:5678:11:2233:4455:6677"), 32853)),
                    ipv6.xorAddress(StunReading.XOR_MAPPED_ADDRESS));
        }

        @Test
        @DisplayName("splits the message type into method and class as RFC 8489 section 5 lays the bits out")
        void types() {
            // RFC 8489 section 5 and RFC 8656 section 17: the types of each method and class
            assertType(0x0003, StunReading.ALLOCATE, StunReading.REQUEST);
            assertType(0x0113, StunReading.ALLOCATE, StunReading.ERROR);
            assertType(0x0004, StunReading.REFRESH, StunReading.REQUEST);
            assertType(0x0104, StunReading.REFRESH, StunReading.SUCCESS);
            assertType(0x0016, StunReading.SEND, StunReading.INDICATION);
            assertType(0x0017, StunReading.DATA, StunReading.INDICATION);
            assertType(0x0108, StunReading.CREATE_PERMISSION, StunReading.SUCCESS);
            assertType(0x0118, StunReading.CREATE_PERMISSION, StunReading.ERROR);
            assertType(0x0109, StunReading.CHANNEL_BIND, StunReading.SUCCESS);
        }

        private void assertType(int type, int method, int messageClass) {
            var header = ByteBuffer.allocate(20).putShort((short) type).putShort((short) 0)
                    .putInt(StunReading.MAGIC_COOKIE).put(new byte[12]).array();
            var message = StunReading.parse(header).orElseThrow();
            assertEquals(method, message.method(), "method of 0x" + Integer.toHexString(type));
            assertEquals(messageClass, message.messageClass(), "class of 0x" + Integer.toHexString(type));
        }

        @Test
        @DisplayName("reads ERROR-CODE as class times 100 plus number, and LIFETIME as seconds")
        void errorCodeAndLifetime() {
            // RFC 8489 section 14.8: 21 reserved bits, a 3-bit class, an 8-bit number, then the reason; 438 is
            // class 4, number 38. RFC 8656 section 18.4: LIFETIME is a 32-bit count of seconds.
            var message = ByteBuffer.allocate(20 + 12 + 8).putShort((short) 0x0118).putShort((short) 20)
                    .putInt(StunReading.MAGIC_COOKIE).put(new byte[12])
                    .putShort((short) 0x0009).putShort((short) 8).put(new byte[]{0, 0, 4, 38, 'S', 't', 'a', 'l'})
                    .putShort((short) 0x000D).putShort((short) 4).putInt(600).array();
            var read = StunReading.parse(message).orElseThrow();
            assertEquals(OptionalInt.of(438), read.errorCode());
            assertEquals(OptionalLong.of(600), read.lifetime());
        }

        @Test
        @DisplayName("tells ChannelData from STUN by the first two bits and the length (RFC 8656 section 12.4)")
        void channelData() {
            assertEquals(OptionalInt.of(0x4001), StunReading.channelData(new byte[]{0x40, 0x01, 0, 3, 1, 2, 3, 0}));
            assertEquals(OptionalInt.empty(), StunReading.channelData(new byte[]{0x40, 0x01, 0, 9, 1, 2, 3, 0}));
            assertEquals(OptionalInt.empty(), StunReading.channelData(new byte[]{(byte) 0x80, 0x01, 0, 0}));
            assertTrue(StunReading.parse(new byte[]{0x40, 0x01, 0, 3, 1, 2, 3, 0}).isEmpty());
        }
    }

    @Nested
    @DisplayName("reads and alters descriptions")
    class Descriptions {
        private static final String SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
                + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=setup:actpass\r\n"
                + "a=fingerprint:sha-256 AB:CD:EF:01\r\na=max-message-size:262144\r\na=ice-lite\r\n";

        @Test
        @DisplayName("reads attribute values and property attributes")
        void attributes() {
            assertEquals(Optional.of("actpass"), Sdp.attribute(SDP, "setup"));
            assertEquals(Optional.of("262144"), Sdp.attribute(SDP, "max-message-size"));
            assertEquals(Optional.empty(), Sdp.attribute(SDP, "sctp-port"));
            assertTrue(Sdp.flag(SDP, "ice-lite"));
            assertFalse(Sdp.flag(SDP, "setup"));
        }

        @Test
        @DisplayName("changes only the last byte of the fingerprint, keeping every line ending")
        void fingerprint() {
            var altered = Sdp.alterFingerprint(SDP);
            assertEquals(SDP.replace("AB:CD:EF:01", "AB:CD:EF:00"), altered);
            assertThrows(AssertionError.class, () -> Sdp.alterFingerprint("v=0\r\n"));
        }
    }

    @Nested
    @DisplayName("builds payloads")
    class Payloads {
        @Test
        @DisplayName("of the asked size, the same for the same salt and different for another")
        void generated() {
            var payload = Payload.generated(false, 4096, 7);
            assertEquals(4096, payload.data().length);
            assertEquals(payload, Payload.generated(false, 4096, 7));
            assertNotEquals(payload, Payload.generated(false, 4096, 8));
            assertNotEquals(payload, Payload.generated(true, 4096, 7));
            var distinct = new HashSet<Byte>();
            for (var value : payload.data()) {
                distinct.add(value);
            }
            assertTrue(distinct.size() > 200, "a binary payload spans the byte values: " + distinct.size());
            for (var value : Payload.generated(true, 4096, 7).data()) {
                assertTrue(value >= 0x21 && value <= 0x7E, "a text payload is printable ASCII");
            }
        }

        @Test
        @DisplayName("of every message sequence, no two non-empty messages equal, empty ones equal by kind")
        void sequences() {
            var nonEmpty = new HashSet<Payload>();
            var count = 0;
            for (var salt : List.of(100, 200, 400, 500)) {
                for (var payload : PeerStackInterop.sequence(salt)) {
                    if (payload.data().length > 0) {
                        nonEmpty.add(payload);
                        count++;
                    }
                }
            }
            assertEquals(count, nonEmpty.size(), "two sequences share a non-empty message");
            assertEquals(Payload.generated(true, 0, 1), Payload.generated(true, 0, 2));
        }
    }

    @Nested
    @DisplayName("pins the stacks")
    class Pins {
        private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

        @Test
        @DisplayName("with a version for every field a stack reports")
        void versions() {
            for (var stack : Stack.values()) {
                for (var tool : stack.versionFields().values()) {
                    assertFalse(Stack.pinned(tool).isBlank(), stack + " " + tool);
                }
            }
        }

        @Test
        @DisplayName("by sha256, commit or lock file for every download")
        void sources() throws IOException {
            var goMod = Files.readString(Path.of("tools", "stacks", "pion", "go.mod"));
            var goSum = Files.readString(Path.of("tools", "stacks", "pion", "go.sum"));
            var requirements = Files.readString(Path.of("tools", "stacks", "aiortc", "requirements.txt"));
            for (var row : Stack.pins().values()) {
                var tool = row.get(1);
                var version = row.get(2);
                switch (row.get(3)) {
                    case "archive", "build" -> assertTrue(SHA256.matcher(row.get(5)).matches(), tool + " sha256");
                    case "git" -> assertTrue(row.get(5).matches("[0-9a-f]{40}"), tool + " commit");
                    case "gomod" -> {
                        assertTrue(goMod.lines().anyMatch(line -> line.strip().startsWith(row.get(4) + " " + version)),
                                "go.mod requires " + row.get(4) + " " + version);
                        assertTrue(goSum.contains(row.get(4) + " " + version + " " + row.get(5)),
                                "go.sum holds " + row.get(4) + " " + version + " " + row.get(5));
                    }
                    case "pip" -> {
                        assertTrue(requirements.contains(tool + "==" + version + " "), "requirements.txt pins "
                                + tool + " " + version);
                        assertTrue(requirements.contains("--hash=sha256:" + row.get(5)),
                                "requirements.txt lists the pinned file of " + tool);
                    }
                    case "setup", "apt" -> {
                    }
                    default -> throw new AssertionError("unknown method " + row.get(3) + " of " + tool);
                }
            }
            for (var line : requirements.lines().toList()) {
                if (!line.isBlank() && !line.startsWith("#") && !line.strip().startsWith("--hash")) {
                    assertTrue(line.contains("==") && line.endsWith("\\"), "an exact pin with hashes: " + line);
                }
            }
        }

        @Test
        @DisplayName("and skips a test whose stack is missing, unless the run requires every stack")
        void requirement() {
            var previous = System.getProperty("parley.interop.required");
            try {
                System.setProperty("parley.interop.required", "false");
                assertThrows(TestAbortedException.class, () -> Stack.require(false, "missing"));
                System.setProperty("parley.interop.required", "true");
                assertThrows(AssertionError.class, () -> Stack.require(false, "missing"));
                Stack.require(true, "present");
            } finally {
                if (previous == null) {
                    System.clearProperty("parley.interop.required");
                } else {
                    System.setProperty("parley.interop.required", previous);
                }
            }
        }

        @Test
        @DisplayName("and finds a stack only where its property names an existing file")
        void locate(@TempDir Path directory) throws IOException {
            var previous = System.getProperty("parley.stacks.aiortc");
            try {
                System.setProperty("parley.stacks.aiortc", directory.resolve("missing").toString());
                assertEquals(Optional.empty(), Stack.AIORTC.locate());
                var present = Files.writeString(directory.resolve("parley-aiortc"), "");
                System.setProperty("parley.stacks.aiortc", present.toString());
                assertEquals(Optional.of(present), Stack.AIORTC.locate());
            } finally {
                if (previous == null) {
                    System.clearProperty("parley.stacks.aiortc");
                } else {
                    System.setProperty("parley.stacks.aiortc", previous);
                }
            }
        }
    }

    @Nested
    @DisplayName("speaks the driver protocol")
    class Protocol {
        // A driver that answers by the protocol: ready, echo as message, fail as error, anything else as <verb>-done
        private static final String FAKE = """
                import java.io.BufferedReader;
                import java.io.InputStreamReader;
                import java.util.Base64;

                public class FakeDriver {
                    public static void main(String[] arguments) throws Exception {
                        System.out.println("ready stack=fake version=1");
                        System.out.flush();
                        var input = new BufferedReader(new InputStreamReader(System.in));
                        String line;
                        while ((line = input.readLine()) != null) {
                            var verb = line.split(" ")[0];
                            switch (verb) {
                                case "quit" -> { return; }
                                case "echo" -> System.out.println("message " + line.substring(5));
                                case "fail" -> System.out.println("error message="
                                        + Base64.getEncoder().encodeToString("boom".getBytes()));
                                default -> System.out.println(verb + "-done");
                            }
                            System.out.flush();
                        }
                    }
                }
                """;

        private StackDriver fake(Path directory) throws IOException {
            var source = Files.writeString(directory.resolve("FakeDriver.java"), FAKE);
            var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
            return StackDriver.launch("fake", "harness-test", List.of(java, source.toString()));
        }

        @Test
        @DisplayName("answers calls, counts lines and decodes fields")
        void calls(@TempDir Path directory) throws IOException {
            try (var driver = fake(directory)) {
                assertEquals("1", driver.ready().get("version"));
                assertEquals("ping-done", driver.call("ping-done", "ping").verb());
                var payload = Payload.generated(false, 300, 1);
                for (var index = 0; index < 3; index++) {
                    driver.send("echo", PeerStackInterop.concat(new String[]{"label", StackDriver.text("x")},
                            new String[]{"kind", "binary", "len", "300", "sha256", payload.sha256()}));
                }
                var lines = driver.awaitCount("message", PeerStackInterop.labelled("x"), 3, StackDriver.TIMEOUT);
                assertEquals(3, lines.size());
                assertTrue(payload.matches(lines.getFirst()));
                assertFalse(Payload.generated(false, 300, 2).matches(lines.getFirst()));
            }
        }

        @Test
        @DisplayName("fails a wait when the driver reports an error, naming it")
        void errors(@TempDir Path directory) throws IOException {
            try (var driver = fake(directory)) {
                var failure = assertThrows(AssertionError.class, () -> driver.call("never", "fail"));
                assertTrue(failure.getMessage().contains("boom"), failure.getMessage());
            }
        }

        @Test
        @DisplayName("fails a wait for a line that never comes, once the driver ended")
        void ended(@TempDir Path directory) throws IOException {
            var driver = fake(directory);
            driver.close();
            var failure = assertThrows(AssertionError.class,
                    () -> driver.awaitAny("never", event -> true, StackDriver.TIMEOUT));
            assertTrue(failure.getMessage().contains("ended"), failure.getMessage());
        }
    }
}
