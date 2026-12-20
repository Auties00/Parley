package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the [SctpConfig] settings that shape the association's handshake, read from the packets the client and
/// the server write: the streams and parameters of the `INIT`, the cookie prefix of the `INIT ACK`, the checksum and
/// the packet size.
@DisplayName("SctpConfig handshake settings")
class SctpConfigInitTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The RFC 9653 Zero Checksum Acceptable parameter.
    private static final int ZERO_CHECKSUM_ACCEPTABLE = 0x8001;

    /// The RFC 5061 Supported Extensions parameter.
    private static final int SUPPORTED_EXTENSIONS = 0x8008;

    /// The RFC 8260 I-DATA chunk.
    private static final int I_DATA = 64;

    /// The State Cookie parameter.
    private static final int STATE_COOKIE = 7;

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void close() {
        opened.forEach(SctpTransport::close);
    }

    /// The packets each side wrote while it connected.
    private record Capture(List<byte[]> client, List<byte[]> server, SctpTransport clientTransport) {
    }

    private Capture connect(SctpConfig clientConfig, SctpConfig serverConfig) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var clientPackets = new CopyOnWriteArrayList<byte[]>();
        var serverPackets = new CopyOnWriteArrayList<byte[]>();
        pipe[0].setDatagramDrop((_, datagram) -> clientPackets.add(bytes(datagram)) && false);
        pipe[1].setDatagramDrop((_, datagram) -> serverPackets.add(bytes(datagram)) && false);
        var client = SctpTransport.overDatagrams(pipe[0], clientConfig);
        var server = SctpTransport.overDatagrams(pipe[1], serverConfig);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, 0, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, 0, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        return new Capture(clientPackets, serverPackets, client);
    }

    private static byte[] bytes(ByteBuffer datagram) {
        var copy = new byte[datagram.remaining()];
        datagram.duplicate().get(copy);
        return copy;
    }

    /// {@return the first chunk of type `type` among `packets`, its value after the chunk header}
    private static ByteBuffer chunk(List<byte[]> packets, int type) {
        for (var packet : packets) {
            var buffer = ByteBuffer.wrap(packet);
            var offset = 12;
            while (offset + 4 <= packet.length) {
                var chunkType = buffer.get(offset) & 0xFF;
                var length = buffer.getShort(offset + 2) & 0xFFFF;
                if (length < 4) {
                    break;
                }
                if (chunkType == type) {
                    return buffer.slice(offset + 4, length - 4);
                }
                offset += (length + 3) & ~3;
            }
        }
        throw new AssertionError("no chunk of type " + type);
    }

    /// {@return the value of the first parameter of type `type` after the fixed part of an `INIT` or `INIT ACK`}
    private static ByteBuffer parameter(ByteBuffer init, int type) {
        var offset = 16;
        while (offset + 4 <= init.limit()) {
            var parameterType = init.getShort(offset) & 0xFFFF;
            var length = init.getShort(offset + 2) & 0xFFFF;
            if (length < 4) {
                break;
            }
            if (parameterType == type) {
                return init.slice(offset + 4, length - 4);
            }
            offset += (length + 3) & ~3;
        }
        return null;
    }

    private static boolean offersIData(ByteBuffer init) {
        var extensions = parameter(init, SUPPORTED_EXTENSIONS);
        if (extensions == null) {
            return false;
        }
        for (var index = 0; index < extensions.limit(); index++) {
            if ((extensions.get(index) & 0xFF) == I_DATA) {
                return true;
            }
        }
        return false;
    }

    @Nested
    @DisplayName("the INIT")
    class Init {
        @Test
        @DisplayName("announces 65,535 streams and offers the zero checksum and interleaving by default")
        void defaults() throws Exception {
            var capture = connect(SctpConfig.defaults(), SctpConfig.defaults());
            var init = chunk(capture.client(), 1);
            assertEquals(65535, init.getShort(8) & 0xFFFF, "outbound streams");
            assertEquals(65535, init.getShort(10) & 0xFFFF, "inbound streams");
            assertTrue(parameter(init, ZERO_CHECKSUM_ACCEPTABLE) != null);
            assertTrue(offersIData(init));
            assertTrue(capture.clientTransport().zeroChecksum());
        }

        @Test
        @DisplayName("carries the configured streams and leaves out the zero checksum and interleaving when asked")
        void configured() throws Exception {
            var config = SctpConfig.defaults()
                    .withAnnouncedStreams(1024)
                    .withZeroChecksum(false)
                    .withMessageInterleaving(false);
            var capture = connect(config, SctpConfig.defaults());
            var init = chunk(capture.client(), 1);
            assertEquals(1024, init.getShort(8) & 0xFFFF);
            assertEquals(1024, init.getShort(10) & 0xFFFF);
            assertEquals(null, parameter(init, ZERO_CHECKSUM_ACCEPTABLE));
            assertFalse(offersIData(init));
            assertFalse(capture.clientTransport().zeroChecksum());
            assertFalse(capture.clientTransport().messageInterleaving());
            assertEquals(OptionalInt.of(1024), capture.clientTransport().maxChannels());
            // Without the zero checksum every packet carries its CRC32C
            for (var packet : capture.client()) {
                assertNotEquals(0, ByteBuffer.wrap(packet).getInt(8));
            }
        }
    }

    @Test
    @DisplayName("starts the state cookie with the identity's signature")
    void identity() throws Exception {
        var capture = connect(SctpConfig.defaults(), SctpConfig.defaults().withIdentity(SctpIdentity.USRSCTP));
        var cookie = parameter(chunk(capture.server(), 2), STATE_COOKIE);
        assertEquals(SctpIdentity.USRSCTP.cookieSignature(), cookie.getLong(0));
        var plain = connect(SctpConfig.defaults(), SctpConfig.defaults());
        assertEquals(SctpIdentity.DEFAULT.cookieSignature(),
                parameter(chunk(plain.server(), 2), STATE_COOKIE).getLong(0));
    }

    @Test
    @DisplayName("sends no SCTP packet larger than the configured size")
    void mtu() throws Exception {
        var capture = connect(SctpConfig.defaults().withMtu(600), SctpConfig.defaults());
        var local = capture.clientTransport().createDataChannel("bulk", DataChannelInit.reliable());
        local.awaitOpen(TIMEOUT);
        local.send(ByteBuffer.allocate(5_000));
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (local.bufferedAmount() > 0 && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertTrue(capture.client().stream().anyMatch(packet -> packet.length > 500));
        assertTrue(capture.client().stream().allMatch(packet -> packet.length <= 600));
    }

    @Nested
    @DisplayName("validation")
    class Validation {
        @Test
        @DisplayName("refuses packet sizes and stream counts out of range")
        void ranges() {
            var config = SctpConfig.defaults();
            assertThrows(IllegalArgumentException.class, () -> config.withMtu(SctpConfig.MIN_MTU - 1));
            assertThrows(IllegalArgumentException.class, () -> config.withMtu(65536));
            assertThrows(IllegalArgumentException.class, () -> config.withAnnouncedStreams(0));
            assertThrows(IllegalArgumentException.class, () -> config.withAnnouncedStreams(65536));
            assertEquals(OptionalInt.of(1191), config.withMtu(1191).mtu());
            assertEquals(OptionalInt.empty(), config.withMtu(1191).withTransportMtu().mtu());
        }

        @Test
        @DisplayName("builds identities from eight ASCII characters and refuses the rest")
        void identities() {
            assertEquals(0x4B414D452D425344L, SctpIdentity.USRSCTP.cookieSignature());
            assertEquals(SctpIdentity.of("x", "jvSCTP10"), new SctpIdentity("x", SctpIdentity.DEFAULT.cookieSignature()));
            assertThrows(IllegalArgumentException.class, () -> SctpIdentity.of("x", "short"));
            assertThrows(IllegalArgumentException.class, () -> SctpIdentity.of("x", "abcdefg" + (char) 0xE9));
            assertThrows(IllegalArgumentException.class, () -> SctpIdentity.of(" ", "jvSCTP10"));
            assertThrows(IllegalArgumentException.class, () -> new SctpIdentity("x", 0));
        }
    }
}
