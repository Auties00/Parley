package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.sctp.PacketTransport;
import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SctpSocket;
import com.github.auties00.sctp.StreamId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32C;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The receive memory a remote peer can make Parley's SCTP association hold: a peer that sends one-byte fragments of a
/// message it never ends is charged for the memory each queued fragment keeps, not only for its user data, so its
/// receive window closes long before the heap fills.
///
/// The SCTP association is the `sctp` library's, so this suite also fails a build whose `.github/dependencies.txt`
/// pins an `sctp` commit without that charge (before `2d797f4`, which builds the same `-SNAPSHOT` version).
@DisplayName("SCTP receive memory")
@Timeout(60)
class SctpReceiveMemoryTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The least the `sctp` reassembly queue charges a queued fragment, in bytes.
    private static final int MIN_FRAGMENT_CHARGE = 256;

    /// The one-byte fragments the forged peer sends.
    private static final int FRAGMENTS = 400;

    /// The fragments bundled in one forged packet: 40 chunks of 20 bytes fit any datagram the pipe carries.
    private static final int FRAGMENTS_PER_PACKET = 40;

    private static final int CHUNK_DATA = 0;
    private static final int CHUNK_SACK = 3;
    private static final int CHUNK_I_DATA = 64;

    private final List<AutoCloseable> opened = new ArrayList<>();

    @AfterEach
    void closeAll() throws Exception {
        for (var closeable : opened.reversed()) {
            closeable.close();
        }
    }

    /// A [PacketTransport] over one end of a [LoopbackDatagramTransport] that records every packet both ways and
    /// stops delivering Parley's packets to the raw peer once cut, so the peer never sees acknowledgements of the
    /// chunks forged in its name.
    private static final class TappedPackets implements PacketTransport {
        private static final ByteBuffer END = ByteBuffer.allocate(0);

        private final LoopbackDatagramTransport end;
        private final LinkedBlockingQueue<ByteBuffer> inbox = new LinkedBlockingQueue<>();
        private final List<byte[]> fromParley = new CopyOnWriteArrayList<>();
        private final List<byte[]> fromPeer = new CopyOnWriteArrayList<>();
        private volatile boolean cut;

        TappedPackets(LoopbackDatagramTransport end) {
            this.end = end;
            end.setReceiver((packet, _) -> {
                var copy = new byte[packet.remaining()];
                packet.duplicate().get(copy);
                fromParley.add(copy);
                if (!cut) {
                    inbox.offer(ByteBuffer.wrap(copy));
                }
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
            var copy = new byte[packet.remaining()];
            packet.duplicate().get(copy);
            fromPeer.add(copy);
            end.send(packet);
        }

        @Override
        public void close() {
            inbox.offer(END);
        }
    }

    /// A chunk of a packet: its type, flags and value, the bytes after its four-byte header.
    private record Chunk(int type, int flags, ByteBuffer value) {
    }

    /// {@return the chunks of the SCTP packet `packet`}
    private static List<Chunk> chunks(byte[] packet) {
        var chunks = new ArrayList<Chunk>();
        var offset = 12;
        while (offset + 4 <= packet.length) {
            var length = (packet[offset + 2] & 0xFF) << 8 | packet[offset + 3] & 0xFF;
            if (length < 4 || offset + length > packet.length) {
                break;
            }
            chunks.add(new Chunk(packet[offset] & 0xFF, packet[offset + 1] & 0xFF,
                    ByteBuffer.wrap(packet, offset + 4, length - 4).slice()));
            offset += length + 3 & ~3;
        }
        return chunks;
    }

    /// {@return the cumulative TSN ack and advertised receive window of the newest SACK Parley sent acknowledging
    /// `tsn` or later, if any}
    private static Optional<long[]> sackFor(TappedPackets tap, long tsn) {
        for (var packet : tap.fromParley.reversed()) {
            for (var chunk : chunks(packet)) {
                if (chunk.type() == CHUNK_SACK) {
                    var cumulative = Integer.toUnsignedLong(chunk.value().getInt(0));
                    if ((int) (cumulative - tsn) >= 0) {
                        return Optional.of(new long[]{cumulative, Integer.toUnsignedLong(chunk.value().getInt(4))});
                    }
                }
            }
        }
        return Optional.empty();
    }

    /// {@return the receive window of the SACK acknowledging `tsn`, waiting for it}
    private static long awaitWindow(TappedPackets tap, long tsn) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            var sack = sackFor(tap, tsn);
            if (sack.isPresent() && sack.get()[0] == tsn) {
                return sack.get()[1];
            }
            Thread.sleep(10);
        }
        throw new AssertionError("no SACK acknowledging TSN " + tsn);
    }

    @Test
    @DisplayName("charges a peer's one-byte fragments of an unended message for the memory they keep, closing its window")
    void oneByteFragmentsCloseTheWindow() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var parley = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        opened.add(parley);
        var tap = new TappedPackets(pipe[1]);
        // seed: the peer's verification tag and initial TSN are irrelevant to the window its fragments close
        var peerBuilder = SctpSocket.builder(tap).random(new Random(11)).heartbeatInterval(Duration.ZERO);
        var peer = new AtomicReference<SctpSocket>();
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                peer.set(peerBuilder.connect(TIMEOUT));
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        parley.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        opened.add(peer.get());

        var channel = parley.createDataChannel("probe", DataChannelInit.reliable().withNegotiatedId(1));
        peer.get().selectStream(StreamId.of(1)).prepareSend(PayloadProtocolId.of(PayloadProtocol.STRING))
                .ordered(true).send(ByteBuffer.wrap("x".getBytes(StandardCharsets.UTF_8)));
        assertEquals(new DataChannelMessage.Text("x"), channel.receive(TIMEOUT).orElseThrow());

        // The peer's real message names the association's tag, ports, checksum, chunk kind and next TSN
        byte[] model = null;
        Chunk data = null;
        for (var packet : tap.fromPeer) {
            for (var chunk : chunks(packet)) {
                if (chunk.type() == CHUNK_DATA || chunk.type() == CHUNK_I_DATA) {
                    model = packet;
                    data = chunk;
                }
            }
        }
        assertTrue(model != null, "the peer's message travelled as a DATA or I-DATA chunk");
        var interleaved = data.type() == CHUNK_I_DATA;
        var lastTsn = Integer.toUnsignedLong(data.value().getInt(0));
        var baseline = awaitWindow(tap, lastTsn);
        tap.cut = true;

        var zeroChecksum = model[8] == 0 && model[9] == 0 && model[10] == 0 && model[11] == 0;
        var probe = model.clone();
        probe[8] = probe[9] = probe[10] = probe[11] = 0;
        var checksum = new CRC32C();
        checksum.update(probe);
        var littleEndian = !zeroChecksum && ByteBuffer.wrap(model, 8, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .getInt() == (int) checksum.getValue();

        var tsn = lastTsn;
        for (var first = 0; first < FRAGMENTS; first += FRAGMENTS_PER_PACKET) {
            var count = Math.min(FRAGMENTS_PER_PACKET, FRAGMENTS - first);
            var chunkLength = interleaved ? 21 : 17;
            var packet = ByteBuffer.allocate(12 + count * (chunkLength + 3 & ~3));
            packet.put(model, 0, 8).putInt(0);
            for (var index = first; index < first + count; index++) {
                var start = packet.position();
                // B on the first fragment, never E: a message that never ends; ordered, on the channel's stream 1
                packet.put((byte) (interleaved ? CHUNK_I_DATA : CHUNK_DATA)).put((byte) (index == 0 ? 0x02 : 0x00))
                        .putShort((short) chunkLength).putInt((int) ++tsn).putShort((short) 1);
                if (interleaved) {
                    // message identifier 1 follows the real message's 0; the first fragment carries the protocol id,
                    // the others their fragment sequence number
                    packet.putShort((short) 0).putInt(1).putInt(index == 0 ? (int) PayloadProtocol.STRING : index);
                } else {
                    packet.putShort((short) 1).putInt((int) PayloadProtocol.STRING);
                }
                packet.put((byte) 'y');
                while (packet.position() - start < (chunkLength + 3 & ~3)) {
                    packet.put((byte) 0);
                }
            }
            var bytes = packet.array();
            if (!zeroChecksum) {
                var crc = new CRC32C();
                crc.update(bytes);
                ByteBuffer.wrap(bytes, 8, 4).order(littleEndian ? java.nio.ByteOrder.LITTLE_ENDIAN
                        : java.nio.ByteOrder.BIG_ENDIAN).putInt((int) crc.getValue());
            }
            pipe[1].send(ByteBuffer.wrap(bytes));
        }

        var window = awaitWindow(tap, tsn);
        var charged = baseline - window;
        assertTrue(charged >= (long) FRAGMENTS * MIN_FRAGMENT_CHARGE / 2, "the window closed by " + charged
                + " bytes for " + FRAGMENTS + " one-byte fragments (from " + baseline + " to " + window
                + "); each fragment keeps far more memory than its one byte");
    }
}
