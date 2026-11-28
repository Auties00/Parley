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
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32C;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The replies one packet from a remote peer can draw from Parley's SCTP association: a packet that bundles many
/// HEARTBEAT chunks and many unknown chunks of the skip-and-report kind gets at most one HEARTBEAT ACK and one ERROR,
/// not one reply packet per chunk, each of which Parley would seal and send as its own DTLS record.
///
/// The SCTP association is the `sctp` library's, so this suite also fails a build whose `.github/dependencies.txt`
/// pins an `sctp` commit without that bound (before `55636fd`, which builds the same `-SNAPSHOT` version).
@DisplayName("SCTP reply amplification")
@Timeout(60)
class SctpReplyAmplificationTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The HEARTBEAT chunks bundled in the forged packet, 16 bytes each.
    private static final int HEARTBEATS = 48;

    /// The unknown chunks bundled in the forged packet, 4 bytes each: with the forged heartbeats and the common header
    /// they fill 1,036 bytes, within the 1,200-byte datagrams the pipe carries.
    private static final int UNKNOWN_CHUNKS = 64;

    private static final int CHUNK_DATA = 0;
    private static final int CHUNK_HEARTBEAT = 4;
    private static final int CHUNK_HEARTBEAT_ACK = 5;
    private static final int CHUNK_ERROR = 9;
    private static final int CHUNK_I_DATA = 64;

    /// An unassigned chunk type whose two high bits, `01`, ask the receiver to skip the chunk and report it.
    private static final int CHUNK_UNKNOWN_REPORT = 0x7D;

    /// The Heartbeat Information parameter type.
    private static final int PARAMETER_HEARTBEAT_INFO = 1;

    /// The Heartbeat Information the flood carries.
    private static final long FLOOD_INFO = 0x466C6F6F64000000L;

    /// The Heartbeat Information of the lone heartbeat sent after the flood, whose acknowledgement marks that Parley
    /// has answered the flood.
    private static final long MARKER_INFO = 0x4D61726B65720000L;

    private final List<AutoCloseable> opened = new ArrayList<>();

    @AfterEach
    void closeAll() throws Exception {
        for (var closeable : opened.reversed()) {
            closeable.close();
        }
    }

    /// A [PacketTransport] over one end of a [LoopbackDatagramTransport] that records every packet both ways and
    /// stops delivering Parley's packets to the raw peer once cut, so the peer never sees the replies to the chunks
    /// forged in its name.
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

    /// A chunk of a packet: its type and value, the bytes after its four-byte header.
    private record Chunk(int type, ByteBuffer value) {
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
            chunks.add(new Chunk(packet[offset] & 0xFF, ByteBuffer.wrap(packet, offset + 4, length - 4).slice()));
            offset += length + 3 & ~3;
        }
        return chunks;
    }

    /// {@return the Heartbeat Information a HEARTBEAT ACK value echoes, or `-1` when it carries none of 8 bytes}
    private static long echoedInfo(ByteBuffer value) {
        if (value.remaining() < 12 || value.getShort(0) != PARAMETER_HEARTBEAT_INFO || value.getShort(2) != 12) {
            return -1;
        }
        return value.getLong(4);
    }

    /// The replies Parley sent to the packets the forged peer sent from `from` on.
    private record Replies(int packets, int heartbeatAcks, int errors, boolean markerAnswered) {
    }

    /// {@return the replies Parley sent from its `from`-th packet on}
    private static Replies replies(TappedPackets tap, int from) {
        var packets = 0;
        var heartbeatAcks = 0;
        var errors = 0;
        var marker = false;
        var sent = tap.fromParley;
        for (var index = from; index < sent.size(); index++) {
            var counted = false;
            for (var chunk : chunks(sent.get(index))) {
                switch (chunk.type()) {
                    case CHUNK_HEARTBEAT_ACK -> {
                        var info = echoedInfo(chunk.value());
                        if (info == MARKER_INFO) {
                            marker = true;
                        } else {
                            heartbeatAcks++;
                            counted = true;
                        }
                    }
                    case CHUNK_ERROR -> {
                        errors++;
                        counted = true;
                    }
                    default -> {
                    }
                }
            }
            if (counted) {
                packets++;
            }
        }
        return new Replies(packets, heartbeatAcks, errors, marker);
    }

    /// Appends a HEARTBEAT chunk carrying the Heartbeat Information `info` to `packet`.
    private static void putHeartbeat(ByteBuffer packet, long info) {
        packet.put((byte) CHUNK_HEARTBEAT).put((byte) 0).putShort((short) 16)
                .putShort((short) PARAMETER_HEARTBEAT_INFO).putShort((short) 12).putLong(info);
    }

    @Test
    @DisplayName("answers a packet of many heartbeats and unknown chunks with at most one HEARTBEAT ACK and one ERROR")
    void onePacketDrawsOneReplyPerKind() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var parley = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        opened.add(parley);
        var tap = new TappedPackets(pipe[1]);
        // seed: the peer's verification tag and initial TSN are irrelevant to the replies its forged chunks draw
        var peerBuilder = SctpSocket.builder(tap).random(new Random(13)).heartbeatInterval(Duration.ZERO);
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

        // The peer's real message names the association's tag, ports and checksum
        byte[] model = null;
        for (var packet : tap.fromPeer) {
            for (var chunk : chunks(packet)) {
                if (chunk.type() == CHUNK_DATA || chunk.type() == CHUNK_I_DATA) {
                    model = packet;
                }
            }
        }
        assertTrue(model != null, "the peer's message travelled as a DATA or I-DATA chunk");
        tap.cut = true;
        // the SACK of the real message may still be on its way; the replies counted start after it
        Thread.sleep(200);
        var from = tap.fromParley.size();

        var zeroChecksum = model[8] == 0 && model[9] == 0 && model[10] == 0 && model[11] == 0;
        var probe = model.clone();
        probe[8] = probe[9] = probe[10] = probe[11] = 0;
        var checksum = new CRC32C();
        checksum.update(probe);
        var littleEndian = !zeroChecksum && ByteBuffer.wrap(model, 8, 4).order(ByteOrder.LITTLE_ENDIAN)
                .getInt() == (int) checksum.getValue();

        var flood = ByteBuffer.allocate(12 + HEARTBEATS * 16 + UNKNOWN_CHUNKS * 4);
        flood.put(model, 0, 8).putInt(0);
        for (var index = 0; index < HEARTBEATS; index++) {
            putHeartbeat(flood, FLOOD_INFO + index);
        }
        for (var index = 0; index < UNKNOWN_CHUNKS; index++) {
            flood.put((byte) CHUNK_UNKNOWN_REPORT).put((byte) 0).putShort((short) 4);
        }
        var marker = ByteBuffer.allocate(12 + 16);
        marker.put(model, 0, 8).putInt(0);
        putHeartbeat(marker, MARKER_INFO);
        for (var bytes : List.of(flood.array(), marker.array())) {
            if (!zeroChecksum) {
                var crc = new CRC32C();
                crc.update(bytes);
                ByteBuffer.wrap(bytes, 8, 4).order(littleEndian ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN)
                        .putInt((int) crc.getValue());
            }
            pipe[1].send(ByteBuffer.wrap(bytes));
        }

        // Parley handles its packets in order, so once the lone heartbeat is answered every reply to the flood is out
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        var replies = replies(tap, from);
        while (!replies.markerAnswered() && System.nanoTime() < deadline) {
            Thread.sleep(10);
            replies = replies(tap, from);
        }
        assertTrue(replies.markerAnswered(), "the heartbeat sent after the flood was answered");
        assertTrue(replies.heartbeatAcks() >= 1, "the flood's heartbeats were answered");
        assertTrue(replies.heartbeatAcks() <= 1 && replies.errors() <= 1 && replies.packets() <= 2,
                "one packet of " + HEARTBEATS + " heartbeats and " + UNKNOWN_CHUNKS + " unknown chunks drew "
                        + replies.heartbeatAcks() + " HEARTBEAT ACKs and " + replies.errors() + " ERRORs in "
                        + replies.packets() + " packets; at most one of each kind is due");
        assertEquals(DataChannelState.OPEN, channel.readyState(), "the association survived the flood");
    }
}
