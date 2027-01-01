package com.github.auties00.parley.ice;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/// The fuzz targets of the ICE-TCP framing (`tools/fuzz/README.md`): the reader of an established ICE-TCP connection,
/// which splits its byte stream into RFC 4571 frames, and the shared listening socket, which reads the first frame of
/// each accepted connection to choose the agent it belongs to.
///
/// Both read a stream whose bytes and read sizes come from the input, through a connection of the target's own, and
/// compare what Parley does with an independent reading of the stream: RFC 4571 section 2 for the frames, and for the
/// mux the rule its documentation states, read with RFC 8489 section 5 and 14.3 (a STUN binding request in RFC 4571
/// framing, at most 2048 bytes long, whose `USERNAME` opens with a username fragment of one of the mux's agents).
class IceTcpFuzzTargets {
    /// The username fragment of the mux's one agent.
    private static final String UFRAG = "ufrg";

    /// The longest first message the mux accepts, from the documentation of `IceTcpMux` (`MAX_FIRST_MESSAGE`).
    private static final int MAX_FIRST_MESSAGE = 2048;

    /// The most connections one input opens.
    private static final int MAX_CONNECTIONS = 32;

    /// Reads a stream through the reader of an established link. The first byte chooses how many read sizes follow
    /// (1 to 16), each a byte (`0` for whatever fits); the rest is the stream, read in those sizes in turn. Every
    /// complete frame of the stream, by RFC 4571 section 2, must reach the receiver once, whole and in order, a
    /// trailing incomplete one never, and the read must then end with the end of the stream.
    @FuzzTest
    void tcpFrames(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var sizes = new int[1 + input.choice(16)];
        for (var index = 0; index < sizes.length; index++) {
            sizes[index] = input.u8();
        }
        var stream = input.rest();
        var expected = frames(stream);
        var connection = new FakeConnection(new InetSocketAddress("192.0.2.1", 9), stream, sizes);
        var received = new ArrayList<byte[]>();
        var link = new IcePath.TcpLink(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                Duration.ofSeconds(5));
        try {
            link.readLoop(frame -> {
                var copy = new byte[frame.remaining()];
                frame.duplicate().get(copy);
                received.add(copy);
            });
            run.require(false, () -> "the reader returned without the end of the stream");
        } catch (EOFException end) {
            // the documented end of the read loop: the stream ended
        } finally {
            link.close();
        }
        run.require(received.size() == expected.size(), () -> "handed on " + received.size() + " frames, RFC 4571 "
                + "reads " + expected.size() + " complete frames");
        for (var index = 0; index < expected.size(); index++) {
            var at = index;
            run.require(Arrays.equals(expected.get(index), received.get(index)), () -> "frame " + at
                    + " differs from the RFC 4571 reading of the stream");
        }
        run.accept();
        if (!expected.isEmpty()) {
            run.output("TcpFrames");
        }
    }

    /// Offers connections to a shared listening socket with one agent of fragment `ufrg`: the input's packets
    /// (split at `FUZZ-PKT`), at most 32, are the byte streams of the connections, each from an address of its own,
    /// the first byte of each the size of every read of it (`0` for whatever fits). A connection must be handed to
    /// the agent, with every byte of its stream readable from it in order, exactly when the independent reading says
    /// its first frame is a binding request for `ufrg`; every other connection must be closed.
    @FuzzTest
    void tcpMux(byte[] data) throws Exception {
        var run = Fuzz.start();
        var packets = FuzzBytes.of(data).packets();
        var connections = new ArrayList<FakeConnection>();
        for (var index = 0; index < Math.min(MAX_CONNECTIONS, packets.size()); index++) {
            var packet = packets.get(index);
            var size = packet.length == 0 ? 0 : packet[0] & 0xFF;
            var stream = packet.length == 0 ? packet : Arrays.copyOfRange(packet, 1, packet.length);
            connections.add(new FakeConnection(new InetSocketAddress(InetAddress.ofLiteral("192.0.2." + (index + 1)),
                    40_000 + index), stream, new int[]{size}));
        }
        var stack = new FakeStack();
        var handed = new CopyOnWriteArrayList<StreamConnection>();
        try (var mux = IceTcpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("198.51.100.1"), 443))) {
            var share = mux.share(InetAddress.ofLiteral("198.51.100.1"), UFRAG);
            var drainer = Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        handed.add(share.accept());
                    }
                } catch (IOException closed) {
                    // the share closed
                }
            });
            connections.forEach(stack.listener.queue::add);
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline && connections.stream()
                    .anyMatch(connection -> !connection.closed && handed.stream().noneMatch(h -> owner(h) == connection))) {
                Thread.sleep(2);
            }
            for (var connection : connections) {
                var expected = isCheckFor(connection.stream, UFRAG);
                var taken = handed.stream().filter(h -> owner(h) == connection).findFirst();
                run.require(taken.isPresent() || connection.closed, () -> "a connection was neither handed on nor "
                        + "closed within 5 s, its stream complete");
                if (expected) {
                    run.require(taken.isPresent(), () -> "a binding request for " + UFRAG + " in RFC 4571 framing was "
                            + "not handed to the agent");
                    run.require(Arrays.equals(connection.stream, readAll(taken.get())), () -> "the handed connection "
                            + "does not read back the stream it received");
                    run.output("TcpMux");
                } else {
                    run.require(taken.isEmpty(), () -> "a connection whose first frame is no binding request for "
                            + UFRAG + " was handed to the agent: " + describe(connection.stream));
                }
            }
            share.close();
            drainer.join(Duration.ofSeconds(2));
        }
        run.accept();
    }

    /// {@return the connection a handed one reads from}
    private static FakeConnection owner(StreamConnection handed) {
        try {
            var field = handed.getClass().getDeclaredField("connection");
            field.setAccessible(true);
            return (FakeConnection) field.get(handed);
        } catch (ReflectiveOperationException exception) {
            return handed instanceof FakeConnection fake ? fake : null;
        }
    }

    private static byte[] readAll(StreamConnection connection) throws IOException {
        var out = new ByteArrayOutputStream();
        var buffer = ByteBuffer.allocate(4096);
        while (connection.read(buffer.clear()) >= 0) {
            out.write(buffer.array(), 0, buffer.position());
        }
        return out.toByteArray();
    }

    /// {@return the complete frames of a stream, read by RFC 4571 section 2: a 16-bit length, then that many bytes}
    static List<byte[]> frames(byte[] stream) {
        var frames = new ArrayList<byte[]>();
        var offset = 0;
        while (stream.length - offset >= 2) {
            var length = (stream[offset] & 0xFF) << 8 | stream[offset + 1] & 0xFF;
            if (stream.length - offset - 2 < length) {
                break;
            }
            frames.add(Arrays.copyOfRange(stream, offset + 2, offset + 2 + length));
            offset += 2 + length;
        }
        return frames;
    }

    /// {@return whether a stream opens with a frame that is a STUN binding request whose `USERNAME` opens with
    /// `ufrag` and a colon}: the frame is at most [#MAX_FIRST_MESSAGE] bytes and holds a STUN header (RFC 8489
    /// section 5: the top two bits zero, a length that is a multiple of 4 and fits in the frame) of class request and
    /// method binding (section 5, figure 3: bits `0x0110` zero, method `0x001`); the magic cookie is not required, as
    /// the mux's documentation says. The first `USERNAME` attribute (section 14.3) decides, its value read up to the
    /// first colon.
    static boolean isCheckFor(byte[] stream, String ufrag) {
        if (stream.length < 2) {
            return false;
        }
        var length = (stream[0] & 0xFF) << 8 | stream[1] & 0xFF;
        if (length < 20 || length > MAX_FIRST_MESSAGE || stream.length < 2 + length) {
            return false;
        }
        var frame = Arrays.copyOfRange(stream, 2, 2 + length);
        var type = (frame[0] & 0xFF) << 8 | frame[1] & 0xFF;
        var messageLength = (frame[2] & 0xFF) << 8 | frame[3] & 0xFF;
        if ((type & 0xC000) != 0 || messageLength % 4 != 0 || 20 + messageLength > frame.length) {
            return false;
        }
        if ((type & 0x0110) != 0 || (type & 0x3EEF) != 0x0001) {
            return false;
        }
        var offset = 20;
        var end = 20 + messageLength;
        while (offset + 4 <= end) {
            var attribute = (frame[offset] & 0xFF) << 8 | frame[offset + 1] & 0xFF;
            var attributeLength = (frame[offset + 2] & 0xFF) << 8 | frame[offset + 3] & 0xFF;
            if (offset + 4 + attributeLength > end) {
                return false;
            }
            if (attribute == 0x0006) {
                var colon = indexOf(frame, offset + 4, attributeLength, (byte) ':');
                var wanted = ufrag.getBytes(StandardCharsets.UTF_8);
                return colon >= 0 && Arrays.equals(frame, offset + 4, colon, wanted, 0, wanted.length);
            }
            offset += 4 + (attributeLength + 3 & ~3);
        }
        return false;
    }

    private static int indexOf(byte[] bytes, int from, int length, byte value) {
        for (var index = from; index < from + length; index++) {
            if (bytes[index] == value) {
                return index;
            }
        }
        return -1;
    }

    private static String describe(byte[] stream) {
        return stream.length <= 64 ? java.util.HexFormat.of().formatHex(stream)
                : java.util.HexFormat.of().formatHex(stream, 0, 64) + "... (" + stream.length + " bytes)";
    }

    /// A connection that reads a fixed stream in fixed sizes, then its end, and records whether it was closed.
    static final class FakeConnection implements StreamConnection {
        private final InetSocketAddress remote;
        private final byte[] stream;
        private final int[] sizes;
        private int offset;
        private int read;
        volatile boolean closed;

        FakeConnection(InetSocketAddress remote, byte[] stream, int[] sizes) {
            this.remote = remote;
            this.stream = stream;
            this.sizes = sizes;
        }

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress(InetAddress.ofLiteral("198.51.100.1"), 443);
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return remote;
        }

        @Override
        public synchronized int read(ByteBuffer destination) throws IOException {
            if (closed) {
                throw new IOException("closed");
            }
            if (offset >= stream.length) {
                return -1;
            }
            var size = sizes[read++ % sizes.length];
            var count = Math.min(destination.remaining(), Math.min(stream.length - offset, size == 0
                    ? Integer.MAX_VALUE : size));
            destination.put(stream, offset, count);
            offset += count;
            return count;
        }

        @Override
        public int write(ByteBuffer source) {
            var count = source.remaining();
            source.position(source.limit());
            return count;
        }

        @Override
        public boolean isOpen() {
            return !closed;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    /// A listener whose connections the target queues; a close ends a waiting accept.
    static final class FakeListener implements StreamListener {
        final LinkedBlockingQueue<StreamConnection> queue = new LinkedBlockingQueue<>();
        private volatile boolean closed;

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress(InetAddress.ofLiteral("198.51.100.1"), 443);
        }

        @Override
        public StreamConnection accept() throws IOException {
            try {
                while (!closed) {
                    var next = queue.poll(20, TimeUnit.MILLISECONDS);
                    if (next != null) {
                        return next;
                    }
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            throw new IOException("closed");
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    /// A stack whose one listener is a [FakeListener]; it opens nothing else.
    static final class FakeStack implements NetworkStack {
        final FakeListener listener = new FakeListener();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            throw new IOException("no UDP");
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            throw new IOException("no outgoing TCP");
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            throw new IOException("no TLS");
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) {
            return listener;
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return List.of();
        }

        @Override
        public ThreadFactory threadFactory() {
            return Thread.ofVirtual().factory();
        }
    }

    /// {@return a binding request of RFC 8489 section 5 with one `USERNAME`, RFC 4571 framed}
    private static byte[] bindingRequest(int method, String username) {
        var value = username.getBytes(StandardCharsets.UTF_8);
        var padded = value.length + 3 & ~3;
        var message = ByteBuffer.allocate(20 + 4 + padded).putShort((short) method).putShort((short) (4 + padded))
                .putInt(0x2112A442).put(new byte[12]).putShort((short) 0x0006).putShort((short) value.length)
                .put(value);
        var frame = ByteBuffer.allocate(2 + message.capacity()).putShort((short) message.capacity())
                .put(message.array());
        return frame.array();
    }

    /// {@return a binding request for `ufrg` of `messageLength` bytes, RFC 4571 framed with `trailing` zero bytes
    /// after the message in the frame}: `USERNAME` first, then an unknown comprehension-optional attribute (RFC 8489
    /// section 14: `0x8000` to `0xFFFF`, which a reader ignores) that pads the message to its length
    ///
    /// @param messageLength the STUN message's length, a multiple of 4, at least 40
    /// @param trailing      bytes after the message inside the frame
    private static byte[] paddedRequest(int messageLength, int trailing) {
        var username = (UFRAG + ":peer").getBytes(StandardCharsets.UTF_8);
        var usernameAttribute = 4 + (username.length + 3 & ~3);
        var padding = messageLength - 20 - usernameAttribute - 4;
        var message = ByteBuffer.allocate(messageLength).putShort((short) 0x0001).putShort((short) (messageLength - 20))
                .putInt(0x2112A442).put(new byte[12]).putShort((short) 0x0006).putShort((short) username.length)
                .put(username).position(20 + usernameAttribute);
        message.putShort((short) 0xFFF0).putShort((short) padding);
        var frame = ByteBuffer.allocate(2 + messageLength + trailing).putShort((short) (messageLength + trailing))
                .put(message.array());
        return frame.array();
    }

    /// {@return the seeds: framed STUN and RTP streams read whole and one byte at a time, a stream cut inside a frame;
    /// for the mux a binding request for the agent, one for another fragment, an Allocate request carrying the
    /// agent's fragment, junk, and first frames around the 2048-byte cap: a request of 2044 bytes and one of 2048,
    /// which are handed on, and one of 2052 and a 2048-byte request with a byte after it in a frame of 2049, which are
    /// closed (a STUN message is a multiple of 4 bytes long, so 2044 is the longest one below the cap)}
    static FuzzSeeds seeds() {
        var request = bindingRequest(0x0001, UFRAG + ":peer");
        var rtp = FuzzSeeds.concat(FuzzSeeds.hex("000c"), FuzzSeeds.hex("80600001000000020000000a"));
        var stream = FuzzSeeds.concat(request, rtp, request);
        return new FuzzSeeds()
                .add("tcpFrames", "valid-TcpFrames-whole", FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.u8(0), stream))
                .add("tcpFrames", "valid-TcpFrames-bytewise", FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.u8(1),
                        stream))
                .add("tcpFrames", "valid-TcpFrames-uneven", FuzzSeeds.concat(FuzzSeeds.u8(2), FuzzSeeds.u8(3),
                        FuzzSeeds.u8(7), FuzzSeeds.u8(0), stream))
                .add("tcpFrames", "cut-inside-a-frame", FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.u8(0),
                        Arrays.copyOf(stream, stream.length - 5)))
                .add("tcpMux", "valid-TcpMux-binding", FuzzSeeds.concat(FuzzSeeds.u8(0), request, rtp))
                .add("tcpMux", "valid-TcpMux-bytewise-and-others", FuzzBytes.join(List.of(
                        FuzzSeeds.concat(FuzzSeeds.u8(1), request),
                        FuzzSeeds.concat(FuzzSeeds.u8(0), bindingRequest(0x0001, "othr:peer")),
                        FuzzSeeds.concat(FuzzSeeds.u8(0), rtp),
                        FuzzSeeds.concat(FuzzSeeds.u8(5), Arrays.copyOf(request, 9)))))
                .add("tcpMux", "allocate-request-for-the-agent", FuzzSeeds.concat(FuzzSeeds.u8(0),
                        bindingRequest(0x0003, UFRAG + ":peer")))
                .add("tcpMux", "valid-TcpMux-below-the-cap", FuzzSeeds.concat(FuzzSeeds.u8(0),
                        paddedRequest(MAX_FIRST_MESSAGE - 4, 0)))
                .add("tcpMux", "valid-TcpMux-at-the-cap", FuzzSeeds.concat(FuzzSeeds.u8(0),
                        paddedRequest(MAX_FIRST_MESSAGE, 0)))
                .add("tcpMux", "frame-one-byte-over-the-cap", FuzzSeeds.concat(FuzzSeeds.u8(0),
                        paddedRequest(MAX_FIRST_MESSAGE, 1)))
                .add("tcpMux", "request-over-the-cap", FuzzSeeds.concat(FuzzSeeds.u8(0),
                        paddedRequest(MAX_FIRST_MESSAGE + 4, 0)));
    }
}
