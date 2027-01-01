package com.github.auties00.parley.it;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;

/// The system network stack with a tap on every UDP datagram: the RTP header of each RTP packet Parley sends or
/// receives is recorded, with the time it left or arrived, and the datagram passes unchanged.
///
/// SRTP leaves the RTP header in the clear (RFC 3711 section 3.1: only the payload is encrypted, and the header,
/// its extension included, is authenticated only), so the version, marker, payload type, sequence number, timestamp,
/// SSRC and the header's length are read here as RFC 3550 section 5.1 and 5.3.1 lay them out, without Parley. An RTP
/// packet is told from the other traffic RFC 7983 multiplexes by its first byte (128 to 191), and from RTCP by its
/// payload type (RTCP packet types 192 to 223 fall in the 64 to 95 RFC 5761 reserves).
///
/// A DTLS datagram (first byte 20 to 63) is split into its records (RFC 6347 section 4.1): each record's content
/// type and epoch are recorded, and the fragment of an epoch 0 record, which no key protects, with it; the parsing
/// stops at a DTLS 1.3 unified header (RFC 9147 section 4), which only protected records use.
final class WireTapStack implements NetworkStack {
    /// The direction of a packet, seen from Parley.
    enum Direction {
        SENT, RECEIVED
    }

    /// One RTP packet on the wire.
    ///
    /// @param direction    whether Parley sent or received it
    /// @param nanos        [System#nanoTime()] when it was handed to the socket, or returned by it
    /// @param ssrc         its SSRC
    /// @param payloadType  its payload type
    /// @param sequence     its sequence number
    /// @param timestamp    its RTP timestamp
    /// @param marker       its marker bit
    /// @param padding      its padding bit: the payload ends in padding, whose length its last byte gives (encrypted
    ///                     under SRTP, so only the bit is read)
    /// @param length       the datagram's length, SRTP authentication tag included
    /// @param headerLength the length of its RTP header: the 12 fixed bytes, the CSRC list and the header extension
    record Packet(Direction direction, long nanos, long ssrc, int payloadType, int sequence, long timestamp,
                  boolean marker, boolean padding, int length, int headerLength) {
    }

    /// One DTLS record on the wire.
    ///
    /// @param direction   whether Parley sent or received it
    /// @param contentType its content type: 20 change_cipher_spec, 21 alert, 22 handshake, 23 application_data
    ///                    (RFC 5246 section 6.2.1)
    /// @param epoch       its epoch
    /// @param fragment    its fragment when the epoch is 0 and it is in the clear, otherwise empty
    record DtlsRecord(Direction direction, int contentType, int epoch, byte[] fragment) {
    }

    /// The DTLS 1.2 version on the wire, {254, 253} (RFC 6347 section 4.1).
    static final int DTLS_1_2 = 0xFEFD;

    /// The DTLS 1.3 version on the wire, {254, 252} (RFC 9147 section 5.3).
    static final int DTLS_1_3 = 0xFEFC;

    private final NetworkStack system;
    private final List<Packet> packets = new CopyOnWriteArrayList<>();
    private final List<DtlsRecord> records = new CopyOnWriteArrayList<>();

    /// Taps the system stack, its threads virtual.
    WireTapStack() {
        this.system = NetworkStack.system(Thread.ofVirtual().factory());
    }

    /// {@return every RTP packet recorded so far, in the order the socket saw them}
    List<Packet> packets() {
        return List.copyOf(packets);
    }

    /// {@return the RTP packets recorded so far in `direction`, in order}
    List<Packet> packets(Direction direction) {
        return packets.stream().filter(packet -> packet.direction() == direction).toList();
    }

    /// {@return every DTLS record recorded so far, in the order the socket saw them}
    List<DtlsRecord> records() {
        return List.copyOf(records);
    }

    /// {@return the DTLS records of the datagram `buffer` holds from `start` to `end`, empty when it is no DTLS
    /// datagram; a record whose length runs past the datagram ends the list}
    static List<DtlsRecord> parseDtls(Direction direction, ByteBuffer buffer, int start, int end) {
        var found = new java.util.ArrayList<DtlsRecord>();
        var offset = start;
        while (end - offset >= 13) {
            var type = buffer.get(offset) & 0xff;
            // 20 to 63 is DTLS (RFC 7983 section 7); of those, 0b001xxxxx is a DTLS 1.3 unified header
            if (type < 20 || type > 63 || (type & 0xe0) == 0x20) {
                break;
            }
            var epoch = ((buffer.get(offset + 3) & 0xff) << 8) | (buffer.get(offset + 4) & 0xff);
            var length = ((buffer.get(offset + 11) & 0xff) << 8) | (buffer.get(offset + 12) & 0xff);
            if (offset + 13 + length > end) {
                break;
            }
            var fragment = new byte[epoch == 0 ? length : 0];
            for (var index = 0; index < fragment.length; index++) {
                fragment[index] = buffer.get(offset + 13 + index);
            }
            found.add(new DtlsRecord(direction, type, epoch, fragment));
            offset += 13 + length;
        }
        return found;
    }

    /// {@return the alerts, each its level and description, of the epoch 0 alert records of `direction` (RFC 5246
    /// section 7.2)}
    List<int[]> alerts(Direction direction) {
        return alerts(records, direction);
    }

    /// {@return what [#alerts(Direction)] finds among `records`}
    static List<int[]> alerts(List<DtlsRecord> records, Direction direction) {
        var alerts = new java.util.ArrayList<int[]>();
        for (var record : records) {
            if (record.direction() == direction && record.contentType() == 21 && record.epoch() == 0) {
                for (var index = 0; index + 1 < record.fragment().length; index += 2) {
                    alerts.add(new int[]{record.fragment()[index] & 0xff, record.fragment()[index + 1] & 0xff});
                }
            }
        }
        return alerts;
    }

    /// {@return the versions each whole ClientHello of `direction` offers, in order: those of its
    /// `supported_versions` extension (RFC 8446 section 4.2.1, RFC 9147 section 5.3), or its `client_version` alone
    /// when it has none}
    List<Set<Integer>> offeredVersions(Direction direction) {
        return offeredVersions(records, direction);
    }

    /// {@return what [#offeredVersions(Direction)] finds among `records`}
    static List<Set<Integer>> offeredVersions(List<DtlsRecord> records, Direction direction) {
        return clientHellos(records, direction).stream().map(body -> clientHelloVersions(ByteBuffer.wrap(body)))
                .toList();
    }

    /// {@return the body of each whole ClientHello of `direction` among `records`, in order}
    static List<byte[]> clientHellos(List<DtlsRecord> records, Direction direction) {
        // A handshake message may come in fragments (RFC 6347 section 4.2.3), reassembled by message_seq
        var bodies = new java.util.LinkedHashMap<Integer, byte[]>();
        var covered = new java.util.HashMap<Integer, java.util.BitSet>();
        var offers = new java.util.ArrayList<byte[]>();
        var done = new java.util.HashSet<Integer>();
        for (var record : records) {
            if (record.direction() != direction || record.contentType() != 22 || record.epoch() != 0) {
                continue;
            }
            var fragment = ByteBuffer.wrap(record.fragment());
            while (fragment.remaining() >= 12) {
                var type = fragment.get() & 0xff;
                var length = unsigned24(fragment);
                var sequence = fragment.getShort() & 0xffff;
                var offset = unsigned24(fragment);
                var size = unsigned24(fragment);
                if (size > fragment.remaining() || offset + size > length) {
                    break;
                }
                var piece = new byte[size];
                fragment.get(piece);
                if (type != 1 || done.contains(sequence)) {
                    continue;
                }
                var body = bodies.computeIfAbsent(sequence, _ -> new byte[length]);
                if (body.length != length) {
                    continue;
                }
                System.arraycopy(piece, 0, body, offset, size);
                var bits = covered.computeIfAbsent(sequence, _ -> new java.util.BitSet(length));
                bits.set(offset, offset + size);
                if (bits.cardinality() == length) {
                    done.add(sequence);
                    offers.add(body);
                }
            }
        }
        return offers;
    }

    /// {@return the versions a ClientHello body offers (RFC 6347 section 4.2.1 for its layout, RFC 8446 section
    /// 4.2.1 for `supported_versions`, extension 43)}
    static Set<Integer> clientHelloVersions(ByteBuffer body) {
        var legacy = body.getShort() & 0xffff;
        skip(body, 32);
        // session_id, cookie, cipher_suites and compression_methods, each after its length
        skip(body, body.get() & 0xff);
        skip(body, body.get() & 0xff);
        skip(body, body.getShort() & 0xffff);
        skip(body, body.get() & 0xff);
        if (body.remaining() < 2) {
            return Set.of(legacy);
        }
        var extensions = body.getShort() & 0xffff;
        var limit = body.position() + extensions;
        while (body.position() + 4 <= limit) {
            var type = body.getShort() & 0xffff;
            var length = body.getShort() & 0xffff;
            if (type == 43) {
                var versions = new java.util.TreeSet<Integer>();
                var count = body.get() & 0xff;
                for (var index = 0; index + 1 < count; index += 2) {
                    versions.add(body.getShort() & 0xffff);
                }
                return versions;
            }
            skip(body, length);
        }
        return Set.of(legacy);
    }

    /// Moves `buffer` `count` bytes on; a length read as the argument is read before the position is taken.
    private static void skip(ByteBuffer buffer, int count) {
        buffer.position(buffer.position() + count);
    }

    private static int unsigned24(ByteBuffer buffer) {
        return ((buffer.get() & 0xff) << 16) | ((buffer.get() & 0xff) << 8) | (buffer.get() & 0xff);
    }

    /// {@return the RTP header of the datagram `buffer` holds from `start` to `end`, or `null` when it is no RTP
    /// packet or too short for the header it announces}
    static Packet parse(Direction direction, long nanos, ByteBuffer buffer, int start, int end) {
        var length = end - start;
        if (length < 12) {
            return null;
        }
        var first = buffer.get(start) & 0xff;
        var type = buffer.get(start + 1) & 0x7f;
        if (first < 128 || first > 191 || (type >= 64 && type <= 95)) {
            return null;
        }
        var header = 12 + 4 * (first & 0x0f);
        if ((first & 0x10) != 0) {
            if (length < header + 4) {
                return null;
            }
            header += 4 + 4 * (((buffer.get(start + header + 2) & 0xff) << 8) | (buffer.get(start + header + 3) & 0xff));
        }
        if (header > length) {
            return null;
        }
        var sequence = ((buffer.get(start + 2) & 0xff) << 8) | (buffer.get(start + 3) & 0xff);
        var timestamp = unsigned32(buffer, start + 4);
        var ssrc = unsigned32(buffer, start + 8);
        var marker = (buffer.get(start + 1) & 0x80) != 0;
        return new Packet(direction, nanos, ssrc, type, sequence, timestamp, marker, (first & 0x20) != 0, length,
                header);
    }

    /// {@return the big-endian unsigned 32-bit number at `index`, whatever the buffer's byte order}
    private static long unsigned32(ByteBuffer buffer, int index) {
        var value = 0L;
        for (var offset = 0; offset < 4; offset++) {
            value = (value << 8) | (buffer.get(index + offset) & 0xff);
        }
        return value;
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        var endpoint = system.bindUdp(local);
        return new DatagramEndpoint() {
            @Override
            public InetSocketAddress localAddress() {
                return endpoint.localAddress();
            }

            @Override
            public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                var packet = parse(Direction.SENT, System.nanoTime(), datagram, datagram.position(),
                        datagram.limit());
                var dtls = parseDtls(Direction.SENT, datagram, datagram.position(), datagram.limit());
                endpoint.send(datagram, remote);
                if (packet != null) {
                    packets.add(packet);
                }
                records.addAll(dtls);
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                var start = destination.position();
                var source = endpoint.receive(destination);
                var packet = parse(Direction.RECEIVED, System.nanoTime(), destination, start,
                        destination.position());
                if (packet != null) {
                    packets.add(packet);
                }
                records.addAll(parseDtls(Direction.RECEIVED, destination, start, destination.position()));
                return source;
            }

            @Override
            public boolean setTrafficClass(int dscp) {
                return endpoint.setTrafficClass(dscp);
            }

            @Override
            public void close() {
                endpoint.close();
            }
        };
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return system.connectTcp(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
            throws IOException {
        return system.connectTls(remote, serverName, timeout);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        return system.listenTcp(local);
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return system.interfaceAddresses();
    }

    @Override
    public ThreadFactory threadFactory() {
        return system.threadFactory();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return system.resolve(hostName);
    }
}
