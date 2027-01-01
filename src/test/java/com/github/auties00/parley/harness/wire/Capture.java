package com.github.auties00.parley.harness.wire;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/// A wire tap's record: every datagram written to a pcap file, and the intended values of what they carry, the API
/// inputs that produced them, written to a sidecar file beside it.
///
/// The pcap is the classic libpcap format with link type `LINKTYPE_RAW` (101): each record is an IP packet. A UDP
/// datagram gets IPv4 or IPv6 and UDP headers around it ([#udp]); a plaintext SCTP packet, which in WebRTC travels
/// inside DTLS records, gets an IP header with protocol 132 ([#sctp]), so the dissector reads it as SCTP straight
/// away. Each record is stamped with the time the caller gives, a trace's virtual clock for a trace.
///
/// The sidecar `<name>.intent.tsv` holds one [Intent] per line, written when the test states it, before anything is
/// decoded, so that what is compared is fixed before tshark is asked: [WireCheck] reads it back from the file.
///
/// @spec https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-04.html PCAP Capture File Format
/// @spec https://www.tcpdump.org/linktypes.html LINK-LAYER HEADER TYPES (LINKTYPE_RAW)
public final class Capture implements AutoCloseable {
    /// `LINKTYPE_RAW`: the record is an IPv4 or IPv6 packet.
    private static final int LINKTYPE_RAW = 101;

    private final String name;
    private final Path pcap;
    private final Path sidecar;
    private final OutputStream out;
    private final List<Intent> intents = new ArrayList<>();
    private final List<byte[]> payloads = new ArrayList<>();
    private int frames;
    private boolean closed;

    private Capture(String name, Path pcap, Path sidecar) throws IOException {
        this.name = name;
        this.pcap = pcap;
        this.sidecar = sidecar;
        this.out = new BufferedOutputStream(Files.newOutputStream(pcap));
        var header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        // magic with microsecond timestamps, version 2.4, no zone, no accuracy, a snapshot length of 65535
        header.putInt(0xA1B2C3D4).putShort((short) 2).putShort((short) 4).putInt(0).putInt(0).putInt(65535)
                .putInt(LINKTYPE_RAW);
        out.write(header.array());
        Files.writeString(sidecar, Intent.HEADER, StandardCharsets.UTF_8);
    }

    /// Opens a capture.
    ///
    /// @param directory the directory of the files, created when missing
    /// @param name      the stem of the files: `<name>.pcap` and `<name>.intent.tsv`
    /// @return the capture
    /// @throws IOException if the files cannot be created
    public static Capture open(Path directory, String name) throws IOException {
        Files.createDirectories(directory);
        return new Capture(name, directory.resolve(name + ".pcap"), directory.resolve(name + ".intent.tsv"));
    }

    /// {@return the default directory of captures: `target/wire`, or the `parley.wire.dir` property}
    public static Path directory() {
        return Path.of(System.getProperty("parley.wire.dir", "target/wire"));
    }

    /// {@return the capture's name}
    public String name() {
        return name;
    }

    /// {@return the pcap file}
    public Path pcap() {
        return pcap;
    }

    /// {@return the sidecar of intents}
    public Path sidecar() {
        return sidecar;
    }

    /// {@return the frames written so far}
    public synchronized int frames() {
        return frames;
    }

    /// Writes a UDP datagram.
    ///
    /// @param from    the source
    /// @param to      the destination
    /// @param nanos   the time of the record, in nanoseconds
    /// @param payload the datagram
    /// @return the record's frame number, as tshark counts them from 1
    /// @throws IOException if the file cannot be written
    public synchronized int udp(InetSocketAddress from, InetSocketAddress to, long nanos, byte[] payload)
            throws IOException {
        var udp = ByteBuffer.allocate(8 + payload.length);
        // the checksum is left zero, which RFC 768 lets IPv4 mean "none"; over IPv6 tshark reports it unverified
        udp.putShort((short) from.getPort()).putShort((short) to.getPort()).putShort((short) (8 + payload.length))
                .putShort((short) 0).put(payload);
        return record(nanos, ip(from, to, 17, udp.array()), payload);
    }

    /// Writes a plaintext SCTP packet as the payload of an IP packet of protocol 132.
    ///
    /// @param from   the source; its port is unused, the SCTP common header carries the ports
    /// @param to     the destination
    /// @param nanos  the time of the record, in nanoseconds
    /// @param packet the SCTP packet, common header first
    /// @return the record's frame number
    /// @throws IOException if the file cannot be written
    public synchronized int sctp(InetSocketAddress from, InetSocketAddress to, long nanos, byte[] packet)
            throws IOException {
        return record(nanos, ip(from, to, 132, packet), packet);
    }

    /// {@return a tap that writes every SCTP packet it is handed from `from` to `to`, stamped by `clock`}: a
    /// failure to write is kept and thrown by [#close()]
    ///
    /// @param from  the sender
    /// @param to    the receiver
    /// @param clock the time of the records, in nanoseconds
    public Consumer<byte[]> sctpTap(InetSocketAddress from, InetSocketAddress to, LongSupplier clock) {
        return packet -> {
            try {
                sctp(from, to, clock.getAsLong(), packet);
            } catch (IOException exception) {
                failure(exception);
            }
        };
    }

    /// {@return a tap that writes every UDP datagram it is handed, stamped by `clock`}
    ///
    /// @param clock the time of the records, in nanoseconds
    public Consumer<com.github.auties00.parley.net.MemoryNetworkStack.Sent> udpTap(LongSupplier clock) {
        return sent -> {
            try {
                udp(sent.from(), sent.to(), clock.getAsLong(), sent.bytes());
            } catch (IOException exception) {
                failure(exception);
            }
        };
    }

    private IOException failure;

    private synchronized void failure(IOException exception) {
        if (failure == null) {
            failure = exception;
        }
    }

    /// States an intended value: appends it to the sidecar at once.
    ///
    /// @param intent the intent
    /// @throws IOException if the sidecar cannot be written
    public synchronized void intend(Intent intent) throws IOException {
        intents.add(intent);
        Files.writeString(sidecar, intent.toLine() + "\n", StandardCharsets.UTF_8,
                java.nio.file.StandardOpenOption.APPEND);
    }

    /// {@return the intents stated so far}
    public synchronized List<Intent> intents() {
        return List.copyOf(intents);
    }

    /// {@return the bytes a frame carries above IP: the UDP datagram's payload, or the SCTP packet, as it was written}
    ///
    /// A rule that recomputes a value over the bytes on the wire (a message integrity code) reads them here, beside
    /// what tshark reads in the same frame.
    ///
    /// @param frame the frame number, from 1 as tshark counts
    /// @throws IndexOutOfBoundsException if no such frame was written
    public synchronized byte[] payload(int frame) {
        return payloads.get(frame - 1).clone();
    }

    private int record(long nanos, byte[] packet, byte[] payload) throws IOException {
        if (closed) {
            throw new IOException("the capture " + name + " is closed");
        }
        var micros = Math.max(0, nanos / 1_000);
        var header = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt((int) (micros / 1_000_000)).putInt((int) (micros % 1_000_000)).putInt(packet.length)
                .putInt(packet.length);
        out.write(header.array());
        out.write(packet);
        payloads.add(payload.clone());
        return ++frames;
    }

    /// {@return an IPv4 or IPv6 packet around `payload`}
    private static byte[] ip(InetSocketAddress from, InetSocketAddress to, int protocol, byte[] payload) {
        if (from.getAddress() instanceof Inet4Address && to.getAddress() instanceof Inet4Address) {
            var packet = ByteBuffer.allocate(20 + payload.length);
            packet.put((byte) 0x45).put((byte) 0).putShort((short) (20 + payload.length)).putShort((short) 0)
                    .putShort((short) 0x4000).put((byte) 64).put((byte) protocol).putShort((short) 0)
                    .put(from.getAddress().getAddress()).put(to.getAddress().getAddress());
            var sum = 0;
            for (var index = 0; index < 20; index += 2) {
                sum += (packet.get(index) & 0xFF) << 8 | packet.get(index + 1) & 0xFF;
            }
            sum = (sum >>> 16) + (sum & 0xFFFF);
            sum += sum >>> 16;
            packet.putShort(10, (short) ~sum);
            packet.position(20);
            packet.put(payload);
            return packet.array();
        }
        var packet = ByteBuffer.allocate(40 + payload.length);
        packet.putInt(0x60000000).putShort((short) payload.length).put((byte) protocol).put((byte) 64)
                .put(v6(from)).put(v6(to)).put(payload);
        return packet.array();
    }

    private static byte[] v6(InetSocketAddress address) {
        var bytes = address.getAddress().getAddress();
        if (bytes.length == 16) {
            return bytes;
        }
        var mapped = new byte[16];
        mapped[10] = (byte) 0xFF;
        mapped[11] = (byte) 0xFF;
        System.arraycopy(bytes, 0, mapped, 12, 4);
        return mapped;
    }

    /// Flushes and closes the pcap.
    ///
    /// @throws IOException if a tap or the close failed to write
    @Override
    public synchronized void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        out.close();
        if (failure != null) {
            throw failure;
        }
    }
}
