package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.CRC32C;

/// A [CustomRtpTransport] for tests that protects as a real one does without cryptography: it scrambles every byte
/// after the first eight (so the version, the packet type and the RTCP sender SSRC stay readable) and appends a
/// 4-byte CRC-32C tag, in place when the buffer is writable with room for the tag, from a copy otherwise; a packet
/// whose tag does not match is dropped and counted as an authentication failure.
final class TaggingRtpTransport implements CustomRtpTransport {
    /// The bytes protection appends.
    static final int TAG_LENGTH = 4;

    private static final byte SCRAMBLE = 0x5C;

    private final DatagramTransport path;
    private final Object lock = new Object();
    private final Set<Long> retired = new HashSet<>();
    private volatile PacketReceiver rtpReceiver = (_, _) -> { };
    private volatile PacketReceiver rtcpReceiver = (_, _) -> { };
    private volatile boolean closed;
    private final AtomicLong rtpSent = new AtomicLong();
    private final AtomicLong rtpBytesSent = new AtomicLong();
    private final AtomicLong rtcpSent = new AtomicLong();
    private final AtomicLong rtcpBytesSent = new AtomicLong();
    private final AtomicLong rtpReceived = new AtomicLong();
    private final AtomicLong rtpBytesReceived = new AtomicLong();
    private final AtomicLong rtcpReceived = new AtomicLong();
    private final AtomicLong rtcpBytesReceived = new AtomicLong();
    private final AtomicLong failures = new AtomicLong();
    private final AtomicLong malformed = new AtomicLong();
    private final AtomicLong unkeyed = new AtomicLong();

    TaggingRtpTransport(DatagramTransport path) {
        this.path = path;
        path.setReceiver(this::onDatagram);
    }

    @Override
    public void sendRtp(ByteBuffer plainRtp) throws IOException {
        checkLength(plainRtp, 12);
        checkSource(plainRtp.getInt(plainRtp.position() + 8) & 0xFFFFFFFFL);
        send(plainRtp, false, rtpSent, rtpBytesSent);
    }

    @Override
    public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
        checkLength(plainRtp, 12);
        checkSource(plainRtp.getInt(plainRtp.position() + 8) & 0xFFFFFFFFL);
        send(plainRtp, true, rtpSent, rtpBytesSent);
    }

    @Override
    public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
        checkLength(plainCompoundRtcp, 8);
        checkSource(plainCompoundRtcp.getInt(plainCompoundRtcp.position() + 4) & 0xFFFFFFFFL);
        send(plainCompoundRtcp, false, rtcpSent, rtcpBytesSent);
    }

    private static void checkLength(ByteBuffer packet, int minimum) {
        if (packet.remaining() < minimum) {
            throw new IllegalArgumentException("packet shorter than " + minimum + " bytes: " + packet.remaining());
        }
    }

    private void checkSource(long ssrc) throws IOException {
        if (closed) {
            throw new ClosedChannelException();
        }
        synchronized (lock) {
            if (retired.contains(ssrc)) {
                throw new IOException("SSRC " + ssrc + " is retired");
            }
        }
    }

    private void send(ByteBuffer plain, boolean retained, AtomicLong packets, AtomicLong bytes) throws IOException {
        var start = plain.position();
        var length = plain.remaining();
        ByteBuffer wire;
        if (!retained && !plain.isReadOnly() && plain.capacity() - plain.limit() >= TAG_LENGTH) {
            wire = plain.duplicate().limit(plain.limit() + TAG_LENGTH).position(start);
        } else {
            var copy = ByteBuffer.allocate(length + TAG_LENGTH);
            copy.put(0, plain, start, length);
            wire = copy;
        }
        var from = wire.position();
        for (var index = from + 8; index < from + length; index++) {
            wire.put(index, (byte) (wire.get(index) ^ SCRAMBLE));
        }
        var tag = tag(wire, from, length);
        wire.put(from + length, (byte) (tag >>> 24)).put(from + length + 1, (byte) (tag >>> 16))
                .put(from + length + 2, (byte) (tag >>> 8)).put(from + length + 3, (byte) tag);
        path.send(wire);
        packets.incrementAndGet();
        bytes.addAndGet(length + TAG_LENGTH);
    }

    private static int tag(ByteBuffer buffer, int from, int length) {
        var crc = new CRC32C();
        crc.update(buffer.duplicate().limit(from + length).position(from));
        return (int) crc.getValue();
    }

    private void onDatagram(ByteBuffer datagram, long arrivalNanos) {
        if (closed) {
            unkeyed.incrementAndGet();
            return;
        }
        var buffer = datagram.isReadOnly() ? ByteBuffer.allocate(datagram.remaining()).put(datagram.duplicate()).flip()
                : datagram;
        var from = buffer.position();
        var length = buffer.remaining() - TAG_LENGTH;
        if (length < 8) {
            malformed.incrementAndGet();
            return;
        }
        var expected = (buffer.get(from + length) & 0xFF) << 24 | (buffer.get(from + length + 1) & 0xFF) << 16
                | (buffer.get(from + length + 2) & 0xFF) << 8 | buffer.get(from + length + 3) & 0xFF;
        if (tag(buffer, from, length) != expected) {
            failures.incrementAndGet();
            return;
        }
        for (var index = from + 8; index < from + length; index++) {
            buffer.put(index, (byte) (buffer.get(index) ^ SCRAMBLE));
        }
        buffer.limit(from + length);
        var type = buffer.get(from + 1) & 0xFF;
        if (type >= 192 && type <= 223) {
            rtcpReceived.incrementAndGet();
            rtcpBytesReceived.addAndGet(length + TAG_LENGTH);
            rtcpReceiver.receive(buffer, arrivalNanos);
        } else {
            rtpReceived.incrementAndGet();
            rtpBytesReceived.addAndGet(length + TAG_LENGTH);
            rtpReceiver.receive(buffer, arrivalNanos);
        }
    }

    @Override
    public void setRtpReceiver(PacketReceiver receiver) {
        this.rtpReceiver = receiver;
    }

    @Override
    public void setRtcpReceiver(PacketReceiver receiver) {
        this.rtcpReceiver = receiver;
    }

    @Override
    public void retireSendSource(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("ssrc must be an unsigned 32-bit value: " + ssrc);
        }
        synchronized (lock) {
            retired.add(ssrc);
        }
    }

    @Override
    public int protectionOverhead() {
        return TAG_LENGTH;
    }

    @Override
    public RtpTransportStatistics statistics() {
        return new RtpTransportStatistics(Optional.empty(), rtpSent.get(), rtpBytesSent.get(), rtcpSent.get(),
                rtcpBytesSent.get(), rtpReceived.get(), rtpBytesReceived.get(), rtcpReceived.get(),
                rtcpBytesReceived.get(), failures.get(), 0, malformed.get(), unkeyed.get());
    }

    @Override
    public void close() {
        closed = true;
    }
}
