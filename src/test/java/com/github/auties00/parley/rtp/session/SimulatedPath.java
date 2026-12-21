package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.transport.CustomRtpTransport;
import com.github.auties00.parley.transport.RtpTransportStatistics;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.PriorityQueue;

/// Two RTP transports joined by a simulated path on a manual clock: the forward direction, from [#sender] to
/// [#receiver], runs RTP through a FIFO bottleneck of a set capacity, so a sender above it builds a queue and later
/// packets arrive later; RTCP and the reverse direction see only the propagation delay. Nothing arrives before the
/// test calls [#deliverDue()], which hands every datagram due by the clock's time to its receiver, stamped with its
/// arrival time.
final class SimulatedPath {
    /// The one-way propagation delay: 20 ms.
    static final long PROPAGATION_NANOS = 20_000_000L;

    final TestNetwork.ManualClock clock = new TestNetwork.ManualClock();
    final End sender = new End(true);
    final End receiver = new End(false);
    private final PriorityQueue<Flight> flights = new PriorityQueue<>((left, right) ->
            left.arrivalNanos() != right.arrivalNanos() ? Long.compare(left.arrivalNanos(), right.arrivalNanos())
                    : Long.compare(left.order(), right.order()));
    private final long capacityBps;
    private long freeAtNanos;
    private long order;

    /// Creates a path whose forward RTP direction carries `capacityBps`.
    SimulatedPath(long capacityBps) {
        this.capacityBps = capacityBps;
    }

    private record Flight(long arrivalNanos, long order, End to, byte[] bytes, boolean rtcp) {
    }

    /// Hands every datagram due by now to its receiver, in arrival order.
    void deliverDue() {
        while (!flights.isEmpty() && flights.peek().arrivalNanos() <= clock.nanos()) {
            var flight = flights.poll();
            var buffer = ByteBuffer.wrap(flight.bytes());
            (flight.rtcp() ? flight.to().rtcpReceiver : flight.to().rtpReceiver).receive(buffer, flight.arrivalNanos());
        }
    }

    /// Advances the clock by `millis`, delivering what falls due on the way, one millisecond at a time.
    void advance(long millis) {
        for (var step = 0; step < millis; step++) {
            clock.advanceMillis(1);
            deliverDue();
        }
    }

    private void send(End from, ByteBuffer packet, boolean rtcp) {
        var bytes = new byte[packet.remaining()];
        packet.duplicate().get(bytes);
        var now = clock.nanos();
        long arrival;
        if (from.forward && !rtcp) {
            var departure = Math.max(now, freeAtNanos) + bytes.length * 8L * 1_000_000_000L / capacityBps;
            freeAtNanos = departure;
            arrival = departure + PROPAGATION_NANOS;
        } else {
            arrival = now + PROPAGATION_NANOS;
        }
        flights.add(new Flight(arrival, order++, from == sender ? receiver : sender, bytes, rtcp));
    }

    /// One end of the path.
    final class End implements CustomRtpTransport {
        private final boolean forward;
        PacketReceiver rtpReceiver = (_, _) -> {
        };
        PacketReceiver rtcpReceiver = (_, _) -> {
        };
        long sentRtp;

        End(boolean forward) {
            this.forward = forward;
        }

        @Override
        public void sendRtp(ByteBuffer plainRtp) {
            sentRtp++;
            send(this, plainRtp, false);
        }

        @Override
        public void sendRetainedRtp(ByteBuffer plainRtp) {
            sendRtp(plainRtp);
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            send(this, plainCompoundRtcp, true);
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
        }

        @Override
        public int protectionOverhead() {
            return 0;
        }

        @Override
        public RtpTransportStatistics statistics() {
            return new RtpTransportStatistics(Optional.empty(), sentRtp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        }

        @Override
        public void close() {
        }
    }
}
