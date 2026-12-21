package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.cc.AimdRateController;
import com.github.auties00.parley.cc.AlrDetector;
import com.github.auties00.parley.cc.BandwidthUsage;
import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CustomCongestionController;
import com.github.auties00.parley.cc.InterArrival;
import com.github.auties00.parley.cc.LossBasedController;
import com.github.auties00.parley.cc.Pacer;
import com.github.auties00.parley.cc.TargetBitrate;
import com.github.auties00.parley.cc.TrendlineEstimator;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/// A congestion controller of the application's own, built from the exported estimator blocks on a pacer from
/// [Pacer#builder], inside an RTP session that created it from a factory, on one thread with nothing timed beside
/// it: `sendReceive` sends one audio packet through the sender's session, the controller's pacer (inline, on the
/// sending thread), the controller's per-packet bookkeeping and a synchronous in-memory transport into the receiving
/// session; `bufferLevel` reports one send buffer level, which drives the controller's delay estimator, to the
/// controller.
///
/// With `-prof gc` the allocation per operation is the allocation per packet of the whole path, and with
/// `-prof com.github.auties00.parley.jmh.ThreadParkProfiler` the parks per operation are the hand-offs to the pacer's
/// thread, which inline audio never makes.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class CustomCongestionControllerBenchmark {
    private static final HeaderExtensionMap EXTENSIONS =
            HeaderExtensionMap.of(Map.of(4, HeaderExtensionUris.TRANSPORT_WIDE_CC));

    /// The controller under measurement: per-packet bookkeeping in primitive arrays, the exported delay and loss
    /// estimators, and a pacer it drives only when its target changes.
    static final class BlockController implements CustomCongestionController {
        private static final int RING = 1 << 16;
        private final CongestionConfig config;
        private final Pacer pacer;
        private final ReentrantLock lock = new ReentrantLock();
        private final InterArrival interArrival = new InterArrival();
        private final TrendlineEstimator trendline = new TrendlineEstimator();
        private final AimdRateController delay;
        private final LossBasedController loss;
        private final AlrDetector alr;
        private final long[] sendNanos = new long[RING];
        private final int[] sizes = new int[RING];
        private TargetBitrate target;
        private long bytesInFlight;
        private long lastLevelNanos = Long.MIN_VALUE;
        private long lastLevel;

        BlockController(CongestionConfig config) {
            this.config = config;
            this.pacer = Pacer.builder(config.clock(), config.threadFactory())
                    .pacingRate((long) (config.startBitrateBps() * config.pacingFactor()))
                    .failureListener(config.failureListener())
                    .build();
            this.delay = new AimdRateController(config.minBitrateBps(), config.startBitrateBps(),
                    config.maxBitrateBps());
            this.loss = new LossBasedController(config.minBitrateBps(), config.startBitrateBps(),
                    config.maxBitrateBps());
            this.alr = new AlrDetector(config.startBitrateBps());
            this.target = new TargetBitrate(config.startBitrateBps(), config.startBitrateBps(), 0,
                    Duration.ofMillis(100), config.clock().nanos());
        }

        @Override
        public Pacer pacer() {
            return pacer;
        }

        @Override
        public TargetBitrate currentTarget() {
            lock.lock();
            try {
                return target;
            } finally {
                lock.unlock();
            }
        }

        @Override
        public long bytesInFlight() {
            lock.lock();
            try {
                return bytesInFlight;
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void setMaxBitrate(long maxBitrateBps) {
            lock.lock();
            try {
                delay.setMaxBitrate(maxBitrateBps);
                loss.setMaxBitrate(maxBitrateBps);
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void onRouteChanged() {
            lock.lock();
            try {
                interArrival.reset();
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void onPacketSent(SentPacket packet) {
            var probe = Pacer.currentProbe() != null;
            lock.lock();
            try {
                alr.onBytesSent(packet.size(), packet.sendNanos());
                if (packet.hasTransportSequence() && !probe) {
                    sendNanos[packet.transportSequence()] = packet.sendNanos();
                    sizes[packet.transportSequence()] = packet.size();
                    bytesInFlight += packet.size();
                }
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
        }

        @Override
        public void onRemb(Remb remb, long arrivalNanos) {
        }

        @Override
        public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
        }

        /// Treats the send buffer as the bottleneck queue: the level's growth between two reports, read as
        /// queueing delay at the target rate, feeds the delay estimator.
        @Override
        public void onSendBufferLevel(long bytes, long nanos) {
            lock.lock();
            try {
                if (lastLevelNanos != Long.MIN_VALUE) {
                    var queueNanos = (bytes - lastLevel) * 8_000_000_000L / Math.max(1, target.bitsPerSecond());
                    var spacing = nanos - lastLevelNanos;
                    var usage = trendline.update(spacing, spacing + queueNanos, nanos);
                    if (usage == BandwidthUsage.OVERUSING) {
                        delay.update(usage, 100_000_000L, nanos);
                    }
                }
                lastLevel = bytes;
                lastLevelNanos = nanos;
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void close() {
            pacer.close();
        }
    }

    /// A synchronous in-memory transport that hands every packet to its peer on the sending thread.
    static final class LoopTransport implements com.github.auties00.parley.transport.CustomRtpTransport {
        LoopTransport peer;
        private com.github.auties00.parley.net.PacketReceiver rtpReceiver = (_, _) -> {
        };
        private com.github.auties00.parley.net.PacketReceiver rtcpReceiver = (_, _) -> {
        };
        long now;

        @Override
        public void sendRtp(ByteBuffer plainRtp) {
            peer.rtpReceiver.receive(plainRtp, now);
        }

        @Override
        public void sendRetainedRtp(ByteBuffer plainRtp) {
            peer.rtpReceiver.receive(plainRtp.duplicate(), now);
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            peer.rtcpReceiver.receive(plainCompoundRtcp, now);
        }

        @Override
        public void setRtpReceiver(com.github.auties00.parley.net.PacketReceiver receiver) {
            this.rtpReceiver = receiver;
        }

        @Override
        public void setRtcpReceiver(com.github.auties00.parley.net.PacketReceiver receiver) {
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
        public com.github.auties00.parley.transport.RtpTransportStatistics statistics() {
            return new com.github.auties00.parley.transport.RtpTransportStatistics(java.util.Optional.empty(), 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        }

        @Override
        public void close() {
        }
    }

    private long now = 1_000_000_000L;
    private RtpSession sender;
    private RtpSession receiver;
    private RtpSendStream stream;
    private BlockController controller;
    private List<PacketizedPayload> payloads;
    private long timestamp;
    private long received;
    private long level;

    @Setup
    public void setup() {
        var left = new LoopTransport();
        var right = new LoopTransport();
        left.peer = right;
        right.peer = left;
        sender = RtpSession.builder(left).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x1000).cname("sender")
                .congestionController(config -> controller = new BlockController(config),
                        CongestionConfig.defaults().withThreadFactory(
                                Thread.ofPlatform().daemon().name("bench-pacer-", 0).factory()))
                .build();
        receiver = RtpSession.builder(right).clock(() -> now).manualTimers().random(new SplittableRandom(2))
                .localSsrc(0x2000).cname("receiver").extensions(EXTENSIONS).build();
        stream = sender.createSendStream(SendStreamConfig.bySsrc(0x11223344L, 111, 48_000).extensions(EXTENSIONS)
                .build());
        receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(0x11223344L, 111, 48_000).extensions(EXTENSIONS)
                .build()).setPacketReceiver(_ -> received++);
        var data = new byte[160];
        new SplittableRandom(3).nextBytes(data);
        payloads = List.of(new PacketizedPayload(ByteBuffer.wrap(data), true, Map.of()));
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
    }

    /// Sends one audio packet through the controller's pacer and both sessions.
    @Benchmark
    public long sendReceive() throws IOException {
        now += 20_000_000L;
        timestamp += 960;
        stream.send(payloads, timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.AUDIO);
        return received;
    }

    /// Reports one send buffer level to the controller, which runs its delay estimator on it.
    @Benchmark
    public long bufferLevel() {
        now += 5_000_000L;
        level = (level + 1_200) % 48_000;
        controller.onSendBufferLevel(level, now);
        return level;
    }
}
