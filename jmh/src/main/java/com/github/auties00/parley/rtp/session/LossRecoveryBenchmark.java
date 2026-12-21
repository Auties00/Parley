package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.transport.CustomRtpTransport;
import com.github.auties00.parley.transport.RtpTransportStatistics;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The loss recovery extension points through two RTP sessions over an in-memory transport that loses packets, on
/// one thread, each with a custom implementation. With `-prof gc`, the allocation per operation is the allocation per
/// frame of the whole path, the recovery of its lost packet included.
///
/// - `customFec`: a five-packet video frame protected by a custom [FecScheme], an XOR parity packet per frame on a
///   repair SSRC of its own; the second packet of each frame is lost and rebuilt by the receiver's decoder.
/// - `redSelector`: an audio frame in RED whose [RedundancySelector] repeats the two newest frames while the peer
///   reports loss; every fifth packet is lost and recovered from the redundancy of the next one.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class LossRecoveryBenchmark {
    @Param({"customFec", "redSelector"})
    public String point;

    /// A synchronous in-memory transport that loses the packets of the media SSRC its predicate names.
    static final class LossyTransport implements CustomRtpTransport {
        LossyTransport peer;
        /// The media SSRC whose packets may be lost.
        long mediaSsrc;
        /// Loses the packet of the media SSRC sent when the count of them, from zero, modulo this is `lostIndex`.
        int period;
        int lostIndex;
        private long mediaSent;
        private PacketReceiver rtpReceiver = (_, _) -> { };
        private PacketReceiver rtcpReceiver = (_, _) -> { };
        private long sent;

        @Override
        public void sendRtp(ByteBuffer plainRtp) {
            if ((plainRtp.getInt(plainRtp.position() + 8) & 0xFFFFFFFFL) == mediaSsrc && period > 0
                    && mediaSent++ % period == lostIndex) {
                return;
            }
            sent++;
            peer.rtpReceiver.receive(plainRtp, 0);
        }

        @Override
        public void sendRetainedRtp(ByteBuffer plainRtp) {
            sendRtp(plainRtp);
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            peer.rtcpReceiver.receive(plainCompoundRtcp, 0);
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
            return new RtpTransportStatistics(Optional.empty(), sent, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        }

        @Override
        public void close() {
        }
    }

    /// The selector of `redSelector`: the two newest frames while the peer reports loss, none on a clean path.
    static final class ByLoss implements RedundancySelector {
        int fractionLost;

        @Override
        public void onReceptionReport(int fractionLost, long rttNanos) {
            this.fractionLost = fractionLost;
        }

        @Override
        public Choice select(int age, long timestampOffset, int length, int room) {
            var frames = fractionLost == 0 ? 0 : fractionLost <= 13 ? 1 : 2;
            return age < frames ? Choice.REPEAT : Choice.STOP;
        }
    }

    private static final long MEDIA_SSRC = 0x11223344L;

    private RtpSession sender;
    private RtpSession receiver;
    private RtpSendStream stream;
    private RtpReceiveStream receiveStream;
    private final List<ByteBuffer> payloads = new ArrayList<>();
    private long timestamp;
    private long received;
    private long now = 1_000_000_000L;

    @Setup
    public void setup() {
        var left = new LossyTransport();
        var right = new LossyTransport();
        left.peer = right;
        right.peer = left;
        left.mediaSsrc = MEDIA_SSRC;
        sender = RtpSession.builder(left).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x1000).cname("sender").collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
        receiver = RtpSession.builder(right).clock(() -> now).manualTimers().random(new SplittableRandom(2))
                .localSsrc(0x2000).cname("receiver").build();
        var random = new SplittableRandom(3);
        if (point.equals("customFec")) {
            left.period = 5;
            left.lostIndex = 1;
            stream = sender.createSendStream(SendStreamConfig.bySsrc(MEDIA_SSRC, 96, 90_000)
                    .fec(new FecConfig.Custom(120, 0x55667788L, 100, new XorParityScheme())).build());
            receiveStream = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(MEDIA_SSRC, 96, 90_000)
                    .fec(new FecConfig.Custom(120, 0x55667788L, 0, new XorParityScheme())).build());
            for (var index = 0; index < 5; index++) {
                var payload = new byte[1000];
                random.nextBytes(payload);
                payloads.add(ByteBuffer.wrap(payload));
            }
        } else {
            left.period = 5;
            left.lostIndex = 2;
            var selector = new ByLoss();
            selector.onReceptionReport(26, -1);
            stream = sender.createSendStream(SendStreamConfig.bySsrc(MEDIA_SSRC, 111, 48_000)
                    .red(new RedConfig(63, 2).withSelectorFactory(() -> selector)).build());
            receiveStream = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(MEDIA_SSRC, 111, 48_000)
                    .redPayloadType(63).build());
            var payload = new byte[60];
            random.nextBytes(payload);
            payloads.add(ByteBuffer.wrap(payload));
        }
        receiveStream.setPacketReceiver(_ -> received++);
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
        if (receiveStream.statistics().packetsRecovered() == 0) {
            throw new IllegalStateException("no packet was recovered");
        }
    }

    /// Sends one frame through both sessions, losing one packet in the `customFec` case and one in five in the
    /// `redSelector` case.
    @Benchmark
    public long sendReceive() throws IOException {
        if (payloads.size() == 1) {
            now += 20_000_000L;
            timestamp += 960;
            stream.send(List.of(new PacketizedPayload(payloads.getFirst().duplicate(), true, Map.of())),
                    timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.AUDIO);
        } else {
            now += 33_000_000L;
            timestamp += 3000;
            var frame = new ArrayList<PacketizedPayload>(payloads.size());
            for (var index = 0; index < payloads.size(); index++) {
                frame.add(new PacketizedPayload(payloads.get(index).duplicate(), index == payloads.size() - 1,
                        Map.of()));
            }
            stream.send(frame, timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.VIDEO);
        }
        return received;
    }
}
