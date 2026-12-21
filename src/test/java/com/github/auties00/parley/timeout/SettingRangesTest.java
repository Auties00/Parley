package com.github.auties00.parley.timeout;

import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.rtp.session.KeyFrameEscalationPolicy;
import com.github.auties00.parley.rtp.session.NackPolicy;
import com.github.auties00.parley.rtp.session.ReceiveStreamConfig;
import com.github.auties00.parley.rtp.session.RetransmissionPolicy;
import com.github.auties00.parley.rtp.session.RtcpConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;

import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Every timing setting of a configuration record accepts [Timeouts#MAX_SETTING] and rejects anything longer, such as
/// `ChronoUnit.FOREVER.getDuration()`, when the record is built rather than with an `ArithmeticException` once the
/// component that reads it runs.
@DisplayName("timing setting ranges")
class SettingRangesTest {
    private static final Duration FOREVER = ChronoUnit.FOREVER.getDuration();

    private static final DtlsCertificate CERTIFICATE = DtlsCertificate.generateEcdsa();

    /// Each setting by name, as a function from the value to the act of building a record that holds it.
    private static Map<String, Function<Duration, Executable>> settings() {
        return Map.ofEntries(
                Map.entry("AudioPlayoutConfig.maximumDelay",
                        value -> () -> AudioPlayoutConfig.defaults().withDelayRange(Duration.ZERO, value)),
                Map.entry("AudioPlayoutConfig.minimumDelay",
                        value -> () -> AudioPlayoutConfig.defaults().withDelayRange(value, value)),
                Map.entry("AudioPlayoutConfig.defaultFrameDuration", value -> () -> {
                    var defaults = AudioPlayoutConfig.defaults();
                    new AudioPlayoutConfig(defaults.clock(), defaults.minimumDelay(), defaults.maximumDelay(),
                            defaults.jitterBufferTarget(), value, defaults.maxPackets(), defaults.depacketizer(),
                            defaults.delayPolicy(), defaults.fecLookahead());
                }),
                Map.entry("VideoAssemblerConfig.maximumWait",
                        value -> () -> VideoAssemblerConfig.defaults().withWaitRange(Duration.ZERO, value)),
                Map.entry("VideoAssemblerConfig.maximumPlayoutDelay",
                        value -> () -> VideoAssemblerConfig.defaults().withMaximumPlayoutDelay(value)),
                Map.entry("VideoAssemblerConfig.initialRtt", value -> () -> video(value, null)),
                Map.entry("VideoAssemblerConfig.keyFrameRequestInterval", value -> () -> video(null, value)),
                Map.entry("CongestionConfig.maxQueueTime",
                        value -> () -> CongestionConfig.defaults().withMaxQueueTime(value)),
                Map.entry("DtlsConfig.initialRetransmit",
                        value -> () -> DtlsConfig.of(CERTIFICATE).withInitialRetransmit(value)),
                Map.entry("RtcpConfig.minimumInterval",
                        value -> () -> new RtcpConfig(true, true, true, value, Duration.ZERO, 2_000_000)),
                Map.entry("RtcpConfig.trrInterval",
                        value -> () -> new RtcpConfig(true, true, true, Duration.ofSeconds(1), value, 2_000_000)),
                Map.entry("ReceiveStreamConfig.reorderDelay",
                        value -> () -> ReceiveStreamConfig.builder(111, 48_000).reorderDelay(value).build()),
                Map.entry("RetransmissionPolicy.historyLength",
                        value -> () -> RetransmissionPolicy.DEFAULT.withHistoryLength(value)),
                Map.entry("NackPolicy.reorderTolerance",
                        value -> () -> NackPolicy.DEFAULT.withReorderTolerance(value)),
                Map.entry("KeyFrameEscalationPolicy.minInterval",
                        value -> () -> KeyFrameEscalationPolicy.DEFAULT.withMinInterval(value)));
    }

    /// {@return the default video settings with another initial round trip or key frame request interval}
    private static VideoAssemblerConfig video(Duration initialRtt, Duration keyFrameRequestInterval) {
        var defaults = VideoAssemblerConfig.defaults();
        return new VideoAssemblerConfig(defaults.clock(), defaults.retransmissions(),
                initialRtt == null ? defaults.initialRtt() : initialRtt, defaults.minimumWait(),
                defaults.maximumWait(),
                keyFrameRequestInterval == null ? defaults.keyFrameRequestInterval() : keyFrameRequestInterval,
                defaults.maxRetransmissionRequests(), defaults.maxPackets(), defaults.depacketizer(),
                defaults.maximumPlayoutDelay());
    }

    @TestFactory
    @DisplayName("each setting accepts one day and rejects anything longer when the record is built")
    List<DynamicTest> ranges() {
        return settings().entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
                    assertDoesNotThrow(entry.getValue().apply(Timeouts.MAX_SETTING));
                    assertThrows(IllegalArgumentException.class,
                            entry.getValue().apply(Timeouts.MAX_SETTING.plusNanos(1)));
                    assertThrows(IllegalArgumentException.class, entry.getValue().apply(FOREVER));
                }))
                .toList();
    }
}
