package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the cap an Opus encoding's target takes from the peer's format: RFC 7587 section 7.1 forbids sending above
/// the peer's `maxaveragebitrate`, and without one the Opus maximum of 510 kbit/s applies (section 6.1) to an encoding
/// with a `maxBitrate` and 32 kbit/s per channel to one without. The start estimate is set far above all of them, so
/// the congestion controller alone would tell the encoder more.
@DisplayName("Opus bitrate cap")
class OpusBitrateCapTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("keeps an Opus target, its event and its statistic at or below the peer's maxaveragebitrate")
    void maxAverageBitrate() throws Exception {
        var targets = run(sdp -> addOpusParameter(sdp, "maxaveragebitrate=20000"), OptionalLong.empty());
        assertTrue(targets.accessor() <= 20_000, "accessor target " + targets.accessor());
        assertTrue(targets.highestEvent() <= 20_000, "event target " + targets.highestEvent());
        assertTrue(targets.statistic().orElseThrow() <= 20_000, "statistic target " + targets.statistic());
        assertTrue(targets.accessor() >= 6_000, "accessor target " + targets.accessor());
    }

    @Test
    @DisplayName("keeps the Opus target of an encoding with a maxBitrate at or below 510 kbit/s when the peer names "
            + "no maxaveragebitrate")
    void opusMaximum() throws Exception {
        var targets = run(UnaryOperator.identity(), OptionalLong.of(2_000_000));
        assertTrue(targets.accessor() <= TransportBackend.OPUS_MAX_BITRATE, "accessor target " + targets.accessor());
        assertTrue(targets.highestEvent() <= TransportBackend.OPUS_MAX_BITRATE,
                "event target " + targets.highestEvent());
        // the cap binds: the 2 Mbit/s estimate leaves the encoder the whole 510 kbit/s
        assertTrue(targets.accessor() > TransportBackend.OPUS_MAX_BITRATE / 2, "accessor target " + targets.accessor());
    }

    @Test
    @DisplayName("tells an Opus encoding without a maxBitrate 32 kbit/s when the peer names no maxaveragebitrate, "
            + "and 64 kbit/s when its format asks for stereo")
    void opusDefault() throws Exception {
        var mono = run(UnaryOperator.identity(), OptionalLong.empty());
        assertTrue(mono.accessor() <= 32_000 && mono.accessor() > 24_000, "accessor target " + mono.accessor());
        assertTrue(mono.highestEvent() <= 32_000, "event target " + mono.highestEvent());
        assertTrue(mono.statistic().orElseThrow() <= 32_000, "statistic target " + mono.statistic());
        var stereo = run(sdp -> addOpusParameter(sdp, "stereo=1"), OptionalLong.empty());
        assertTrue(stereo.accessor() <= 64_000 && stereo.accessor() > 48_000, "accessor target " + stereo.accessor());
        assertTrue(stereo.highestEvent() <= 64_000, "event target " + stereo.highestEvent());
    }

    /// The targets an audio track was told.
    private record Targets(long accessor, long highestEvent, OptionalLong statistic) {
    }

    /// {@return the targets of an audio track, its encoding capped at `maxBitrate` when present, sent to a peer whose
    /// answer `rewrite` changes}
    private static Targets run(UnaryOperator<String> rewrite, OptionalLong maxBitrate) throws Exception {
        try (var a = connection(); var b = connection()) {
            var track = LocalTrack.audio("mic");
            var events = track.events();
            var sender = a.addTrack(track);
            if (maxBitrate.isPresent()) {
                var parameters = sender.getParameters();
                sender.setParameters(parameters.withEncodings(List.of(
                        parameters.encodings().getFirst().withMaxBitrate(maxBitrate.getAsLong()))));
            }
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            var answer = b.localDescription().orElseThrow();
            a.setRemoteDescription(JsepDescription.answer(rewrite.apply(answer.sdp())));
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var frame = 0;
            var highest = 0L;
            var start = System.nanoTime();
            for (var index = 0; index < 100; index++) {
                track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(40), frame++ * 960L, false));
                for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
                    if (event.get() instanceof LocalTrackEvent.TargetBitrateChanged(var ignored, var bps)) {
                        highest = Math.max(highest, bps);
                    }
                }
                var wait = start + (index + 1) * 20_000_000L - System.nanoTime();
                if (wait > 0) {
                    Thread.sleep(Duration.ofNanos(wait));
                }
            }
            var accessor = track.targetBitrate().orElseThrow();
            var statistic = a.getStats().all(OutboundRtpStreamStats.class).getFirst().targetBitrate();
            events.close();
            return new Targets(accessor, highest, statistic);
        }
    }

    /// {@return the SDP with `parameter` appended to the format parameters of its Opus payload type}
    private static String addOpusParameter(String sdp, String parameter) {
        var lines = sdp.split("\r\n");
        Optional<String> payloadType = Optional.empty();
        for (var line : lines) {
            if (line.toLowerCase().startsWith("a=rtpmap:") && line.toLowerCase().contains(" opus/48000")) {
                payloadType = Optional.of(line.substring("a=rtpmap:".length(), line.indexOf(' ')));
            }
        }
        var prefix = "a=fmtp:" + payloadType.orElseThrow() + " ";
        var result = new StringBuilder();
        var found = false;
        for (var line : lines) {
            if (line.startsWith(prefix)) {
                line = line + ";" + parameter;
                found = true;
            }
            result.append(line).append("\r\n");
        }
        assertTrue(found, "the answer has no Opus a=fmtp line");
        return result.toString();
    }

    /// {@return a loopback connection whose congestion controller starts at 2 Mbit/s}
    private static PeerConnection connection() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .bitrates(new Bitrates(30_000, 2_000_000, 10_000_000))
                .build());
    }
}
