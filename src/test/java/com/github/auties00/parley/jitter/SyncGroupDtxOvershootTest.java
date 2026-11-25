package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.session.NtpRtpMapping;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// One sender's Opus audio (discontinuous transmission) and VP8 video in one [SyncGroup]; the audio takes 40 ms to
/// arrive and the video 300 ms, every path constant, nothing lost. The speaker is silent for the first 10 s: the audio
/// carries a one-byte DTX packet every 400 ms and cannot grow its delay while silent, so the extra delay the group asks
/// of it must converge to the 260 ms difference rather than grow at every update, and the speech that follows must
/// play aligned with the video.
@DisplayName("SyncGroup while the audio is silent")
class SyncGroupDtxOvershootTest {
    private static final Instant CAPTURE = Instant.parse("2026-12-01T10:00:00Z");

    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final MonotonicClock clock = now::get;

    @Test
    @DisplayName("keeps audio and video aligned when the speech starts after a silence")
    void alignedAfterSilence() {
        var start = now.get();
        var audio = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var videoFormat = PayloadFormat.of(Codec.vp8());
        var video = VideoFrameAssembler.create(videoFormat, VideoAssemblerConfig.defaults().withClock(clock),
                FeedbackSink.NONE);
        // Both streams' RTP timestamp 0 was captured at CAPTURE, at the clock's `start`
        audio.setSenderClock(new NtpRtpMapping(NtpTime.fromInstant(CAPTURE), 0, 48000, start));
        video.setSenderClock(new NtpRtpMapping(NtpTime.fromInstant(CAPTURE), 0, 90000, start));
        var group = SyncGroup.create();
        group.add(audio);
        group.add(video);
        var arrivals = new TreeMap<Long, List<Runnable>>();
        // Audio: DTX for 10 s (a packet every 400 ms), then speech for 6 s, its first packet with the marker bit
        var sequence = 0;
        for (var tick = 0; tick < 800; tick++) {
            var speech = tick >= 500;
            if (!speech && tick % 20 != 0) {
                continue;
            }
            byte[] payload;
            if (speech) {
                payload = new byte[40];
                payload[0] = 0x48;
            } else {
                payload = new byte[]{0x48};
            }
            var packet = TestPackets.packet(111, tick == 0 || tick == 500, sequence++, tick * 960L,
                    ByteBuffer.wrap(payload));
            arrivals.computeIfAbsent(start + tick * 20_000_000L + 40_000_000L, key -> new ArrayList<>())
                    .add(() -> audio.insert(packet, now.get()));
        }
        // Video: 30 frames a second for 16 s, a key frame every second
        var packetizer = videoFormat.packetizer(PacketizerConfig.defaults());
        var videoSequence = 5000;
        for (var picture = 0; picture < 480; picture++) {
            var key = picture % 30 == 0;
            var data = new byte[300];
            data[0] = (byte) (key ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), picture * 3000L, key)
                    .withMetadata(Vp8FrameMetadata.none().withPictureId(picture));
            var payloads = packetizer.packetize(frame);
            List<RtpPacket> packets = TestPackets.packets(payloads, 96, videoSequence, frame.rtpTimestamp());
            videoSequence += payloads.size();
            arrivals.computeIfAbsent(start + picture * 100_000_000L / 3 + 300_000_000L, key2 -> new ArrayList<>())
                    .add(() -> packets.forEach(packet -> video.insert(packet, now.get())));
        }
        // The delay from capture to playout of the last speech frame and video frame handed out
        var audioDelay = -1L;
        var videoDelay = -1L;
        var worst = 0L;
        var extraAtSpeech = -1L;
        while (now.get() < start + 16_000_000_000L) {
            var due = arrivals.headMap(now.get(), true);
            due.values().forEach(list -> list.forEach(Runnable::run));
            due.clear();
            Optional<AudioPlayout> outcome;
            while ((outcome = audio.poll()).isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Frame(var frame, var duration) && frame.size() > 1) {
                    audioDelay = delayOf(frame, start);
                }
            }
            Optional<EncodedFrame> frame;
            while ((frame = video.poll()).isPresent()) {
                videoDelay = delayOf(frame.get(), start);
            }
            var elapsed = now.get() - start;
            if (elapsed == 10_000_000_000L) {
                extraAtSpeech = group.delayOf(audio).toMillis();
            }
            // Over the first 3 s of speech
            if (elapsed >= 10_000_000_000L && elapsed < 13_000_000_000L && audioDelay >= 0) {
                worst = Math.max(worst, Math.abs(audioDelay - videoDelay));
            }
            now.addAndGet(1_000_000L);
        }
        assertTrue(worst <= 100_000_000L, "in the first 3 s of speech audio and video played up to "
                + worst / 1_000_000 + " ms apart; the group asked the audio for " + extraAtSpeech + " ms of extra "
                + "delay as the speech started, for a 260 ms difference between the paths");
        assertTrue(extraAtSpeech >= 180 && extraAtSpeech <= 340, "the group asked the audio for " + extraAtSpeech
                + " ms of extra delay after 10 s of silence, for a 260 ms difference between the paths");
        audio.close();
        video.close();
    }

    /// {@return the time from a frame's capture to now, in nanoseconds; CAPTURE is at the clock's `start`}
    private long delayOf(EncodedFrame frame, long start) {
        var sinceCapture = Duration.between(CAPTURE, frame.captureTime().orElseThrow()).toNanos();
        return now.get() - start - sinceCapture;
    }
}
