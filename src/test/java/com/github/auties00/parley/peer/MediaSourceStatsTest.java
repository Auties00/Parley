package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.GenericFrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.stats.MediaSourceStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The `media-source` statistics a local track measures from what the application writes, on a hand-advanced
/// connection clock.
@DisplayName("media-source statistics")
class MediaSourceStatsTest {
    /// {@return an audio frame of 20 ms at 48 kHz, `index` frames in, at `dbov` -dBov}
    private static EncodedFrame audio(int index, int dbov) {
        return EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(10), index * 960L, false)
                .withMetadata(AudioFrameMetadata.ofLevel(dbov, true));
    }

    /// {@return the media source statistics of `track` in the report of `pc`}
    private static MediaSourceStats source(PeerConnection pc, LocalTrack track) {
        return sources(pc).stream().filter(stats -> stats.trackIdentifier().equals(track.id())).findFirst()
                .orElseThrow(() -> new AssertionError("no media source for " + track.id() + ": " + sources(pc)));
    }

    /// {@return the media source statistics in the report of `pc`}
    private static List<MediaSourceStats> sources(PeerConnection pc) {
        return pc.getStats().all(MediaSourceStats.class);
    }

    @Test
    @DisplayName("reports a source from the attachment, before any negotiation, and a new one with fresh counters "
            + "when the track is attached again")
    void lifetime() {
        var time = new AtomicLong();
        var peer = Peers.peer(builder -> builder.clock(time::get));
        var track = LocalTrack.video("cam");
        var sender = peer.pc().addTrack(track, List.of());
        for (var index = 0; index < 37; index++) {
            track.write(video(index));
        }
        var first = source(peer.pc(), track);
        assertEquals(OptionalLong.of(37), first.frames(), "a source exists before negotiation");
        sender.clearTrack();
        assertTrue(sources(peer.pc()).isEmpty(), "a detached track has no source");
        for (var index = 37; index < 60; index++) {
            track.write(video(index));
        }
        sender.replaceTrack(track);
        var again = source(peer.pc(), track);
        assertNotEquals(first.id(), again.id(), "the id of an ended source is not reused");
        assertEquals(OptionalLong.of(0), again.frames(), "the new source counts from its attachment");
        track.write(video(60));
        assertEquals(OptionalLong.of(1), source(peer.pc(), track).frames());
        // a second sender of the same track shares its source
        var other = peer.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDONLY));
        other.sender().replaceTrack(track);
        assertEquals(List.of(again.id()), sources(peer.pc()).stream().map(MediaSourceStats::id).toList());
        sender.clearTrack();
        assertEquals(again.id(), source(peer.pc(), track).id(), "the track is still attached to a sender");
    }

    @Test
    @DisplayName("counts a picture written once per simulcast layer as one frame, with the size of its largest layer")
    void simulcastLayers() {
        var time = new AtomicLong();
        var peer = Peers.peer(builder -> builder.clock(time::get));
        var track = LocalTrack.video("cam");
        var rids = List.of("h", "m", "l");
        peer.pc().addTransceiver(track, TransceiverInit.builder().direction(TransceiverDirection.SENDONLY)
                .sendEncodings(rids.stream().map(Encoding::ofRid).toList()).build());
        // the frame rate exists once the source is a second old
        time.addAndGet(1_000_000_000L);
        for (var picture = 0; picture < 20; picture++) {
            time.addAndGet(33_000_000);
            for (var layer = 0; layer < rids.size(); layer++) {
                track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(10), picture * 3000L, picture == 0)
                        .withMetadata(new GenericFrameMetadata(MediaKind.VIDEO, 0, 0,
                                Optional.of(new Resolution(1280 >> layer, 720 >> layer)), OptionalLong.empty(),
                                List.of())), rids.get(layer));
            }
        }
        var stats = source(peer.pc(), track);
        assertEquals(OptionalLong.of(20), stats.frames(), "twenty pictures, three layers each");
        assertEquals(20.0, stats.framesPerSecond().orElseThrow(), "all within the last second");
        assertEquals(OptionalInt.of(1280), stats.width(), "the largest layer, not the last written");
        assertEquals(OptionalInt.of(720), stats.height());
        assertEquals(60, track.framesWritten(), "every layer write is a frame written");
    }

    /// {@return a 640x360 video frame}
    private static EncodedFrame video(int index) {
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(10), index * 3000L, index == 0)
                .withMetadata(new GenericFrameMetadata(MediaKind.VIDEO, 0, 0, Optional.of(new Resolution(640, 360)),
                OptionalLong.empty(), List.of()));
    }

    @Test
    @DisplayName("reports the linear level, energy and duration of audio written at -20 dBov")
    void audioLevel() {
        var time = new AtomicLong();
        var peer = Peers.peer(builder -> builder.clock(time::get));
        var track = LocalTrack.audio("mic");
        peer.pc().addTrack(track, List.of());
        var before = source(peer.pc(), track);
        assertTrue(before.audioLevel().isEmpty() && before.totalAudioEnergy().isEmpty());
        assertEquals(0.0, before.totalSamplesDuration().orElseThrow());
        for (var index = 0; index < 51; index++) {
            track.write(audio(index, 20));
            time.addAndGet(20_000_000);
        }
        var stats = source(peer.pc(), track);
        assertEquals(0.1, stats.audioLevel().orElseThrow(), 1e-9);
        assertEquals(1.02, stats.totalSamplesDuration().orElseThrow(), 1e-9, "fifty-one 20 ms frames");
        assertEquals(0.0102, stats.totalAudioEnergy().orElseThrow(), 1e-9, "0.1 squared for 1.02 seconds");
        assertTrue(stats.width().isEmpty() && stats.framesPerSecond().isEmpty(), "no video members for audio");
        assertEquals(OptionalLong.empty(), stats.frames(), "frames is a video-only member");
        track.write(audio(51, 0));
        var louder = source(peer.pc(), track);
        assertEquals(1.0, louder.audioLevel().orElseThrow(), 1e-9);
        assertTrue(louder.totalAudioEnergy().orElseThrow() > stats.totalAudioEnergy().orElseThrow());
        assertTrue(louder.totalSamplesDuration().orElseThrow() > stats.totalSamplesDuration().orElseThrow());
    }

    @Test
    @DisplayName("reports the picture size and the frames written in the last second of 640x360 video at 30 fps")
    void videoRate() {
        var time = new AtomicLong();
        var peer = Peers.peer(builder -> builder.clock(time::get));
        var track = LocalTrack.video("cam");
        peer.pc().addTrack(track, List.of());
        for (var index = 0; index < 90; index++) {
            track.write(video(index));
            time.addAndGet(1_000_000_000L / 30);
        }
        var stats = source(peer.pc(), track);
        assertEquals(OptionalInt.of(640), stats.width());
        assertEquals(OptionalInt.of(360), stats.height());
        assertEquals(30.0, stats.framesPerSecond().orElseThrow(), 1.0);
        assertEquals(OptionalLong.of(90), stats.frames());
        assertTrue(stats.audioLevel().isEmpty() && stats.totalSamplesDuration().isEmpty());
        time.addAndGet(2_000_000_000L);
        assertEquals(0.0, source(peer.pc(), track).framesPerSecond().orElseThrow(),
                "the window empties once the writes stop");
    }

    @Test
    @DisplayName("times audio by the RTP timestamp step once a codec clock rate is known, ignoring big jumps")
    void clockRate() {
        var meter = new SourceMeter();
        var rate = OptionalInt.of(48_000);
        meter.record(audio(0, 20), 0, rate);
        meter.record(audio(1, 20), 5, rate);
        meter.record(audio(100, 20), 10, rate);
        meter.record(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(1), 0xFFFF_FFFFL - 479, false)
                .withMetadata(AudioFrameMetadata.none()), 15, rate);
        meter.record(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(1), 480, false)
                .withMetadata(AudioFrameMetadata.none()), 20, rate);
        var snapshot = meter.snapshot(20);
        assertEquals(5 * 0.02, snapshot.totalSamplesDuration().orElseThrow(), 1e-9,
                "five 20 ms frames: a jump of 2 s and a backwards jump are not durations, and the step across the"
                        + " wrap is");
        assertEquals(3 * 0.01 * 0.02, snapshot.totalAudioEnergy().orElseThrow(), 1e-12,
                "frames without a level add no energy");
    }

    @Test
    @DisplayName("counts every audio frame once with its own duration, the first and the newest included")
    void everyFrameCounts() {
        var meter = new SourceMeter();
        var rate = OptionalInt.of(48_000);
        for (var index = 0; index < 100; index++) {
            meter.record(audio(index, index < 50 ? 20 : 0), index, rate);
        }
        var snapshot = meter.snapshot(100);
        assertEquals(2.0, snapshot.totalSamplesDuration().orElseThrow(), 1e-9, "a hundred 20 ms frames");
        assertEquals(50 * 0.02 * 0.01 + 50 * 0.02, snapshot.totalAudioEnergy().orElseThrow(), 1e-9,
                "each frame's level is paired with its own duration");
    }

    @Test
    @DisplayName("bounds the frame-rate window when the application writes faster than the window holds")
    void boundedWindow() {
        var meter = new SourceMeter();
        for (var index = 0; index < 5000; index++) {
            meter.record(video(index), index, OptionalInt.empty());
        }
        assertEquals(1024.0, meter.snapshot(5000).framesPerSecond().orElseThrow());
    }

    @Test
    @DisplayName("never lowers the cumulative duration and energy when the step between audio frames shrinks")
    void monotonicTotals() {
        var meter = new SourceMeter();
        var rate = OptionalInt.of(48_000);
        // five 20 ms frames, a 400 ms discontinuous-transmission gap, then thirty 20 ms frames
        var timestamps = new long[36];
        for (var index = 1; index < timestamps.length; index++) {
            timestamps[index] = timestamps[index - 1] + (index == 5 ? 19_200 : 960);
        }
        var duration = 0.0;
        var energy = 0.0;
        for (var index = 0; index < timestamps.length; index++) {
            meter.record(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(1), timestamps[index], false)
                    .withMetadata(AudioFrameMetadata.ofLevel(20, true)), index, rate);
            var snapshot = meter.snapshot(index);
            var nextDuration = snapshot.totalSamplesDuration().orElseThrow();
            var nextEnergy = snapshot.totalAudioEnergy().orElseThrow();
            assertTrue(nextDuration >= duration, "frame " + index + ": " + nextDuration + " < " + duration);
            assertTrue(nextEnergy >= energy, "frame " + index + ": " + nextEnergy + " < " + energy);
            duration = nextDuration;
            energy = nextEnergy;
        }
        assertEquals(1.1, duration, 1e-9, "thirty-five 20 ms frames and the gap, once the frames catch up");
    }

    @Test
    @DisplayName("never lowers the cumulative duration when the time between writes shrinks before a codec is known")
    void monotonicWriteTimes() {
        var meter = new SourceMeter();
        var duration = 0.0;
        long[] writes = {0, 30_000_000, 40_000_000, 50_000_000};
        for (var write : writes) {
            meter.record(audio(0, 20), write, OptionalInt.empty());
            var next = meter.snapshot(write).totalSamplesDuration().orElseThrow();
            assertTrue(next >= duration, next + " < " + duration);
            duration = next;
        }
    }
}
