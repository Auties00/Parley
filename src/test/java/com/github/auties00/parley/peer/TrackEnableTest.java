package com.github.auties00.parley.peer;

import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Disabling and enabling a local track: the key frames a resumed video track needs, and the sequence numbers a
/// disabled forwarded track closes instead of leaving gaps.
@DisplayName("enabling a disabled track")
class TrackEnableTest {
    /// A sender that counts the packets it forwards and those it is told to leave out.
    private static final class CountingSink implements FrameSink {
        private final AtomicInteger forwarded = new AtomicInteger();
        private final AtomicInteger dropped = new AtomicInteger();

        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid) {
            return true;
        }

        @Override
        public boolean forward(Forwarded packet) {
            forwarded.incrementAndGet();
            return true;
        }

        @Override
        public boolean drop(Forwarded packet) {
            dropped.incrementAndGet();
            return true;
        }

        @Override
        public boolean isSending() {
            return true;
        }
    }

    /// {@return the key frame requests the track raised since the last call}
    private static List<LocalTrackEvent.KeyFrameRequested> keyFrames(EventStream<LocalTrackEvent> events)
            throws InterruptedException {
        var result = new ArrayList<LocalTrackEvent.KeyFrameRequested>();
        for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
            if (event.get() instanceof LocalTrackEvent.KeyFrameRequested request) {
                result.add(request);
            }
        }
        return result;
    }

    @Test
    @DisplayName("asks for a key frame when a disabled video track is enabled, and only then")
    void videoKeyFrame() throws InterruptedException {
        var track = LocalTrack.video("cam");
        try (var events = track.events()) {
            track.setEnabled(true);
            assertEquals(List.of(), keyFrames(events), "enabling an enabled track asks for nothing");
            track.setEnabled(false);
            assertEquals(List.of(), keyFrames(events));
            track.setEnabled(true);
            assertEquals(List.of(new LocalTrackEvent.KeyFrameRequested(Optional.empty())), keyFrames(events));
        }
        var audio = LocalTrack.audio("mic");
        try (var events = audio.events()) {
            audio.setEnabled(false);
            audio.setEnabled(true);
            assertEquals(List.of(), keyFrames(events), "audio has no key frames");
        }
    }

    @Test
    @DisplayName("leaves out the packets a disabled forwarded track is given, so the subscriber sees no gap")
    void forwardedPause() throws Exception {
        var track = LocalTrack.forwarded("relay", MediaKind.VIDEO);
        var sink = new CountingSink();
        track.attach(sink, MonotonicClock.system());
        var packet = RtpPacket.parseOwned(new byte[]{(byte) 0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 9});
        track.write(packet);
        track.setEnabled(false);
        track.write(packet);
        track.write(packet);
        track.drop(packet);
        assertEquals(1, sink.forwarded.get());
        assertEquals(3, sink.dropped.get(), "every packet of the pause closes its number");
        track.setEnabled(true);
        track.write(packet);
        assertEquals(2, sink.forwarded.get());
    }
}
