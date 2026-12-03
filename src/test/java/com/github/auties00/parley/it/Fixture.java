package com.github.auties00.parley.it;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.LocalEncodedTrack;
import com.github.auties00.parley.peer.LocalVideoTrack;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/// An encoded clip recorded with WebCodecs by `generate-fixtures.html`, which a test writes to a track in a loop
/// so a browser's decoder sees a real bitstream.
///
/// The file format is a sequence of frames, each one flag byte (1 for a key frame), a big-endian 32-bit length and
/// the encoded bytes. Every clip starts with a key frame, so looping it restarts the decoder cleanly.
///
/// @param kind     the kind of media
/// @param frames   the frames, in decode order
/// @param interval the time between two frames
/// @param step     the RTP timestamp increment between two frames, in the codec's clock rate
record Fixture(MediaKind kind, List<Frame> frames, Duration interval, long step) {
    /// One encoded frame.
    ///
    /// @param keyFrame whether the frame decodes on its own
    /// @param data     the encoded bytes, never modified
    record Frame(boolean keyFrame, byte[] data) {
    }

    /// {@return the Opus clip: one second of a 440 Hz tone, 48 kHz mono, 20 ms frames}
    static Fixture opus() throws IOException {
        return load("opus.bin", MediaKind.AUDIO, Duration.ofMillis(20), 960);
    }

    /// {@return the 320x240, 30 fps video clip of `name`}
    static Fixture video(String name) throws IOException {
        return load(name, MediaKind.VIDEO, Duration.ofMillis(33), 3000);
    }

    private static Fixture load(String name, MediaKind kind, Duration interval, long step) throws IOException {
        var bytes = ByteBuffer.wrap(BrowserPage.resourceBytes(name));
        var frames = new ArrayList<Frame>();
        while (bytes.hasRemaining()) {
            var keyFrame = bytes.get() == 1;
            var data = new byte[bytes.getInt()];
            bytes.get(data);
            frames.add(new Frame(keyFrame, data));
        }
        if (frames.isEmpty() || !frames.getFirst().keyFrame()) {
            throw new IOException("fixture " + name + " does not start with a key frame");
        }
        return new Fixture(kind, List.copyOf(frames), interval, step);
    }

    /// Starts writing the clip to `track` in a loop, to each of `rids` when there are any.
    ///
    /// @return the writer, which the caller closes
    Writer loop(LocalEncodedTrack track, List<String> rids) {
        return new Writer(this, track, List.copyOf(rids));
    }

    /// Starts writing the clip to `track` in a loop.
    ///
    /// @return the writer, which the caller closes
    Writer loop(LocalEncodedTrack track) {
        return loop(track, List.of());
    }

    /// A virtual thread writing a fixture to a track at the fixture's frame rate until closed.
    static final class Writer implements AutoCloseable {
        private final AtomicBoolean running = new AtomicBoolean(true);
        private final Thread thread;

        private Writer(Fixture fixture, LocalEncodedTrack track, List<String> rids) {
            thread = Thread.ofVirtual().name("it-fixture-" + fixture.kind()).start(() -> {
                var index = 0;
                var timestamp = 0L;
                while (running.get() && !track.isEnded()) {
                    var frame = fixture.frames().get(index++ % fixture.frames().size());
                    var encoded = EncodedFrame.of(fixture.kind(), ByteBuffer.wrap(frame.data()).asReadOnlyBuffer(),
                            timestamp, frame.keyFrame());
                    if (rids.isEmpty()) {
                        track.write(encoded);
                    } else {
                        for (var rid : rids) {
                            ((LocalVideoTrack) track).write(encoded, rid);
                        }
                    }
                    timestamp = (timestamp + fixture.step()) & 0xFFFFFFFFL;
                    try {
                        Thread.sleep(fixture.interval());
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
        }

        /// Stops writing and waits for the writer to end.
        @Override
        public void close() {
            running.set(false);
            thread.interrupt();
            try {
                thread.join();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
