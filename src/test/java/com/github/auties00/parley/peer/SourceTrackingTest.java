package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The synchronization and contributing sources of a receiver: timed when a frame reaches the track for a buffered
/// track, never refreshed by a packet the buffer drops, and bounded however many identifiers a peer lists.
@DisplayName("RTP receiver sources")
class SourceTrackingTest {
    /// The extension id the packets carry the RFC 6464 level under.
    private static final int AUDIO_LEVEL_ID = 1;
    /// The extension id the packets carry the RFC 6465 levels under.
    private static final int CSRC_LEVEL_ID = 2;

    /// {@return an RTP packet of `ssrc` at `timestamp`, listing `csrcs`, with a one-byte RFC 6464 level and one RFC
    /// 6465 level per contributing source}
    static RtpPacket packet(long ssrc, long timestamp, int sequence, int level, long... csrcs) {
        var elements = 2 + 1 + csrcs.length;
        var extensionWords = (elements + 3) / 4;
        var buffer = ByteBuffer.allocate(12 + 4 * csrcs.length + 4 + 4 * extensionWords + 4);
        buffer.put((byte) (0x90 | csrcs.length)).put((byte) 111).putShort((short) sequence).putInt((int) timestamp)
                .putInt((int) ssrc);
        for (var csrc : csrcs) {
            buffer.putInt((int) csrc);
        }
        buffer.putShort((short) RtpPacket.ONE_BYTE_PROFILE).putShort((short) extensionWords);
        var start = buffer.position();
        buffer.put((byte) (AUDIO_LEVEL_ID << 4)).put((byte) level);
        buffer.put((byte) ((CSRC_LEVEL_ID << 4) | (csrcs.length - 1 & 0xF)));
        for (var index = 0; index < csrcs.length; index++) {
            buffer.put((byte) (index + 1));
        }
        while (buffer.position() < start + 4 * extensionWords) {
            buffer.put((byte) 0);
        }
        buffer.put(new byte[]{1, 2, 3, 4});
        buffer.flip();
        try {
            return RtpPacket.parse(buffer);
        } catch (RtpFormatException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the playout outcome of an audio frame at `timestamp`}
    static AudioPlayout frame(long timestamp) {
        return new AudioPlayout.Frame(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{1}), timestamp, true)
                .withMetadata(new AudioFrameMetadata(OptionalInt.empty(), false, java.util.List.of())), Duration.ofMillis(20));
    }

    @Test
    @DisplayName("times a buffered track's sources when its frame is delivered, not when its packet arrives")
    void deliveredFrames() {
        var nanos = new AtomicLong(1_000_000_000L);
        var a = peer(builder -> builder.clock(nanos::get));
        var receiver = a.pc().addTransceiver(MediaKind.AUDIO).receiver();
        receiver.stagePacket(packet(10, 960, 1, 30, 77), AUDIO_LEVEL_ID, CSRC_LEVEL_ID);
        assertTrue(receiver.getSynchronizationSources().isEmpty(), "a packet still in the jitter buffer");
        assertTrue(receiver.getContributingSources().isEmpty());
        nanos.addAndGet(80_000_000L);
        var arrival = receiver.getSynchronizationSources();
        receiver.deliverPlayout(frame(960));
        var sources = receiver.getSynchronizationSources();
        assertEquals(1, sources.size(), "arrival " + arrival);
        var source = sources.getFirst();
        assertEquals(10, source.source());
        assertEquals(960, source.rtpTimestamp());
        assertTrue(source.audioLevel().isPresent());
        var contributing = receiver.getContributingSources();
        assertEquals(1, contributing.size());
        assertEquals(77, contributing.getFirst().source());
        assertTrue(contributing.getFirst().audioLevel().isPresent());
        var deliveredAt = source.timestamp();
        nanos.addAndGet(20_000_000L);
        receiver.stagePacket(packet(10, 960, 1, 0, 77), AUDIO_LEVEL_ID, CSRC_LEVEL_ID);
        receiver.stagePacket(packet(10, 0, 0, 0, 78), AUDIO_LEVEL_ID, CSRC_LEVEL_ID);
        var after = receiver.getSynchronizationSources().getFirst();
        assertEquals(deliveredAt, after.timestamp(), "a late or duplicate packet the buffer drops refreshes nothing");
        assertEquals(960, after.rtpTimestamp());
        assertEquals(OptionalDouble.of(source.audioLevel().getAsDouble()), after.audioLevel());
        assertTrue(receiver.getContributingSources().stream().noneMatch(entry -> entry.source() == 78));
    }

    @Test
    @DisplayName("keeps at most 64 contributing sources against 150,000 packets of 15 random CSRCs in ten seconds")
    void boundedContributingSources() {
        var nanos = new AtomicLong();
        var a = peer(builder -> builder.clock(nanos::get));
        var receiver = a.pc().addTransceiver(MediaKind.AUDIO).receiver();
        // seed: a bound over ten seconds of packets, whose count and CSRC pool are the contract
        var random = new Random(3550);
        for (var index = 0; index < 150_000; index++) {
            nanos.addAndGet(60_000L);
            var csrcs = new long[15];
            for (var csrc = 0; csrc < csrcs.length; csrc++) {
                csrcs[csrc] = random.nextInt() & 0xFFFFFFFFL;
            }
            receiver.recordPacket(packet(10, 960L * index & 0xFFFFFFFFL, index & 0xFFFF, 30, csrcs), AUDIO_LEVEL_ID,
                    CSRC_LEVEL_ID);
        }
        assertTrue(receiver.trackedSources() <= 1 + RtpReceiver.MAX_CONTRIBUTING_SOURCES,
                "tracked " + receiver.trackedSources());
        var listed = receiver.getContributingSources();
        assertEquals(RtpReceiver.MAX_CONTRIBUTING_SOURCES, listed.size());
    }

    @Test
    @DisplayName("evicts the least recently heard contributing source, keeping a mixer's steady speakers")
    void evictsOldest() {
        var nanos = new AtomicLong();
        var a = peer(builder -> builder.clock(nanos::get));
        var receiver = a.pc().addTransceiver(MediaKind.AUDIO).receiver();
        for (var index = 0; index < 1_000; index++) {
            nanos.addAndGet(1_000_000L);
            receiver.recordPacket(packet(10, index, index, 30, 1, 2, 3, 1_000L + index), AUDIO_LEVEL_ID,
                    CSRC_LEVEL_ID);
        }
        var listed = receiver.getContributingSources().stream().map(ContributingSource::source).toList();
        assertTrue(listed.containsAll(java.util.List.of(1L, 2L, 3L)), "steady speakers stay: " + listed);
        assertTrue(listed.contains(1_999L), "the newest stays");
        assertTrue(!listed.contains(1_000L), "the oldest went");
    }

    @Test
    @DisplayName("lists sources in descending timestamp order, the most recently heard first")
    void newestFirst() {
        var nanos = new AtomicLong();
        var a = peer(builder -> builder.clock(nanos::get));
        var receiver = a.pc().addTransceiver(MediaKind.AUDIO).receiver();
        // Ascending identifiers heard in descending order, and the reverse, so neither key order nor insertion order
        // gives the newest-first order by chance.
        long[] heard = {0x10, 0x20, 0x30, 0x40, 0x50, 7, 3, 1_000_000};
        for (var index = 0; index < heard.length; index++) {
            nanos.addAndGet(5_000_000L);
            receiver.recordPacket(packet(heard[index], 960L * index, index, 30, heard[index] + 1), AUDIO_LEVEL_ID,
                    CSRC_LEVEL_ID);
        }
        var expected = new java.util.ArrayList<Long>();
        for (var index = heard.length - 1; index >= 0; index--) {
            expected.add(heard[index]);
        }
        assertEquals(expected, receiver.getSynchronizationSources().stream().map(SynchronizationSource::source)
                .toList());
        assertEquals(expected.stream().map(id -> id + 1).toList(), receiver.getContributingSources().stream()
                .map(ContributingSource::source).toList());
    }
}
