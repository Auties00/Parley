package com.github.auties00.parley.peer;

import com.github.auties00.parley.rtp.session.RtpSendStream;

import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.locks.ReentrantLock;

/// The RTP timestamps one send stream puts on the wire, mapped from those of the frames its sender's tracks write.
///
/// The stream starts at a random offset from the frames' timestamps, as RFC 3550 section 5.1 asks of an initial
/// timestamp. When the sender's track is replaced, or the clock rate of the sent codec changes, the frames of the new
/// source start a timeline of their own (an encoder restarting at zero, say), so the offset is chosen again: the
/// first frame of the new source continues from the last timestamp sent, advanced by the wall time elapsed since, and
/// the receiver sees one stream whose timestamps keep moving forward instead of a jump back on the same SSRC, which a
/// jitter buffer takes for a stream reset or for late frames.
///
/// Packets the sender forwards move the stream's timestamps without the timeline ([#forwarded()]), so the first frame
/// or event after them continues from the stream's newest timestamp instead ([RtpSendStream#continuationTimestamp()]):
/// events played on forwarded audio, and an encoded track that replaces a forwarded one, stay on the forwarded
/// audio's timestamp base, which RFC 4733 section 2.5.1.2 requires of events.
///
/// RFC 4733 events sent on the stream take their timestamps from the same timeline ([#startEvent(int, long,
/// RtpSendStream)]): an event starts at the position the timeline has reached by the wall time elapsed since its last
/// timestamp, and after the end of the previous event, so every event has a timestamp of its own and the audio around
/// it stays in step.
///
/// # Threading
///
/// Thread-safe: the tracks of the sender may write from any thread.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1 RFC 3550 section 5.1: RTP Fixed Header Fields
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1.2 RFC 4733 section 2.5.1.2: Event Timestamps
final class RtpTimeline {
    /// The largest step a re-anchored timeline takes: half the timestamp space, beyond which a receiver reads the
    /// step as one backwards.
    private static final long MAX_STEP = 0x7FFF_FFFFL;

    private final ReentrantLock lock = new ReentrantLock();
    /// The offset added to a frame's timestamp, modulo 2^32, or `-1` before the first frame.
    private long offset = -1;
    /// The track generation and clock rate the offset was chosen for.
    private long generation;
    private int clockRate;
    /// The last timestamp sent and when it was sent, in nanoseconds of the connection's clock.
    private long lastTimestamp;
    private long lastNanos;
    /// Whether `lastTimestamp` holds a timestamp, sent by a frame or an event.
    private boolean anchored;
    /// The earliest timestamp the next event may start at, past the end of the previous one, or `-1` before one.
    private long eventFloor = -1;
    /// Whether the sender forwarded packets on the stream since the timeline last placed a timestamp, so the next one
    /// continues from the stream's; written without the lock on the forwarding path.
    private volatile boolean forwarded;

    /// Records that the sender forwarded a packet on the stream, moving its timestamps without the timeline.
    void forwarded() {
        if (!forwarded) {
            forwarded = true;
        }
    }

    /// Takes the stream's newest timestamp as the last one sent when packets were forwarded since the timeline last
    /// placed one; the caller holds the lock.
    ///
    /// @return whether the timeline took the stream's timestamp
    private boolean follow(RtpSendStream stream, long nowNanos) {
        if (!forwarded) {
            return false;
        }
        forwarded = false;
        lastTimestamp = stream.continuationTimestamp();
        lastNanos = nowNanos;
        anchored = true;
        return true;
    }

    /// {@return the wire timestamp of a frame}
    ///
    /// @param timestamp  the frame's RTP timestamp, an unsigned 32-bit value
    /// @param generation the generation of the sender's track that wrote it, which changes when the track does
    /// @param clockRate  the clock rate of the codec the frame is sent with, positive
    /// @param nowNanos   the time on the connection's clock
    /// @param stream     the stream the frame is sent on
    long map(long timestamp, long generation, int clockRate, long nowNanos, RtpSendStream stream) {
        lock.lock();
        try {
            if (follow(stream, nowNanos)) {
                // Forwarded packets moved the stream: the frame continues from their newest timestamp
                offset = (lastTimestamp - timestamp) & 0xFFFF_FFFFL;
            } else if (offset < 0 && !anchored) {
                offset = ThreadLocalRandom.current().nextLong(1L << 32);
            } else if (offset < 0 || generation != this.generation || clockRate != this.clockRate) {
                // A new source, or the first frame after events only: it continues from the last timestamp sent
                offset = (lastTimestamp + step(clockRate, nowNanos) - timestamp) & 0xFFFF_FFFFL;
            }
            this.generation = generation;
            this.clockRate = clockRate;
            lastTimestamp = (timestamp + offset) & 0xFFFF_FFFFL;
            lastNanos = nowNanos;
            anchored = true;
            return lastTimestamp;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the wire timestamp of an RFC 4733 event that starts now: the last timestamp sent advanced by the wall
    /// time elapsed since, and never before the end of the previous event}
    ///
    /// RFC 4733 section 2.5.1.2 makes the timestamp the event's onset and its identity: packets that share it update
    /// or repeat one event, so a new event needs a new one.
    ///
    /// @param clockRate the clock rate of the event's format, which is that of the audio codec of the stream
    /// @param nowNanos  the time on the connection's clock
    /// @param stream    the stream the event is sent on
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1.2 RFC 4733 section 2.5.1.2: Event Timestamps
    long startEvent(int clockRate, long nowNanos, RtpSendStream stream) {
        lock.lock();
        try {
            long start;
            if (follow(stream, nowNanos)) {
                start = lastTimestamp;
            } else if (!anchored) {
                start = ThreadLocalRandom.current().nextLong(1L << 32);
            } else {
                start = (lastTimestamp + (lastNanos == nowNanos ? 0 : step(clockRate, nowNanos))) & 0xFFFF_FFFFL;
            }
            if (eventFloor >= 0 && ((start - eventFloor) & 0xFFFF_FFFFL) > MAX_STEP) {
                start = eventFloor;
            }
            lastTimestamp = start;
            lastNanos = nowNanos;
            anchored = true;
            return start;
        } finally {
            lock.unlock();
        }
    }

    /// Records the end of an event, after which the next event starts and from which the next frame continues when
    /// none was sent before.
    ///
    /// @param endTimestamp the event's start plus its duration, an unsigned 32-bit value
    /// @param nowNanos     the time on the connection's clock
    void endEvent(long endTimestamp, long nowNanos) {
        lock.lock();
        try {
            eventFloor = (endTimestamp + 1) & 0xFFFF_FFFFL;
            if (((endTimestamp - lastTimestamp) & 0xFFFF_FFFFL) <= MAX_STEP) {
                lastTimestamp = endTimestamp;
                lastNanos = nowNanos;
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return how far the timeline moves at `clockRate` in the wall time elapsed since the last timestamp, at
    /// least `1` and at most [#MAX_STEP]}; the caller holds the lock
    private long step(int clockRate, long nowNanos) {
        var elapsed = Math.max(0, nowNanos - lastNanos);
        return (long) Math.min((double) MAX_STEP, Math.max(1, elapsed * (double) clockRate / 1e9));
    }
}
