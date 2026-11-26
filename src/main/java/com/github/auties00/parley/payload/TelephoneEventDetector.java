package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// Turns the stream of telephone-event frames a receiver gets into one report per event.
///
/// A sender repeats each event in many packets and its final packet three times; the detector reports an event once,
/// when its first final packet arrives. A packet that packs several consecutive events reports each of them, every
/// block at its own start time. An event whose final packets are all lost is reported when the next event
/// starts, or when the receiver gives up waiting for its end with [#expire()] (RFC 4733 section 2.5.2.2 has a
/// receiver end such a tone within a bounded time), with the last duration seen. Duplicates and packets of already reported events are ignored. A long event the
/// sender split into segments (a new timestamp exactly one segment duration after the previous one, with the same event
/// code and no end in between) is one event: it is reported once, at the timestamp of its first segment, with the
/// durations of its segments summed.
///
/// A detector is not safe for concurrent use.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
public final class TelephoneEventDetector {
    /// The largest duration a segment carries; a sender splits a longer event at this many units.
    private static final int MAX_SEGMENT = 0xFFFF;

    /// The start timestamp of the segment in progress, or `-1` when no event is.
    private long currentTimestamp = -1;

    /// The last block of the segment in progress.
    private TelephoneEvent currentEvent;

    /// The timestamp of the first segment of the event in progress, meaningful while one is.
    private long eventStart = -1;

    /// The summed duration of the earlier segments of the event in progress, in clock units.
    private long earlierSegments;

    /// The start timestamp of the last segment reported, or `-1`.
    private long reportedTimestamp = -1;

    /// The last block seen of the segment [#expire()] ended, at [#reportedTimestamp], while later packets and segments
    /// of its event may still arrive; `null` when no expired event can continue.
    private TelephoneEvent expiredEvent;

    /// Creates a detector.
    public TelephoneEventDetector() {
    }

    /// Feeds one telephone-event frame, as a [TelephoneEventFormat] depacketizer assembles it.
    ///
    /// A frame may pack several consecutive events (RFC 4733 section 2.5.1.5): the RTP timestamp is the start of
    /// the first block, and each later block starts where the previous one ends, its start plus its duration. Every
    /// block is detected in order as if it had arrived in a packet of its own, so a packed packet can report several
    /// events.
    ///
    /// @param frame the frame
    /// @return the events this frame completes, in order: none, or every event one of its blocks ends or closes, an
    ///         event whose end was lost coming before the event that closed it
    /// @throws PayloadFormatException if the frame is not a whole number of event blocks
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    public List<DetectedEvent> accept(EncodedFrame frame) throws PayloadFormatException {
        Objects.requireNonNull(frame, "frame cannot be null");
        var events = TelephoneEvent.parseAll(frame.data());
        var result = new ArrayList<DetectedEvent>(events.size() + 1);
        var start = frame.rtpTimestamp() & 0xFFFFFFFFL;
        for (var event : events) {
            acceptBlock(start, event, result);
            start = (start + event.duration()) & 0xFFFFFFFFL;
        }
        return List.copyOf(result);
    }

    /// Detects one event block that starts at a timestamp, adding the events it completes to a list.
    ///
    /// @param timestamp the RTP timestamp at which the block's event or segment starts
    private void acceptBlock(long timestamp, TelephoneEvent event, List<DetectedEvent> result) {
        if (continuesExpiredEvent(timestamp, event)) {
            return;
        }
        if (timestamp == reportedTimestamp
                || currentTimestamp < 0 && reportedTimestamp >= 0 && isOlder(timestamp, reportedTimestamp)) {
            return;
        }
        expiredEvent = null;
        var continued = false;
        if (currentTimestamp >= 0 && currentTimestamp != timestamp) {
            if (isOlder(timestamp, currentTimestamp)) {
                return;
            }
            var delta = (timestamp - currentTimestamp) & 0xFFFFFFFFL;
            if (continuesEvent(delta, event)) {
                earlierSegments += delta;
                continued = true;
            } else {
                result.add(report(currentEvent));
                reportedTimestamp = currentTimestamp;
                currentTimestamp = -1;
            }
        }
        if (currentTimestamp < 0 && !continued) {
            eventStart = timestamp;
            earlierSegments = 0;
        }
        if (event.end()) {
            result.add(report(event));
            reportedTimestamp = timestamp;
            currentTimestamp = -1;
            currentEvent = null;
        } else {
            currentTimestamp = timestamp;
            currentEvent = event;
        }
    }

    /// {@return whether an event is in progress: a block of it arrived, its final packet did not, and no later
    /// event closed it}
    public boolean pending() {
        return currentTimestamp >= 0;
    }

    /// {@return the RTP timestamp of the segment in progress, or an empty optional when no event is in progress}
    public OptionalLong pendingTimestamp() {
        return currentTimestamp < 0 ? OptionalLong.empty() : OptionalLong.of(currentTimestamp);
    }

    /// Ends the event in progress without its final packet, as a receiver does once it stops waiting for the end
    /// of a tone whose final packets were lost; the packets of that event that arrive later are ignored.
    ///
    /// @return the event, not [ended][DetectedEvent#ended()], with the last duration seen; an empty optional when no
    ///         event is in progress
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    public Optional<DetectedEvent> expire() {
        if (currentTimestamp < 0) {
            return Optional.empty();
        }
        var result = report(currentEvent);
        reportedTimestamp = currentTimestamp;
        expiredEvent = currentEvent;
        currentTimestamp = -1;
        currentEvent = null;
        return Optional.of(result);
    }

    /// Absorbs a block of the event [#expire()] ended, so that neither a later packet of its expired segment nor one
    /// of its later segments is reported as a new event.
    ///
    /// A later segment is recognised as [#continuesEvent(long, TelephoneEvent)] recognises one of the event in
    /// progress, and becomes the segment the next one is matched against; the event's final packet ends the matching.
    ///
    /// @return whether the block belongs to the expired event and is ignored
    private boolean continuesExpiredEvent(long timestamp, TelephoneEvent block) {
        if (expiredEvent == null || currentTimestamp >= 0 || block.event() != expiredEvent.event()) {
            return false;
        }
        var delta = (timestamp - reportedTimestamp) & 0xFFFFFFFFL;
        if (delta != 0 && delta != expiredEvent.duration() && delta != MAX_SEGMENT) {
            return false;
        }
        if (block.end()) {
            expiredEvent = null;
        } else if (delta != 0 || block.duration() > expiredEvent.duration()) {
            expiredEvent = block;
        }
        reportedTimestamp = timestamp;
        return true;
    }

    /// {@return whether a block at a new timestamp is the next segment of the event in progress}
    ///
    /// RFC 4733 section 2.5.2.3 joins a segment that starts where the previous one ended, its timestamp plus its
    /// duration. A segment whose last packets were lost shows a shorter duration, so a start exactly
    /// [#MAX_SEGMENT] units after the previous one also continues it.
    ///
    /// @param delta the clock units from the segment in progress to the new timestamp
    private boolean continuesEvent(long delta, TelephoneEvent block) {
        return block.event() == currentEvent.event() && (delta == currentEvent.duration() || delta == MAX_SEGMENT);
    }

    /// {@return the detected form of the event in progress, ending with a block}
    private DetectedEvent report(TelephoneEvent last) {
        var duration = (int) Math.min(Integer.MAX_VALUE, earlierSegments + last.duration());
        return new DetectedEvent(last.event(), last.symbol(), eventStart, duration, last.volume(), last.end());
    }

    /// {@return whether one 32-bit timestamp precedes another, with wrap-around}
    private static boolean isOlder(long timestamp, long than) {
        return ((than - timestamp) & 0xFFFFFFFFL) < 0x80000000L;
    }

    /// One telephone event as the receiver detected it.
    ///
    /// @param event        the event code, `0..255`
    /// @param symbol       the DTMF character, for events `0..15`
    /// @param rtpTimestamp the RTP timestamp of the event's start, its first segment's for a segmented event
    /// @param duration     the event's duration in clock units, summed over its segments
    /// @param volume       the event's volume in -dBm0
    /// @param ended        whether the sender's final packet arrived; `false` when the event was closed by the start
    ///                     of the next one or by [TelephoneEventDetector#expire()]
    public record DetectedEvent(int event, Optional<Character> symbol, long rtpTimestamp, int duration, int volume,
                                boolean ended) {
        /// Creates a detected event.
        ///
        /// @param event        the event code
        /// @param symbol       the character
        /// @param rtpTimestamp the timestamp
        /// @param duration     the duration
        /// @param volume       the volume
        /// @param ended        whether the final packet arrived
        public DetectedEvent {
            Objects.requireNonNull(symbol, "symbol cannot be null");
        }
    }
}
