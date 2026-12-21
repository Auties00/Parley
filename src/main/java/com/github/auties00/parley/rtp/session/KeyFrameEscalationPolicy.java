package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;

/// When a receive stream stops asking for lost packets and asks the sender for a key frame instead, by which message,
/// and how often at most.
///
/// Retransmission repairs a loss as long as the missing packets fit the stream's [NackPolicy]. It gives up in two
/// ways: a gap that would take the missing packets past the policy's list size clears the list (`onOverflow`), and a
/// packet whose NACKs all went unanswered is given up (`onGiveUp`). For each enabled, the stream then sends a key
/// frame request by `method`, provided its feedback negotiated that method ([FeedbackMechanism#PLI] or
/// [FeedbackMechanism#FIR]), at most once per `minInterval`: a request due sooner waits for the interval to run out,
/// and is dropped when a key frame starting after the loss arrives meanwhile
/// ([RtpReceiveStream#keyFrameReceived(int)]). The interval also coalesces the requests the application makes through
/// [RtpReceiveStream#requestKeyFrame()].
///
/// The defaults ([#DEFAULT]) follow browsers: a PLI when the list overflows, none when a single packet is given up,
/// since that number may never have carried media (a lost FEC packet, which no sender keeps for retransmission) and a
/// frame assembler that misses media asks on its own; at most one request each 300 ms. A deployment that would rather
/// refresh the picture than show a damaged one (game streaming, a remote desktop) escalates on give-up too; one on a
/// long-delay path lengthens the interval so a key frame still on its way is not asked for again.
///
/// @param onOverflow  whether a gap too large to track asks for a key frame
/// @param onGiveUp    whether a packet whose retries ran out asks for a key frame
/// @param method      the request sent; RFC 5104 reserves [KeyFrameMethod#FIR] for a receiver that joins or switches
///                    streams, so a FIR in reaction to loss is a deliberate departure from it
/// @param minInterval the shortest time between two key frame requests of the stream, zero to at most one day
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.3.1 RFC 4585 section 6.3.1: Picture Loss Indication (PLI)
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html#section-4.3.1.2 RFC 5104 section 4.3.1.2: Semantics
public record KeyFrameEscalationPolicy(boolean onOverflow, boolean onGiveUp, KeyFrameMethod method,
                                       Duration minInterval) {
    /// The shortest time browsers leave between two key frame requests.
    public static final Duration DEFAULT_MIN_INTERVAL = Duration.ofMillis(300);

    /// The policy browsers follow: a PLI when the missing packets overflow the list, at most one per
    /// [#DEFAULT_MIN_INTERVAL].
    public static final KeyFrameEscalationPolicy DEFAULT = new KeyFrameEscalationPolicy(true, false,
            KeyFrameMethod.PLI, DEFAULT_MIN_INTERVAL);

    /// Validates the fields.
    ///
    /// @throws IllegalArgumentException if `minInterval` is negative or longer than one day
    public KeyFrameEscalationPolicy {
        Objects.requireNonNull(method, "method cannot be null");
        Objects.requireNonNull(minInterval, "minInterval cannot be null");
        if (minInterval.isNegative()) {
            throw new IllegalArgumentException("minInterval cannot be negative: " + minInterval);
        }
        Timeouts.checkSetting(minInterval, "minInterval");
    }

    /// {@return a copy that never asks for a key frame on its own, leaving key frames to the application}
    public KeyFrameEscalationPolicy disabled() {
        return new KeyFrameEscalationPolicy(false, false, method, minInterval);
    }

    /// {@return a copy that does or does not ask for a key frame when the missing packets overflow the list}
    ///
    /// @param onOverflow whether an overflow asks for a key frame
    public KeyFrameEscalationPolicy withOnOverflow(boolean onOverflow) {
        return new KeyFrameEscalationPolicy(onOverflow, onGiveUp, method, minInterval);
    }

    /// {@return a copy that does or does not ask for a key frame when a packet's retries run out}
    ///
    /// @param onGiveUp whether a packet given up asks for a key frame
    public KeyFrameEscalationPolicy withOnGiveUp(boolean onGiveUp) {
        return new KeyFrameEscalationPolicy(onOverflow, onGiveUp, method, minInterval);
    }

    /// {@return a copy that sends another request}
    ///
    /// @param method the request sent
    public KeyFrameEscalationPolicy withMethod(KeyFrameMethod method) {
        return new KeyFrameEscalationPolicy(onOverflow, onGiveUp, method, minInterval);
    }

    /// {@return a copy with another rate limit}
    ///
    /// @param minInterval the shortest time between two requests, zero to at most one day
    /// @throws IllegalArgumentException if `minInterval` is negative or longer than one day
    public KeyFrameEscalationPolicy withMinInterval(Duration minInterval) {
        return new KeyFrameEscalationPolicy(onOverflow, onGiveUp, method, minInterval);
    }
}
