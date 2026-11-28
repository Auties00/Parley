package com.github.auties00.parley.datachannel;

import java.io.IOException;
import java.util.Objects;
import java.util.OptionalInt;

/// An event of a [DataChannel], the counterparts of the W3C `RTCDataChannel` events.
///
/// A channel raises [Opened] once, then, in any order, [BufferedAmountLow] whenever its buffered amount falls to its
/// threshold and [Failed] when it fails, then [Closing] when it starts closing for a reason other than
/// [DataChannel#close()] (the peer closing it, or a failure) and [Closed] last. A channel that closes before it opens
/// raises only [Closed].
///
/// @spec https://www.w3.org/TR/webrtc/#rtcdatachannel WebRTC: Real-Time Communication in Browsers, RTCDataChannel
public sealed interface DataChannelEvent {
    /// The channel opened (W3C `open`): messages can be sent.
    record Opened() implements DataChannelEvent {
    }

    /// The [buffered amount][DataChannel#bufferedAmount()] fell from above the
    /// [threshold][DataChannel#bufferedAmountLowThreshold()] to at or below it (W3C `bufferedamountlow`): raised once
    /// per such fall, as the peer acknowledges the data, and never by a change of the threshold.
    record BufferedAmountLow() implements DataChannelEvent {
    }

    /// The channel failed (W3C `error` with an `RTCError` of detail `data-channel-failure` or `sctp-failure`); a
    /// [Closing] or [Closed] follows. The record is not named after the W3C event, so a file that imports the
    /// records of this interface by wildcard keeps `java.lang.Error` unambiguous.
    ///
    /// @param cause          the failure, such as a [DataChannelReceiveOverflowException] when the application did
    ///                       not take received messages fast enough
    /// @param sctpCauseCode  the SCTP cause code (RFC 9260 section 3.3.10) when the failure came with one: the first
    ///                       cause of the peer's ABORT, such as `12` for a User-Initiated Abort
    /// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
    record Failed(IOException cause, OptionalInt sctpCauseCode) implements DataChannelEvent {
        /// Creates the event.
        ///
        /// @param cause         the failure
        /// @param sctpCauseCode the SCTP cause code, if any
        public Failed {
            Objects.requireNonNull(cause, "cause cannot be null");
            Objects.requireNonNull(sctpCauseCode, "sctpCauseCode cannot be null");
        }
    }

    /// The channel started closing for a reason other than [DataChannel#close()], such as the peer resetting its
    /// stream (W3C `closing`): it accepts no more sends. A close the application asks for raises none, as in the W3C
    /// API, which fires `closing` only for a closing procedure `close()` did not start.
    ///
    /// @spec https://www.w3.org/TR/webrtc/#data-transport-closing-procedure WebRTC: Real-Time Communication in Browsers, closing procedure
    record Closing() implements DataChannelEvent {
    }

    /// The channel closed (W3C `close`); the last event.
    record Closed() implements DataChannelEvent {
    }
}
