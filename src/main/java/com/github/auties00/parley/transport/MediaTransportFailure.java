package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsAlert;

import java.io.IOException;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/// Why an established [MediaTransport] failed; reported once, in a [MediaTransportEvent.Failed], after the transport
/// closed itself.
public sealed interface MediaTransportFailure {
    /// {@return a description for logs}
    String message();

    /// The peer stopped answering consent checks, or ICE lost every candidate pair: the ICE transport moved to
    /// `failed` after the media path was established.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
    record ConsentExpired() implements MediaTransportFailure {
        @Override
        public String message() {
            return "the peer withdrew consent or stopped answering consent checks";
        }
    }

    /// No media packet arrived for the configured media timeout: no authenticated packet, or on a plain transport no
    /// well-formed one. The peer stopped sending, or, on an SRTP transport, its keys no longer match this side's.
    /// Packets that fail authentication never fail the transport by themselves, since anyone who can reach the port
    /// can send them; they only show up in `authenticationFailures`, which is always `0` on a plain transport.
    ///
    /// @param silence                how long no media packet arrived, at least the configured media timeout
    /// @param authenticationFailures the packets that failed SRTP or SRTCP authentication during that time
    record MediaTimeout(Duration silence, long authenticationFailures) implements MediaTransportFailure {
        /// Creates the failure.
        ///
        /// @param silence                how long no media packet arrived
        /// @param authenticationFailures the packets that failed authentication meanwhile
        public MediaTimeout {
            Objects.requireNonNull(silence, "silence cannot be null");
        }

        @Override
        public String message() {
            var text = "no media for " + silence.toMillis() + " ms";
            return authenticationFailures == 0
                    ? text
                    : text + " (" + authenticationFailures + " packets failed SRTP authentication meanwhile)";
        }
    }

    /// The peer closed the DTLS association with `close_notify`.
    record DtlsClosedByPeer() implements MediaTransportFailure {
        @Override
        public String message() {
            return "the peer closed the DTLS association";
        }
    }

    /// The DTLS association failed after the handshake, for instance on a fatal alert from the peer.
    ///
    /// @param alert the alert, when one is known
    record DtlsFailed(Optional<DtlsAlert> alert) implements MediaTransportFailure {
        /// Checks the components.
        public DtlsFailed {
            Objects.requireNonNull(alert, "alert cannot be null");
        }

        @Override
        public String message() {
            return alert.map(value -> "the DTLS association failed with " + value).orElse("the DTLS association failed");
        }
    }

    /// The datagram path failed: the socket could not be read any more.
    ///
    /// The message and the string form name only the type of [#cause()], never its text, so an application that logs
    /// or wraps the failure decides itself whether the socket's own message may be shown. Two failures are equal when
    /// their causes are the same exception object, since an exception compares by identity.
    ///
    /// @param cause the failure of the socket that ended the path
    record PathFailed(IOException cause) implements MediaTransportFailure {
        /// Checks the components.
        public PathFailed {
            Objects.requireNonNull(cause, "cause cannot be null");
        }

        @Override
        public String message() {
            return "the media path failed: " + cause.getClass().getName();
        }

        /// {@return the record's name and the type of [#cause()], without the cause's message}
        @Override
        public String toString() {
            return "PathFailed[cause=" + cause.getClass().getName() + "]";
        }
    }
}
