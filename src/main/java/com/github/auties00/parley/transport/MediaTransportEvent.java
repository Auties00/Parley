package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.IceEvent;

import java.util.Objects;
import java.util.Optional;

/// What a [MediaTransport] reports to its event listener, serially and in order.
public sealed interface MediaTransportEvent {
    /// An event of the ICE agent: a gathered candidate, a state change, a new selected pair.
    ///
    /// @param event the ICE event
    record Ice(IceEvent event) implements MediaTransportEvent {
        /// Checks the components.
        public Ice {
            Objects.requireNonNull(event, "event cannot be null");
        }
    }

    /// A state change of the DTLS association.
    ///
    /// @param state the new state
    record DtlsStateChanged(DtlsState state) implements MediaTransportEvent {
        /// Checks the components.
        public DtlsStateChanged {
            Objects.requireNonNull(state, "state cannot be null");
        }
    }

    /// The media path is established and carries media, protected or not as `protection` says.
    ///
    /// A listener that records whether media is protected reads [MediaTransportProtection#isProtected()]: a transport
    /// established with `establishPlain` reports [MediaTransportProtection.Plain], and one established with
    /// `establishSdes` reports [MediaTransportProtection.Sdes], unprotected when the `a=crypto` lines turned off both
    /// the encryption and the authentication of RTP.
    ///
    /// @param protection how the media is protected
    record Established(MediaTransportProtection protection) implements MediaTransportEvent {
        /// Checks the components.
        public Established {
            Objects.requireNonNull(protection, "protection cannot be null");
        }

        /// {@return the SRTP profile a DTLS-SRTP handshake negotiated; empty for SDES keying and for plain media}
        public Optional<SrtpProfile> profile() {
            return protection instanceof MediaTransportProtection.DtlsSrtp(var profile)
                    ? Optional.of(profile)
                    : Optional.empty();
        }
    }

    /// The transport failed after it was established and has closed itself; the last event.
    ///
    /// @param failure why
    record Failed(MediaTransportFailure failure) implements MediaTransportEvent {
        /// Checks the components.
        public Failed {
            Objects.requireNonNull(failure, "failure cannot be null");
        }
    }
}
