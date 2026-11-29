package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpPolicy;

import java.util.Objects;

/// How an established [MediaTransport] protects its media, as reported by [MediaTransportEvent.Established].
///
/// [Plain] carries media unprotected: its packets are neither encrypted nor authenticated. So does [Sdes] when both
/// `a=crypto` lines carry `UNENCRYPTED_SRTP` and `UNAUTHENTICATED_SRTP`, for RTP; its components say what the lines
/// left on.
public sealed interface MediaTransportProtection {
    /// {@return whether RTP is protected: encrypted, or at least authenticated, under keys the two sides agreed}
    ///
    /// SRTP keyed by DTLS is always authenticated. Under SDES keys RTP may be only encrypted (`UNAUTHENTICATED_SRTP`),
    /// only authenticated (`UNENCRYPTED_SRTP`), or neither when the lines carry both, which this method reports as
    /// `false` although SRTCP stays authenticated.
    boolean isProtected();

    /// SRTP keyed by a DTLS-SRTP handshake (`UDP/TLS/RTP/SAVPF`).
    ///
    /// @param profile the SRTP protection profile the handshake negotiated
    /// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
    record DtlsSrtp(SrtpProfile profile) implements MediaTransportProtection {
        /// Checks the components.
        public DtlsSrtp {
            Objects.requireNonNull(profile, "profile cannot be null");
        }

        @Override
        public boolean isProtected() {
            return true;
        }
    }

    /// SRTP keyed by the `a=crypto` lines of the offer and answer (`RTP/SAVP`), with what the lines' session
    /// parameters left on; both lines carry the same parameters, so the flags hold in both directions.
    ///
    /// SRTCP is always authenticated.
    ///
    /// @param suite            the crypto suite of the two lines
    /// @param rtpEncrypted     whether RTP payloads are encrypted, `false` under `UNENCRYPTED_SRTP`
    /// @param rtpAuthenticated whether RTP packets carry an authentication tag, `false` under `UNAUTHENTICATED_SRTP`
    /// @param rtcpEncrypted    whether RTCP packets are encrypted, `false` under `UNENCRYPTED_SRTCP`
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    record Sdes(SrtpCryptoSuite suite, boolean rtpEncrypted, boolean rtpAuthenticated, boolean rtcpEncrypted)
            implements MediaTransportProtection {
        /// Checks the components.
        public Sdes {
            Objects.requireNonNull(suite, "suite cannot be null");
        }

        /// {@return the protection two agreeing lines give, read from this side's line `local`}
        static Sdes of(SdesCrypto local) {
            var policy = local.suite().policy();
            var encrypts = policy.encryption() != SrtpPolicy.Encryption.NULL;
            var authenticates = policy.isAead() || policy.authentication() != SrtpPolicy.Authentication.NULL;
            return new Sdes(local.suite(), encrypts && !local.unencryptedSrtp(),
                    authenticates && !local.unauthenticatedSrtp(), encrypts && !local.unencryptedSrtcp());
        }

        /// {@return whether RTP is encrypted or authenticated; `false` when the lines turned off both}
        @Override
        public boolean isProtected() {
            return rtpEncrypted || rtpAuthenticated;
        }
    }

    /// No protection (`RTP/AVP`): RTP and RTCP cross the path as they are, so anyone on the path can read, alter or
    /// inject them.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    record Plain() implements MediaTransportProtection {
        @Override
        public boolean isProtected() {
            return false;
        }
    }
}
