package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.RtpCodecParameters;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/// The parameters of a sender, the W3C `RTCRtpSendParameters`, which [RtpSender#getParameters()] returns and
/// [RtpSender#setParameters(RtpSendParameters)] applies.
///
/// Only the encodings and the degradation preference can be changed, the encodings only in their caps, activity,
/// priorities, scalability modes, codecs and adaptive packetization time: a call with another transaction id,
/// another encoding count or other RTP stream ids fails.
///
/// {@snippet lang = java :
/// var parameters = sender.getParameters();
/// sender.setParameters(parameters
///         .withEncodings(parameters.encodings().stream().map(encoding -> encoding.withMaxBitrate(500_000)).toList())
///         .withDegradationPreference(DegradationPreference.MAINTAIN_RESOLUTION));
/// }
///
/// @param transactionId         the token that ties a `setParameters` call to the `getParameters` call it edits
/// @param encodings             the encodings, one per simulcast layer
/// @param headerExtensions      the negotiated header extensions, read-only
/// @param rtcp                  the RTCP parameters, read-only
/// @param codecs                the negotiated codecs in preference order, read-only
/// @param degradationPreference what the encoder should give up first under constraint, or an empty optional to let
///                              the encoder decide
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
public record RtpSendParameters(String transactionId, List<Encoding> encodings,
                                List<RtpHeaderExtensionParameters> headerExtensions, RtcpParameters rtcp,
                                List<RtpCodecParameters> codecs,
                                Optional<DegradationPreference> degradationPreference) {
    /// Creates the parameters, copying the lists.
    ///
    /// @param transactionId         the transaction id
    /// @param encodings             the encodings
    /// @param headerExtensions      the header extensions
    /// @param rtcp                  the RTCP parameters
    /// @param codecs                the codecs
    /// @param degradationPreference the degradation preference, or an empty optional
    public RtpSendParameters {
        Objects.requireNonNull(transactionId, "transactionId cannot be null");
        encodings = List.copyOf(encodings);
        headerExtensions = List.copyOf(headerExtensions);
        Objects.requireNonNull(rtcp, "rtcp cannot be null");
        codecs = List.copyOf(codecs);
        Objects.requireNonNull(degradationPreference, "degradationPreference cannot be null");
    }

    /// {@return a copy with other encodings}
    ///
    /// @param newEncodings the encodings
    public RtpSendParameters withEncodings(List<Encoding> newEncodings) {
        return new RtpSendParameters(transactionId, newEncodings, headerExtensions, rtcp, codecs,
                degradationPreference);
    }

    /// {@return a copy with a degradation preference}
    ///
    /// @param preference what the encoder should give up first
    public RtpSendParameters withDegradationPreference(DegradationPreference preference) {
        return new RtpSendParameters(transactionId, encodings, headerExtensions, rtcp, codecs,
                Optional.of(Objects.requireNonNull(preference, "preference cannot be null")));
    }

    /// {@return a copy without a degradation preference, leaving the choice to the encoder}
    public RtpSendParameters withoutDegradationPreference() {
        return new RtpSendParameters(transactionId, encodings, headerExtensions, rtcp, codecs, Optional.empty());
    }
}
