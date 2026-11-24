package com.github.auties00.parley.rtp.session;

import java.util.Objects;

/// A key frame request a peer sent for one of the local send streams.
///
/// @param method        whether the peer sent a PLI or a FIR
/// @param mediaSsrc     the local SSRC the request targets
/// @param requesterSsrc the SSRC of the peer that sent the request
/// @param arrivalNanos  when the request arrived, in nanoseconds of the session's clock
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
public record KeyFrameRequest(KeyFrameMethod method, long mediaSsrc, long requesterSsrc, long arrivalNanos) {
    /// Checks `method` is not `null`.
    public KeyFrameRequest {
        Objects.requireNonNull(method, "method cannot be null");
    }
}
