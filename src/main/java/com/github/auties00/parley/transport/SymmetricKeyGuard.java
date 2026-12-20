package com.github.auties00.parley.transport;

import java.util.Arrays;

/// The guard of an [SrtpTransport] keyed in part or in whole with [SrtpKeying.Symmetric]: it keeps the SSRCs this side
/// sends from apart from those the peer sends from, as that form documents.
///
/// It tracks the SSRCs this side protected RTP from and those authenticated RTP arrived from, and, when RTCP is keyed
/// symmetrically, the sender SSRCs this side protected RTCP from and those authenticated RTCP arrived from; the exempt
/// SSRCs are in none of them. A send from an SSRC of the matching remote set is refused, and a received packet from an
/// SSRC of the matching local set is dropped. The lookups on the packet paths take no lock and allocate nothing; an
/// SSRC new to its set is added under one lock that re-checks the other sets, so a local send and a received packet
/// that race on the same new SSRC never both pass.
///
/// # Threading
///
/// Every method may be called from any thread.
final class SymmetricKeyGuard {
    /// The SSRCs exempt from the guard, sorted.
    private final long[] exempt;

    /// Whether RTP is keyed symmetrically, so received RTP from a local SSRC is a reflection.
    private final boolean rtpShared;

    /// Whether RTCP is keyed symmetrically, so its sender SSRCs are tracked and received RTCP from a local SSRC is a
    /// reflection.
    private final boolean rtcpShared;

    /// The most remote SSRCs tracked per kind; past it, authenticated packets from a new SSRC are dropped.
    private final int maxRemoteSources;

    /// Serializes additions to the four sets and the checks that must see them together.
    private final Object lock = new Object();

    /// The SSRCs this side sent RTP from.
    private final SsrcSet local = new SsrcSet();

    /// The SSRCs authenticated RTP arrived from.
    private final SsrcSet remote = new SsrcSet();

    /// The sender SSRCs this side sent RTCP from; tracked only when RTCP is shared.
    private final SsrcSet localRtcp = new SsrcSet();

    /// The sender SSRCs authenticated RTCP arrived from; tracked only when RTCP is shared.
    private final SsrcSet remoteRtcp = new SsrcSet();

    /// Creates a guard.
    ///
    /// @param exempt           the exempt SSRCs, sorted, owned by the guard
    /// @param rtpShared        whether RTP is keyed symmetrically
    /// @param rtcpShared       whether RTCP is keyed symmetrically
    /// @param maxRemoteSources the most remote SSRCs tracked per kind, at least `1`
    SymmetricKeyGuard(long[] exempt, boolean rtpShared, boolean rtcpShared, int maxRemoteSources) {
        this.exempt = exempt;
        this.rtpShared = rtpShared;
        this.rtcpShared = rtcpShared;
        this.maxRemoteSources = maxRemoteSources;
    }

    /// {@return whether a packet from `ssrc` would be refused as this side's own: received RTP from an SSRC this side
    /// sends RTP from when RTP is shared, or RTCP from an SSRC this side sends RTP or RTCP from when RTCP is shared}
    ///
    /// @param ssrc the SSRC of an RTP packet, or the sender SSRC of an RTCP packet
    /// @param rtcp whether the packet is RTCP
    boolean isReflected(long ssrc, boolean rtcp) {
        if (rtcp) {
            return rtcpShared && (localRtcp.contains(ssrc) || local.contains(ssrc)) && !isExempt(ssrc);
        }
        return rtpShared && local.contains(ssrc) && !isExempt(ssrc);
    }

    /// Admits a local RTP send from `ssrc`, recording the SSRC on its first send.
    ///
    /// @param ssrc the SSRC
    /// @return whether the send may go ahead: `false` when authenticated RTP already arrived from the SSRC
    boolean admitLocal(long ssrc) {
        if (local.contains(ssrc)) {
            return true;
        }
        if (isExempt(ssrc)) {
            return true;
        }
        synchronized (lock) {
            if (remote.contains(ssrc)) {
                return false;
            }
            local.add(ssrc);
            return true;
        }
    }

    /// Admits a local RTCP send from the sender SSRC `ssrc`, recording the SSRC on its first send; every send passes
    /// when RTCP is not shared.
    ///
    /// @param ssrc the sender SSRC
    /// @return whether the send may go ahead: `false` when authenticated RTP or RTCP already arrived from the SSRC,
    ///         so both sides would protect RTCP from it under one key
    boolean admitLocalRtcp(long ssrc) {
        if (!rtcpShared || localRtcp.contains(ssrc) || isExempt(ssrc)) {
            return true;
        }
        synchronized (lock) {
            if (remoteRtcp.contains(ssrc) || remote.contains(ssrc)) {
                return false;
            }
            localRtcp.add(ssrc);
            return true;
        }
    }

    /// The outcome of [#admitRemote(long)] and [#admitRemoteRtcp(long)].
    enum Admission {
        /// The SSRC is known or exempt, or was added.
        ADMITTED,
        /// This side sends from the SSRC: the packet is a reflection or a keystream collision.
        LOCAL,
        /// The guard tracks its most remote SSRCs and admits no new one.
        FULL
    }

    /// Admits authenticated RTP from `ssrc`, recording the SSRC on its first packet.
    ///
    /// @param ssrc the SSRC
    /// @return the outcome
    Admission admitRemote(long ssrc) {
        if (remote.contains(ssrc) || isExempt(ssrc)) {
            return Admission.ADMITTED;
        }
        synchronized (lock) {
            if (local.contains(ssrc)) {
                return Admission.LOCAL;
            }
            if (remote.contains(ssrc)) {
                return Admission.ADMITTED;
            }
            if (remote.size() >= maxRemoteSources) {
                return Admission.FULL;
            }
            remote.add(ssrc);
            return Admission.ADMITTED;
        }
    }

    /// Admits authenticated RTCP from the sender SSRC `ssrc`, recording the SSRC on its first packet; every packet is
    /// admitted when RTCP is not shared.
    ///
    /// @param ssrc the sender SSRC
    /// @return the outcome
    Admission admitRemoteRtcp(long ssrc) {
        if (!rtcpShared || remoteRtcp.contains(ssrc) || isExempt(ssrc)) {
            return Admission.ADMITTED;
        }
        synchronized (lock) {
            if (localRtcp.contains(ssrc) || local.contains(ssrc)) {
                return Admission.LOCAL;
            }
            if (remoteRtcp.contains(ssrc)) {
                return Admission.ADMITTED;
            }
            if (remoteRtcp.size() >= maxRemoteSources) {
                return Admission.FULL;
            }
            remoteRtcp.add(ssrc);
            return Admission.ADMITTED;
        }
    }

    /// {@return whether `ssrc` is exempt from the guard}
    private boolean isExempt(long ssrc) {
        return exempt.length != 0 && Arrays.binarySearch(exempt, ssrc) >= 0;
    }
}
