package com.github.auties00.parley.rtp.session;

import java.util.random.RandomGenerator;

/// What an [RtcpIntervalPolicy] may base the interval between two regular RTCP reports on: the membership the
/// session counts, the average size of the RTCP packets it sends and receives, and the configured bounds.
///
/// The session hands the policy a view of its scheduler's state, valid only during the call: a policy reads it and
/// keeps nothing of it. The view is not thread-safe; the session calls the policy holding its lock.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.3 RFC 3550 section 6.3: RTCP Transmission Interval
public interface RtcpIntervalContext {
    /// {@return the members of the session, the local participant included, at least one}
    int members();

    /// {@return the members that sent RTP within the last two minimum report intervals, the local participant
    /// included}
    int senders();

    /// {@return whether the local participant sent RTP within the last two minimum report intervals}
    boolean weSent();

    /// {@return the average size of the RTCP packets sent and received, in bytes, with the lower-layer headers}
    double averagePacketSize();

    /// {@return whether no regular report has been scheduled yet, the case RFC 3550 halves the minimum for}
    boolean initial();

    /// {@return the minimum report interval of the session's [RtcpConfig], in nanoseconds}
    long minimumIntervalNanos();

    /// {@return the session bandwidth of the session's [RtcpConfig], in bits per second}
    long sessionBandwidthBps();

    /// {@return the session's random generator, for a policy that randomizes the interval}
    RandomGenerator random();
}
