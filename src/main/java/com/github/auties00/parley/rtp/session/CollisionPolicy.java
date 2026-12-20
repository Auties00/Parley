package com.github.auties00.parley.rtp.session;

/// What an [RtpSession] does when a remote packet carries one of its own SSRCs.
///
/// - [#rfc3550()], the default, resolves the collision as RFC 3550 section 8.2 requires: the local stream leaves the
///   SSRC with a BYE and moves to a new random one, within the limits the session documents.
/// - [#fixedSsrcs()] never renumbers a local SSRC: the packet is dropped and counted, and the stream keeps its SSRC.
///   This is the policy of a session whose SSRCs are not its own to choose: SSRCs the application derives from a key
///   or a signalled identity, which the peer expects unchanged and to which keys or routes are bound, or a session
///   behind a relay that reflects packets back.
///
/// Neither policy treats a packet from the session's
/// [feedback sender SSRC][RtpSession.Builder#feedbackSenderSsrc(long)] as a collision: the session sends no RTP from
/// it, so other participants may share it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-8.2 RFC 3550 section 8.2: Collision Resolution and Loop Detection
public sealed interface CollisionPolicy permits CollisionPolicy.Rfc3550, CollisionPolicy.FixedSsrcs {
    /// {@return the policy of RFC 3550 section 8.2: a colliding local stream moves to a new random SSRC}
    static CollisionPolicy rfc3550() {
        return Rfc3550.INSTANCE;
    }

    /// {@return the policy that never renumbers a local SSRC and drops the colliding packet}
    static CollisionPolicy fixedSsrcs() {
        return FixedSsrcs.INSTANCE;
    }

    /// The policy of RFC 3550 section 8.2, which renumbers a colliding local stream.
    enum Rfc3550 implements CollisionPolicy {
        /// The only instance.
        INSTANCE
    }

    /// The policy that keeps every local SSRC and drops the colliding packet.
    enum FixedSsrcs implements CollisionPolicy {
        /// The only instance.
        INSTANCE
    }
}
