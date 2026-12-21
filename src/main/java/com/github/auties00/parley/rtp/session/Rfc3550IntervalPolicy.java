package com.github.auties00.parley.rtp.session;

/// The RTCP interval of RFC 3550 section 6.3 and appendix A.7, [RtcpIntervalPolicy#rfc3550()].
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
final class Rfc3550IntervalPolicy implements RtcpIntervalPolicy {
    /// The shared instance; the policy is stateless.
    static final Rfc3550IntervalPolicy INSTANCE = new Rfc3550IntervalPolicy();

    private Rfc3550IntervalPolicy() {
    }

    @Override
    public long intervalNanos(RtcpIntervalContext context) {
        var minimum = context.minimumIntervalNanos() / 1e9;
        if (context.initial()) {
            minimum /= 2;
        }
        var rtcpBandwidth = context.sessionBandwidthBps() * RtcpScheduler.RTCP_FRACTION / 8;
        var td = RtcpScheduler.deterministicInterval(Math.max(context.members(), 1), context.senders(), rtcpBandwidth,
                context.weSent(), context.averagePacketSize(), minimum);
        var t = td * (context.random().nextDouble() + 0.5) / RtcpScheduler.COMPENSATION;
        return (long) (t * 1e9);
    }

    @Override
    public String toString() {
        return "RtcpIntervalPolicy.rfc3550()";
    }
}
