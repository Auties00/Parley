package com.github.auties00.parley.jfr;

import com.github.auties00.parley.diagnostics.ContextEvent;

import jdk.jfr.Category;
import jdk.jfr.DataAmount;
import jdk.jfr.Description;
import jdk.jfr.Frequency;
import jdk.jfr.Label;
import jdk.jfr.Name;
import jdk.jfr.Percentage;
import jdk.jfr.Period;
import jdk.jfr.Throttle;
import jdk.jfr.Timespan;
import jdk.jfr.Unsigned;

/// The JFR event types Parley commits, one nested class each; [Diagnostics] is the only code that creates them.
final class Events {
    private Events() {
    }

    /// A state change of a peer connection: its connection, signaling, ICE connection or ICE gathering state.
    @Name("parley.PeerConnectionState")
    @Label("Peer Connection State")
    @Category({"Parley", "Peer Connection"})
    @Description("A peer connection's connection, signaling, ICE connection or ICE gathering state changed")
    static final class PeerConnectionState extends ContextEvent {
        @Label("Machine")
        @Description("The state machine that changed: connection, signaling, iceConnection or iceGathering")
        String machine;

        @Label("State")
        String state;
    }

    /// A state change of an ICE transport.
    @Name("parley.IceTransportState")
    @Label("ICE Transport State")
    @Category({"Parley", "ICE"})
    @Description("An ICE agent's transport state changed")
    static final class IceTransportState extends ContextEvent {
        @Label("Previous State")
        String previousState;

        @Label("State")
        String state;
    }

    /// A state change of an ICE candidate pair.
    @Name("parley.IceCandidatePairState")
    @Label("ICE Candidate Pair State")
    @Category({"Parley", "ICE"})
    @Description("A candidate pair of an ICE checklist changed state")
    static final class IceCandidatePairState extends ContextEvent {
        @Label("Local Candidate")
        @Description("The local candidate: type, protocol and address")
        String localCandidate;

        @Label("Remote Candidate")
        @Description("The remote candidate: type, protocol and address")
        String remoteCandidate;

        @Label("Previous State")
        @Description("The previous state, or none when the pair was just formed")
        String previousState;

        @Label("State")
        String state;

        @Label("Nominated")
        boolean nominated;
    }

    /// The selection of a candidate pair.
    @Name("parley.IceSelectedPair")
    @Label("ICE Selected Pair")
    @Category({"Parley", "ICE"})
    @Description("An ICE agent selected the candidate pair it sends on")
    static final class IceSelectedPair extends ContextEvent {
        @Label("Local Candidate")
        @Description("The local candidate: type, protocol and address")
        String localCandidate;

        @Label("Remote Candidate")
        @Description("The remote candidate: type, protocol and address")
        String remoteCandidate;

        @Label("Nominated")
        boolean nominated;

        @Label("Round-Trip Time")
        @Description("The last round-trip time a check on the pair measured, zero when none did")
        @Timespan(Timespan.NANOSECONDS)
        long roundTripTime;

        @Label("Selection Changes")
        @Description("How many times the agent changed its selected pair, this change included")
        long selectionChanges;
    }

    /// The expiry of consent on a pair.
    @Name("parley.IceConsentExpired")
    @Label("ICE Consent Expired")
    @Category({"Parley", "ICE"})
    @Description("Consent to send on a selected candidate pair expired (RFC 7675): the peer stopped answering")
    static final class IceConsentExpired extends ContextEvent {
        @Label("Local Candidate")
        String localCandidate;

        @Label("Remote Candidate")
        String remoteCandidate;

        @Label("Silence")
        @Description("How long the pair went without a consent response")
        @Timespan(Timespan.NANOSECONDS)
        long silence;
    }

    /// One TURN allocation transaction.
    @Name("parley.TurnAllocation")
    @Label("TURN Allocation")
    @Category({"Parley", "TURN"})
    @Description("A TURN allocation was created, refreshed or failed")
    static final class TurnAllocation extends ContextEvent {
        @Label("Server")
        @Description("The TURN server URI")
        String server;

        @Label("Operation")
        @Description("ALLOCATE, REFRESH, or EXPIRED when the allocation ended without a refresh the server accepted")
        String operation;

        @Label("Outcome")
        @Description("SUCCEEDED or FAILED")
        String outcome;

        @Label("Error Code")
        @Description("The STUN error code of a refusal, zero when the server did not send one")
        int errorCode;

        @Label("Failure")
        @Description("Why the operation failed")
        String failure;

        @Label("Lifetime")
        @Description("The lifetime the server granted")
        @Timespan(Timespan.SECONDS)
        long lifetime;

        @Label("Relayed Address")
        String relayedAddress;
    }

    /// One DTLS handshake.
    @Name("parley.DtlsHandshake")
    @Label("DTLS Handshake")
    @Category({"Parley", "DTLS"})
    @Description("A DTLS handshake, from its start to its outcome")
    static final class DtlsHandshake extends ContextEvent {
        @Label("Role")
        String role;

        @Label("Outcome")
        @Description("CONNECTED or FAILED")
        String outcome;

        @Label("Version")
        String version;

        @Label("Cipher Suite")
        String cipherSuite;

        @Label("SRTP Profile")
        String srtpProfile;

        @Label("Alert")
        @Description("The alert that ended a failed handshake")
        String alert;

        @Label("Remote Alert")
        @Description("Whether the peer sent the alert")
        boolean remoteAlert;

        @Label("Failure")
        @Description("Why the handshake failed")
        String failure;
    }

    /// The SRTP and SRTCP packets refused in an interval.
    @Name("parley.SrtpErrors")
    @Label("SRTP Errors")
    @Category({"Parley", "SRTP"})
    @Description("Received SRTP and SRTCP packets a transport refused during the last period; periods without any are "
            + "not recorded")
    @Period("1 s")
    static final class SrtpErrors extends ContextEvent {
        @Label("Authentication Failures")
        long authenticationFailures;

        @Label("Replayed Packets")
        long replayedPackets;

        @Label("Malformed Packets")
        long malformedPackets;

        @Label("Unkeyed Packets")
        @Description("Packets no key could authenticate: before the transport was keyed, after it was closed, after "
                + "the peer's SDES lifetime was used up, or from a new SSRC once the key keeps the replay state of as many "
                + "SSRCs as it can")
        long unkeyedPackets;
    }

    /// The RTCP feedback of one stream in an interval.
    @Name("parley.RtcpFeedback")
    @Label("RTCP Feedback")
    @Category({"Parley", "RTP"})
    @Description("The NACK, PLI and FIR messages of one RTP stream during the last period; periods without any are not "
            + "recorded")
    @Period("1 s")
    static final class RtcpFeedback extends ContextEvent {
        @Label("SSRC")
        @Unsigned
        long ssrc;

        @Label("Direction")
        @Description("received for feedback about a stream this side sends, sent for feedback this side sent about "
                + "a stream it receives")
        String direction;

        @Label("NACKs")
        long nacks;

        @Label("PLIs")
        long plis;

        @Label("FIRs")
        long firs;
    }

    /// A change of the congestion controller's target.
    @Name("parley.CongestionEstimate")
    @Label("Congestion Estimate")
    @Category({"Parley", "Congestion Control"})
    @Description("The congestion controller changed its target bitrate")
    @Throttle("10/s")
    static final class CongestionEstimate extends ContextEvent {
        @Label("Target Bitrate")
        @DataAmount(DataAmount.BITS)
        @Frequency
        long targetBitrate;

        @Label("Stable Target Bitrate")
        @DataAmount(DataAmount.BITS)
        @Frequency
        long stableTargetBitrate;

        @Label("Loss Ratio")
        @Percentage
        double lossRatio;

        @Label("Round-Trip Time")
        @Timespan(Timespan.NANOSECONDS)
        long roundTripTime;
    }

    /// The playout problems of one audio buffer in an interval.
    @Name("parley.AudioPlayout")
    @Label("Audio Playout")
    @Category({"Parley", "Jitter Buffer"})
    @Description("Late and discarded packets and concealment (underruns) of an audio playout buffer during the last "
            + "period; periods without any are not recorded")
    @Period("1 s")
    static final class AudioPlayout extends ContextEvent {
        @Label("Late Packets")
        long packetsLate;

        @Label("Discarded Packets")
        long packetsDiscarded;

        @Label("Concealment Events")
        @Description("Underruns: times the buffer ran dry and concealed")
        long concealmentEvents;

        @Label("Concealed Samples")
        long concealedSamples;
    }

    /// The assembly problems of one video assembler in an interval.
    @Name("parley.VideoAssembly")
    @Label("Video Assembly")
    @Category({"Parley", "Jitter Buffer"})
    @Description("Lost packets, dropped frames, freezes and key frame requests of a video frame assembler during the "
            + "last period; periods without any are not recorded")
    @Period("1 s")
    static final class VideoAssembly extends ContextEvent {
        @Label("Lost Packets")
        long packetsLost;

        @Label("Discarded Packets")
        long packetsDiscarded;

        @Label("Dropped Frames")
        long framesDropped;

        @Label("Freezes")
        long freezes;

        @Label("Key Frame Requests")
        long keyFrameRequests;
    }

    /// A state change of an SCTP association.
    @Name("parley.SctpAssociation")
    @Label("SCTP Association")
    @Category({"Parley", "Data Channels"})
    @Description("The SCTP association under the data channels connected, or closed")
    static final class SctpAssociation extends ContextEvent {
        @Label("State")
        String state;

        @Label("Reason")
        @Description("Why the association closed, when it did not close normally")
        String reason;
    }

    /// A non-fatal error of an SCTP association.
    @Name("parley.SctpAssociationError")
    @Label("SCTP Association Error")
    @Category({"Parley", "Data Channels"})
    @Description("The SCTP association reported a non-fatal error")
    @Throttle("10/s")
    static final class SctpAssociationError extends ContextEvent {
        @Label("Kind")
        String kind;

        @Label("Message")
        String message;
    }

    /// A state change or error of a data channel.
    @Name("parley.DataChannel")
    @Label("Data Channel")
    @Category({"Parley", "Data Channels"})
    @Description("A data channel opened, started closing, closed or reported an error")
    static final class DataChannel extends ContextEvent {
        @Label("Label")
        String label;

        @Label("Protocol")
        String protocol;

        @Label("Stream")
        @Description("The SCTP stream id, -1 before one is assigned")
        int streamId;

        @Label("Event")
        @Description("OPEN, CLOSING, CLOSED or ERROR")
        String event;

        @Label("Error")
        @Description("The error an ERROR event reports")
        String error;
    }
}
