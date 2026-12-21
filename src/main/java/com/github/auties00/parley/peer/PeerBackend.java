package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidatePair;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.stats.RtcStats;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

/// The transport side of a peer connection: everything below the offer/answer exchange.
///
/// The JSEP engine decides what to run from the descriptions alone and tells the backend through these calls; the
/// backend reports transport events back through the [Listener] it was created with. [#apply(Negotiated, boolean)]
/// and [#close()] are called one at a time, without the connection's state lock held; the other calls may hold it.
/// No call blocks on the network.
interface PeerBackend extends AutoCloseable {
    /// Creates backends.
    @FunctionalInterface
    interface Factory {
        /// {@return a backend for a peer connection with `configuration` that reports to `listener`}
        PeerBackend create(Configuration configuration, Listener listener);
    }

    /// Receives the transport events of a backend; each method may be called from any thread.
    interface Listener {
        /// A local candidate was gathered on a transport.
        ///
        /// @param candidate     the attribute value without `candidate:`
        /// @param url           the STUN or TURN server it was gathered from, or an empty optional
        /// @param relayProtocol the protocol to the TURN server of a relayed candidate, or an empty optional
        void onLocalCandidate(String transportId, String candidate, Optional<URI> url,
                              Optional<IceProtocol> relayProtocol);

        /// The candidate gathering state of a transport changed.
        void onGatheringState(String transportId, IceGatheringState state);

        /// A STUN or TURN server could not be used.
        ///
        /// @param address the local address the request was sent from, or an empty optional
        /// @param port    the local port the request was sent from, or an empty optional
        void onCandidateError(String transportId, Optional<String> address, OptionalInt port, URI server,
                              int errorCode, String reason);

        /// The ICE state of a transport changed.
        void onIceState(String transportId, IceTransportState state);

        /// The DTLS state of a transport changed.
        void onDtlsState(String transportId, DtlsState state);

        /// The peer opened a data channel.
        void onDataChannel(DataChannel channel);

        /// {@return whether the connection takes another data channel the peer opens now: `false` while every
        /// reader of its events, or its backlog when no reader took it, holds
        /// [SctpTransport#MAX_PENDING_INCOMING_CHANNELS] channel events undelivered, so the association refuses the
        /// channels the peer opens beyond them instead of the events piling up}
        boolean acceptsDataChannel();

        /// A data channel, opened locally or by the peer, became open.
        void onDataChannelOpened();

        /// A data channel that was open closed.
        void onDataChannelClosed();

        /// The RTP session of a transport moved one of a sender's sources to another SSRC after a collision; the
        /// next offer must announce it.
        ///
        /// @param sender  the sender
        /// @param oldSsrc the SSRC given up
        /// @param newSsrc the SSRC used from now on
        void onSsrcChanged(RtpSender sender, long oldSsrc, long newSsrc);

        /// A transport failed for a reason neither ICE nor DTLS reports, such as its pacer stopping or ICE not
        /// connecting within the handshake timeout, so the connection is failed.
        ///
        /// @param transportId the transport
        void onTransportFailed(String transportId);

        /// A transport whose ICE failed or did not connect in time, before its first DTLS handshake, connects again
        /// after a later negotiation, such as an ICE restart: the failure reported for it no longer holds.
        ///
        /// @param transportId the transport
        void onTransportRetrying(String transportId);

        /// {@return the connection's fixed origin, through which every reading of its clock that a statistics object
        /// reports becomes an instant}
        ClockAnchor clockAnchor();
    }

    /// {@return the fingerprints of the local certificates, which every offer and answer carries}
    List<SdpAttribute.Fingerprint> fingerprints();

    /// Starts gathering candidates for a transport the local description introduces, with its local credentials;
    /// the transport takes an ICE agent of the candidate pool when one is left, which reports the candidates it
    /// already gathered.
    ///
    /// Called again with the same id after an ICE restart, with the new credentials.
    ///
    /// @return `true` when the transport started gathering, or restarted it for new credentials, so its gathering
    ///         state is `GATHERING` until it reports a later one; `false` when nothing changed
    boolean startGathering(String transportId, Negotiated.IceCredentials credentials);

    /// Releases the ICE agents of the candidate pool no transport took, as when the first local description has been
    /// applied and created every transport it needs; the pool is never filled again. Idempotent.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    void discardCandidatePool();

    /// Returns a transport whose ICE restart a rollback discarded to the generation it ran before: its agent gathers
    /// with `credentials` again and, when the last applied negotiation runs the transport with them, takes back that
    /// negotiation's remote parameters and candidates. Does nothing when the transport already uses `credentials`
    /// or does not run.
    ///
    /// @param transportId the transport
    /// @param credentials the local credentials of the generation before the restart
    void cancelIceRestart(String transportId, Negotiated.IceCredentials credentials);

    /// Closes a transport a rolled-back local offer started, which no negotiation ran: its ICE agent stops gathering
    /// and releases its sockets and TURN allocations, its DTLS association closes, and the statistics no longer
    /// report it. Does nothing when the transport does not run.
    ///
    /// @param transportId the transport
    void discardTransport(String transportId);

    /// Takes a configuration [PeerConnection#setConfiguration(Configuration)] accepted.
    ///
    /// The ICE servers and the ICE transport and host candidate policies apply to the next gathering, of a new
    /// transport or of an ICE restart, and, while the candidate pool is not discarded, to the pool, which gathers
    /// again under them with the new pool size; the handshake timeout to the next ICE and DTLS handshake; the bitrate range to
    /// the transports created later, and its ceiling at once to the existing ones.
    ///
    /// @param configuration the configuration, whose fixed settings equal the current ones
    void updateConfiguration(Configuration configuration);

    /// Records the transport an applied offer proposes for its data section, which [#sctpTransport()] reports a
    /// connecting association over until an answer negotiates the section; called after every description is
    /// applied, a rollback included, before [#apply(Negotiated, boolean)] runs its outcome.
    ///
    /// @param transportId the transport of the pending offer's live data section, or an empty optional when no
    ///                    offer in progress proposes one
    /// @param movesData   whether the pending offer may move the data section onto another transport of the peer:
    ///                    it puts the section in a BUNDLE group under another tag than the current local description
    ///                    does, or takes it into or out of one
    /// @param answered    whether the applied description is a final answer, whose outcome
    ///                    [#apply(Negotiated, boolean)] runs next
    void proposeDataTransport(Optional<String> transportId, boolean movesData, boolean answered);

    /// Runs the outcome of an offer/answer exchange: creates, updates and closes transports and streams.
    ///
    /// @param negotiated  the outcome
    /// @param finalAnswer whether the exchange ended with a final answer rather than a provisional one
    void apply(Negotiated negotiated, boolean finalAnswer);

    /// Stops the streams of a stopped transceiver's section at once, the W3C "stop sending and receiving": its send
    /// streams leave with an RTCP BYE and its receive streams end, before the next negotiation rejects the section.
    ///
    /// @param mid the section
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    void stopMedia(String mid);

    /// Hands a trickled remote candidate to a transport.
    ///
    /// @param transportId the transport
    /// @param candidate   the attribute value without `candidate:`
    void addRemoteCandidate(String transportId, String candidate);

    /// Tells a transport that the peer gathers no further candidates.
    void endOfRemoteCandidates(String transportId);

    /// {@return a data channel the application opens}
    ///
    /// The channel opens once the data section is negotiated and SCTP is established.
    DataChannel createDataChannel(String label, DataChannelInit init);

    /// {@return the statistics of the transports, streams and channels the backend runs, measured at `now`}
    ///
    /// The packet times the backend stamped on the connection's clock become instants through the pair `now` and
    /// `nowNanos`, `now` being `nowNanos` converted through `anchor`, so a stamp `d` nanoseconds before `nowNanos` is
    /// reported `d` before `now`; one stamped after `nowNanos`, while the statistics are read, is reported at `now`. The
    /// arrival of an RTCP report, the timestamp of the remote statistics it carries, converts through `anchor` and is
    /// capped at `now` the same way.
    ///
    /// @param now          the time of the report, `nowNanos` converted through `anchor`
    /// @param nowNanos     the same moment on the connection's clock
    /// @param anchor       the connection's fixed origin, through which the arrival times of the stored RTCP reports
    ///                     become instants, so one report keeps its timestamp across calls
    /// @param mediaSources the id of the media source statistics of a local track, which an outbound stream sending
    ///                     it names, or an empty optional for a track the connection reports no source for
    List<RtcStats> statistics(Instant now, long nowNanos, ClockAnchor anchor,
                              java.util.function.Function<LocalTrack, Optional<String>> mediaSources);

    /// Applies new encoding parameters to the streams of a sender.
    void updateEncodings(RtpSender sender, List<Encoding> encodings);

    /// Applies a new jitter buffer target to a receiver.
    void updateJitterBufferTarget(RtpReceiver receiver, Optional<Duration> target);

    /// Hands a receiver's in-place frame transform to its jitter buffers; a backend without them ignores it.
    default void updateFrameTransform(RtpReceiver receiver, FrameTransform transform) {
    }

    /// Asks the peer for a key frame on the streams of a receiver, or on its layer `rid`; does nothing before they
    /// exist.
    void requestKeyFrame(RtpReceiver receiver, Optional<String> rid);

    /// {@return the view of a transport's DTLS layer, or an empty optional when the transport does not run}
    Optional<PeerDtlsTransport> dtlsTransport(String transportId);

    /// {@return the local candidate of the pair a transport's ICE agent selected, or an empty optional before it
    /// selected one or when the transport does not run}
    ///
    /// @implSpec The default reads the selected pair of [#dtlsTransport(String)]; it takes no lock the connection's
    /// callbacks hold, so the JSEP engine may call it while it holds the connection lock.
    default Optional<IceCandidate> selectedLocalCandidate(String transportId) {
        return dtlsTransport(transportId).flatMap(dtls -> dtls.iceTransport().selectedCandidatePair())
                .map(IceCandidatePair::local);
    }

    /// {@return the view of the SCTP association: of the negotiated data section, else of the one an applied offer
    /// proposes ([#proposeDataTransport(Optional, boolean, boolean)]) in state `connecting`; an empty optional when there is neither}
    Optional<PeerSctpTransport> sctpTransport();

    /// Closes every transport; called once, by [PeerConnection#close()]. Never throws: each resource is closed on
    /// its own.
    @Override
    void close();
}
