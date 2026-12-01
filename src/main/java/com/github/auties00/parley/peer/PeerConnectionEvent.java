package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceTransportState;

import java.net.URI;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// An event of a [PeerConnection], the W3C `RTCPeerConnection` event handlers as one sealed hierarchy.
///
/// The events arrive through [PeerConnection#events()] or [PeerConnection#addListener(java.util.function.Consumer)],
/// in the order the connection raised them; the first stream opened also receives every event raised since the
/// connection was created.
///
/// The records are named so that none shares a simple name with a type of the library: the `icecandidate` event is
/// [IceCandidateGathered] rather than a second `IceCandidate`, and the `datachannel` event [RemoteDataChannel] rather
/// than a second `DataChannel`, so either can be imported next to the type it carries.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public sealed interface PeerConnectionEvent {
    /// The application should start an offer/answer exchange, the W3C `negotiationneeded` event: tracks, transceivers,
    /// directions or data channels changed since the last one, or an ICE restart was requested.
    record NegotiationNeeded() implements PeerConnectionEvent {
    }

    /// A local candidate was gathered and should be sent to the peer, the W3C `icecandidate` event.
    ///
    /// The peer can add a candidate only after the description that carries its username fragment, so it is sent
    /// over the same ordered channel as the descriptions, after that description. The event is not raised before
    /// [PeerConnection#setLocalDescription(JsepDescription)] has applied the description, but a listener runs on a
    /// thread of its own, possibly before the caller of `setLocalDescription` sent the description: a listener that
    /// forwards candidates holds each one until the description with its [IceCandidateInit#usernameFragment()] was
    /// sent.
    ///
    /// When a transport finishes gathering, the event carries an empty candidate with the transport's media section
    /// and username fragment ([IceCandidateInit#isEndOfCandidates()] is `true`), which tells the peer, through its
    /// `addIceCandidate`, that this section's candidates are complete; [EndOfCandidates] follows once every transport
    /// finished.
    ///
    /// @param candidate     the candidate, with the media section it belongs to
    /// @param url           the URL of the STUN or TURN server the candidate was gathered from, the W3C
    ///                      `RTCPeerConnectionIceEvent.url`, or an empty optional for a host candidate
    /// @param relayProtocol the protocol between Parley and the TURN server of a relayed candidate, the W3C
    ///                      `RTCIceCandidate.relayProtocol`, or an empty optional for any other candidate
    record IceCandidateGathered(IceCandidateInit candidate, Optional<URI> url, Optional<IceProtocol> relayProtocol)
            implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param candidate     the candidate
        /// @param url           the server URL, or an empty optional
        /// @param relayProtocol the relay protocol, or an empty optional
        public IceCandidateGathered {
            Objects.requireNonNull(candidate, "candidate cannot be null");
            Objects.requireNonNull(url, "url cannot be null");
            Objects.requireNonNull(relayProtocol, "relayProtocol cannot be null");
        }
    }

    /// Every transport finished gathering, the W3C `icecandidate` event with a `null` candidate; a peer that does not
    /// trickle can now be sent [PeerConnection#localDescription()], which holds every candidate.
    record EndOfCandidates() implements PeerConnectionEvent {
    }

    /// A STUN or TURN server could not be used, the W3C `icecandidateerror` event.
    ///
    /// @param address   the local address the request was sent from, or an empty optional when it is not known or
    ///                  must not be exposed
    /// @param port      the local port the request was sent from, or an empty optional with `address`
    /// @param url       the server URL
    /// @param errorCode the STUN error code, or a value of 700 and above for a failure to reach the server
    /// @param errorText the reason
    record IceCandidateError(Optional<String> address, OptionalInt port, URI url, int errorCode, String errorText)
            implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param address   the local address, or an empty optional
        /// @param port      the local port, or an empty optional
        /// @param url       the server URL
        /// @param errorCode the error code
        /// @param errorText the reason
        public IceCandidateError {
            Objects.requireNonNull(address, "address cannot be null");
            Objects.requireNonNull(port, "port cannot be null");
            Objects.requireNonNull(url, "url cannot be null");
            Objects.requireNonNull(errorText, "errorText cannot be null");
        }
    }

    /// The aggregate candidate gathering state changed, the W3C `icegatheringstatechange` event.
    ///
    /// @param state the new state
    record IceGatheringStateChanged(IceGatheringState state) implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param state the new state
        public IceGatheringStateChanged {
            Objects.requireNonNull(state, "state cannot be null");
        }
    }

    /// The aggregate ICE state changed, the W3C `iceconnectionstatechange` event.
    ///
    /// @param state the new state
    record IceConnectionStateChanged(IceTransportState state) implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param state the new state
        public IceConnectionStateChanged {
            Objects.requireNonNull(state, "state cannot be null");
        }
    }

    /// The aggregate ICE and DTLS state changed, the W3C `connectionstatechange` event.
    ///
    /// @param state the new state
    record ConnectionStateChanged(PeerConnectionState state) implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param state the new state
        public ConnectionStateChanged {
            Objects.requireNonNull(state, "state cannot be null");
        }
    }

    /// The signaling state changed, the W3C `signalingstatechange` event.
    ///
    /// @param state the new state
    record SignalingStateChanged(SignalingState state) implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param state the new state
        public SignalingStateChanged {
            Objects.requireNonNull(state, "state cannot be null");
        }
    }

    /// The peer started sending on a media section, the W3C `track` event.
    ///
    /// The event is raised again for a track that is already receiving when a remote description adds a stream id
    /// to the track's streams, as the W3C "set the associated remote streams" does, after the
    /// [TrackStreamsChanged] that reports the change; an application that builds one renderer per track keys it on
    /// the receiver.
    ///
    /// @param receiver    the receiver whose track now carries media
    /// @param streams     the ids of the media streams the peer put the track in: those its `a=msid` lines name (none
    ///                    for `a=msid:-`), or, when its section has no `a=msid` line, the id of the session's default
    ///                    stream, which every such track of the connection shares
    /// @param transceiver the transceiver of the receiver
    record Track(RtpReceiver receiver, List<String> streams, RtpTransceiver transceiver) implements PeerConnectionEvent {
        /// Creates the event, copying the list.
        ///
        /// @param receiver    the receiver
        /// @param streams     the stream ids
        /// @param transceiver the transceiver
        public Track {
            Objects.requireNonNull(receiver, "receiver cannot be null");
            streams = List.copyOf(streams);
            Objects.requireNonNull(transceiver, "transceiver cannot be null");
        }
    }

    /// The media streams a remote track belongs to changed, the W3C `addtrack` and `removetrack` events of the
    /// track's remote `MediaStream` objects, which Parley names by id.
    ///
    /// The event is raised when a description changes [RtpReceiver#streams()] of a track the application was told
    /// of: a remote description moves the track to other streams, the peer stops sending on its section (every
    /// stream is removed) or sends on it again (its streams are added back), a local answer stops receiving it, or a
    /// rollback restores the streams of the stable state. The first announcement of a track is [Track], which carries its streams; a change that adds a stream
    /// id is followed by a [Track] again.
    ///
    /// @param receiver    the receiver whose track changed streams
    /// @param streams     the ids of the streams the track now belongs to, as [RtpReceiver#streams()] returns them
    /// @param added       the ids of the streams the track joined, the W3C `addtrack` events, in `streams` order
    /// @param removed     the ids of the streams the track left, the W3C `removetrack` events, in their former order
    /// @param transceiver the transceiver of the receiver
    /// @spec https://www.w3.org/TR/mediacapture-streams/ Media Capture and Streams
    record TrackStreamsChanged(RtpReceiver receiver, List<String> streams, List<String> added, List<String> removed,
                               RtpTransceiver transceiver) implements PeerConnectionEvent {
        /// Creates the event, copying the lists.
        ///
        /// @param receiver    the receiver
        /// @param streams     the current stream ids
        /// @param added       the stream ids joined
        /// @param removed     the stream ids left
        /// @param transceiver the transceiver
        public TrackStreamsChanged {
            Objects.requireNonNull(receiver, "receiver cannot be null");
            streams = List.copyOf(streams);
            added = List.copyOf(added);
            removed = List.copyOf(removed);
            Objects.requireNonNull(transceiver, "transceiver cannot be null");
        }
    }

    /// The peer opened a data channel, the W3C `datachannel` event. A stream or listener that falls behind never
    /// drops this event while the channel is open, since it is the only handle to the channel; while every stream
    /// and listener of the connection holds [SctpTransport#MAX_PENDING_INCOMING_CHANNELS] of them, the connection
    /// takes no more of the peer's channels, and the association refuses those past its own bound.
    ///
    /// @param channel the channel
    record RemoteDataChannel(DataChannel channel) implements PeerConnectionEvent {
        /// Creates the event.
        ///
        /// @param channel the channel
        public RemoteDataChannel {
            Objects.requireNonNull(channel, "channel cannot be null");
        }
    }
}
