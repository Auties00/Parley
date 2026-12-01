package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;

import java.util.OptionalInt;
import java.util.function.Consumer;

/// A read-only view of the SCTP association that carries a peer connection's data channels, the W3C
/// `RTCSctpTransport`.
///
/// The view reads the live association: each call returns the current value. [PeerConnection#sctp()] returns it
/// once a data section is negotiated; when the peer closes the association and a later negotiation restarts it, the
/// view follows the new association.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
/// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
public sealed interface PeerSctpTransport permits PeerSctpTransportView {
    /// {@return the DTLS transport the association runs over}
    PeerDtlsTransport transport();

    /// {@return the state of the association}
    SctpTransportState state();

    /// {@return a stream of the association's state changes, the W3C `statechange` event}
    ///
    /// The stream follows the association a later negotiation restarts: it reports that one's changes too. The
    /// first stream opened also gets the changes raised since the data section was first negotiated; the streams
    /// end when the connection closes, after a change to `CLOSED`, the last one.
    EventStream<SctpTransportState> events();

    /// Calls `listener` with every state change of [#events()], in order, on a thread of the connection's configured
    /// factory; the first stream or listener also gets the changes raised before it.
    ///
    /// @param listener the listener; one that throws is logged and keeps receiving the following changes
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    Subscription addListener(Consumer<? super SctpTransportState> listener);

    /// {@return the largest message a data channel can send, in bytes: the smaller of the local limit and the
    /// peer's `a=max-message-size`, the W3C `maxMessageSize`}
    long maxMessageSize();

    /// {@return the most data channels that can be open at once, the W3C `maxChannels`, or an empty optional before
    /// the association is established}
    OptionalInt maxChannels();

    /// {@return the messages the association dropped because they arrived with a payload protocol identifier no data
    /// channel accepts: an unknown one, or one of the deprecated partial-message identifiers 52 and 54, which RFC 8831
    /// section 6.6 replaced by the explicit EOR mode}
    ///
    /// The count covers the current association: one that a later negotiation restarts starts from zero.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
    long refusedMessages();

    /// {@return the non-fatal errors the association reported: packets that failed to parse or carried the wrong
    /// verification tag, chunks that arrived in the wrong state, and ERROR chunks from the peer}
    ///
    /// The association stays usable after each of them; a steadily growing count points at a misbehaving peer or
    /// path. The count covers the current association: one that a later negotiation restarts starts from zero.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
    long associationErrors();

    /// {@return the messages the association dropped because they arrived on a stream without a data channel while
    /// the queue of such messages, or of such streams, was full}
    ///
    /// The count covers the current association: one that a later negotiation restarts starts from zero.
    long unclaimedMessagesDropped();
}
