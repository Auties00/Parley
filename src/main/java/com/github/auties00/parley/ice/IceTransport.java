package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramTransport;

import java.util.Optional;
import java.util.function.Consumer;

/// An ICE transport for one component: the [DatagramTransport] that carries the datagrams of a BUNDLE group over the
/// selected candidate pair, with the state behind it. It is what the layers above ICE consume: DTLS, SRTP and
/// [com.github.auties00.parley.transport.MediaTransport] send and receive through it, wait for its state, read its
/// selected pair and statistics, and follow its events.
///
/// [IceAgent] is the transport Parley implements, with candidate gathering, connectivity checks and consent.
/// [CustomIceTransport] is one the application implements: a path whose connectivity is established elsewhere, such
/// as a relay leg a signaling server hands out, a transport that switches between several agents, or a simulated
/// network in a test.
///
/// [#send(java.nio.ByteBuffer)] sends on the selected pair and fails before one is selected or after the transport
/// lost it. Connectivity and consent traffic stay inside the transport; every other datagram that arrives on the
/// selected pair goes to the receiver.
///
/// # Events
///
/// A listener added with [#addEventListener(Consumer)] receives the [IceEvent]s the transport delivers from then on,
/// at least [IceEvent.StateChanged] for every change of [#state()] and [IceEvent.SelectedPairChanged] for every change
/// of [#selectedPair()], serially and in order, on a thread of the transport's own, never on the thread of a call that
/// caused the event. Events delivered before the listener was added are not repeated: a consumer that adds its
/// listener late reads [#state()] and [#selectedPair()] after adding it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public sealed interface IceTransport extends DatagramTransport permits IceAgent, CustomIceTransport {
    /// {@return the transport state}
    IceTransportState state();

    /// {@return the pair the transport sends on, or an empty optional before one is selected}
    Optional<IceCandidatePair> selectedPair();

    /// {@return a snapshot of the transport's counters}
    IceTransportStatistics statistics();

    /// Adds a listener of the transport's events, called serially, in order, on a thread of the transport's own.
    ///
    /// The listener may block: the events after it wait for it, and the datagrams do not. A listener added twice is
    /// called twice for each event.
    ///
    /// @param listener the listener
    /// @throws IllegalStateException if the transport is closed
    void addEventListener(Consumer<? super IceEvent> listener);

    /// Removes a listener added with [#addEventListener(Consumer)], once if it was added several times; a listener
    /// that was not added is ignored. A call to it already started runs to its end.
    ///
    /// @param listener the listener
    void removeEventListener(Consumer<? super IceEvent> listener);
}
