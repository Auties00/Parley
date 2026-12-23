package com.github.auties00.parley.ice;

/// An [IceTransport] the application implements: a datagram path whose connectivity is established outside an
/// [IceAgent], under the layers that consume an ICE transport, DTLS, SRTP and
/// [com.github.auties00.parley.transport.MediaTransport] among them.
///
/// It suits a relay leg whose address and credentials a signaling server hands out, a transport that holds several
/// agents and moves between them (failover, mobile handover, an election between servers), a path tunnelled through
/// another protocol, and a simulated network in a test. The surface is what the consumers read: the datagrams, the
/// [state][#state()], the [selected pair][#selectedPair()], the [statistics][#statistics()] and the
/// [events][#addEventListener(java.util.function.Consumer)].
///
/// {@snippet lang = java :
/// CustomIceTransport path = relayLegPath(relayAddress, token);   // the application's own implementation
/// var media = MediaTransport.builder()
///         .rtpReceiver((packet, arrival) -> play(packet))
///         .buildOver(path);
/// media.establishSdes(localCrypto, remoteCrypto, Duration.ofSeconds(10));
/// }
///
/// @implSpec An implementation keeps the contracts of [com.github.auties00.parley.net.DatagramTransport] and
/// [IceTransport]:
///
/// - it is safe for use by several threads at once, and [#send(java.nio.ByteBuffer)] throws [IceException] (an
///   [java.io.IOException]) while no pair is selected or after the transport failed or closed;
/// - it calls the receiver set by [#setReceiver(com.github.auties00.parley.net.PacketReceiver)] one datagram at a time,
///   on a thread of its own, with a buffer valid only during the call, and calls none after [#close()] returned;
/// - its [#state()] reaches [IceTransportState#CONNECTED] or [IceTransportState#COMPLETED] once it can carry
///   datagrams, [IceTransportState#FAILED] when it can no longer, and [IceTransportState#CLOSED] once closed, and it
///   reports each change as an [IceEvent.StateChanged] and each change of the selected pair as an
///   [IceEvent.SelectedPairChanged] to every listener, serially, in order, never from inside
///   [#send(java.nio.ByteBuffer)] or a listener call;
/// - [#statistics()] returns a consistent snapshot, whose counters never decrease.
///
/// A consumer that owns the transport, as a [com.github.auties00.parley.transport.MediaTransport] built over it
/// does, closes it when it closes.
///
/// @apiNote Experimental in 0.x.
public non-sealed interface CustomIceTransport extends IceTransport {
}
