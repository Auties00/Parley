/// Provides [FrameWriter], the writer of framed streams: it writes the frames of one stream connection from a thread
/// of its own, so senders never block on the network, bounds what a stalled stream can hold, and reports to each
/// sender's [FrameWriter.Accounting] whether its frames were written or discarded.
///
/// Parley writes ICE-TCP connections (RFC 4571) and the TCP and TLS connections to TURN servers through it. An
/// application uses it to carry datagrams over a stream of its own, such as a tunnel through a proxy, with the same
/// guarantees, and passes an accounting to
/// [TurnAllocation#send][com.github.auties00.parley.turn.TurnAllocation#send(java.nio.ByteBuffer,java.net.InetSocketAddress,FrameWriter.Accounting)]
/// to learn which relayed datagrams left.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
///
/// @spec https://www.rfc-editor.org/rfc/rfc4571.html RFC 4571: Framing Real-time Transport Protocol (RTP) and RTP Control Protocol (RTCP) Packets over Connection-Oriented Transport
package com.github.auties00.parley.framing;
