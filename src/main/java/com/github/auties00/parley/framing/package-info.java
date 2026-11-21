/// Provides the writer of framed streams: ICE-TCP connections (RFC 4571) and the TCP and TLS connections to TURN
/// servers, written from a thread of their own so that senders never block on the network.
///
/// The package is internal to Parley and the module does not export it.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.framing;
