/// Provides the byte kernels of the packet paths: XOR of forward error correction parity and the search for H.264
/// and H.265 start codes, each with a vectorized implementation on the incubating Vector API and a scalar one;
/// [OwnedPacketReceiver], through which one of Parley's layers hands a packet buffer to the next without a copy;
/// [PacketArrivalSink], through which an RTP session reports the arrival of every packet to a peer connection's
/// receive-side congestion control as primitive values; [UsvString], the UTF-8 form of the WebIDL `USVString` a
/// data channel sends; and [CharScans], the allocation-free character checks of the SDP and media models.
///
/// [ByteKernels#get()] chooses once per process. The vectorized kernels run when the `jdk.incubator.vector` module
/// is in the boot layer (`--add-modules jdk.incubator.vector`), its preferred species is wider than 64 bits, and the
/// {@systemProperty parley.vector} system property is not `false`; otherwise, and always when the module is absent,
/// the scalar kernels run. Both produce identical results.
///
/// The package is internal to Parley and the module does not export it.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.bytes;
