/// Defines Parley, a pure-Java, codec-agnostic WebRTC stack: the W3C peer connection with its JSEP offer/answer
/// engine, ICE with STUN and TURN, DTLS 1.2 and 1.3 keying SRTP, RTP and RTCP with retransmission, forward error
/// correction and congestion control, payload formats and jitter buffers, and SCTP data channels.
///
/// Parley carries media but never encodes it: the application writes encoded frames into a local track and reads
/// encoded frames from a remote track, so any codec rides on it, and an SFU can forward RTP packets without decoding
/// them. It depends only on the JDK and two pure-Java libraries, `srtp` (SRTP and SRTCP protection) and `sctp` (the
/// association under the data channels); it loads no native code.
///
/// The packages, from the application down to the wire:
///
/// | Package | Contents |
/// |---|---|
/// | [com.github.auties00.parley.peer] | [com.github.auties00.parley.peer.PeerConnection], transceivers, senders, receivers, tracks, transport views and events: the W3C object model and the JSEP engine |
/// | [com.github.auties00.parley.event] | The bounded, blocking event streams the application-level objects expose |
/// | [com.github.auties00.parley.stats] | The statistics records of `getStats()` |
/// | [com.github.auties00.parley.sdp] | The session description model with typed attributes |
/// | [com.github.auties00.parley.datachannel] | SCTP over DTLS and the data channels on it |
/// | [com.github.auties00.parley.media] | Encoded frames, codecs and per-format frame metadata |
/// | [com.github.auties00.parley.payload] | RTP payload formats: packetizers and depacketizers per codec |
/// | [com.github.auties00.parley.jitter] | The audio playout buffer and the video frame assembler |
/// | [com.github.auties00.parley.sframe] | SFrame end-to-end encryption of media frames (RFC 9605), per frame or per packet |
/// | [com.github.auties00.parley.cc] | Congestion control, pacing and bitrate allocation |
/// | [com.github.auties00.parley.rtp.session] | RTP sessions with their send and receive streams, BUNDLE demultiplexing and RTCP |
/// | [com.github.auties00.parley.rtp.rtcp] | RTCP packets and feedback messages |
/// | [com.github.auties00.parley.rtp.extension] | RTP header extensions |
/// | [com.github.auties00.parley.rtp] | RTP packets |
/// | [com.github.auties00.parley.transport] | RTP transports: [`SrtpTransport`][com.github.auties00.parley.transport.SrtpTransport], keyed by DTLS-SRTP, SDES or the application's own master keys, [`PlainRtpTransport`][com.github.auties00.parley.transport.PlainRtpTransport], unprotected for `RTP/AVP` peers, [`CustomRtpTransport`][com.github.auties00.parley.transport.CustomRtpTransport], the application's own, and [`MediaTransport`][com.github.auties00.parley.transport.MediaTransport], which ties ICE or a fixed UDP address, the keying and consent freshness together |
/// | [com.github.auties00.parley.dtls] | DTLS 1.2 and 1.3 transports, certificates and fingerprints |
/// | [com.github.auties00.parley.ice] | ICE agents, full and lite, with candidate gathering (host, mDNS, server-reflexive, relayed, TCP), trickle, restarts and consent freshness, pools of peers with credentials of their own, pair selection policies, probes and staged paths, and the application's own ICE transports |
/// | [com.github.auties00.parley.turn] | The TURN client: allocations, permissions and channels over UDP, TCP and TLS |
/// | [com.github.auties00.parley.stun] | STUN messages, attributes, long-term and short-term credentials, client transactions |
/// | [com.github.auties00.parley.mdns] | The multicast DNS responder and resolver of `.local` ICE candidates |
/// | [com.github.auties00.parley.net] | The network SPI every socket goes through and its JDK implementation, the datagram paths layers compose over, the runtime that gives a stack its clocks, threads and scheduler, and path migration |
/// | [com.github.auties00.parley.framing] | The writer of framed streams: ICE-TCP, TURN over TCP and TLS, and tunnels of the application's own |
/// | [com.github.auties00.parley.diagnostics] | The logging context and the base JFR event, for code of the application's own that runs inside a stack |
/// | [com.github.auties00.parley.kernel] | The vectorized byte kernels of the packet paths, for the application's own forward error correction and payload formats |
///
/// # Threading
///
/// Parley starts its threads through the [java.util.concurrent.ThreadFactory] of the peer connection's configuration
/// (virtual threads by default), or of the [com.github.auties00.parley.net.NetworkStack] for the sockets' readers, so
/// the application decides how they are named and run, including the timer and writer threads of each SCTP
/// association and the tone players of the DTMF senders. An SCTP association starts no reader thread: it processes
/// each packet, and hands each message to its data channel, on the thread the DTLS transport received the packet on,
/// the network thread it shares with the media of a BUNDLE group. The one exception is a listener added to a local track
/// without a factory: a track belongs to no connection, so that listener runs on a virtual thread named
/// `parley-track-<n>`, and the overload that takes a factory chooses its thread instead. The components used without
/// a peer connection take their factories from their own builders and configurations. A
/// [com.github.auties00.parley.net.ParleyRuntime] given a [com.github.auties00.parley.net.Scheduler] runs the timers
/// of ICE agents, DTLS transports, RTP sessions and pacers as tasks on it instead of threads of their own, which a
/// [com.github.auties00.parley.net.DeterministicScheduler] turns into repeatable simulations, in which a DTLS handshake
/// still times out on real time as well; the `net` package lists which timers it covers. Every call that waits on the
/// network blocks the calling thread and takes a timeout or can be interrupted, and nothing returns a future.
///
/// The peer layer delivers its events through blocking [com.github.auties00.parley.event.EventStream]s and through
/// listeners that run on threads of their own, so both may block. The objects with events are
/// [com.github.auties00.parley.peer.PeerConnection], [com.github.auties00.parley.peer.LocalTrack],
/// [com.github.auties00.parley.peer.RemoteTrack], [com.github.auties00.parley.peer.DtmfSender],
/// [com.github.auties00.parley.datachannel.DataChannel], [com.github.auties00.parley.peer.PeerIceTransport],
/// [com.github.auties00.parley.peer.PeerDtlsTransport] and [com.github.auties00.parley.peer.PeerSctpTransport]. Each
/// stream and listener holds at most 1,024 undelivered events, past which the oldest is dropped and counted, except
/// a connection's [com.github.auties00.parley.peer.PeerConnectionEvent.RemoteDataChannel] of an open channel, which is
/// kept; while every stream and listener of a connection holds
/// [com.github.auties00.parley.datachannel.SctpTransport#MAX_PENDING_INCOMING_CHANNELS] such events, the connection
/// takes no more channels from the peer, and the association refuses the ones past its own bound.
///
/// The event listeners of an [com.github.auties00.parley.ice.IceAgent] and of a
/// [com.github.auties00.parley.transport.MediaTransport] given to their builders are called serially, in order, on
/// one dispatcher thread of the component's own, so they may block too: a blocked listener delays the component's
/// later events, which wait in an unbounded queue, but never its packets, checks or media timeout.
///
/// The other callbacks given to builders and configurations, such as the listeners of an
/// [com.github.auties00.parley.rtp.session.RtpSession] and the channel event listener of a
/// [com.github.auties00.parley.datachannel.SctpConfig] given to a bare SCTP transport, run on Parley's network
/// reader, timer or sending threads, or with a lock held, so they must not block: they hand blocking work to a
/// thread of the application's own, or every packet behind them stalls.
///
/// # Logging
///
/// Parley logs through [System#getLogger(String)], under the name of the logging class, and never logs key material
/// or ICE credentials. Each message starts with the context of the work that logged it:
///
/// ```text
/// [pc-2 transport=0 ice] ...
/// [pc-2 transport=0 rtp mid=1 ssrc=3735928559] ...
/// ```
///
/// The context names the peer connection (`pc-1` for the first one the process creates), the transport within it
/// (the identifier its statistics use), the component (`ice`, `dtls`, `srtp`, `rtp`, `sctp`, `turn`, `cc`,
/// `pacer`, `jitter`, `mdns`, `media`, `dtmf`), and, where they apply, the media section and synchronization
/// source. It is a [ScopedValue]: each component captures it when it is created and binds it on every thread it
/// starts, so the threads of a connection carry its identity, and the connection binds it around each of its
/// operations on the application's thread. The prefix is rendered once per context, and a level the backend does not
/// log costs a single [System.Logger#isLoggable(System.Logger.Level)] check, as it does without it. The logger names
/// and the backend are unchanged, and a component used on its own, outside a connection, logs without the
/// connection's part.
///
/// # JFR events
///
/// Parley commits JDK Flight Recorder events for what an operator debugs a call with, in the `Parley` category. They
/// are enabled by default in any recording, cost nothing while no recording runs, and carry the connection,
/// transport, component and media section of the work that raised them:
///
/// | Event | Kind | Recorded when |
/// |---|---|---|
/// | `parley.PeerConnectionState` | instant | a connection, signaling, ICE connection or ICE gathering state changes |
/// | `parley.IceTransportState` | instant | an ICE agent changes state |
/// | `parley.IceCandidatePairState` | instant | a candidate pair changes state |
/// | `parley.IceSelectedPair` | instant | an agent selects the pair it sends on |
/// | `parley.IceConsentExpired` | instant | consent on a selected pair expires |
/// | `parley.TurnAllocation` | duration | a TURN allocation is created, refreshed, or fails |
/// | `parley.DtlsHandshake` | duration | a DTLS handshake ends, connected or failed |
/// | `parley.SrtpErrors` | periodic, 1 s | a transport refused SRTP or SRTCP packets |
/// | `parley.RtcpFeedback` | periodic, 1 s | a stream sent or received NACK, PLI or FIR messages |
/// | `parley.CongestionEstimate` | instant, at most 10 a second | the congestion controller changes its target |
/// | `parley.AudioPlayout` | periodic, 1 s | an audio playout buffer had late or discarded packets or underruns |
/// | `parley.VideoAssembly` | periodic, 1 s | a video assembler lost packets, dropped frames or froze |
/// | `parley.SctpAssociation` | instant | the SCTP association under the data channels connects or closes |
/// | `parley.SctpAssociationError` | instant, at most 10 a second | the association reports a non-fatal error |
/// | `parley.DataChannel` | instant | a data channel opens, starts closing, closes or reports an error |
///
/// A periodic event counts what happened since the previous period, or since the recording started, and is not
/// recorded for a period in which nothing happened. A recording started with
/// `-XX:StartFlightRecording:filename=call.jfr` holds them, and `jfr print --categories Parley call.jfr` prints them;
/// the usual event settings (`enabled`, `period`, `throttle`, `stackTrace`) apply to each.
///
/// # Vectorized kernels
///
/// The byte loops of the packet paths (the XOR of forward error correction parity, the search for H.264 and H.265
/// start codes) run on the incubating Vector API when the application resolves the optional
/// `jdk.incubator.vector` module (`--add-modules jdk.incubator.vector`) on a platform whose vectors are wider than
/// 64 bits. Without it, or with the {@systemProperty parley.vector} system property set to `false`, they run
/// scalar code with identical results; [com.github.auties00.parley.kernel.ByteKernels] offers the same kernels to the
/// application's own code. The module descriptor does not name `jdk.incubator.vector`, so an application
/// compiles against Parley without javac's incubating-module warning, and the module is read at run time when it is
/// resolved.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.rfc-editor.org/rfc/rfc8866.html RFC 8866: SDP: Session Description Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
module com.github.auties00.parley {
    requires transitive com.github.auties00.srtp;
    requires com.github.auties00.sctp;
    requires jdk.jfr;

    exports com.github.auties00.parley.peer;
    exports com.github.auties00.parley.event;
    exports com.github.auties00.parley.stats;
    exports com.github.auties00.parley.sdp;
    exports com.github.auties00.parley.datachannel;
    exports com.github.auties00.parley.media;
    exports com.github.auties00.parley.payload;
    exports com.github.auties00.parley.jitter;
    exports com.github.auties00.parley.sframe;
    exports com.github.auties00.parley.cc;
    exports com.github.auties00.parley.rtp.session;
    exports com.github.auties00.parley.rtp.rtcp;
    exports com.github.auties00.parley.rtp.extension;
    exports com.github.auties00.parley.rtp;
    exports com.github.auties00.parley.transport;
    exports com.github.auties00.parley.dtls;
    exports com.github.auties00.parley.ice;
    exports com.github.auties00.parley.turn;
    exports com.github.auties00.parley.stun;
    exports com.github.auties00.parley.net;
    exports com.github.auties00.parley.framing;
    exports com.github.auties00.parley.diagnostics;
    exports com.github.auties00.parley.mdns;
    exports com.github.auties00.parley.kernel;
}
