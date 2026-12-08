<!-- Link and badge definitions -->
[license]: LICENSE
[issues]: https://github.com/Auties00/Parley/issues
[ci]: https://github.com/Auties00/Parley/actions/workflows/ci.yml
[nightly]: https://github.com/Auties00/Parley/actions/workflows/nightly.yml
[central]: https://central.sonatype.com/artifact/com.github.auties00/parley
[java26]: https://openjdk.org/projects/jdk/26/
[webrtc]: https://www.w3.org/TR/webrtc/
[jsep]: https://www.rfc-editor.org/rfc/rfc9429.html

[badge-ci]: https://img.shields.io/github/actions/workflow/status/Auties00/Parley/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0b0e14
[badge-central]: https://img.shields.io/maven-central/v/com.github.auties00/parley?style=for-the-badge&label=MAVEN%20CENTRAL&color=a371f7&labelColor=0b0e14
[badge-java]: https://img.shields.io/badge/JAVA-26-f89820?style=for-the-badge&logo=openjdk&logoColor=white&labelColor=0b0e14
[badge-license]: https://img.shields.io/badge/LICENSE-MIT-2f81f7?style=for-the-badge&labelColor=0b0e14

<div align="center">

<img src=".github/assets/banner.svg" alt="Parley: a pure-Java, codec-agnostic WebRTC stack" width="100%"/>

<br/>

[![CI][badge-ci]][ci]
[![Maven Central][badge-central]][central]
[![Java 26][badge-java]][java26]
[![License: MIT][badge-license]][license]

</div>

Parley is a WebRTC endpoint written in Java from the specifications: the [W3C peer connection][webrtc] and its
[JSEP][jsep] offer/answer engine, ICE with STUN, TURN and mDNS, DTLS 1.2 and 1.3 keying SRTP, RTP and RTCP with
retransmission, forward error correction and congestion control, the RTP payload formats of the browser codecs, jitter
buffers, and SCTP data channels. It loads no native code and never touches a codec: your application writes encoded
frames into a track and reads encoded frames (or raw RTP packets) back, so it fits a media server, an SFU, a bot, a
recorder or a SIP bridge equally well, and it talks to Chrome and Firefox as a peer.

**Contents:** [Features](#features) | [Installation](#installation) | [Quick start](#quick-start) |
[Core concepts](#core-concepts) | [Interop and testing](#interop-and-testing) | [Performance](#performance) |
[Things to keep in mind](#things-to-keep-in-mind) | [Building from source](#building-from-source) | [License](#license)

> [!NOTE]
> Parley is pre-`1.0` and not yet released to Maven Central: the API may still change, and until the first release you
> build it from source (see [Building from source](#building-from-source)).

## Features

**Signaling and the peer connection**

- The W3C `RTCPeerConnection` object model: transceivers, senders, receivers, tracks, `setParameters`, `replaceTrack`,
  `setStreams`, capabilities, transport views, `getStats` with selectors, DTMF (sent, and received as
  `RemoteTrackEvent.ToneReceived`) and encoded transforms
- JSEP (RFC 9429): offers and answers, the signaling state machine with rollback, implicit `setLocalDescription()`,
  `negotiationneeded`, perfect negotiation, ICE restarts, rejected and recycled m-lines, the SDP edits it allows
- SDP (RFC 8866) as a typed, lossless model: BUNDLE (RFC 8843), ICE and trickle attributes (RFC 8839, 8840), SCTP and
  DTLS attributes (RFC 8841, 8842), fingerprints (RFC 8122), msid (RFC 8830), source attributes (RFC 5576), rid and
  simulcast (RFC 8851, 8853), header extensions (RFC 8285), `b=AS` and `b=TIAS`, `a=tls-id`, `a=cryptex`

**NAT traversal**

- ICE (RFC 8445), full and lite, with host, server-reflexive, peer-reflexive and relayed candidates, trickle, restarts,
  dual-stack pairing (RFC 8421) and consent freshness (RFC 7675)
- ICE-TCP passive and active candidates (RFC 6544), including server-reflexive ones from `stuns:` servers (RFC 7064),
  and mDNS host candidates (RFC 6762, draft-ietf-mmusic-mdns-ice-candidates); remote `a=ice-pacing` (RFC 8839)
- STUN (RFC 8489) messages and client transactions, with OpaqueString passwords (RFC 8265)
- A TURN client (RFC 8656) over UDP, TCP and TLS, with `turn:` and `turns:` URIs (RFC 7065) and dual-stack
  allocations (`ADDITIONAL-ADDRESS-FAMILY`)
- DSCP markings per transport from the senders' network priority (RFC 8837)
- Network changes: an ICE restart lists the interfaces again, gathering on the ones that appeared (the cellular
  interface after a Wi-Fi handover) and dropping the candidates of the ones that left; a configuration with
  `networkPollInterval` follows them without a restart, trickling the new candidates
- Server deployments: one UDP or ICE-TCP port shared by every connection (`IceUdpMux`, `IceTcpMux`, routed by the
  ICE username fragment; a UDP mux serves one connection for each remote address and port, so the peer must not
  put two connections to it on one socket), a port range for every socket (`NetworkStack.withPortRange`), the public address of a
  one-to-one NAT signaled as a server-reflexive candidate (`announcedAddresses`), and filters that leave out
  container, VPN or link-local interfaces

**Security**

- DTLS 1.2 (RFC 6347) and DTLS 1.3 (RFC 9147) clients and servers: cookies, retransmission, fragmentation, ACKs of
  partial flights, HelloRetryRequest and KeyUpdate, ECDSA and RSA certificates, X25519, AES-GCM and ChaCha20-Poly1305
  suites, generated certificates or your own key and certificate, `a=tls-id` restarts
- DTLS-SRTP keying (RFC 5764) and SDES keying (RFC 4568, with its `KDR`, `UNENCRYPTED_SRTP`, `UNENCRYPTED_SRTCP`,
  `UNAUTHENTICATED_SRTP` and `WSH` session parameters) of SRTP and SRTCP (RFC 3711) with AES-CM (RFC 3711, 6188) and
  AES-GCM (RFC 7714) profiles, a replay window of 64 to 32,768 packets per SSRC, cryptex header encryption (RFC 9335),
  RTP/RTCP/DTLS/STUN demultiplexing (RFC 7983)

**RTP and RTCP**

- RTP and RTCP (RFC 3550): sender and receiver reports, SDES, BYE, APP, XR receiver reference time and DLRR (RFC 3611),
  reduced-size RTCP (RFC 5506), rtcp-mux (RFC 5761), SSRC collision and loop detection
- Feedback (RFC 4585, 5104): NACK, PLI, FIR, REMB, transport-wide congestion control feedback and RFC 8888 congestion
  control feedback
- Retransmission (RFC 4588), RED (RFC 2198), ULPFEC (RFC 5109) and FlexFEC, both in the RFC 8627 format and in the
  draft-03 format browsers negotiate as `flexfec-03`; a peer connection signals the FlexFEC source with
  `a=ssrc-group:FEC-FR` (RFC 5956) and sends FlexFEC when it negotiated no ULPFEC
- Header extensions with one- and two-byte headers: MID, RID and repaired RID, audio level (RFC 6464), CSRC audio
  level (RFC 6465), absolute send time, transport-wide sequence numbers, absolute capture time, playout delay, video
  orientation, the AV1 dependency descriptor, and the video layers allocation, which a simulcast sender writes and
  a receiver exposes, so an SFU learns the bitrate, resolution and frame rate of every layer
- Simulcast on send and receive, and forwarding for SFUs with continuous sequence numbers and timestamps across layer
  switches, rewritten VP8 and VP9 picture ids and AV1 dependency descriptors, and RED, ULPFEC or FlexFEC protection
  of the forwarded packets

**Congestion control**

- Google Congestion Control (draft-ietf-rmcat-gcc-02): delay-based and loss-based estimation, acknowledged bitrate,
  probing and congestion-window pushback, fed by transport-wide feedback or RFC 8888
- A pacer, and bitrate allocation across senders within each section's negotiated ceiling

**Payload formats and jitter buffers**

- Opus (RFC 7587), G.711 and G.722 (RFC 3551), comfort noise (RFC 3389) and telephone events (RFC 4733)
- VP8 (RFC 7741), VP9 (RFC 9628), H.264 (RFC 6184), H.265 (RFC 7798) including interleaved access units (section 6),
  AV1 (the AOM RTP specification) and a generic passthrough
- An adaptive audio playout buffer that reports, at each playout instant, the frame to play, the gap to conceal or the
  silence of DTX; a video frame assembler that drives NACK and key frame requests; audio and video synchronisation
  per remote stream

**Data channels**

- Data channels (RFC 8831) and their establishment protocol (RFC 8832) on SCTP (RFC 9260) over DTLS (RFC 8261):
  ordered and unordered, partially reliable (RFC 3758), interleaved (RFC 8260), negotiated ids, stream reset on close
  (RFC 6525), `bufferedAmount` and its low threshold

**Observability**

- Every log message carries the connection, transport, component, media section and SSRC of the work that logged it,
  through a `ScopedValue` bound on every thread Parley starts, with the `System.Logger` SPI unchanged
- JDK Flight Recorder events for ICE pair states and selection, consent expiry, TURN allocations, DTLS handshakes,
  SRTP refusals, RTCP feedback, congestion estimates, jitter-buffer trouble, SCTP and data channels, and the peer
  connection's states, free while no recording runs

## Installation

Parley needs Java 26. It is one module, `com.github.auties00.parley`, whose only dependencies are two pure-Java
libraries, `com.github.auties00:srtp` (SRTP and SRTCP protection) and `com.github.auties00:sctp` (the association
under the data channels).

Maven:

```xml
<dependency>
    <groupId>com.github.auties00</groupId>
    <artifactId>parley</artifactId>
    <version>0.1.0</version>
</dependency>
```

Gradle:

```kotlin
implementation("com.github.auties00:parley:0.1.0")
```

In a modular application:

```java
module my.app {
    requires com.github.auties00.parley;
}
```

Parley uses no preview feature, so it needs no `--enable-preview`.

> [!TIP]
> Add `--add-modules jdk.incubator.vector` to the `java` command line. The byte loops of the packet paths (the XOR of
> FEC parity, the search for H.264 and H.265 start codes) then run on the Vector API, about eight times faster for the
> start code search. Without the module, or with `-Dparley.vector=false`, they run scalar code with the same results.
> The JVM prints a one-line warning when it loads an incubator module. Compiling against Parley needs no such option
> and prints no such warning, so a `-Werror` build passes with or without `--release`.

## Quick start

Two peer connections in one JVM, one sending audio to the other. Signaling is your application's job; here it is
a method call, and each side waits for its candidates before handing over its description, as a WHIP or WHEP server
would:

```java
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;

import java.nio.ByteBuffer;
import java.time.Duration;

public class TwoPeers {
    // 20 ms of Opus silence; in a real application this comes from your encoder
    private static final byte[] OPUS_SILENCE = {(byte) 0xF8, (byte) 0xFF, (byte) 0xFE};

    public static void main(String[] args) throws Exception {
        var timeout = Duration.ofSeconds(10);
        var configuration = Configuration.builder()
                .loopbackCandidates(true)      // both peers live in this JVM
                .build();
        try (var alice = PeerConnection.create(configuration);
             var bob = PeerConnection.create(configuration);
             var bobEvents = bob.events()) {
            var microphone = LocalTrack.audio("microphone");
            alice.addTrack(microphone, "stream");

            // Signaling without trickle ICE: each side gathers its candidates, then hands over its description
            // Each timed wait returns false when the timeout elapses
            alice.setLocalDescription(alice.createOffer());
            if (!alice.awaitIceGatheringComplete(timeout)) {
                throw new IllegalStateException("alice did not finish gathering");
            }
            bob.setRemoteDescription(alice.localDescription().orElseThrow());
            bob.setLocalDescription(bob.createAnswer());
            if (!bob.awaitIceGatheringComplete(timeout)) {
                throw new IllegalStateException("bob did not finish gathering");
            }
            alice.setRemoteDescription(bob.localDescription().orElseThrow());

            if (!alice.awaitConnectionState(PeerConnectionState.CONNECTED, timeout)) {
                throw new IllegalStateException("not connected: " + alice.connectionState());
            }

            var remote = bobEvents.stream()
                    .filter(PeerConnectionEvent.Track.class::isInstance)
                    .map(PeerConnectionEvent.Track.class::cast)
                    .findFirst()
                    .orElseThrow()
                    .receiver()
                    .track();

            // One frame every 20 ms on a steady clock, as a capture device delivers them;
            // the RTP timestamp advances by 960 ticks of the 48 kHz Opus clock per frame
            Thread.ofVirtual().start(() -> {
                var start = System.nanoTime();
                for (var index = 0L; index < 100; index++) {
                    var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(OPUS_SILENCE), index * 960, true);
                    microphone.write(frame);
                    try {
                        Thread.sleep(Duration.ofNanos(start + (index + 1) * 20_000_000 - System.nanoTime()));
                    } catch (InterruptedException _) {
                        return;
                    }
                }
            });

            try (var frames = remote.frames()) {
                for (var received = 0; received < 50; received++) {
                    var frame = frames.next(timeout).orElseThrow();
                    System.out.println("frame " + frame.rtpTimestamp() + ": " + frame.size() + " bytes");
                }
            }
        }
    }
}
```

A data channel, this time trickling the candidates to the other side as they are gathered:

```java
import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;

import java.io.IOException;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;

public class Chat {
    public static void main(String[] args) throws Exception {
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .build();
        try (var alice = PeerConnection.create(configuration);
             var bob = PeerConnection.create(configuration)) {
            var chat = alice.createDataChannel("chat");

            // The implicit setLocalDescription() creates the offer or answer the signaling state calls for
            bob.setRemoteDescription(alice.setLocalDescription());
            alice.setRemoteDescription(bob.setLocalDescription());

            // Trickle ICE, once each side has the other's description; the first listener of a connection
            // also receives every event raised before it was added, so no candidate is lost. Over a real
            // signaling channel, send a candidate after the description that carries its username fragment
            alice.addListener(event -> {
                if (event instanceof PeerConnectionEvent.IceCandidateGathered(var candidate, var _, var _)) {
                    bob.addIceCandidate(candidate);
                }
            });
            bob.addListener(event -> {
                switch (event) {
                    case PeerConnectionEvent.IceCandidateGathered(var candidate, var _, var _) -> alice.addIceCandidate(candidate);
                    case PeerConnectionEvent.RemoteDataChannel(var channel) -> Thread.ofVirtual().start(() -> echo(channel));
                    default -> { }
                }
            });

            if (!chat.awaitOpen(Duration.ofSeconds(10))) {
                throw new IllegalStateException("the channel did not open");
            }
            chat.send("hello");
            if (chat.receive() instanceof DataChannelMessage.Text(var reply)) {
                System.out.println(reply);
            }
        }
    }

    // Blocks on receive() until the channel closes; a virtual thread per channel costs next to nothing
    private static void echo(DataChannel channel) {
        try {
            while (true) {
                switch (channel.receive()) {
                    case DataChannelMessage.Text(var text) -> channel.send("echo: " + text);
                    case DataChannelMessage.Binary binary -> channel.send(binary.value());
                }
            }
        } catch (ClosedChannelException | InterruptedException _) {
            // the channel or the connection closed
        } catch (IOException exception) {
            throw new RuntimeException(exception);
        }
    }
}
```

The exchange both examples run, and what happens underneath:

```mermaid
%%{init: {"theme": "base", "themeVariables": {"actorBkg": "#2f81f7", "actorTextColor": "#ffffff", "actorBorder": "#1f6feb", "actorLineColor": "#8b949e", "signalColor": "#8b949e", "signalTextColor": "#8b949e", "noteBkgColor": "#a371f7", "noteTextColor": "#ffffff", "noteBorderColor": "#8957e5", "sequenceNumberColor": "#ffffff"}}}%%
sequenceDiagram
    autonumber
    participant A as Application A
    participant PA as Parley A
    participant PB as Parley B
    participant B as Application B
    A->>PA: createOffer(), setLocalDescription(offer)
    Note over PA: gathers candidates
    A-->>B: offer, over your signaling
    B->>PB: setRemoteDescription(offer)
    B->>PB: createAnswer(), setLocalDescription(answer)
    B-->>A: answer, over your signaling
    A->>PA: setRemoteDescription(answer)
    A-->>B: candidates, trickled over your signaling
    B->>PB: addIceCandidate(candidate)
    PA->>PB: ICE connectivity checks (STUN)
    PA->>PB: DTLS handshake, fingerprints checked against the SDP
    Note over PA,PB: SRTP keys exported from DTLS, SCTP association for data channels
    A->>PA: LocalEncodedTrack.write(EncodedFrame)
    PA->>PB: RTP packets, paced and congestion controlled
    PB->>B: RemoteTrack.frames(): EncodedFrame
    PB-->>PA: RTCP: reports, NACK, PLI, transport-wide feedback
```

## Core concepts

### The stack

Each layer is an exported package and usable on its own: an `IceAgent` is a datagram transport, `DtlsTransport`
secures any datagram transport, `SrtpTransport` protects RTP on top of it (`PlainRtpTransport` carries it
unprotected, for `RTP/AVP` peers), `RtpSession` runs send and receive streams over either `RtpTransport`, and
`transport.MediaTransport` puts ICE or a plain UDP socket, DTLS-SRTP, SDES or no keys and consent freshness together
without JSEP, for SIP trunks and services that hand you their own SDP.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"lineColor": "#8b949e"}}}%%
flowchart BT
    net["net, ice, turn, stun<br/>NetworkStack, ICE, TURN"]:::net
    dtls["dtls<br/>DTLS 1.2 and 1.3"]:::sec
    srtp["transport<br/>SRTP, SRTCP, plain RTP"]:::sec
    sctp["datachannel<br/>SCTP, DCEP"]:::data
    rtp["rtp, rtp.session, cc<br/>RTP, RTCP, FEC, GCC"]:::rtp
    payload["payload, jitter<br/>packetizers, jitter buffers"]:::media
    peer["peer, sdp, stats<br/>PeerConnection, JSEP"]:::api

    net --> dtls
    dtls --> srtp
    dtls --> sctp
    srtp --> rtp
    rtp --> payload
    payload --> peer
    sctp --> peer

    classDef net fill:#f89820,stroke:#c46f0a,color:#0b0e14
    classDef sec fill:#8957e5,stroke:#6e40c9,color:#ffffff
    classDef data fill:#a371f7,stroke:#8957e5,color:#ffffff
    classDef rtp fill:#1f6feb,stroke:#1158c7,color:#ffffff
    classDef media fill:#2f81f7,stroke:#1f6feb,color:#ffffff
    classDef api fill:#0b0e14,stroke:#f89820,color:#e6edf3
```

### Threading: virtual threads and blocking calls

- Every call that waits blocks the calling thread and takes a `Duration` timeout or can be interrupted:
  `awaitConnectionState`, `awaitIceGatheringComplete`, `DataChannel.awaitOpen` and `receive`, `EventStream.next`.
  Every timeout follows one rule: a negative one is zero (the call checks once and returns), and one too long to
  count in nanoseconds, such as `ChronoUnit.FOREVER.getDuration()`, waits without bound. Nothing returns a future.
  Run each waiting loop on its own virtual thread.
- The event streams and listeners of the peer layer (`PeerConnection`, `LocalTrack`, `RemoteTrack`, `DtmfSender`,
  `DataChannel`, `PeerIceTransport`, `PeerDtlsTransport` and `PeerSctpTransport`, and the channel event listener of
  `Configuration.Builder.dataChannels`) run on threads of their own, so they may block; each holds at most 1,024
  undelivered events and drops the oldest past that, except a `RemoteDataChannel` event of an open channel, which
  is kept. While every stream and listener of a connection holds 256 of them
  (`SctpTransport.MAX_PENDING_INCOMING_CHANNELS`), the connection takes no more channels from the peer: 256 more wait
  in the association, and the peer's channels past those are refused by resetting their streams, so read the
  connection's events, or close the streams you do not read. The event listeners of an `IceAgent` and a
  `MediaTransport` run serially on a dispatcher of their own and may block too: that delays their later events, never
  packets, checks or the media timeout. The other callbacks of the lower layers do not: they run on Parley's network reader, RTCP reader, timer
  or sending threads, or with a lock held, and must return quickly, or they stall every packet behind them. These
  are the `PacketReceiver` of a `NetworkStack` socket, the `TurnDataReceiver` of a `TurnAllocation` (on the TURN
  client's reader), the receivers of a `DtlsTransport`, the channel event listener of an `SctpConfig` given to a bare
  `SctpTransport` (called with the channel's lock held, so it must not call back into the channel either), the
  listeners of an `RtpSession` and its `RtpDemuxer`, the packet receiver of an `RtpReceiveStream`, the key frame
  request listener of a `SendStreamConfig` (which its `RtpSendStream` calls on the RTCP reader), a
  `TransportFeedbackObserver`, an `OutgoingPacketScheduler`, a jitter buffer `FeedbackSink` and an encoded `FrameTransform`. Hand blocking work from
  them to a thread of your own. A `StunClientTransactions.Transmitter` runs on the thread that called `execute`, so
  the time it takes delays only that transaction's retransmissions.
- Interrupting a thread, as `Future.cancel(true)`, `ExecutorService.shutdownNow` and structured concurrency do,
  cancels only that thread's call: the sockets every pair shares stay open. Sends over TCP (ICE-TCP, TURN over TCP
  or TLS) only queue the datagram for a writer thread, so a peer or relay that stops reading never blocks a sender,
  the ICE timers or `close()`; a full queue drops datagrams as a network would.
- Events come as sealed hierarchies (`PeerConnectionEvent`, `LocalTrackEvent`, `RemoteTrackEvent`, `DataChannelEvent`,
  `PeerIceTransportEvent`, and the DTLS states and DTMF tone changes) you `switch` over. Every source offers both
  `events()`, an `EventStream` (iterable, closeable, one reader), and `addListener`, which calls the listener in order
  on a thread of its own, from the connection's thread factory (a local track, which belongs to no connection, uses a
  virtual thread or the factory you pass), and returns a `Subscription` that stops it when closed. The first stream
  or listener of a source also receives what was raised before it was opened. A stream or listener holds at most
  1,024 undelivered events; when the reader falls behind the oldest are dropped and counted in `dropped()` (of the
  `EventStream` or of the `Subscription`), so an unread stream costs bounded memory (the kept `RemoteDataChannel`
  events above are bounded by the channels the connection accepts). A listener that throws an
  exception is logged and keeps receiving events; one that throws an `Error` is stopped, and its `Subscription`
  reports `isActive()` false.
- Parley starts its threads through the `ThreadFactory` of the configuration, virtual threads by default, and the
  socket readers through the `NetworkStack`'s factory, the SCTP associations' timer and writer threads included. An
  SCTP association starts no reader thread: it processes each packet, and hands each message to its data channel, on
  the thread the DTLS transport received the packet on, the network thread it shares with the media of a BUNDLE
  group.
- Encoded transforms (`RtpSender.setTransform`, `RtpReceiver.setTransform`) run on the thread that writes or assembles
  the frame and must not block for long; their output may be handed back from any thread, now or later.

Sending video, with the encoder following the key frame requests, the target bitrate congestion control computes and
the codec the negotiation picked (Parley packetizes a frame as that codec, so the encoder must produce it). Each frame
names the codec it was encoded with: the encoder follows a codec change on another thread, so it may still write a few
frames of the old codec, and a sender drops a frame that names another codec instead of sending it under the new
codec's payload type:

```java
var camera = LocalTrack.video("camera");
var cameraEvents = camera.events();
pc.addTrack(camera, "stream");

Thread.ofVirtual().start(() -> {
    try (cameraEvents) {
        for (var event : cameraEvents) {
            switch (event) {
                case LocalTrackEvent.KeyFrameRequested _ -> encoder.forceKeyFrame();
                case LocalTrackEvent.TargetBitrateChanged(var _, var bps) -> encoder.setBitrate(bps);
                case LocalTrackEvent.EncodingChanged(var _, var _, var _, var codec) ->
                        codec.ifPresent(encoder::useCodec);
                case LocalTrackEvent.Ended _ -> { }
            }
        }
    }
});

var frame = encoder.nextFrame();
camera.write(EncodedFrame.of(MediaKind.VIDEO, frame, encoder.rtpTimestamp(), encoder.lastWasKeyFrame())
        .withCodec(encoder.codec()));
```

The encodings of a connection share its estimate by `Encoding.priority()`, each up to its `maxBitrate`. An Opus
encoding without one is given 32 kbit/s per channel, so a microphone does not take a camera's share; for more (music),
set a cap on the audio sender with `Encoding.withMaxBitrate`, up to 510 kbit/s.

### Diagnostics: contextual logs and JFR events

Parley logs through `System.getLogger`, under the name of the logging class, so the backend you already configure
(java.util.logging, or SLF4J and Log4j through their `System.LoggerFinder` bridges) receives its messages. Each message
starts with the context of the work that logged it, so the lines of two calls interleaved in one log stay apart:

```text
[pc-2 transport=0 ice] cannot bind UDP on /192.168.1.20:0
[pc-2 transport=0 rtp mid=1 ssrc=3735928559] ...
```

The context names the peer connection (`pc-1` for the first one the process creates), the transport (the identifier
`getStats` uses), the component (`ice`, `dtls`, `srtp`, `rtp`, `sctp`, `turn`, `cc`, `pacer`, `jitter`, `mdns`,
`media`, `dtmf`) and, where they apply, the media section and SSRC. It is a `ScopedValue` that each component captures
when it is created and binds on every thread it starts, and that the connection binds around its operations on your
thread; the prefix is rendered once per context, and a disabled level costs one `isLoggable` check.

The same components commit JDK Flight Recorder events in the `Parley` category, carrying the same context. They are on
by default in any recording and cost nothing while none runs:

- `parley.PeerConnectionState`: the connection, signaling, ICE connection or ICE gathering state changed
- `parley.IceTransportState`, `parley.IceCandidatePairState`, `parley.IceSelectedPair`: the ICE agent's state, each
  candidate pair's checklist state, and the pair it selected, with the candidates and the round-trip time
- `parley.IceConsentExpired`: the peer stopped answering consent checks on the selected pair
- `parley.TurnAllocation`: an allocation was created, refreshed or failed, with the server's error code
- `parley.DtlsHandshake`: a handshake's duration and outcome, with the version, cipher suite and SRTP profile, or the
  alert and reason it failed
- `parley.SrtpErrors` (every second): packets refused for failed authentication, replay, malformation or missing keys
- `parley.RtcpFeedback` (every second): the NACK, PLI and FIR messages each stream sent or received
- `parley.CongestionEstimate` (at most 10 a second): the congestion controller's new target, stable target, loss and RTT
- `parley.AudioPlayout`, `parley.VideoAssembly` (every second): late and discarded packets and underruns of an audio
  buffer; lost packets, dropped frames, freezes and key frame requests of a video assembler
- `parley.SctpAssociation`, `parley.SctpAssociationError`, `parley.DataChannel`: the association connecting and closing,
  its non-fatal errors, and each data channel opening, closing or failing

The periodic events count what happened since the previous period, or since the recording started, and are skipped
for a period in which nothing did; a recording started while another runs can also receive, at its start, what the
running one had not reported yet.
Record a call and read it back with the JDK's tools:

```sh
java -XX:StartFlightRecording:filename=call.jfr -jar app.jar
jfr print --categories Parley call.jfr
```

### Buffer ownership and zero copy

- An `EncodedFrame` keeps a read-only view of the buffer you pass, from its position to its limit, without copying:
  you hand the bytes over and must not change them afterwards. The packetizers slice that view, so the one copy on
  the send path is the write of each slice into its RTP packet; a packet kept for retransmission is protected from a
  read-only view and SRTP protects it into a reused scratch array instead of copying it into the history.
- A buffer handed to a `PacketReceiver` (the low-level receive callbacks) is valid only during the call; a buffer
  passed to a `send` method may be reused once the call returns.
- What Parley hands out is yours: a `RemoteTrack.Packet` carries a copy of the packet, received frames own their
  bytes, `DataChannel.send(ByteBuffer)` copies the message (the buffer is reusable at once) and
  `DataChannelMessage.Binary` is an immutable read-only view.
- Value types are immutable records, and absent values are `Optional`s.

### Routing through a proxy: the NetworkStack SPI

Every socket Parley opens goes through a `NetworkStack`: UDP endpoints, TCP connections for ICE-TCP and TURN, TLS for
`turns:` servers, listeners, the multicast sockets of mDNS, host name lookups and the interface list candidates are
gathered on. `NetworkStack.system(threadFactory)` is the JDK one; implement the interface to tunnel TURN through your
own proxy, to pick interfaces, or to simulate loss in tests. `StreamConnection.startTls(...)` runs TLS over any
connected stream, so a tunnel only has to supply TCP. The timeout of `connectTls` covers the connection and the
handshake together, while the one `startTls` takes covers only the handshake, so pass it what the tunnel left:

```java
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnection;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;

/// Sends every TCP connection (TURN over TCP and TLS) through a tunnel, keeping UDP on the system stack.
public record ProxiedNetworkStack(NetworkStack system, Tunnel tunnel) implements NetworkStack {
    /// Opens a connected stream to `target` through a proxy: an HTTP CONNECT, a SOCKS5 handshake, an SSH channel.
    public interface Tunnel {
        StreamConnection open(InetSocketAddress target, Duration timeout) throws IOException;
    }

    public static PeerConnection connect(Tunnel tunnel) {
        var stack = new ProxiedNetworkStack(NetworkStack.system(Thread.ofVirtual().factory()), tunnel);
        return PeerConnection.create(Configuration.builder()
                .iceServers(IceServer.of("turns:turn.example.org:443?transport=tcp", "user", "secret"))
                .iceTransportPolicy(IceTransportPolicy.RELAY)
                .networkStack(stack)
                .build());
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return tunnel.open(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
            throws IOException {
        SSLContext tls;
        try {
            tls = SSLContext.getDefault();
        } catch (GeneralSecurityException exception) {
            throw new IOException(exception);
        }
        // The tunnel and the handshake share one budget: the handshake gets only what the tunnel left of it
        var start = System.nanoTime();
        var plain = tunnel.open(remote, timeout);
        var left = timeout.minusNanos(System.nanoTime() - start);
        if (!left.isPositive()) {
            plain.close();
            throw new SocketTimeoutException("connection to " + remote + " timed out");
        }
        return StreamConnection.startTls(plain, tls, serverName, left, threadFactory());
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        return system.bindUdp(local);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        return system.listenTcp(local);
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return system.interfaceAddresses();
    }

    @Override
    public ThreadFactory threadFactory() {
        return system.threadFactory();
    }
}
```

### Codec agnosticism: you supply encoded frames

Parley negotiates codecs (Opus, G.722, G.711, telephone events, VP8, VP9, AV1, H.264 and H.265 by default; the list
is configurable) but never encodes or decodes. You write `EncodedFrame`s whose RTP timestamps are in the negotiated
codec's clock rate (48 kHz for Opus, 90 kHz for video) and optionally attach per-format metadata (`Vp8FrameMetadata`,
`Av1FrameMetadata`, `AudioFrameMetadata`, ...); you read complete, decodable frames in decode order from a remote
track, or, in `RemoteTrackMode.RAW_PACKETS`, every RTP packet as it arrives.

Simulcast writes one frame per layer:

```java
var camera = LocalTrack.video("camera");
pc.addTransceiver(camera, TransceiverInit.builder()
        .direction(TransceiverDirection.SENDONLY)
        .sendEncodings(List.of(
                Encoding.ofRid("h").withMaxBitrate(2_500_000),
                Encoding.ofRid("m").withScaleResolutionDownBy(2).withMaxBitrate(800_000),
                Encoding.ofRid("l").withScaleResolutionDownBy(4).withMaxBitrate(250_000)))
        .build());
camera.write(high, "h");
camera.write(medium, "m");
camera.write(low, "l");
```

An SFU forwards raw packets without decoding them: each subscriber's sender keeps its own SSRC, sequence numbers and
timestamps, continuous across layer switches, maps payload types by codec and header extensions by URI, renumbers VP8
and VP9 picture ids, and holds a new layer back until its next key frame. Retransmission, FEC, pacing and congestion
control stay each subscriber connection's own. The sequence numbers the publisher spends on FEC or padding arrive
among the raw packets without media (`packet.media()` is `false`); writing them closes them on the subscribers'
streams instead of sending them, so a subscriber sees no gap to ask a retransmission for.

```java
// The publisher's connection delivers raw packets instead of frames
var publisherConfiguration = Configuration.builder()
        .iceLite(true)
        .remoteTrackMode(RemoteTrackMode.RAW_PACKETS)
        .build();

// incoming: the receiver of a publisher's simulcast track; subscriber: a subscriber's connection
var layer = incoming.rids().getFirst();     // the rids of the layers the publisher negotiated sending
var relay = LocalTrack.forwarded("relay-" + incoming.track().id(), incoming.track().kind());
subscriber.addTrack(relay, "stream");

// packets() throws unless the receiver is in RAW_PACKETS mode, which a transceiver can override
var packets = incoming.track().packets();
Thread.ofVirtual().start(() -> {            // forward the selected simulcast layer until the relay stops
    try (packets) {                         // ends with the publisher's track, or when the thread below closes it
        for (var packet : packets) {
            if (relay.isEnded()) {
                return;
            }
            if (packet.rid().equals(Optional.of(layer))) {
                try {
                    relay.write(packet);
                } catch (IllegalStateException stopped) {
                    return;                 // the relay stopped between the check and the write
                }
            }
        }
    }
});
Thread.ofVirtual().start(() -> {            // pass the subscriber's key frame requests on to the publisher
    try (var events = relay.events()) {     // ends when the relay stops
        for (var event : events) {
            if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                try {
                    incoming.requestKeyFrame(layer);
                } catch (IllegalArgumentException gone) {
                    // the publisher renegotiated the layer away: pick another one from incoming.rids()
                }
            }
        }
    } finally {
        packets.close();                    // wakes the forwarding thread even while the publisher sends nothing
    }
});

// when the subscriber leaves: closing its connection does not end the relay, which belongs to no connection, so
// stop it too; that ends both threads above, which otherwise live as long as the publisher's track
subscriber.close();
relay.close();
```

Statistics follow the W3C identifiers and link to each other by id:

```java
var report = pc.getStats();
for (var outbound : report.all(OutboundRtpStreamStats.class)) {
    var rtt = outbound.remoteId()
            .flatMap(id -> report.get(id, RemoteInboundRtpStreamStats.class))
            .stream()
            .flatMapToDouble(remote -> remote.roundTripTime().stream())
            .findFirst();
    System.out.println(outbound.ssrc() + ": " + outbound.packetsSent() + " packets, rtt " + rtt);
}
```

## Interop and testing

The suite has more than 3,000 tests: unit tests, the RFC test vectors of STUN and of the DTLS key schedules and key
exchange, randomized and bounds tests of the wire parsers, DTLS 1.2 and 1.3 handshakes against BouncyCastle, and
end-to-end tests of two peer connections over loopback, covering audio and video, data channels, ICE restarts, TURN over
UDP, TCP and TLS through a test TURN server, simulcast, NACK, RTX and ULPFEC under 5% loss, congestion control under 40%
loss and on a 300 kbps bottleneck, ICE-lite, DTLS restarts, every SRTP profile, DTMF, renegotiation and perfect
negotiation. Every Java block of this README compiles in the suite, and its two programs run to completion.

`it/BrowserInterop` holds the interop scenarios, run once per browser by `ChromeInteropTest` (headless Chrome for
Testing), `FirefoxInteropTest` (headless Firefox) and `SafariInteropTest` (Safari through `safaridriver`). Each browser
runs the same page, driven by the test with scripts: calls in both offer directions with DTLS 1.2 and with DTLS 1.3
forced (Opus and VP8 from fixtures recorded with WebCodecs one way, the browser's fake camera and microphone the other,
a data channel greeting and echoing); H.264 in packetization modes 0 and 1, VP9, and AV1 with the dependency descriptor
in both directions; the browser's three simulcast layers received by rid, and Parley's simulcast answered by a browser
that does not receive simulcast; a browser restricted to relayed candidates through the test TURN server; ICE over TCP;
a browser hiding its host candidates behind mDNS names, which Parley resolves; ICE restarts the browser offers, with and
without candidates; a DTLS restart when the browser comes back with a new certificate; NACK and RTX under receive-side
loss; unordered, unreliable and 256 KiB data channel messages both ways; whether the browser echoes `a=cryptex` (Chrome
158 and Firefox 160 do not; media flows either way); and DTMF counted in the browser's statistics. A failing scenario
writes a thread dump, Parley's statistics and descriptions, and the page's and the browser's logs to the temporary
directory.

The [CI workflow][ci] runs on every push and pull request:

- the suite on Linux (x64 and arm64), Windows and macOS, and once more on the scalar byte kernels
- the browser interop scenarios against the pinned Chrome for Testing 158.0.8127.36 and Firefox 160.0.1 (with the
  OpenH264 plugin Mozilla's update service names for it), and against Safari on macOS without gating the change;
  the [nightly workflow][nightly] runs the same scenarios against the stable Chrome and the latest Firefox
- the JMH benchmarks with short iterations, failing when the allocation per operation exceeds its recorded baseline
  or a benchmark has none
- a release dry run that builds the sources and javadoc jars with doclint on every member

## Performance

Measured with JMH 1.37 on JDK 26 (Windows 11, one fork, `-prof gc`, Vector API enabled), before and after the
optimization pass that made the packet paths zero copy. Allocation per operation is exact; times vary by about 10%
between runs on the shared host.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"xyChart": {"backgroundColor": "transparent", "plotColorPalette": "#8b949e, #2f81f7", "titleColor": "#8b949e", "xAxisLabelColor": "#8b949e", "yAxisLabelColor": "#8b949e", "xAxisTitleColor": "#8b949e", "yAxisTitleColor": "#8b949e", "xAxisLineColor": "#8b949e", "yAxisLineColor": "#8b949e", "xAxisTickColor": "#8b949e", "yAxisTickColor": "#8b949e"}}}}%%
xychart-beta horizontal
    title "Time per operation in ns, before (grey) and after (blue)"
    x-axis ["VP8 packetize", "VP8 depacketize", "H.264 packetize", "H.264 depacketize", "DTLS seal", "SDP serialize", "Video assembler", "Video pipeline"]
    y-axis "ns per operation" 0 --> 13000
    bar [623, 2543, 2428, 4463, 1000, 5638, 4855, 12789]
    bar [163, 598, 707, 1282, 618, 3444, 2465, 10047]
```

The per-packet cost after the pass:

- a 160-byte Opus frame through two RTP sessions over AES-128-GCM SRTP, packetizer to receive stream: 1.3 us and
  3.4 KB allocated; a 5,000-byte VP8 frame: 10.0 us, 21.6 us with ULPFEC in RED
- one Opus packet from `LocalEncodedTrack.write` to `RemoteTrack.packets()` between two peer connections over loopback UDP:
  37 us, mostly thread hand-offs and pacing
- parsing an RTP packet: 30 ns (43 ns reading its extensions); writing one with four extensions: 147 ns
- a 5,000-byte frame: VP8 packetized in 163 ns and depacketized in 598 ns; H.264 in 707 ns and 1.3 us; AV1 in 961 ns
  and 4.6 us
- the H.264 start code search over 5,000 bytes: 182 ns with the Vector API against 1,493 ns scalar
- a 1,000-byte DTLS 1.2 AES-GCM record sealed in 618 ns; STUN connectivity checks encoded with MESSAGE-INTEGRITY and
  FINGERPRINT in 1.4 us and verified in 953 ns; a 109-line Chrome offer parsed in 22.9 us and serialized in 3.4 us
- scheduling and releasing one packet through the pacer: 149 ns and 104 bytes

SRTP protection of a 1,200-byte packet takes 613 ns with AES-GCM and 4.2 us with AES-CM and HMAC-SHA1, nearly all of
it inside the `srtp` library and the JCE. On a processor without SHA instructions the `srtp` library's built-in SHA-1
(`-Dcom.github.auties00.srtp.sha1=builtin`, the default on Linux there) saves two SHA-1 blocks per packet in each
direction; `SrtpAuthenticationBenchmark` compares it with the JDK's at audio and video packet sizes. The benchmarks
live in `jmh/`, outside the library's build:

```sh
mvn -DskipTests install
mvn -f jmh/pom.xml package
java -jar jmh/target/benchmarks.jar -prof gc
```

## Things to keep in mind

- Parley does not capture, encode, decode, render or process media (no echo cancellation or noise suppression); pair
  it with a codec library. `payload.G711` is the one codec helper, a lookup table.
- Signaling is yours: Parley produces and consumes SDP strings and candidates and never sends them anywhere, so WHIP,
  WHEP, SIP or a WebSocket protocol sit on top of it.
- Interop is tested against Chrome and Firefox (Chrome for Testing 158.0.8127.36 on Linux and Windows, Firefox
  160.0.1 on Linux), the versions every change is gated on; a nightly job runs the same scenarios against the current
  releases and reports drift. The Safari job drives Safari through `safaridriver` on a macOS runner and does not gate
  a change.
- Not supported, as no browser ships them: Plan B SDP, the identity provider API, TURN over DTLS, TURN TCP allocations,
  ICE-TCP simultaneous open, RTP over QUIC, H.264 interleaved packetization (mode 2), RTCP XR blocks other than
  receiver reference time and DLRR, and the loss-based v2 estimator of libwebrtc (GCC runs the draft's controller).
- In a BUNDLE group every section repeats the transport attributes (ICE credentials, fingerprint, setup role,
  `a=tls-id`) with the group's values, as Chrome and Firefox write them: Firefox does not complete a call whose
  description leaves them to the tagged section alone, as RFC 9143 section 7.1.3 allows. Descriptions in either form
  are accepted.
- A `stuns:` server yields both an active and a passive TCP server-reflexive candidate. On Windows the passive one
  needs `-Dsun.net.useExclusiveBind=false`, since Windows binds sockets exclusively by default and the passive
  connection must share the listener's port.
- `bufferedAmountLow` fires once each time the buffered amount falls to the threshold, never for a change of the
  threshold itself; with the default threshold of 0 that is each time the sent user data drains. Messages with the
  deprecated PPIDs 52 and 54 (partial messages) are refused and counted by `refusedMessages()`, and the non-fatal
  errors of the association by `associationErrors()`, both on `PeerConnection.sctp()` (and on a standalone
  `SctpTransport`).
- A data channel has no end-to-end backpressure. `send(message, timeout)` and `awaitBufferedAmountLow` wait on the
  sender's own buffer, which empties as the peer's SCTP stack acknowledges data, not as the peer's application reads
  it. A receiver slower than the sender keeps the unread messages up to `SctpConfig.maxReceiveBufferedBytes` (16 MiB
  per channel by default); the message that would pass it is dropped and the channel closes on both sides,
  `receive()` reporting a `DataChannelReceiveOverflowException`, on a reliable channel too. A bulk sender (a file
  transfer) needs a window or an acknowledgement of its own, or a receiver with a larger bound.
- DTLS-SRTP runs without a master key identifier: a client refuses a server that answers with one, or with a suite
  it did not offer. A DTLS 1.3 epoch protects at most 2^24 records (keys update at 2^23), and an association ends
  once 2^36 received records failed authentication (RFC 9147 section 4.5.3).
- Codec statistics only the encoder or decoder knows (`framesDecoded`, `totalDecodeTime`, `totalEncodeTime`, `qpSum`,
  `totalEncodedBytesTarget`, the implementation names) are present once the application reports them through
  `RemoteTrack.reportDecoded` and `LocalTrack.reportEncoded`.
- Write frames on a steady clock, as a capture device or an encoder fed by one does; the playout buffer times audio by
  the RTP timestamps, not by when frames arrive.
- `MediaTransport.establishPlain` and `PlainRtpTransport` carry RTP and RTCP unprotected, for SIP trunks that offer
  only `RTP/AVP`: anyone on the path can read or inject that media. A plain UDP path accepts packets only from the
  signalled address and never follows another source, so a peer behind a NAT must signal its public address.
- On Windows a virtual thread parked on a socket can miss its wakeup while another virtual thread is parked on the
  same socket, a JDK issue that stalls the connection for good. Parley therefore writes each ICE-TCP and TURN TCP or
  TLS connection from a platform thread there, whatever the thread factory; a custom `NetworkStack` that runs its own
  threads on one socket should keep at most one of them virtual.
- Parley never logs key material or ICE credentials, and its JFR events carry candidate addresses but no keys or
  passwords.

## Building from source

With JDK 26 on the path:

```sh
git clone https://github.com/Auties00/Parley.git
cd Parley
bash .github/scripts/install-dependencies.sh        # srtp and sctp, while pom.xml pins -SNAPSHOT versions
mvn install                                         # build, test, install into the local repository
mvn test -Dparley.vector=false                      # the suite on the scalar byte kernels
PARLEY_CHROME=/path/to/chrome mvn test -Dgroups=chrome     # the interop scenarios against Chrome
PARLEY_FIREFOX=/path/to/firefox mvn test -Dgroups=firefox  # and against Firefox
mvn -Prelease -Dgpg.skip -DskipTests verify         # the release artifacts, javadoc linted
```

Between releases `pom.xml` may pin `-SNAPSHOT` versions of `srtp` and `sctp`, which Maven Central does not serve;
`install-dependencies.sh` builds each one from the commit `.github/dependencies.txt` names and installs it into the
local repository (every CI job runs it first), and does nothing for a dependency pinned at a release.
`SCTP_CLONE=<clone> SRTP_CLONE=<clone> bash .github/scripts/install-dependencies.sh --check-local` fails when a pin
is not the HEAD of the clone a locally installed jar was built from, so a change that relies on a library fix also
pins it.

The interop tests run only when `PARLEY_CHROME`, `PARLEY_FIREFOX` or `PARLEY_SAFARI` (or `-Dparley.chrome`,
`-Dparley.firefox`, `-Dparley.safari`) names the browser's executable (for Safari, `safaridriver`, enabled once with
`sudo safaridriver --enable`); without one they skip themselves, unless `-Dparley.interop.required=true` (or
`PARLEY_INTEROP_REQUIRED=true`), which the CI jobs set, turns a missing browser, or a codec it does not advertise,
into a failure. Firefox needs the OpenH264 plugin for the H.264
scenarios: `PARLEY_FIREFOX_OPENH264` names its unpacked `gmp-gmpopenh264/<version>` directory (the CI workflow shows
how to fetch it); without it they skip on Firefox. `mvn test -Dgroups=fixtures -Dparley.fixtures=<directory>` with a
Chrome configured records the fixtures again.

> [!WARNING]
> The end-to-end tests run real ICE, DTLS and SCTP over loopback sockets with real timers; on a heavily loaded
> machine a timing-dependent test can fail once and pass on a rerun (CI reruns a failed test once).

## License

Parley is released under the [MIT License][license]. Bug reports and pull requests are welcome on the
[issue tracker][issues].
