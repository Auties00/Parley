<!-- Link and badge definitions -->
[license]: LICENSE
[issues]: https://github.com/Auties00/Parley/issues
[ci]: https://github.com/Auties00/Parley/actions/workflows/ci.yml
[nightly]: https://github.com/Auties00/Parley/actions/workflows/nightly.yml
[java26]: https://openjdk.org/projects/jdk/26/
[webrtc]: https://www.w3.org/TR/webrtc/
[srtp]: https://central.sonatype.com/artifact/com.github.auties00/srtp
[sctp]: https://central.sonatype.com/artifact/com.github.auties00/sctp

[badge-ci]: https://img.shields.io/github/actions/workflow/status/Auties00/Parley/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0b0e14
[central]: https://central.sonatype.com/artifact/com.github.auties00/parley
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

Parley lets a Java program make audio and video calls and open data channels with browsers and other WebRTC peers. It implements the [W3C peer connection][webrtc], ICE with STUN and TURN, DTLS-SRTP, RTP and RTCP with congestion control, and SCTP data channels in pure Java. It loads no native code and never encodes or decodes media: your application writes encoded frames into a track and reads encoded frames back.

**Contents:** [Install](#install) | [Quick start](#quick-start) | [Guide](#guide) | [Reference](#reference) | [License](#license)

## Install

Parley needs [Java 26][java26] and uses no preview feature. Its two dependencies, [`srtp`][srtp] and [`sctp`][sctp] (both `1.1.0`, pure Java, on Maven Central), come in transitively.

```xml
<dependency>
    <groupId>com.github.auties00</groupId>
    <artifactId>parley</artifactId>
    <version>0.1.0</version>
</dependency>
```

With Gradle:

```kotlin
implementation("com.github.auties00:parley:0.1.0")
```

> [!NOTE]
> Parley is at `0.1`: the API may still change between minor versions.

Parley is one module; a modular application adds `requires com.github.auties00.parley;` to its `module-info.java`.

> [!TIP]
> Start the JVM with `--add-modules jdk.incubator.vector` and the byte loops of the packet paths (FEC parity, the H.264 and H.265 start code search) run on the Vector API. Without the module, or with `-Dparley.vector=false`, they run scalar code with the same results. The JVM prints `WARNING: Using incubator modules: jdk.incubator.vector` at startup, which is expected.

## Quick start

Two peer connections in one JVM open a data channel and exchange a message. In a real application the two descriptions travel over your signaling channel; here they are passed by hand.

```java
import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;

import java.io.IOException;
import java.time.Duration;

public class Chat {
    public static void main(String[] args) throws Exception {
        var timeout = Duration.ofSeconds(10);
        var configuration = Configuration.builder()
                .loopbackCandidates(true)      // both peers live in this JVM
                .build();
        try (var alice = PeerConnection.create(configuration);
             var bob = PeerConnection.create(configuration)) {
            var chat = alice.createDataChannel("chat");
            bob.addListener(event -> {
                if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                    echo(channel);
                }
            });

            // The offer, sent once every candidate is in it
            alice.setLocalDescription();
            if (!alice.awaitIceGatheringComplete(timeout)) {
                throw new IllegalStateException("alice did not finish gathering");
            }
            bob.setRemoteDescription(alice.localDescription().orElseThrow());
            // The answer: the same call creates one, since bob holds a remote offer
            bob.setLocalDescription();
            if (!bob.awaitIceGatheringComplete(timeout)) {
                throw new IllegalStateException("bob did not finish gathering");
            }
            alice.setRemoteDescription(bob.localDescription().orElseThrow());

            if (!chat.awaitOpen(timeout)) {
                throw new IllegalStateException("the channel did not open");
            }
            chat.send("hello");
            if (chat.receive(timeout).orElseThrow() instanceof DataChannelMessage.Text(var reply)) {
                System.out.println(reply);     // echo: hello
            }
        }
    }

    // Listeners run on a thread of their own, so this one may block on receive()
    private static void echo(DataChannel channel) {
        try {
            if (channel.receive() instanceof DataChannelMessage.Text(var text)) {
                channel.send("echo: " + text);
            }
        } catch (IOException | InterruptedException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
```

Every blocking call can be interrupted, and most have an overload that takes a `Duration` timeout. Nothing returns a future, so run each waiting loop on a virtual thread.

<details>
<summary><b>The same two peers sending audio</b></summary>

Alice writes Opus frames into a local track and Bob reads them from the remote track.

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
    // 20 ms of Opus silence; a real application takes its frames from an encoder
    private static final byte[] OPUS_SILENCE = {(byte) 0xF8, (byte) 0xFF, (byte) 0xFE};

    public static void main(String[] args) throws Exception {
        var timeout = Duration.ofSeconds(10);
        var configuration = Configuration.builder().loopbackCandidates(true).build();
        try (var alice = PeerConnection.create(configuration);
             var bob = PeerConnection.create(configuration);
             var bobEvents = bob.events()) {
            var microphone = LocalTrack.audio("microphone");
            alice.addTrack(microphone, "stream");

            alice.setLocalDescription();
            if (!alice.awaitIceGatheringComplete(timeout)) {
                throw new IllegalStateException("alice did not finish gathering");
            }
            bob.setRemoteDescription(alice.localDescription().orElseThrow());
            bob.setLocalDescription();
            if (!bob.awaitIceGatheringComplete(timeout)) {
                throw new IllegalStateException("bob did not finish gathering");
            }
            alice.setRemoteDescription(bob.localDescription().orElseThrow());
            // Frames written before the connection is up are dropped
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

            // One frame every 20 ms on a steady clock, 960 ticks of the 48 kHz Opus clock apart
            Thread.ofVirtual().start(() -> {
                var start = System.nanoTime();
                for (var index = 0L; index < 100; index++) {
                    microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(OPUS_SILENCE), index * 960, true));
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

</details>

## Guide

Each layer is an exported package and works on its own. `PeerConnection` is the top layer and uses all the others.

### Connect to a remote peer

Signaling is your application's job: Parley produces and consumes SDP strings and candidates and never sends them anywhere. This caller sends its candidates one by one (trickle ICE) through a `Signaling` interface of your own (a WebSocket, an HTTP endpoint, SIP) and reaches the peer through a STUN and a TURN server.

```java
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.peer.*;

public record Caller(PeerConnection pc, Signaling signaling) implements AutoCloseable {
    public interface Signaling {
        void sendOffer(String sdp);
        void sendCandidate(String candidate, String mid);
    }

    public static Caller create(Signaling signaling) {
        var configuration = Configuration.builder()
                .iceServers(IceServer.of("stun:stun.example.org"),
                        IceServer.of("turn:turn.example.org:3478", "user", "secret"))
                .build();
        return new Caller(PeerConnection.create(configuration), signaling);
    }

    // Call after adding the tracks and data channels the offer should carry
    public void call() {
        var events = pc.events();           // opened before the offer, so it receives every candidate
        signaling.sendOffer(pc.setLocalDescription().sdp());
        Thread.ofVirtual().start(() -> {
            try (events) {
                for (var event : events) {  // ends when the connection closes
                    if (event instanceof PeerConnectionEvent.IceCandidateGathered(var candidate, var _, var _)) {
                        signaling.sendCandidate(candidate.candidate(), candidate.sdpMid().orElseThrow());
                    }
                }
            }
        });
    }

    public void onAnswer(String sdp) {
        pc.setRemoteDescription(JsepDescription.answer(sdp));
    }

    public void onCandidate(String candidate, String mid) {
        pc.addIceCandidate(IceCandidateInit.of(candidate, mid));
    }

    @Override
    public void close() {
        pc.close();
    }
}
```

The answering side calls `setRemoteDescription(JsepDescription.offer(sdp))`, then `setLocalDescription()`, which returns the answer to send back. `IceTransportPolicy.RELAY` on the configuration restricts ICE to TURN candidates, and `turns:` URLs reach the server over TLS.

### Data channels

`createDataChannel(label)` opens an ordered, reliable channel. A `DataChannelInit` changes that.

- `pc.createDataChannel("telemetry", DataChannelInit.reliable().withOrdered(false).withMaxRetransmits(0))` drops what the network loses and delivers the rest as it arrives
- `withMaxPacketLifeTime(Duration)` gives up on a message after a deadline
- `withNegotiatedId(int)` skips the in-band open handshake when both sides create the channel with the same id

`send` takes a `String`, a `ByteBuffer` or a `DataChannelMessage`, and `receive()` returns a `DataChannelMessage.Text` or `DataChannelMessage.Binary`.

A channel queues at most `maxBufferedAmount` bytes (16 MiB by default), and flow control is the sender's job.

- `send(message)` throws `DataChannelBufferFullException` once the queue is full
- `send(message, timeout)` waits for room
- `awaitBufferedAmountLow(timeout)` waits until the queue falls to `bufferedAmountLowThreshold()`

`asDatagramTransport(ppid)` turns a channel into a `DatagramTransport` that pushes each message to a receiver as it arrives and drops, and counts, a datagram the queue has no room for, so RTP or any other datagram protocol can ride a data channel. A `DatagramDemux` splits one datagram transport into one per class of a `PacketClassifier`, which tells protocols apart by their first byte (RFC 7983, plus classes of your own).

### Send and receive media

A `LocalTrack` takes `EncodedFrame`s from your encoder. RTP timestamps are in the codec's clock rate: 48 kHz for Opus, 90 kHz for video. `LocalTrack.audio("microphone")` works the same way as the camera below.

Listen to the track's events to force key frames, follow the granted bitrate and switch codec. Each frame names its codec, so a sender drops a frame encoded before a codec change reached the encoder. Frames written before the connection is up are dropped (`LocalTrack.isSending()` tells), so wait for `CONNECTED` and then write on a steady clock.

```java
// pc: your PeerConnection; encoder: your video encoder. Types come from parley.peer and parley.media
var camera = LocalTrack.video("camera");
var cameraEvents = camera.events();
pc.addTrack(camera, "stream");

Thread.ofVirtual().start(() -> {
    try (cameraEvents) {
        for (var event : cameraEvents) {
            switch (event) {
                case LocalTrackEvent.KeyFrameRequested _ -> encoder.forceKeyFrame();
                case LocalTrackEvent.TargetBitrateChanged(var _, var bps) -> encoder.setBitrate(bps);
                case LocalTrackEvent.EncodingChanged(var _, var _, var _, var codec) -> codec.ifPresent(encoder::useCodec);
                case LocalTrackEvent.Ended _ -> { }
            }
        }
    }
});

// After the offer and answer are exchanged
if (!pc.awaitConnectionState(PeerConnectionState.CONNECTED, java.time.Duration.ofSeconds(10))) {
    throw new IllegalStateException("not connected: " + pc.connectionState());
}
var start = System.nanoTime();
for (var index = 1L; !camera.isEnded(); index++) {      // 30 frames a second
    camera.write(EncodedFrame.of(MediaKind.VIDEO, encoder.nextFrame(), encoder.rtpTimestamp(), encoder.lastWasKeyFrame())
            .withCodec(encoder.codec()));
    Thread.sleep(java.time.Duration.ofNanos(start + index * 33_333_333 - System.nanoTime()));
}
```

A `RemoteTrack` hands complete frames back in decode order. The connection raises a `Track` event for each track the peer sends.

```java
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.RemoteTrack;

public record Recorder(PeerConnection pc) {
    public void start() {
        pc.addListener(event -> {
            if (event instanceof PeerConnectionEvent.Track(var receiver, var _, var _)) {
                Thread.ofVirtual().start(() -> read(receiver.track()));
            }
        });
    }

    private static void read(RemoteTrack track) {
        try (var frames = track.frames()) {
            for (var frame : frames) {          // ends with the track
                System.out.println(track.kind() + " frame " + frame.rtpTimestamp() + ": " + frame.size() + " bytes");
            }
        }
    }
}
```

Simulcast declares one encoding per layer and writes one frame per layer.

```java
// pc: your PeerConnection; high, medium, low: one EncodedFrame per layer. Types come from parley.peer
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

With `RemoteTrackMode.RAW_PACKETS` on the configuration or a transceiver, a remote track delivers every RTP packet through `packets()` and skips the jitter buffer. An SFU (selective forwarding unit, a server that relays media between peers without decoding it) forwards those packets through `LocalTrack.forwarded`; see "Forwarding packets in an SFU" in the [Reference](#reference).

### Statistics

`getStats()` returns immutable records that follow the W3C identifiers and link to each other by id.

```java
// pc: your PeerConnection. Types come from parley.stats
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

### Use the layers directly

`MediaTransport` carries RTP without JSEP (the offer/answer procedure of a peer connection), for SIP trunks (a telephony provider's link to the phone network) and services that hand you their own SDP. It runs over ICE or a fixed UDP address and keys SRTP with DTLS or SDES (keys carried in the SDP itself). Lower still, an `IceAgent` is a datagram transport, and `DtlsTransport` secures any datagram transport.

```java
import com.github.auties00.parley.dtls.DtlsFingerprint;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.transport.MediaTransport;

import java.time.Duration;
import java.util.List;

// The peer's ICE credentials, candidates and certificate fingerprints, as your signaling parsed them
public record MediaLeg(IceParameters remoteIce, List<IceCandidate> remoteCandidates, List<DtlsFingerprint> remoteFingerprints) {
    public MediaTransport connect() throws Exception {
        var transport = MediaTransport.builder()
                .iceRole(IceRole.CONTROLLING)
                .rtpReceiver((packet, arrivalNanos) -> System.out.println(packet.remaining() + " bytes of RTP"))
                .eventListener(event -> System.out.println(event))
                .build();                       // starts gathering candidates
        var agent = transport.iceAgent().orElseThrow();
        if (!agent.awaitGatheringComplete(Duration.ofSeconds(5))) {
            transport.close();
            throw new IllegalStateException("gathering did not finish");
        }
        // Signal agent.localParameters(), agent.localCandidates() and transport.fingerprints() to the peer here
        try {
            transport.establishDtlsSrtp(remoteIce, remoteCandidates, DtlsRole.CLIENT, remoteFingerprints, Duration.ofSeconds(10));
        } catch (Exception failure) {
            transport.close();
            throw failure;
        }
        return transport;                       // sendRtp(buffer) now protects and sends a packet
    }
}
```

`MediaTransport.builder().buildOver(ice)` runs the same keying over an ICE transport the application set up and establishes with `establishDtlsSrtp(role, fingerprints, timeout)`, `establishSdes(local, remote, timeout)`, `establishKeyed(keying, timeout)` or `establishPlain(timeout)`, each waiting for the ICE transport to connect first: an `IceAgent` it configured itself, such as one that checks a pool of servers that each hand out their own credentials (`addRemoteCandidate(candidate, credentials)`), measures them (`measure(candidates, timeout)`) and chooses among them with a `PairSelectionPolicy`, or a `CustomIceTransport` of its own whose connectivity is established elsewhere. `pairStartDelay(...)` on the agent's builder gives some paths a head start (UDP before TCP), and `setPairFilter(...)` moves it between exclusive alternatives at run time (TCP after a window without UDP, and back).

An `RtpSession` needs no SDP at all. Streams bind by SSRC alone (`ReceiveStreamConfig.bySsrc`, `SendStreamConfig.bySsrc`, with `CollisionPolicy.fixedSsrcs()` for SSRCs that must never change), an `ExtensionLayout` frames the header extension block for peers that use their own profile words or send it on every packet, a `HeaderExtensionRegistry` decodes extensions Parley does not define, a `SendTimeStamper` writes an element as each packet leaves, and a raw stream carries data without a media clock. The session runs over any `RtpTransport`, an application's own `CustomRtpTransport` included, such as RTP tunnelled through a relay or a data channel.

Without SDP the layers compose by hand, each over the one below, and a `TransportAssembly` gives such a stack one `ParleyRuntime`, one folded state, its layers' statistics and a top-down close. It adds nothing the layers cannot do on their own. A relay reached at a fixed address, with keys from your signaling and no ICE:

```java
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.TransportAssembly;

import java.net.InetSocketAddress;

// The relay's address and the keys of each direction, as your signaling handed them out
public record RelayLeg(InetSocketAddress relay, SrtpMasterKey local, SrtpMasterKey remote) {
    public TransportAssembly open() throws Exception {
        var assembly = TransportAssembly.create(ParleyRuntime.defaults(), state -> System.out.println(state));
        try {
            var path = assembly.udp(new InetSocketAddress(0), true);   // latches onto the relay's real source
            path.connect(relay);
            var srtp = assembly.srtpKeyed(path, SrtpKeying.directional(local, remote), SrtpOptions.DEFAULT);
            srtp.setAuthenticatedObserver(arrivalNanos -> path.confirmSource());
            assembly.rtpSession(RtpSession.builder(srtp).cname("relay-leg"));
            return assembly;                    // close() closes the session, SRTP and the socket, in that order
        } catch (Exception failure) {
            assembly.close();
            throw failure;
        }
    }
}
```

The same pieces cover ICE and DTLS without SRTP carrying a data channel's datagram view, a `DatagramDemux` splitting it, keyed SRTP on one route and an RTP session over it; `TransportAssembly`'s documentation shows that stack. The same `MediaTransport.builder().buildOver(path)` runs a media transport over any other datagram path you opened, which is ready at once, and a `SwitchableDatagramTransport` under the layers lets `PathMigration.move(...)` take them to another path make-before-break, for a handover to another network or a failover to another server: the new path comes up, sends switch to it at once, and the old one keeps delivering for a grace period before it closes. A peer connection takes per-layer customizers instead, through its configuration: `iceAgentCustomizer`, `dtlsConfigCustomizer`, `rtpTransportFactory`, `packetClassifier`, `payloadFormats` and `congestionControllerFactory`.

A running call is retuned in place, from any thread and while packets flow, as a deployment whose server pushes new settings mid-call needs: `reconfigure(...)` on an `RtpSendStream` (retransmission policy, RED redundancy and selector, FEC protection), an `RtpReceiveStream` (reorder delay, NACK policy, key frame escalation), an `AudioPlayoutBuffer` (delay bounds, preferred delay, packet limit, redundancy lookahead) and a `CongestionController` (bitrate bounds, pacing factor, queue limits), and `reconfigureRtcp(...)` on an `RtpSession` (report interval and grouping). Each change is atomic and rejects a setting fixed at creation. An `AudioPlayoutBuffer` takes its delay estimate from a `PlayoutDelayPolicy`, the buffer's own adaptive one by default or an application's `CustomPlayoutDelayPolicy`, and with a `FecLookahead` hands a lost frame out together with the next frame when that frame carries it as in-band redundancy, such as Opus LBRR, for the application's decoder to rebuild.

### Threads

Parley runs on virtual threads by default, and the event streams and listeners of a peer connection may block. Callbacks handed to the lower layers must return quickly.

<details>
<summary><b>Threading rules</b></summary>

### Threading

- Parley starts its threads through the `ThreadFactory` of the configuration, virtual threads named `parley-<n>` by default: `Configuration.builder().threadFactory(factory)`. Socket readers come from the factory of the `NetworkStack`. A `LocalTrack` belongs to no connection, so its listeners run on virtual threads of their own unless `addListener(listener, threadFactory)` or `addListener(listener, runtime)` names where they come from.
- A stack composed from the lower layers shares one `ParleyRuntime`: a monotonic clock, a wall clock, a thread factory for each `ParleyThreadRole` (`READER`, `PACER`, `TIMER`, `DISPATCHER`, `WRITER`, `LISTENER`, `SHORT_LIVED`) and optionally a `NetworkStack` and a `Scheduler`. With a scheduler, ICE agents, DTLS transports, RTP sessions and pacers run their timers as tasks on it instead of threads of their own: `Scheduler.ofThread(factory)` shares one timer thread among them, and `Scheduler.deterministic()` moves time only when a test or simulation advances it, which makes their timers repeatable (a DTLS handshake still times out on real time as well, so a simulation that stands still for longer than the handshake timeout fails it). The SCTP association keeps the `sctp` library's own timer thread on the runtime's clock. Each layer takes it through `runtime(...)` on its builder, `withRuntime(...)` on its configuration or `start(runtime)` on a feedback generator; a clock, factory or stack set on the layer itself wins over the runtime. Giving `READER` (and `PACER` where it measures better) high-priority platform threads, and every other role virtual threads, keeps the receive path off a busy carrier pool on a small host. The documentation of the `net` package lists the threads each layer starts in each role.
- The event streams and listeners of the peer layer (`PeerConnection`, `LocalTrack`, `RemoteTrack`, `DtmfSender`, `DataChannel`, `PeerIceTransport`, `PeerDtlsTransport` and `PeerSctpTransport`) run on threads of their own, so they may block. Each source offers `events()`, a closeable `EventStream` for one reader, and `addListener`, which returns a `Subscription`.
- A stream or listener holds at most 1,024 undelivered events and drops the oldest past that, counted by `dropped()`, except a `RemoteDataChannel` event of an open channel, which is kept.
- While every stream and listener of a connection holds 256 such events (`SctpTransport.MAX_PENDING_INCOMING_CHANNELS`), the connection accepts no more of the peer's channels: up to 256 more wait in the association, and later ones are refused by resetting their streams.
- The event listeners given to the builders of an `IceAgent` and a `MediaTransport` run serially on a dispatcher thread and may block as well, as do those added to an `IceAgent` with `addEventListener`.
- Every other callback of the lower layers runs on a network, timer or sending thread, or with a lock held, and must return quickly:
  - the listeners of an `RtpSession`, its raw routes (`routeRaw`) and the packet receiver of an `RtpReceiveStream`
  - a `SendTimeStamper`, called under the session's send lock as each packet leaves, and a `HeaderExtensionCodec`
  - the key frame request listener of a `SendStreamConfig`, which its `RtpSendStream` calls on the RTCP reader
  - the channel event listener of an `SctpConfig` given to a bare `SctpTransport`
  - a `TurnDataReceiver`, a `TransportFeedbackObserver`, an `OutgoingPacketScheduler` and an `EncodedTransform`
  - a `FrameTransform`, run in place by a send stream under its frame lock, by a receive stream on its reader or timer thread, and by an `AudioPlayoutBuffer` or a `VideoFrameAssembler` on the thread that inserts the packet, including the ones an `RtpReceiver` hands it to
  - the `PacketReceiver` of a socket or a `MediaTransport`
  - the `PlayoutDelayPolicy` and `FecLookahead` of an `AudioPlayoutBuffer`, called with the buffer's lock held on the thread that inserts packets or the one that pulls outcomes, and the update function given to a `reconfigure(...)`, called with the lock of what it reconfigures held
  - a `DtlsCertificateVerifier`, called while the handshake processes the peer's certificate (a decision that has to wait goes through `DtlsCertificateVerifier.deferred`), a `DtlsExtension`, called with the transport's lock held while the handshake builds or reads a hello, and the liveness signal of a `ConsentPolicy` that disables consent checks, read on the ICE timer and sending threads
  - the receiver of a `DataChannelDatagramTransport`, its buffered amount listener and its `CongestionSignal`
  - a `CustomCongestionController`, told of every sent packet on the sending thread and of feedback on the reader or timer thread, the `CongestionControllerFactory` that creates it, called while the session is built, a `RembGenerator`'s sink and estimate listener, and its `CustomSendTimeSource`, called on the reader thread for every packet carrying its element
  - the unmatched receiver of a `DatagramDemux` and the receivers of its routes
  - the receiver of a `UdpPath` and of a `SwitchableDatagramTransport`, which takes the datagrams of every path it switches between one at a time, the `PacketArrivalSink` an RTP session reports each arrival to, and the accounting a `TurnAllocation` relays a datagram with, told on the stream writer's thread
  - the listener a `TransportAssembly` is created with, called on the thread of the layer whose change moved the folded state, the customizers of a peer connection's `Configuration`, called as it creates each transport, and its `RtpTransportFactory`, called on the thread that completed the handshake
  - every task of a `Scheduler`: the timers of all the layers sharing it wait behind one that blocks, a `Pacer` on a scheduler included, which sends what it holds back on the scheduler's thread
  - the other receiver of an `SrtpTransport`
  - the `SrtpKeyResolver` of a per-source keying, called on the receiving thread while the transport admits a new source or asks again for one a rekey left unkeyed, and on the rekeying thread with every lock of the transport held, and the `SrtpPacketHook` and index listener of `SrtpOptions`, called for every packet on the thread that protects or receives it
  - the `StunPacketReceiver` and the `IceCheckCustomizer` of an `IceAgent`, the second called with the agent's lock held, and the `StunAttributeCodec`s of a `StunDialect`, called by whichever thread decodes or encodes
  - the `PairSelectionPolicy` of an `IceAgent`, the predicates of its start delays and its pair filter, called with the agent's lock held at the rate of checks and as pairs form, never per packet
  - the `RtcpPacketDecoder`s of an `RtcpCodecRegistry`, called by whichever thread parses, and the `RtcpReportContributor`s and the `RtcpIntervalPolicy` of an `RtpSession`, called on its timer thread or a thread sending its feedback, mostly with the session's lock held
  - the encoders and decoders of a `FecScheme`, an encoder with the session's lock held as it takes each packet and under the stream's frame lock as it flushes, a decoder on the reader thread with the session's lock held, and the `RedundancySelector` each stream creates from its `RedConfig`'s factory, called with the session's lock held as packets are built and receiver reports arrive
- An SCTP association starts no reader thread: it processes each packet, and hands each message to its data channel, on the thread the DTLS transport received the packet on. A channel's datagram view calls its receiver on that thread too.
- A `Pacer` sends audio it does not pace on the thread that schedules it, when no audio is queued or being sent ahead of it, so an audio stream costs no hand-off to the pacer's thread.

</details>

### Logging and Flight Recorder

Parley logs through `System.getLogger` under the name of the logging class, so java.util.logging, or SLF4J and Log4j through their `System.LoggerFinder` bridges, receive its messages. Each message starts with the connection, transport, component and, where they apply, the media section and SSRC of the work that logged it:

```text
[pc-2 transport=0 ice] ...
[pc-2 transport=0 rtp mid=1 ssrc=3735928559] ...
```

The same components commit JDK Flight Recorder events in the `Parley` category, enabled by default in any recording: start one with `-XX:StartFlightRecording:filename=call.jfr` and read it with `jfr print --categories Parley call.jfr`. Parley never logs key material or ICE credentials.

## Reference

<details>
<summary><b>Supported specifications</b></summary>

- **Peer connection:** the W3C `RTCPeerConnection` object model (transceivers, senders, receivers, tracks, transport views, `getStats`, DTMF, encoded transforms) and JSEP (RFC 9429) with rollback, implicit `setLocalDescription()`, `negotiationneeded` and ICE restarts
- **SDP:** RFC 8866 as a typed model
  - grouping: BUNDLE (RFC 8843, 9143), msid (RFC 8830), source attributes (RFC 5576)
  - transport: ICE and trickle attributes (RFC 8839, 8840), SCTP and DTLS attributes (RFC 8841, 8842), fingerprints (RFC 8122)
  - media: rid and simulcast (RFC 8851, 8853), header extensions (RFC 8285)
  - keying: SDES crypto (RFC 4568), `a=cryptex` (RFC 9335)
- **ICE:** RFC 8445, full and lite
  - candidates: host, server-reflexive, peer-reflexive and relayed, over UDP and ICE-TCP (RFC 6544), with mDNS host names (RFC 6762, draft-ietf-mmusic-mdns-ice-candidates-03)
  - procedures: trickle (RFC 8838), restarts, dual-stack pairing (RFC 8421), consent freshness (RFC 7675)
  - DSCP markings (RFC 8837)
- **STUN and TURN:** STUN (RFC 8489) with OpaqueString passwords (RFC 8265); a TURN client (RFC 8656) over UDP, TCP and TLS; `stun:`, `stuns:`, `turn:` and `turns:` URIs (RFC 7064, 7065)
  - open vocabulary: every method number decodes, and a per-socket dialect names a vendor's methods, declares its attributes, decodes and encodes its own through codecs, and sets legacy (RFC 3489) or proprietary cookies
  - client transactions with caller-chosen ids, RFC, fixed or unbounded retransmission schedules, and requests replaced or cancelled while they run
- **DTLS:** 1.2 (RFC 6347) and 1.3 (RFC 9147), client and server, with ECDSA and RSA certificates, X25519 and the NIST curves, AES-GCM and ChaCha20-Poly1305 suites, and the `use_srtp` extension (RFC 5764); the keying material exporter (RFC 5705, RFC 8446 section 7.5) for the labels a configuration lists, cipher suite, group and signature scheme restriction, and hello extensions of your own
- **SRTP:** RFC 3711 through the `srtp` library, with the AES-CM and AES-GCM (RFC 7714) profiles, cryptex, and RTP/RTCP/DTLS/STUN demultiplexing (RFC 7983); keyed by DTLS-SRTP, SDES or master keys the application brings; a master key per remote source through an `SrtpKeyResolver`, rekeying that keeps every stream's rollover counter, SRTCP index and replay window and accepts the replaced keys for a grace period, the packet index of every stream with rollover counter seeding (RFC 4771), and a packet hook that adds or strips bytes around each protected packet
- **RTP and RTCP:** RFC 3550, reduced-size RTCP (RFC 5506), rtcp-mux (RFC 5761), XR receiver reference time and DLRR (RFC 3611), feedback (RFC 4585, 5104): NACK, PLI, FIR, REMB, transport-wide feedback and RFC 8888; the application's own RTCP packets through an `RtcpCodecRegistry` and `RtcpReportContributor`s, and the report timing and grouping through `RtcpIntervalPolicy` and `RtcpCompoundPolicy`
- **Loss recovery:** retransmission (RFC 4588), RED (RFC 2198), ULPFEC (RFC 5109) and FlexFEC (RFC 8627 and the `flexfec-03` draft); NACK, retransmission and key frame escalation tuned through `NackPolicy`, `RetransmissionPolicy` and `KeyFrameEscalationPolicy`, a forward error correction scheme of the application's own through `FecScheme` (with the vectorized XOR of `ByteKernels`), and the frames RED repeats through a `RedundancySelector`
- **Data channels:** RFC 8831 and their establishment protocol (RFC 8832) on SCTP (RFC 9260) over DTLS (RFC 8261), with partial reliability (RFC 3758), interleaving (RFC 8260) and stream reset (RFC 6525)

</details>

<details>
<summary><b>Codecs and payload formats</b></summary>

Parley negotiates and packetizes these formats and never encodes or decodes them.

- **Audio:** Opus (RFC 7587), G.722, PCMU and PCMA (RFC 3551), comfort noise (RFC 3389), telephone events (RFC 4733)
- **Video:** VP8 (RFC 7741), VP9 profiles 0 and 2 (RFC 9628), AV1 (the AOM RTP specification), H.264 packetization modes 0 and 1 (RFC 6184), H.265 (RFC 7798)
- **Repair formats:** RTX, RED, ULPFEC and FlexFEC
- **Frame metadata:** `Vp8FrameMetadata`, `Vp9FrameMetadata`, `Av1FrameMetadata`, `H264FrameMetadata`, `H265FrameMetadata`, `AudioFrameMetadata`, attached with `EncodedFrame.withMetadata`
- **Receiving:** an adaptive audio playout buffer (`RemoteTrack.playout()`) and a video frame assembler that drives NACK and key frame requests
- **Your own formats:** a `CustomPayloadFormat` brings the packetizer and depacketizer of a codec Parley does not know (a `FrameDepacketizer` inside `VideoDepacketizer.of` for frames that span packets, `AudioPacketizer.of` and `AudioDepacketizer.of` for one frame per payload, with a `CustomPayloadHeader` and `CustomFrameMetadata` of its own), and a `PayloadFormatRegistry` maps media types to such formats ahead of the built-in ones through `PayloadFormat.of(codec, registry)`. The jitter buffers ask a format whether a payload is silence, how many samples one clock tick holds and whether it signals key frames, never its type, so a custom format plays and assembles as the built-in ones do
- **Opus on another RTP clock:** `OpusFormat.of(codec, OpusRtpProfile.of(clockRate, channels))` reads the packets' durations at a clock other than RFC 7587's 48 kHz, for peers that run Opus at 8 or 16 kHz; an interoperability mode outside the RFC that `PayloadFormat.of(codec)` never chooses
- **In-place transforms:** a `FrameTransform` seals or opens the media bytes within declared headroom and tailroom, on whole frames (`RtpSendStream.setFrameTransform`, `VideoFrameAssembler.setFrameTransform`) or on each payload (`RtpSendStream.setPacketTransform`, `RtpReceiveStream.setPacketTransform`, `AudioPlayoutBuffer.setFrameTransform`); `RtpSender.setFrameTransform` and `RtpReceiver.setFrameTransform` hand it to the streams and jitter buffers of a peer connection. A whole-frame transform of video keeps in the clear the bytes the codec's payload format reads (the start of a VP8 frame, the NAL unit headers of H.264 and H.265), since the format packetizes and assembles the transformed frame. The asynchronous W3C `EncodedTransform` stays on `setTransform`
- **SFrame (RFC 9605):** end-to-end encryption of media in place through an `SFrameContext` (the five cipher suites of section 4.5, the shortest-form header, the HKDF key schedule, a replay window and per-KID keys with rotation and a grace period for the retired key) and its `SFrameTransform`, per packet or per frame, on RTP streams, jitter buffers, `RtpSender` and `RtpReceiver`. The AES-CTR and HMAC suites allocate nothing per frame; a custom cipher suite, header layout or key derivation plugs in through `CustomSFrameCipherSuite`, `CustomSFrameHeaderCodec` and `CustomSFrameKeySchedule`

`Configuration.builder().codecs(List.of(Codec.opus(), Codec.vp8()))` replaces the default list, and `pc.getCapabilities(MediaKind.VIDEO).codecs()` lists what the connection will offer.

</details>

<details>
<summary><b>Congestion control</b></summary>

- Google Congestion Control (draft-ietf-rmcat-gcc-02): delay-based and loss-based estimation, acknowledged bitrate and probing, fed by transport-wide feedback or RFC 8888
- A pacer, and a bitrate allocator that shares the estimate between the encodings of a connection by `Encoding.priority()`, each up to its `maxBitrate`
- `Bitrates` on the configuration bounds the total: 30 kbit/s minimum, 300 kbit/s start and 10 Mbit/s maximum by default
- An Opus encoding without a `maxBitrate` gets 32 kbit/s per channel; `Encoding.withMaxBitrate` raises it up to 510 kbit/s
- Each track reports its share through `LocalTrackEvent.TargetBitrateChanged` and `LocalTrack.targetBitrate()`
- Your own controller: a `CustomCongestionController` replaces Google Congestion Control under the same contract, given through `Configuration.Builder.congestionControllerFactory` or `RtpSession.Builder.congestionController`. It builds its pacer with `Pacer.builder` and drives it with `setRates`, `setCongested` and `addProbe`, and composes whichever of the estimator's blocks it needs, each tuned through its `Parameters` record: `InterArrival`, `TrendlineEstimator`, `OveruseDetector`, `AimdRateController`, `LossBasedController`, `AlrDetector`. The built-in controller, the pacer's own ALR detector and `RembGenerator` run every block at its defaults, which `CongestionConfig` does not change, so tuning a block means running it in a controller of your own
- `CongestionSignal` brings information from outside RTCP: the send buffer level (a data channel's datagram view reports its buffered amount after every datagram once given a signal), loss measured by another layer, and an estimate made elsewhere
- `RembGenerator` estimates from `abs-send-time`, from the RTP timestamp of the payload types it is given a clock for (`SendTimeSource.rtpTimestamp`) for a sender without it, or from a header extension of the application's own (`CustomSendTimeSource`), and can hand its estimate to a listener instead of sending REMB

</details>

<details>
<summary><b>Configuration options</b></summary>

Every option is a method of `Configuration.builder()`.

- **ICE:** `iceServers`, `iceTransportPolicy` (`ALL`), `iceCandidatePoolSize` (0), `hostCandidatePolicy` (`EXPOSE`; `MDNS` hides addresses behind mDNS names), `iceLite` (off), `tcpCandidates` (on), `loopbackCandidates` (off), `linkLocalCandidates` (off), `virtualInterfaceCandidates` (on), `maxCandidatePairs`, `addressFilter`, `remoteAddressFilter`, `networkPollInterval` (off)
- **Server deployments:** `portRange`, `announcedAddresses` for the public address of a one-to-one NAT, `udpMuxes` and `tcpMuxes` to serve every connection on one port (`IceUdpMux`, `IceTcpMux`)
- **Security:** `certificates` (one generated ECDSA P-256 certificate per connection), `dtlsVersions` (1.2 and 1.3), `srtpProfiles` (AES-GCM 128 and 256, then AES-CM with HMAC-SHA1 80 and 32)
- **Media:** `codecs`, `headerExtensions`, `remoteTrackMode` (`JITTER_BUFFERED`), `bitrates`, `bundlePolicy` (`BALANCED`), `rtcpMuxPolicy` (`REQUIRE`)
- **Runtime:** `threadFactory`, `networkStack`, `clock`, `handshakeTimeout` (30 seconds), `dataChannels` (an `SctpConfig`)
- **Layers:** `iceAgentCustomizer` and `dtlsConfigCustomizer` (settings the configuration does not carry, such as ICE timers, nomination and consent, or DTLS cipher suites and extensions), `rtpTransportFactory` (`SrtpTransport.dtlsSrtp`), `packetClassifier` (RFC 7983), `payloadFormats` (none beyond the built-in ones), `congestionControllerFactory` (Google Congestion Control)

</details>

<details>
<summary><b>Forwarding packets in an SFU</b></summary>

A forwarded track keeps its own SSRC, sequence numbers and timestamps on each subscriber, continuous across layer switches. Retransmission, FEC, pacing and congestion control stay each subscriber connection's own. The SFU's connection to the publisher is the one built with `.remoteTrackMode(RemoteTrackMode.RAW_PACKETS)`.

```java
// incoming: the RtpReceiver of a publisher's simulcast track; subscriber: the PeerConnection to a subscriber. Types come from parley.peer
var layer = incoming.rids().getFirst();
var relay = LocalTrack.forwarded("relay-" + incoming.track().id(), incoming.track().kind());
subscriber.addTrack(relay, "stream");

var packets = incoming.track().packets();
Thread.ofVirtual().start(() -> {            // forwards the selected layer until the relay stops
    try (packets) {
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
Thread.ofVirtual().start(() -> {            // passes the subscriber's key frame requests to the publisher
    try (var events = relay.events()) {
        for (var event : events) {
            if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                try {
                    incoming.requestKeyFrame(layer);
                } catch (IllegalArgumentException gone) {
                    // the publisher renegotiated the layer away
                }
            }
        }
    } finally {
        packets.close();                    // wakes the forwarding thread while the publisher is silent
    }
});

// When the subscriber leaves: the relay belongs to no connection, so close it as well
subscriber.close();
relay.close();
```

</details>

<details>
<summary><b>Custom sockets and proxies</b></summary>

Every socket goes through a `NetworkStack`, passed with `Configuration.builder().networkStack(stack)`. `NetworkStack.system(threadFactory)` is the JDK one, and `withPortRange` confines it to a port range. This stack sends TURN over TCP and TLS through a tunnel of your own and keeps UDP on the system stack.

```java
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;

public record ProxiedNetworkStack(NetworkStack system, Tunnel tunnel) implements NetworkStack {
    // Opens a connected stream to the target through a proxy: an HTTP CONNECT, a SOCKS5 handshake, an SSH channel
    public interface Tunnel {
        StreamConnection open(InetSocketAddress target, Duration timeout) throws IOException;
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return tunnel.open(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
        SSLContext tls;
        try {
            tls = SSLContext.getDefault();
        } catch (GeneralSecurityException exception) {
            throw new IOException(exception);
        }
        // The timeout covers the tunnel and the handshake together, so the handshake gets what the tunnel left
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

</details>

<details>
<summary><b>Flight Recorder events</b></summary>

- `parley.PeerConnectionState`: a connection, signaling, ICE connection or ICE gathering state changed
- `parley.IceTransportState`, `parley.IceCandidatePairState`, `parley.IceSelectedPair`, `parley.IceConsentExpired`: the ICE agent's state, each pair's state, the selected pair, and consent expiring on it
- `parley.TurnAllocation`: a TURN allocation was created, refreshed or failed
- `parley.DtlsHandshake`: a handshake ended, connected or failed, with its duration
- `parley.SrtpErrors`, `parley.RtcpFeedback` (every second): refused SRTP and SRTCP packets; NACK, PLI and FIR messages per stream
- `parley.CongestionEstimate` (at most 10 a second): the congestion controller changed its target
- `parley.AudioPlayout`, `parley.VideoAssembly` (every second): late packets and underruns of an audio buffer; lost packets, dropped frames and freezes of a video assembler
- `parley.SctpAssociation`, `parley.SctpAssociationError`, `parley.DataChannel`: the association connecting, closing or reporting an error; each channel opening, closing or failing

A periodic event counts what happened since the previous period and is skipped for a period in which nothing happened.

</details>

<details>
<summary><b>Limits</b></summary>

- Parley does not capture, encode, decode or render media, and has no echo cancellation or noise suppression. Pair it with a codec library.
- Not supported: Plan B SDP, the identity provider API, TURN over DTLS, TURN TCP allocations, ICE-TCP simultaneous open, H.264 interleaved packetization (mode 2), and RTCP XR blocks other than receiver reference time and DLRR.
- A data channel has no end-to-end backpressure. A receiver that reads slower than the sender keeps up to 16 MiB of unread messages per channel (`SctpConfig.maxReceiveBufferedBytes`); the message past that is dropped, the channel closes and `receive()` throws `DataChannelReceiveOverflowException`.
- Write frames on a steady clock. The receiver plays audio at the pace of its RTP timestamps, so frames written in bursts arrive as jitter, which raises the playout delay or causes underruns.
- Statistics only a codec knows (`framesDecoded`, `totalEncodeTime`, `qpSum`) appear once the application reports them through `RemoteTrack.reportDecoded` and `LocalTrack.reportEncoded`.
- `MediaTransport.establishPlain` and `PlainRtpTransport` carry RTP unprotected, for SIP trunks that offer only `RTP/AVP`. Anyone on the path can read or inject that media.
- On Windows a passive TCP server-reflexive candidate from a `stuns:` server needs `-Dsun.net.useExclusiveBind=false`, since the passive connection shares the listener's port.

</details>

<details>
<summary><b>Testing and CI</b></summary>

The suite holds unit tests, RFC test vectors, DTLS 1.2 and 1.3 handshakes against BouncyCastle, and end-to-end tests of two peer connections over loopback. Every Java block of this README compiles in the suite, and its complete programs run to completion. The [CI workflow][ci] runs on every push to `main` and every pull request:

- the suite on Linux (x64 and arm64), Windows and macOS, and once more on the scalar byte kernels on Linux
- browser interop scenarios (calls in both directions, simulcast, TURN, ICE-TCP, mDNS, restarts, data channels, DTMF) against the pinned Chrome for Testing 158.0.8127.36 and Firefox 160.0.1; the [nightly workflow][nightly] repeats them against the current browser releases
- the codec interop tests against FFmpeg 8.0.1 and OpenH264 2.6.0, built from the release archives `.github/interop-tools.tsv` pins
- the same scenarios against Safari, in a job that does not gate a change
- the JMH benchmarks with short iterations, failing when the allocation per operation or the thread parks per data channel message exceed their recorded baselines

To run the interop scenarios locally, name the browser: `PARLEY_CHROME=/path/to/chrome mvn test -Dgroups=chrome` or `PARLEY_FIREFOX=/path/to/firefox mvn test -Dgroups=firefox`.

The codec interop tests check the VP8, VP9, AV1 and H.264 payload formats (H.264 in packetization modes 0 and 1) against programs written independently of Parley, and stay out of the default run. FFmpeg encodes each stream and sends it through its own RTP muxer, and Parley's receive path must rebuild every frame exactly and decode to FFmpeg's pictures. Parley's packetizer then feeds FFmpeg's RTP demuxer, which must decode the same pictures. FFmpeg's stream also reaches Parley through a network that loses, reorders and duplicates packets: every frame Parley hands out must be one of the encoder's, every frame whose packets and references all arrived must be handed out, and the frames handed out must decode, in two decoders, to the encoder's pictures of those frames. VP8 and H.264 streams with a requested key frame go through Parley's RFC 7741 and RFC 6184 packetizers, and are reassembled both by Parley and by an independent depacketizer. libvpx and FFmpeg (VP8), OpenH264's `h264dec` and FFmpeg (H.264) must decode both results to the encoder's pictures. Run them with `mvn test -Pinterop`, adding `-Dtest=...` to pick some. Point at the programs with `PARLEY_TEST_FFMPEG` and `PARLEY_TEST_H264DEC` (or `-Dparley.test.ffmpeg` and `-Dparley.test.h264dec`), or put `ffmpeg` and `h264dec` on the `PATH`. A test whose program, encoder, decoder or payload format is missing, or whose FFmpeg is not the release `.github/interop-tools.tsv` pins, skips itself; the CI job sets `-Dparley.interop.required=true`, which fails it instead. FFmpeg's VP9 depacketizer reads the payload descriptor of the 2015 draft, so the tests send it RFC 9628's non-flexible mode.

</details>

<details>
<summary><b>Benchmarks</b></summary>

Measured by the author with JMH 1.37 on JDK 26 (Windows 11, one fork, Vector API enabled). Times vary by about 10% between runs.

- A 160-byte Opus frame through two RTP sessions over AES-128-GCM SRTP, packetizer to receive stream: 1.3 us
- A 5,000-byte VP8 frame over the same path: 10.0 us, or 21.6 us with ULPFEC in RED
- Packetizing a 5,000-byte frame: 163 ns for VP8, 707 ns for H.264, 961 ns for AV1
- The H.264 start code search over 5,000 bytes: 182 ns with the Vector API, 1,493 ns scalar
- Sealing a 1,000-byte DTLS 1.2 AES-GCM record: 618 ns

The benchmarks live in `jmh/`, outside the library's build: `mvn -DskipTests install`, `mvn -f jmh/pom.xml package`, then `java -jar jmh/target/benchmarks.jar -prof gc`.

</details>

## License

Parley is released under the [MIT License][license]. Bug reports and pull requests are welcome on the [issue tracker][issues].
