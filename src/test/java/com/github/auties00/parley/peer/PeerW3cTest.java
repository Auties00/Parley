package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the W3C members the peer object model gained over the fake backend: waits, transport views, key frame
/// requests, encoding parameters, the exception hierarchy, candidates, DTMF lifecycle and close.
@DisplayName("peer W3C surface")
class PeerW3cTest {
    @Nested
    @DisplayName("waits")
    class Waits {
        @Test
        @DisplayName("awaitConnectionState returns true on the state, false on timeout and on failure")
        void connectionState() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            var transport = a.backend().last().transports().getFirst().id();
            assertFalse(a.pc().awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofMillis(20)));
            var listener = a.backend().listener;
            Thread.ofVirtual().start(() -> {
                sleep(50);
                listener.onIceState(transport, IceTransportState.CONNECTED);
                listener.onDtlsState(transport, DtlsState.CONNECTED);
            });
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(5)));
            listener.onIceState(transport, IceTransportState.DISCONNECTED);
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.DISCONNECTED, Duration.ZERO));
            Thread.ofVirtual().start(() -> {
                sleep(50);
                listener.onDtlsState(transport, DtlsState.FAILED);
            });
            var start = System.nanoTime();
            assertFalse(a.pc().awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(5)),
                    "a connection that fails during the wait ends it");
            assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(4), "at once, not at the timeout");
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.FAILED, Duration.ZERO));
        }

        @Test
        @DisplayName("awaitConnectionState from FAILED waits for CLOSED, which a racing close reaches")
        void closedFromFailed() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            var transport = a.backend().last().transports().getFirst().id();
            a.backend().listener.onDtlsState(transport, DtlsState.FAILED);
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.FAILED, Duration.ZERO));
            Thread.ofVirtual().start(() -> {
                sleep(100);
                a.pc().close();
            });
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.CLOSED, Duration.ofSeconds(5)),
                    "FAILED is not terminal: close() still reaches CLOSED");
        }

        @Test
        @DisplayName("awaitConnectionState from FAILED waits for CONNECTED, which an ICE restart reaches")
        void connectedFromFailed() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            var transport = a.backend().last().transports().getFirst().id();
            var listener = a.backend().listener;
            listener.onIceState(transport, IceTransportState.FAILED);
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.FAILED, Duration.ZERO));
            a.pc().restartIce();
            Thread.ofVirtual().start(() -> {
                sleep(100);
                listener.onIceState(transport, IceTransportState.CHECKING);
                sleep(50);
                listener.onIceState(transport, IceTransportState.CONNECTED);
                listener.onDtlsState(transport, DtlsState.CONNECTED);
            });
            assertTrue(a.pc().awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(5)),
                    "an ICE restart leads a failed connection back to CONNECTED");
        }

        @Test
        @DisplayName("awaitIceGatheringComplete returns once every transport completed, false once closed")
        void gathering() throws Exception {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            a.pc().setLocalDescription();
            var transport = a.backend().gathering.getFirst().getKey();
            Thread.ofVirtual().start(() -> {
                sleep(50);
                a.backend().listener.onGatheringState(transport, IceGatheringState.COMPLETE);
            });
            assertTrue(a.pc().awaitIceGatheringComplete(Duration.ofSeconds(5)));
            var b = peer();
            Thread.ofVirtual().start(() -> {
                sleep(50);
                b.pc().close();
            });
            assertFalse(b.pc().awaitIceGatheringComplete(Duration.ofSeconds(5)));
        }

        @Test
        @DisplayName("an interrupted wait throws")
        void interrupted() {
            var a = peer();
            Thread.currentThread().interrupt();
            assertThrows(InterruptedException.class,
                    () -> a.pc().awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(1)));
        }
    }

    @Nested
    @DisplayName("events")
    class Events {
        @Test
        @DisplayName("the first stream gets the events raised before it, in order")
        void backlog() throws InterruptedException {
            var c = PeerConnection.create(Configuration.builder().build(), FakeBackend::new);
            c.addTrack(LocalTrack.audio("mic"), "s");
            c.setLocalDescription();
            try (var events = c.events()) {
                assertInstanceOf(PeerConnectionEvent.NegotiationNeeded.class, events.next());
                assertEquals(new PeerConnectionEvent.SignalingStateChanged(SignalingState.HAVE_LOCAL_OFFER),
                        events.next());
            }
            try (var late = c.events()) {
                assertTrue(late.next(Duration.ZERO).isEmpty(), "a later stream starts empty");
            }
            c.close();
        }

        @Test
        @DisplayName("chains createOffer and createAnswer behind a signaling operation still applying")
        void operationsChain() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), "s");
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var applying = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            b.backend().onApply = () -> {
                applying.countDown();
                try {
                    release.await();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            };
            var implicit = Thread.ofVirtual().start(() -> b.pc().setLocalDescription());
            assertTrue(applying.await(5, TimeUnit.SECONDS));
            var created = new CountDownLatch(1);
            var creator = Thread.ofVirtual().start(() -> {
                b.pc().createOffer();
                created.countDown();
            });
            assertFalse(created.await(300, TimeUnit.MILLISECONDS),
                    "createOffer ran while the implicit setLocalDescription was still applying its answer");
            release.countDown();
            assertTrue(created.await(5, TimeUnit.SECONDS));
            implicit.join();
            creator.join();
            b.backend().onApply = () -> {
            };
        }

        @Test
        @DisplayName("chains addIceCandidate after the remote description the transports are still taking")
        void candidateAfterApply() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), "s");
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var applying = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var appliedFirst = new java.util.concurrent.atomic.AtomicBoolean();
            a.backend().onApply = () -> {
                applying.countDown();
                try {
                    release.await();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
                appliedFirst.set(a.backend().remoteCandidates.isEmpty());
            };
            var applier = Thread.ofVirtual().start(() -> a.pc().setRemoteDescription(answer));
            assertTrue(applying.await(5, TimeUnit.SECONDS));
            var added = new CountDownLatch(1);
            var adder = Thread.ofVirtual().start(() -> {
                a.pc().addIceCandidate(new IceCandidateInit("candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host",
                        Optional.of(a.pc().getTransceivers().getFirst().mid().orElseThrow()), OptionalInt.empty(),
                        Optional.empty()));
                added.countDown();
            });
            assertFalse(added.await(300, TimeUnit.MILLISECONDS),
                    "addIceCandidate ran while the answer was still being applied");
            release.countDown();
            assertTrue(added.await(5, TimeUnit.SECONDS));
            applier.join();
            adder.join();
            assertTrue(appliedFirst.get(), "the candidate reached the transports after the answer");
            assertEquals(1, a.backend().remoteCandidates.size());
            a.backend().onApply = () -> {
            };
        }

        @Test
        @DisplayName("raises a track event again when the remote sender joins a new stream, and not for a removal")
        void streamsChanged() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), "s1");
            negotiate(a, b);
            var first = b.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                    .map(PeerConnectionEvent.Track.class::cast).toList();
            assertEquals(List.of(List.of("s1")), first.stream().map(PeerConnectionEvent.Track::streams).toList());
            sender.setStreams(List.of("s1", "s2"));
            negotiate(a, b);
            var second = b.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                    .map(PeerConnectionEvent.Track.class::cast).toList();
            assertEquals(List.of(List.of("s1", "s2")), second.stream().map(PeerConnectionEvent.Track::streams)
                    .toList());
            assertEquals(first.getFirst().receiver(), second.getFirst().receiver());
            sender.setStreams(List.of("s2"));
            negotiate(a, b);
            assertEquals(0, b.count(PeerConnectionEvent.Track.class), "a stream the sender left fires no track event");
        }

        @Test
        @DisplayName("candidate events carry the server URL and relay protocol, errors the local address")
        void candidateMembers() throws InterruptedException {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            a.pc().setLocalDescription();
            var transport = a.backend().gathering.getFirst().getKey();
            a.drain();
            var url = URI.create("turn:turn.example.org");
            a.backend().listener.onLocalCandidate(transport, "1 1 udp 1 192.0.2.1 5000 typ relay raddr 0.0.0.0 rport 0",
                    Optional.of(url), Optional.of(IceProtocol.TCP));
            a.backend().listener.onCandidateError(transport, Optional.of("192.0.2.9"), OptionalInt.of(4000), url, 701,
                    "unreachable");
            var events = a.drain();
            var candidate = events.stream().filter(PeerConnectionEvent.IceCandidateGathered.class::isInstance)
                    .map(PeerConnectionEvent.IceCandidateGathered.class::cast).findFirst().orElseThrow();
            assertEquals(Optional.of(url), candidate.url());
            assertEquals(Optional.of(IceProtocol.TCP), candidate.relayProtocol());
            assertTrue(events.contains(new PeerConnectionEvent.IceCandidateError(Optional.of("192.0.2.9"),
                    OptionalInt.of(4000), url, 701, "unreachable")));
        }

        @Test
        @DisplayName("close publishes the closed state and ends the streams even when a transport throws")
        void closeAlwaysEnds() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            a.drain();
            a.backend().failOnClose = true;
            a.pc().close();
            assertTrue(a.backend().closed);
            assertEquals(List.of(new PeerConnectionEvent.IceConnectionStateChanged(IceTransportState.CLOSED),
                    new PeerConnectionEvent.ConnectionStateChanged(PeerConnectionState.CLOSED),
                    new PeerConnectionEvent.SignalingStateChanged(SignalingState.CLOSED)), a.drain());
            assertTrue(a.events().isEnded());
            assertEquals(PeerConnectionState.CLOSED, a.pc().connectionState());
            a.pc().close();
        }

        @Test
        @DisplayName("counts the data channels the backend reports opened and closed")
        void dataChannelCounters() {
            var a = peer();
            a.backend().listener.onDataChannelOpened();
            a.backend().listener.onDataChannelOpened();
            a.backend().listener.onDataChannelClosed();
            var stats = a.pc().getStats().all(com.github.auties00.parley.stats.PeerConnectionStats.class)
                    .getFirst();
            assertEquals(2, stats.dataChannelsOpened());
            assertEquals(1, stats.dataChannelsClosed());
        }
    }

    @Nested
    @DisplayName("senders and receivers")
    class SendersAndReceivers {
        @Test
        @DisplayName("setParameters validates scalability modes against the webrtc-svc table")
        void scalabilityModes() {
            var a = peer();
            var video = a.pc().addTransceiver(MediaKind.VIDEO).sender();
            var parameters = video.getParameters();
            video.setParameters(parameters.withEncodings(List.of(withMode(parameters.encodings().getFirst(),
                    "L3T3_KEY"))));
            var again = video.getParameters();
            assertThrows(InvalidModificationException.class, () -> video.setParameters(again.withEncodings(List.of(
                    withMode(again.encodings().getFirst(), "L4T1")))));
            var audio = a.pc().addTransceiver(MediaKind.AUDIO).sender();
            var audioParameters = audio.getParameters();
            assertThrows(InvalidModificationException.class, () -> audio.setParameters(audioParameters.withEncodings(
                    List.of(withMode(audioParameters.encodings().getFirst(), "L1T1")))));
            var vp8 = peer(builder -> builder.codecs(List.of(Codec.opus(), Codec.vp8())));
            var sender = vp8.pc().addTransceiver(MediaKind.VIDEO).sender();
            var vp8Parameters = sender.getParameters();
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(vp8Parameters.withEncodings(
                    List.of(withMode(vp8Parameters.encodings().getFirst(), "L2T2")))),
                    "VP8 carries temporal layers only");
            var temporal = sender.getParameters();
            sender.setParameters(temporal.withEncodings(List.of(withMode(temporal.encodings().getFirst(), "L1T3"))));
        }

        @Test
        @DisplayName("setParameters raises EncodingChanged for the encodings that changed")
        void encodingChanged() throws InterruptedException {
            var a = peer();
            var track = LocalTrack.video("cam");
            var sender = a.pc().addTransceiver(track, TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l"))).build()).sender();
            try (var events = track.events()) {
                assertEquals(new LocalTrackEvent.EncodingChanged(Optional.of("h"),
                        Encoding.ofRid("h").withScaleResolutionDownBy(2),
                                Optional.empty(), Optional.empty()), events.next(),
                        "attaching the track tells it the encodings, with the default resolution divisors");
                assertEquals(new LocalTrackEvent.EncodingChanged(Optional.of("l"),
                        Encoding.ofRid("l").withScaleResolutionDownBy(1),
                                Optional.empty(), Optional.empty()), events.next());
                var parameters = sender.getParameters();
                var inactive = parameters.encodings().get(1).withActive(false);
                sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().get(0), inactive)));
                assertEquals(new LocalTrackEvent.EncodingChanged(Optional.of("l"), inactive,
                        Optional.empty(), Optional.empty()), events.next());
                assertTrue(events.next(Duration.ZERO).isEmpty(), "an unchanged encoding raises nothing");
            }
        }

        @Test
        @DisplayName("generateKeyFrame raises a request per layer, or for one layer")
        void generateKeyFrame() throws InterruptedException {
            var a = peer();
            var track = LocalTrack.video("cam");
            var sender = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l"))).build()).sender();
            assertThrows(InvalidStateException.class, sender::generateKeyFrame);
            sender.replaceTrack(track);
            try (var events = track.events()) {
                sender.generateKeyFrame();
                sender.generateKeyFrame("l");
                assertThrows(IllegalArgumentException.class, () -> sender.generateKeyFrame("x"));
                var requests = events.stream().filter(LocalTrackEvent.KeyFrameRequested.class::isInstance)
                        .limit(3).toList();
                assertEquals(List.of(new LocalTrackEvent.KeyFrameRequested(Optional.of("h")),
                        new LocalTrackEvent.KeyFrameRequested(Optional.of("l")),
                        new LocalTrackEvent.KeyFrameRequested(Optional.of("l"))), requests);
            }
        }

        @Test
        @DisplayName("requestKeyFrame asks the backend for every layer, and refuses a layer that is not negotiated")
        void requestKeyFrame() {
            var a = peer();
            var receiver = a.pc().addTransceiver(MediaKind.VIDEO).receiver();
            receiver.requestKeyFrame();
            assertThrows(IllegalArgumentException.class, () -> receiver.requestKeyFrame("h"));
            assertEquals(List.of(""), a.backend().keyFrameRequests);
        }

        @Test
        @DisplayName("transports are empty before negotiation and after close")
        void transports() {
            var a = peer();
            var transceiver = a.pc().addTransceiver(MediaKind.AUDIO);
            assertTrue(transceiver.sender().transport().isEmpty());
            assertTrue(transceiver.receiver().transport().isEmpty());
            assertTrue(a.pc().sctp().isEmpty());
            a.pc().close();
            assertTrue(a.pc().sctp().isEmpty());
        }

        @Test
        @DisplayName("addTrack takes stream ids as varargs and names a null one")
        void addTrackVarargs() {
            var a = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), "s1", "s2");
            assertEquals(List.of("s1", "s2"), sender.streams());
            var npe = assertThrows(NullPointerException.class,
                    () -> a.pc().addTrack(LocalTrack.audio("x"), "s", null));
            assertEquals("streams cannot contain null", npe.getMessage());
            assertEquals(TransceiverDirection.SENDRECV, a.pc().addTransceiver(MediaKind.VIDEO).direction());
        }
    }

    @Nested
    @DisplayName("errors")
    class Errors {
        @Test
        @DisplayName("the W3C exceptions extend the JDK types callers catch")
        void hierarchy() {
            assertInstanceOf(IllegalStateException.class, new InvalidStateException("x"));
            assertInstanceOf(IllegalStateException.class, new OperationErrorException("x"));
            assertInstanceOf(IllegalArgumentException.class, new InvalidAccessException("x"));
            assertInstanceOf(IllegalArgumentException.class, new InvalidModificationException("x"));
            var a = peer();
            a.pc().close();
            assertThrows(IllegalStateException.class, () -> a.pc().createOffer());
        }

        @Test
        @DisplayName("an expired certificate is refused with InvalidAccessException")
        void expiredCertificate() throws InterruptedException {
            var certificate = DtlsCertificate.generateEcdsa(Duration.ofMillis(1));
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (!certificate.isExpired(Instant.now()) && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertThrows(InvalidAccessException.class,
                    () -> peer(builder -> builder.certificates(List.of(certificate))));
            peer(builder -> builder.certificates(List.of(DtlsCertificate.generateEcdsa())));
        }

        @Test
        @DisplayName("a connection whose certificate expired since its construction still changes its configuration")
        void setConfigurationAfterExpiry() throws InterruptedException {
            // certificate validity is stored to the second, so a few seconds keep it valid at construction
            var certificate = DtlsCertificate.generateEcdsa(Duration.ofSeconds(3));
            var a = peer(builder -> builder.certificates(List.of(certificate)));
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
            while (!certificate.isExpired(Instant.now()) && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(certificate.isExpired(Instant.now()));
            var servers = List.of(com.github.auties00.parley.ice.IceServer.of("stun:stun.example.org"));
            a.pc().setConfiguration(a.pc().getConfiguration().toBuilder().iceServers(servers).build());
            assertEquals(servers, a.pc().getConfiguration().iceServers());
        }

        @Test
        @DisplayName("an end of candidates may name no section, a candidate may not")
        void endOfCandidates() {
            var end = IceCandidateInit.endOfCandidates();
            assertTrue(end.isEndOfCandidates());
            assertTrue(end.sdpMid().isEmpty() && end.sdpMLineIndex().isEmpty());
            assertThrows(IllegalArgumentException.class, () -> new IceCandidateInit("candidate:1 1 udp 1 1.2.3.4 5 "
                    + "typ host", Optional.empty(), OptionalInt.empty(), Optional.empty()));
        }
    }

    @Nested
    @DisplayName("DTMF")
    class Dtmf {
        @Test
        @DisplayName("plays on a thread of the configured factory and stops when the sender stops sending")
        void lifecycle() throws InterruptedException {
            var threads = ConcurrentHashMap.<Thread>newKeySet();
            var factory = Thread.ofVirtual().name("test-", 0).factory();
            var a = peer(builder -> builder.threadFactory(runnable -> {
                var thread = factory.newThread(runnable);
                threads.add(thread);
                return thread;
            }));
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            Peers.connected(a);
            var dtmf = sender.dtmf().orElseThrow();
            var started = new CountDownLatch(1);
            var played = new CopyOnWriteArrayList<Character>();
            dtmf.setSink((tone, duration) -> {
                played.add(tone);
                started.countDown();
                Thread.sleep(duration);
            });
            var events = dtmf.events();
            dtmf.insertDtmf("123456789", Duration.ofMillis(200), Duration.ofMillis(50));
            assertTrue(started.await(5, TimeUnit.SECONDS));
            var player = threads.stream().filter(Thread::isAlive).findFirst();
            assertTrue(player.isPresent(), "the player comes from the configured factory");
            sender.stopSending();
            assertEquals("", dtmf.toneBuffer());
            player.get().join(2000);
            assertFalse(player.get().isAlive(), "the player stops with the sender");
            assertTrue(played.size() < 9);
            a.pc().close();
            assertFalse(events.stream().toList().isEmpty(), "the tone changes end when the connection closes");
            assertTrue(events.isEnded());
        }

        @Test
        @DisplayName("tones waiting for the audio stream play once it is wired, and a withdrawal drops them")
        void waitingTones() throws InterruptedException {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            Peers.connected(a);
            var dtmf = sender.dtmf().orElseThrow();
            try (var events = dtmf.events()) {
                dtmf.insertDtmf("12", Duration.ofMillis(40), Duration.ofMillis(30));
                Thread.sleep(100);
                assertEquals("12", dtmf.toneBuffer(), "no tone plays before the audio stream is wired");
                var played = new CopyOnWriteArrayList<Character>();
                dtmf.setSink((tone, duration) -> played.add(tone));
                assertEquals(Optional.of('1'), events.next(Duration.ofSeconds(5)).orElseThrow().tone());
                assertEquals(Optional.of('2'), events.next(Duration.ofSeconds(5)).orElseThrow().tone());
                assertEquals(Optional.empty(), events.next(Duration.ofSeconds(5)).orElseThrow().tone());
                assertEquals(List.of('1', '2'), played);
                dtmf.setSink(null);
                dtmf.insertDtmf("345");
                Thread.sleep(100);
                assertEquals("345", dtmf.toneBuffer());
                dtmf.withdraw();
                assertEquals(Optional.empty(), events.next(Duration.ofSeconds(5)).orElseThrow().tone(),
                        "a withdrawal raises the final tone change");
                assertEquals("", dtmf.toneBuffer());
                assertEquals(List.of('1', '2'), played);
            }
        }

        @Test
        @DisplayName("counts the end packets a tone sends past its duration toward the gap after it")
        void endPacketsInGap() throws InterruptedException {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            Peers.connected(a);
            var dtmf = sender.dtmf().orElseThrow();
            var starts = new CopyOnWriteArrayList<Long>();
            var done = new CountDownLatch(2);
            // the sink spends 300 ms past each tone's duration, as the spaced end packets do
            dtmf.setSink((tone, duration) -> {
                starts.add(System.nanoTime());
                Thread.sleep(duration.plusMillis(300));
                done.countDown();
            });
            dtmf.insertDtmf("12", Duration.ofMillis(40), Duration.ofMillis(300));
            assertTrue(done.await(5, TimeUnit.SECONDS));
            var between = Duration.ofNanos(starts.get(1) - starts.get(0)).toMillis();
            assertTrue(between >= 340, "the next tone waits for the end packets: " + between + " ms");
            assertTrue(between < 520, "the end packets overlap the gap: " + between + " ms");
            a.pc().close();
            b.pc().close();
        }
    }

    @Nested
    @DisplayName("contributing sources")
    class Sources {
        @Test
        @DisplayName("reports an RFC 6464 and RFC 6465 level of 127 as silence, an audioLevel of 0")
        void silence() throws Exception {
            var receiver = peer().pc().addTransceiver(MediaKind.AUDIO,
                    TransceiverInit.of(TransceiverDirection.RECVONLY)).receiver();
            var mixer = java.nio.ByteBuffer.allocate(40);
            mixer.put((byte) 0x92).put((byte) 111).putShort((short) 1).putInt(960).putInt(0x55667788);
            mixer.putInt(0x01010101).putInt(0x02020202);
            // ssrc-audio-level (id 1) 127, csrc-audio-level (id 2) 127 and 20
            mixer.putShort((short) 0xBEDE).putShort((short) 2).put((byte) 0x10).put((byte) 0x7F)
                    .put((byte) 0x21).put((byte) 0x7F).put((byte) 20).put((byte) 0).putShort((short) 0);
            receiver.recordPacket(com.github.auties00.parley.rtp.RtpPacket.parse(mixer.flip()), 1, 2);
            assertEquals(java.util.OptionalDouble.of(0),
                    receiver.getSynchronizationSources().getFirst().audioLevel());
            var levels = receiver.getContributingSources().stream()
                    .collect(java.util.stream.Collectors.toMap(ContributingSource::source,
                            source -> source.audioLevel().orElseThrow()));
            assertEquals(0.0, levels.get(0x01010101L));
            assertEquals(0.1, levels.get(0x02020202L), 1e-12);
        }
    }

    @Nested
    @DisplayName("provisional answers")
    class ProvisionalAnswers {
        @Test
        @DisplayName("a pranswer sets the current direction, so DTMF can be sent during early media")
        void currentDirection() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answerer = b.pc().getTransceivers().getFirst();
            answerer.sender().setTrack(LocalTrack.audio("speaker"));
            answerer.setDirection(TransceiverDirection.SENDRECV);
            var pranswer = JsepDescription.pranswer(b.pc().createAnswer().sdp());
            b.pc().setLocalDescription(pranswer);
            a.pc().setRemoteDescription(pranswer);
            Peers.connected(a);
            Peers.connected(b);
            assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc().signalingState());
            assertEquals(Optional.of(TransceiverDirection.SENDRECV),
                    a.pc().getTransceivers().getFirst().currentDirection());
            assertEquals(Optional.of(TransceiverDirection.SENDRECV), answerer.currentDirection());
            assertTrue(sender.dtmf().orElseThrow().canInsertDtmf());
            assertTrue(answerer.sender().dtmf().orElseThrow().canInsertDtmf());
        }
    }

    /// {@return `encoding` with a scalability mode}
    private static Encoding withMode(Encoding encoding, String mode) {
        return encoding.withScalabilityMode(mode);
    }

    /// Sleeps without a checked exception.
    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }
}
