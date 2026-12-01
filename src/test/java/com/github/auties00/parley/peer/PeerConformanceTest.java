package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers webrtc-pc behaviour of the peer connection over the fake backend: the negotiation-needed flag across an
/// exchange, rollbacks, sender reuse, stopped transceivers, sender parameters and trickled candidates.
@DisplayName("peer webrtc-pc conformance")
class PeerConformanceTest {
    @Nested
    @DisplayName("negotiation needed")
    class NegotiationNeeded {
        @Test
        @DisplayName("fires again on the return to stable for a change made while an offer was in flight")
        void changeDuringOffer() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            a.pc().addTransceiver(MediaKind.VIDEO);
            assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class), "not while the offer is in flight");
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class), "fired on the return to stable");
            negotiate(a, b);
            assertTrue(a.pc().getTransceivers().stream().allMatch(transceiver -> transceiver.mid().isPresent()));
            a.drain();
            a.pc().addTransceiver(MediaKind.AUDIO);
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class), "later changes fire again");
        }

        @Test
        @DisplayName("fires again after a rollback of the offer that would have negotiated the change")
        void afterRollback() {
            var a = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.drain();
            a.pc().setLocalDescription(a.pc().createOffer());
            a.pc().setLocalDescription(JsepDescription.rollback());
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        }

        @ParameterizedTest
        @EnumSource(BundlePolicy.class)
        @DisplayName("fires for a data channel created after the answer rejected the data section")
        void dataRejectedByAnswer(BundlePolicy policy) {
            var a = peer(builder -> builder.bundlePolicy(policy));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().createDataChannel("x");
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.drain();
            a.pc().setRemoteDescription(JsepDescription.answer(rejectApplication(answer.sdp())));
            a.drain();
            a.pc().createDataChannel("y");
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class),
                    "a section the answer rejected is not negotiated");
            var reoffer = Peers.parse(a.pc().createOffer()).media().stream()
                    .filter(section -> section.media().equals("application")).findFirst().orElseThrow();
            assertFalse(reoffer.isRejected(), "the next offer carries the data section again");
        }
    }

    /// {@return `sdp` with its application section rejected: port zero, only the mid kept, out of the BUNDLE group}
    private static String rejectApplication(String sdp) {
        var result = new StringBuilder();
        var inApplication = false;
        String mid = null;
        for (var line : sdp.split("\r\n")) {
            if (line.startsWith("m=")) {
                inApplication = line.startsWith("m=application");
                if (inApplication) {
                    result.append("m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n");
                    continue;
                }
            }
            if (inApplication) {
                if (line.startsWith("a=mid:")) {
                    mid = line.substring("a=mid:".length());
                    result.append(line).append("\r\n");
                } else if (line.startsWith("c=")) {
                    result.append(line).append("\r\n");
                }
                continue;
            }
            result.append(line).append("\r\n");
        }
        var rejected = mid;
        return result.toString().lines().map(line -> line.startsWith("a=group:BUNDLE ")
                        ? String.join(" ", java.util.Arrays.stream(line.split(" "))
                        .filter(token -> !token.equals(rejected)).toList())
                        : line)
                .collect(java.util.stream.Collectors.joining("\r\n", "", "\r\n"));
    }

    @Nested
    @DisplayName("rollback")
    class Rollback {
        @Test
        @DisplayName("a remote rollback undoes a local offer and a local rollback a remote offer")
        void crossMethod() {
            var a = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().setLocalDescription(a.pc().createOffer());
            a.pc().setRemoteDescription(JsepDescription.rollback());
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            var b = peer();
            b.pc().setRemoteDescription(a.pc().createOffer());
            b.pc().setLocalDescription(JsepDescription.rollback());
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
        }

        @Test
        @DisplayName("is refused in stable")
        void stable() {
            var a = peer();
            assertThrows(InvalidStateException.class, () -> a.pc().setLocalDescription(JsepDescription.rollback()));
            assertThrows(InvalidStateException.class, () -> a.pc().setRemoteDescription(JsepDescription.rollback()));
        }
    }

    @Nested
    @DisplayName("addTrack")
    class AddTrack {
        @Test
        @DisplayName("reuses a recvonly transceiver the application created")
        void reusesRecvonly() {
            var a = peer();
            var transceiver = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            assertSame(transceiver.sender(), sender);
            assertEquals(1, a.pc().getTransceivers().size());
            assertEquals(TransceiverDirection.SENDRECV, transceiver.direction());
        }

        @Test
        @DisplayName("reuses the sender of a track removed before any negotiation")
        void reusesRemoved() {
            var a = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().removeTrack(sender);
            assertSame(sender, a.pc().addTrack(LocalTrack.audio("mic2"), List.of()));
            assertEquals(1, a.pc().getTransceivers().size());
        }

        @Test
        @DisplayName("does not reuse a sender a negotiation let send")
        void keepsSentSender() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            a.pc().removeTrack(sender);
            negotiate(a, b);
            var next = a.pc().addTrack(LocalTrack.audio("mic2"), List.of());
            assertFalse(next == sender, "a sender that sent is never reused");
            assertEquals(2, a.pc().getTransceivers().size());
        }
    }

    @Nested
    @DisplayName("stopped transceivers")
    class Stopped {
        @Test
        @DisplayName("let the track of a transceiver stopped before negotiation be sent again, and leave at the next local description")
        void stoppedBeforeNegotiation() {
            var a = peer();
            var track = LocalTrack.audio("mic");
            a.pc().addTrack(track, List.of());
            a.pc().getTransceivers().getFirst().stop();
            assertTrue(a.pc().getSenders().isEmpty());
            var sender = assertDoesNotThrow(() -> a.pc().addTrack(track, List.of()));
            assertEquals(Optional.of(track), sender.track());
            a.pc().setLocalDescription(a.pc().createOffer());
            assertEquals(1, a.pc().getTransceivers().size());
            assertSame(sender, a.pc().getTransceivers().getFirst().sender());
        }

        @Test
        @DisplayName("refuse replaceTrack, clearTrack and setParameters once stopping")
        void senderRefuses() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var parameters = sender.getParameters();
            a.pc().getTransceivers().getFirst().stop();
            assertThrows(InvalidStateException.class, () -> sender.replaceTrack(LocalTrack.audio("other")));
            assertThrows(InvalidStateException.class, sender::clearTrack);
            assertThrows(InvalidStateException.class, () -> sender.setParameters(parameters));
        }
    }

    @Nested
    @DisplayName("setParameters")
    class SetParameters {
        @Test
        @DisplayName("refuses a single-encoding sender's parameters read before an answer or a pranswer was applied")
        void staleAfterAnswer() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var beforeFirst = sender.getParameters();
            assertTrue(beforeFirst.codecs().isEmpty(), "nothing is negotiated before the first exchange");
            negotiate(a, b);
            assertThrows(InvalidStateException.class, () -> sender.setParameters(beforeFirst));
            var beforeRenegotiation = sender.getParameters();
            negotiate(a, b);
            assertThrows(InvalidStateException.class, () -> sender.setParameters(beforeRenegotiation));
            var beforePranswer = sender.getParameters();
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            a.pc().setRemoteDescription(new JsepDescription(JsepType.PRANSWER, answer.sdp()));
            assertThrows(InvalidStateException.class, () -> sender.setParameters(beforePranswer));
            var fresh = sender.getParameters();
            assertDoesNotThrow(() -> sender.setParameters(fresh));
        }

        @Test
        @DisplayName("refuses changed codecs, header extensions and RTCP parameters")
        void readOnly() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var parameters = sender.getParameters();
            assertFalse(parameters.codecs().isEmpty());
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(new RtpSendParameters(
                    parameters.transactionId(), parameters.encodings(), parameters.headerExtensions(),
                    parameters.rtcp(), List.of(), parameters.degradationPreference())));
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(new RtpSendParameters(
                    parameters.transactionId(), parameters.encodings(), List.of(), parameters.rtcp(),
                    parameters.codecs(), parameters.degradationPreference())));
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(new RtpSendParameters(
                    parameters.transactionId(), parameters.encodings(), parameters.headerExtensions(),
                    new RtcpParameters("other", !parameters.rtcp().reducedSize()), parameters.codecs(),
                    parameters.degradationPreference())));
            assertDoesNotThrow(() -> sender.setParameters(parameters));
        }

        @Test
        @DisplayName("accepts zero bitrate and frame rate caps, which send nothing")
        void zeroCaps() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.video("cam"), List.of());
            negotiate(a, b);
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst()
                    .withMaxFramerate(0).withMaxBitrate(0))));
            assertEquals(OptionalDouble.of(0), sender.getParameters().encodings().getFirst().maxFramerate());
            assertFalse(sender.isLayerActive(""));
            assertTrue(Encoding.defaults().sendsMedia());
            assertFalse(Encoding.defaults().withMaxFramerate(0).sendsMedia());
            assertFalse(Encoding.defaults().withMaxBitrate(0).sendsMedia());
        }
    }

    @Nested
    @DisplayName("simulcast encodings")
    class Simulcast {
        @Test
        @DisplayName("default the resolution divisors of video encodings to 4, 2, 1 and the missing ones to 1")
        void defaultScales() {
            var a = peer();
            var three = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder().sendEncodings(List.of(
                    Encoding.ofRid("l"), Encoding.ofRid("m"), Encoding.ofRid("h"))).build());
            assertEquals(List.of(OptionalDouble.of(4), OptionalDouble.of(2), OptionalDouble.of(1)),
                    three.sender().getParameters().encodings().stream().map(Encoding::scaleResolutionDownBy).toList());
            var mixed = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder().sendEncodings(List.of(
                    Encoding.ofRid("l").withScaleResolutionDownBy(3), Encoding.ofRid("h"))).build());
            assertEquals(List.of(OptionalDouble.of(3), OptionalDouble.of(1)),
                    mixed.sender().getParameters().encodings().stream().map(Encoding::scaleResolutionDownBy).toList());
            var audio = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.builder().sendEncodings(List.of(
                    Encoding.defaults())).build());
            assertEquals(OptionalDouble.empty(),
                    audio.sender().getParameters().encodings().getFirst().scaleResolutionDownBy());
        }
    }

    @Nested
    @DisplayName("ICE")
    class Ice {
        @Test
        @DisplayName("accepts and ignores a late candidate of the generation a pending remote offer restarts")
        void lateOldGeneration() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var mid = b.pc().getTransceivers().getFirst().mid().orElseThrow();
            var oldUfrag = parse(b.pc().currentRemoteDescription().orElseThrow()).media().getFirst()
                    .attribute(SdpAttribute.IceUfrag.class).orElseThrow().ufrag();
            a.pc().restartIce();
            var restart = a.pc().createOffer();
            a.pc().setLocalDescription(restart);
            b.pc().setRemoteDescription(restart);
            var late = new IceCandidateInit("candidate:1 1 udp 2122260223 192.0.2.7 5000 typ host", Optional.of(mid),
                    OptionalInt.empty(), Optional.of(oldUfrag));
            assertDoesNotThrow(() -> b.pc().addIceCandidate(late));
            var unknown = new IceCandidateInit("candidate:1 1 udp 2122260223 192.0.2.7 5000 typ host",
                    Optional.of(mid), OptionalInt.empty(), Optional.of("nope"));
            assertThrows(OperationErrorException.class, () -> b.pc().addIceCandidate(unknown));
        }

        @Test
        @DisplayName("keeps a restartIce request when an offer created before it is applied")
        void restartSurvivesStaleOffer() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var stale = a.pc().createOffer();
            a.pc().restartIce();
            a.drain();
            a.pc().setLocalDescription(stale);
            b.pc().setRemoteDescription(stale);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class), "the restart is still needed");
            var ufrag = parse(stale).media().getFirst().attribute(SdpAttribute.IceUfrag.class).orElseThrow().ufrag();
            var next = a.pc().createOffer();
            assertFalse(parse(next).media().getFirst().attribute(SdpAttribute.IceUfrag.class).orElseThrow().ufrag()
                    .equals(ufrag), "the next offer restarts ICE");
        }

        @Test
        @DisplayName("reads trickle support from the ice-options tokens only")
        void canTrickle() {
            var b = peer();
            assertEquals(Optional.empty(), b.pc().canTrickleIceCandidates());
            var withoutTrickle = BrowserFixtures.CHROME_OFFER.replace("a=ice-options:trickle", "a=ice-options:ice2")
                    + "a=x-trickle-label:trickle\r\n";
            b.pc().setRemoteDescription(JsepDescription.offer(withoutTrickle));
            assertEquals(Optional.of(false), b.pc().canTrickleIceCandidates());
            var c = peer();
            c.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_OFFER));
            assertEquals(Optional.of(true), c.pc().canTrickleIceCandidates());
        }
    }

    @Nested
    @DisplayName("data section protocols")
    class DataProtocols {
        @Test
        @DisplayName("answers TCP/DTLS/SCTP with the same protocol")
        void tcp() {
            var a = peer();
            var b = peer();
            a.pc().createDataChannel("x");
            var offer = a.pc().createOffer();
            b.pc().setRemoteDescription(JsepDescription.offer(offer.sdp().replace("UDP/DTLS/SCTP", "TCP/DTLS/SCTP")));
            var section = parse(b.pc().createAnswer()).media().getFirst();
            assertEquals("TCP/DTLS/SCTP", section.protocol());
            assertEquals(List.of("webrtc-datachannel"), section.formats());
        }

        @Test
        @DisplayName("answers a legacy DTLS/SCTP offer with its port as the format and a=sctpmap")
        void legacy() {
            var a = peer();
            var b = peer();
            a.pc().createDataChannel("x");
            var offer = a.pc().createOffer();
            var legacy = offer.sdp().replace("UDP/DTLS/SCTP webrtc-datachannel", "DTLS/SCTP 5001")
                    .replace("a=sctp-port:5000", "a=sctpmap:5001 webrtc-datachannel 1024");
            b.pc().setRemoteDescription(JsepDescription.offer(legacy));
            var answer = b.pc().createAnswer();
            var section = parse(answer).media().getFirst();
            assertEquals("DTLS/SCTP", section.protocol());
            assertEquals(List.of("5000"), section.formats());
            assertEquals(List.of("5000 webrtc-datachannel 1024"), section.attributes("sctpmap"));
            assertTrue(section.attributes("sctp-port").isEmpty());
            b.pc().setLocalDescription(answer);
            assertEquals(5001, b.backend().last().data().orElseThrow().remotePort());
        }
    }

    @Nested
    @DisplayName("remote tracks")
    class RemoteTracks {
        @Test
        @DisplayName("keep a short backlog of the frames nobody reads yet")
        void unreadBacklog() throws InterruptedException {
            var requests = new AtomicInteger();
            var track = new RemoteTrack("t", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED, Thread.ofVirtual().factory(),
                    requests::incrementAndGet);
            for (var index = 0; index < 1_000; index++) {
                track.deliverFrame(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(1_000), index * 3000L,
                        index % 30 == 0));
            }
            try (var frames = track.frames()) {
                assertEquals(1_000 - RemoteTrack.BACKLOG_CAPACITY, frames.dropped());
                assertEquals((1_000 - RemoteTrack.BACKLOG_CAPACITY) * 3000L, frames.next().rtpTimestamp(),
                        "a late reader starts at the newest frames");
                assertEquals(1, requests.get(), "the reader lost the key frame, so the peer is asked for one");
            }
        }

        @Test
        @DisplayName("ask for a key frame only for a video stream that starts part way through a group of pictures")
        void keyFrameOnLateStream() {
            var requests = new AtomicInteger();
            var track = new RemoteTrack("t", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED, Thread.ofVirtual().factory(),
                    requests::incrementAndGet);
            track.deliverFrame(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(10), 0, true));
            try (var _ = track.frames()) {
                assertEquals(0, requests.get(), "the backlog holds every frame, the key frame included");
                try (var _ = track.frames()) {
                    assertEquals(1, requests.get(), "a second stream starts empty");
                }
            }
            var audio = new RemoteTrack("a", MediaKind.AUDIO, RemoteTrackMode.JITTER_BUFFERED,
                    Thread.ofVirtual().factory(), requests::incrementAndGet);
            try (var _ = audio.frames(); var _ = audio.frames()) {
                assertEquals(1, requests.get(), "audio has no key frames to ask for");
            }
        }
    }

    @Nested
    @DisplayName("contributing sources")
    class ContributingSources {
        @Test
        @DisplayName("offer the RFC 6465 csrc-audio-level extension for audio")
        void offered() {
            var a = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            assertTrue(parse(a.pc().createOffer()).media().getFirst().attributes("extmap").stream()
                    .anyMatch(value -> value.endsWith(" urn:ietf:params:rtp-hdrext:csrc-audio-level")));
        }

        @Test
        @DisplayName("carry each mixer level, time sources on the connection's clock and drop expired ones")
        void levelsAndPruning() {
            var nanos = new java.util.concurrent.atomic.AtomicLong();
            var a = peer(builder -> builder.clock(nanos::get));
            var receiver = a.pc().addTransceiver(MediaKind.AUDIO).receiver();
            receiver.recordSources(10, 960, OptionalDouble.of(0.5), List.of(1L, 2L), List.of(1.0, 0.25));
            var sources = receiver.getContributingSources();
            assertEquals(2, sources.size());
            assertEquals(OptionalDouble.of(1.0), sources.stream().filter(source -> source.source() == 1)
                    .findFirst().orElseThrow().audioLevel());
            assertEquals(OptionalDouble.of(0.25), sources.stream().filter(source -> source.source() == 2)
                    .findFirst().orElseThrow().audioLevel());
            for (var packet = 0; packet < 10_000; packet++) {
                nanos.addAndGet(20_000_000L);
                receiver.recordSources(10, 960L * packet, OptionalDouble.empty(), List.of(100L + packet), List.of());
            }
            assertTrue(receiver.trackedSources() <= 1 + 600, "sources older than ten seconds are removed: "
                    + receiver.trackedSources());
            assertTrue(receiver.getContributingSources().stream().allMatch(source -> source.audioLevel().isEmpty()));
            assertTrue(receiver.getContributingSources().stream().noneMatch(source -> source.source() < 100));
        }
    }
}
