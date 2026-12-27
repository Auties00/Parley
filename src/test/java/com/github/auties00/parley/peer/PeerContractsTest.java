package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTcpType;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.sdp.SessionDescription;
import com.github.auties00.parley.stats.QualityLimitationReason;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers API contracts of the peer connection over a fake backend: the order of the events an answer raises, the
/// bounds and cost of a large remote description, a configuration built afresh, the event backlog a key frame wait
/// leaves, the connection's own capabilities, the W3C string parsers and the withers that lift a limit.
@DisplayName("peer contracts")
class PeerContractsTest {
    @Test
    @DisplayName("raises signalingstatechange before the track events of an answer")
    void answerEventOrder() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        b.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        b.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.SENDRECV);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.drain();
        a.pc().setRemoteDescription(answer);
        var events = a.drain();
        var state = indexOf(events, PeerConnectionEvent.SignalingStateChanged.class);
        var track = indexOf(events, PeerConnectionEvent.Track.class);
        assertTrue(state >= 0 && track >= 0, events.toString());
        assertTrue(state < track, "the track event came first: " + events);
    }

    /// {@return the index of the first event of `type`, or `-1`}
    private static int indexOf(List<PeerConnectionEvent> events, Class<?> type) {
        for (var index = 0; index < events.size(); index++) {
            if (type.isInstance(events.get(index))) {
                return index;
            }
        }
        return -1;
    }

    @Nested
    @DisplayName("large remote descriptions")
    class Large {
        /// {@return an offer of `count` unbundled audio sections, each with its own transport attributes}
        private static String offer(int count, boolean bundle) {
            var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n");
            if (bundle) {
                builder.append("a=group:BUNDLE");
                for (var index = 0; index < count; index++) {
                    builder.append(' ').append(index);
                }
                builder.append("\r\n");
            }
            for (var index = 0; index < count; index++) {
                builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n")
                        .append("a=ice-ufrag:abcd").append(index).append("\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n")
                        .append("a=fingerprint:sha-256 ").append(String.join(":", java.util.Collections.nCopies(32,
                                "AB"))).append("\r\na=setup:actpass\r\na=mid:").append(index).append("\r\n")
                        .append("a=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n");
            }
            return builder.toString();
        }

        @Test
        @DisplayName("refuses a description with more media sections than the bound")
        void tooManySections() {
            var b = peer();
            var offer = JsepDescription.offer(offer(RemoteDescriptionValidator.MAX_MEDIA_SECTIONS + 1, false));
            assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(offer));
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 64, 200})
        @DisplayName("opens at most the bounded number of transports for an unbundled offer under max-compat")
        void boundedTransports(int count) {
            var b = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
            b.pc().setRemoteDescription(JsepDescription.offer(offer(count, false)));
            b.pc().setLocalDescription(b.pc().createAnswer());
            var transports = b.backend().last().transports().size();
            // the bound JsepEngine documents ("static final int MAX_TRANSPORTS = 32"), pinned by peer.cap.transports
            assertEquals(Math.min(count, 32), transports);
            assertTrue(b.backend().gathering.size() <= 32);
        }

        @Test
        @DisplayName("opens one transport for a bundled offer of many sections")
        void bundledTransports() {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(offer(200, true)));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            assertEquals(1, b.backend().last().transports().size());
            assertEquals(200, parse(answer).media().stream().filter(section -> section.port() != 0).count());
        }

        /// {@return an offer of `count` bundled audio sections in the RFC 9143 tagged form: only the first carries
        /// the transport attributes, the others are `a=bundle-only` with port zero and read them from it}
        private static String taggedOffer(int count) {
            var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE");
            for (var index = 0; index < count; index++) {
                builder.append(' ').append(index);
            }
            builder.append("\r\n");
            for (var index = 0; index < count; index++) {
                if (index == 0) {
                    builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\n")
                            .append("a=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 ")
                            .append(String.join(":", java.util.Collections.nCopies(32, "AB")))
                            .append("\r\na=setup:actpass\r\n");
                } else {
                    builder.append("m=audio 0 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n");
                }
                builder.append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                        .append("a=rtpmap:111 opus/48000/2\r\n");
            }
            return builder.toString();
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        @DisplayName("processes a remote description in time linear in its sections, tagged-only or not")
        void linearTime(boolean tagged) {
            // wall-clock timings compare only on a host that schedules threads on time
            com.github.auties00.parley.it.RealtimeTimer.assumeRealtime();
            // the time of an offer and its answer for 250 and 1000 sections; quadratic growth would be 16 times
            var small = time(250, tagged);
            var large = time(1000, tagged);
            assertTrue(large < Math.max(small, 1_000_000L) * 8, "250 sections in " + small / 1_000_000 + " ms, "
                    + "1000 in " + large / 1_000_000 + " ms");
        }

        @Test
        @DisplayName("answers a tagged-only offer of 1000 sections with every section in the BUNDLE group")
        void taggedAnswer() throws Exception {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(taggedOffer(1000)));
            var answer = parse(b.pc().createAnswer());
            assertEquals(1000, answer.bundleGroups().getFirst().mids().size());
        }

        /// {@return the best of three timings of applying an offer of `count` bundled sections and its answer}
        private static long time(int count, boolean tagged) {
            var text = tagged ? taggedOffer(count) : offer(count, true);
            var best = Long.MAX_VALUE;
            for (var round = 0; round < 3; round++) {
                var b = peer();
                var start = System.nanoTime();
                b.pc().setRemoteDescription(JsepDescription.offer(text));
                b.pc().setLocalDescription(b.pc().createAnswer());
                best = Math.min(best, System.nanoTime() - start);
                b.pc().close();
            }
            return best;
        }

        @Test
        @DisplayName("finds a section by identification tag without parsing the other attributes")
        void mediaByMid() throws Exception {
            var description = SessionDescription.parse(offer(500, true));
            for (var index = 0; index < 500; index += 7) {
                assertEquals(Optional.of(Integer.toString(index)),
                        description.mediaByMid(Integer.toString(index)).flatMap(section -> section.mid()));
            }
        }
    }

    @Nested
    @DisplayName("configuration")
    class ConfigurationUpdates {
        @Test
        @DisplayName("accepts a configuration built afresh that changes only the ICE servers")
        void freshConfiguration() {
            try (var pc = PeerConnection.create()) {
                assertDoesNotThrow(() -> pc.setConfiguration(Configuration.builder()
                        .iceServers(IceServer.of("stun:stun.example.org")).build()));
                assertEquals(1, pc.getConfiguration().iceServers().size());
            }
            assertEquals(Configuration.builder().build(), Configuration.builder().build());
        }
    }

    @Test
    @DisplayName("reports the end of a track from a key frame wait instead of returning empty at once")
    void keyFrameWaitEnds() throws Exception {
        var ended = LocalTrack.video("cam");
        ended.stop();
        var start = System.nanoTime();
        assertThrows(java.util.NoSuchElementException.class, () -> ended.awaitKeyFrameRequest(Duration.ofSeconds(1)));
        assertThrows(java.util.NoSuchElementException.class, () -> ended.awaitKeyFrameRequest(Duration.ZERO));
        assertTrue(System.nanoTime() - start < Duration.ofMillis(500).toNanos(), "the end is reported at once");
        var track = LocalTrack.video("cam");
        var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var waiter = Thread.ofVirtual().start(() -> {
            try {
                track.awaitKeyFrameRequest(Duration.ofSeconds(30));
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        Thread.sleep(100);
        track.stop();
        assertTrue(waiter.join(Duration.ofSeconds(5)), "the wait wakes up when the track ends");
        assertInstanceOf(java.util.NoSuchElementException.class, failure.get());
    }

    @Test
    @DisplayName("leaves the event backlog to the first stream when a key frame wait opens one first")
    void keyFrameWaitKeepsBacklog() throws InterruptedException {
        var a = peer();
        var track = LocalTrack.video("cam");
        a.pc().addTransceiver(track, TransceiverInit.builder().direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l"))).build());
        assertTrue(track.awaitKeyFrameRequest(Duration.ofMillis(50)).isEmpty());
        try (var events = track.events()) {
            assertTrue(events.next(Duration.ZERO).filter(LocalTrackEvent.EncodingChanged.class::isInstance)
                    .isPresent(), "the backlog of addTransceiver survives the wait");
        }
    }

    @Test
    @DisplayName("lists the configured codecs as the connection's capabilities and accepts them as preferences")
    void connectionCapabilities() {
        var a = peer(builder -> builder.codecs(List.of(Codec.opus(), Codec.vp8())));
        var audio = a.pc().getCapabilities(MediaKind.AUDIO).codecs();
        assertEquals(List.of(Codec.opus()), audio);
        var transceiver = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        assertDoesNotThrow(() -> transceiver.setCodecPreferences(a.pc().getCapabilities(MediaKind.AUDIO).codecs()));
        assertTrue(a.pc().getCapabilities(MediaKind.VIDEO).headerExtensions().stream()
                .allMatch(extension -> CodecCatalog.extensionApplies(extension.uri(), MediaKind.VIDEO)));
    }

    @Nested
    @DisplayName("W3C strings")
    class Strings {
        /// Checks that `parser` maps each constant's value back to it and an unknown string to nothing.
        private static <E extends Enum<E>> void roundTrip(E[] constants, Function<E, String> value,
                                                          Function<String, Optional<E>> parser) {
            for (var constant : constants) {
                assertEquals(Optional.of(constant), parser.apply(value.apply(constant)), constant.name());
            }
            assertEquals(Optional.empty(), parser.apply("no-such-value"));
        }

        @Test
        @DisplayName("parses every W3C enumeration value back")
        void enums() {
            roundTrip(JsepType.values(), JsepType::value, JsepType::ofValue);
            roundTrip(SignalingState.values(), SignalingState::value, SignalingState::ofValue);
            roundTrip(PeerConnectionState.values(), PeerConnectionState::value, PeerConnectionState::ofValue);
            roundTrip(TransceiverDirection.values(), TransceiverDirection::value, TransceiverDirection::ofValue);
            roundTrip(BundlePolicy.values(), BundlePolicy::value, BundlePolicy::ofValue);
            roundTrip(RtcpMuxPolicy.values(), RtcpMuxPolicy::value, RtcpMuxPolicy::ofValue);
            roundTrip(QualityLimitationReason.values(), QualityLimitationReason::value,
                    QualityLimitationReason::ofValue);
            roundTrip(Priority.values(), Priority::value, Priority::ofValue);
            roundTrip(com.github.auties00.parley.ice.IceTransportState.values(),
                    com.github.auties00.parley.ice.IceTransportState::value, com.github.auties00.parley.ice.IceTransportState::ofValue);
            roundTrip(com.github.auties00.parley.ice.IceGatheringState.values(),
                    com.github.auties00.parley.ice.IceGatheringState::value, com.github.auties00.parley.ice.IceGatheringState::ofValue);
            roundTrip(com.github.auties00.parley.ice.IceTransportPolicy.values(),
                    com.github.auties00.parley.ice.IceTransportPolicy::value, com.github.auties00.parley.ice.IceTransportPolicy::ofValue);
            roundTrip(com.github.auties00.parley.ice.IceRole.values(),
                    com.github.auties00.parley.ice.IceRole::value, com.github.auties00.parley.ice.IceRole::ofValue);
            roundTrip(com.github.auties00.parley.ice.IceCandidatePairState.values(),
                    com.github.auties00.parley.ice.IceCandidatePairState::value, com.github.auties00.parley.ice.IceCandidatePairState::ofValue);
            roundTrip(com.github.auties00.parley.dtls.DtlsState.values(),
                    com.github.auties00.parley.dtls.DtlsState::value, com.github.auties00.parley.dtls.DtlsState::ofValue);
            roundTrip(com.github.auties00.parley.dtls.DtlsRole.values(),
                    com.github.auties00.parley.dtls.DtlsRole::value, com.github.auties00.parley.dtls.DtlsRole::ofValue);
            roundTrip(com.github.auties00.parley.datachannel.DataChannelState.values(),
                    com.github.auties00.parley.datachannel.DataChannelState::value, com.github.auties00.parley.datachannel.DataChannelState::ofValue);
            roundTrip(com.github.auties00.parley.datachannel.SctpTransportState.values(),
                    com.github.auties00.parley.datachannel.SctpTransportState::value, com.github.auties00.parley.datachannel.SctpTransportState::ofValue);
            roundTrip(DegradationPreference.values(), DegradationPreference::value, DegradationPreference::ofValue);
            roundTrip(IceProtocol.values(), IceProtocol::value, IceProtocol::ofValue);
            roundTrip(IceCandidateType.values(), IceCandidateType::value, IceCandidateType::ofValue);
            roundTrip(IceTcpType.values(), IceTcpType::value, IceTcpType::ofValue);
            roundTrip(com.github.auties00.parley.media.MediaKind.values(), com.github.auties00.parley.media.MediaKind::value,
                    com.github.auties00.parley.media.MediaKind::ofValue);
            assertTrue(Arrays.stream(JsepType.values()).allMatch(type -> JsepType.ofValue(type.value()).isPresent()));
        }

        @Test
        @DisplayName("spells the lower-layer states and policies as the W3C enumerations do")
        void lowerLayerSpellings() {
            assertEquals("disconnected", com.github.auties00.parley.ice.IceTransportState.DISCONNECTED.value());
            assertEquals("gathering", com.github.auties00.parley.ice.IceGatheringState.GATHERING.value());
            assertEquals(Optional.of(com.github.auties00.parley.ice.IceTransportPolicy.RELAY),
                    com.github.auties00.parley.ice.IceTransportPolicy.ofValue("relay"));
            assertEquals("in-progress", com.github.auties00.parley.ice.IceCandidatePairState.IN_PROGRESS.value());
            assertEquals("controlling", com.github.auties00.parley.ice.IceRole.CONTROLLING.value());
            assertEquals("server", com.github.auties00.parley.dtls.DtlsRole.SERVER.value());
            assertEquals("connecting", com.github.auties00.parley.dtls.DtlsState.CONNECTING.value());
            assertEquals("closing", com.github.auties00.parley.datachannel.DataChannelState.CLOSING.value());
            assertEquals("connected", com.github.auties00.parley.datachannel.SctpTransportState.CONNECTED.value());
            assertEquals("maintain-framerate-and-resolution",
                    DegradationPreference.MAINTAIN_FRAMERATE_AND_RESOLUTION.value());
            assertEquals(Optional.empty(), com.github.auties00.parley.ice.IceTransportPolicy.ofValue("RELAY"));
        }

        @Test
        @DisplayName("builds a description from the type and SDP strings of a signaling message")
        void description() {
            assertEquals(JsepDescription.offer("v=0"), JsepDescription.of("offer", "v=0"));
            assertEquals(JsepDescription.answer("v=0"), JsepDescription.of("answer", "v=0"));
            assertEquals(JsepDescription.rollback(), JsepDescription.of("rollback", "ignored"));
            assertThrows(IllegalArgumentException.class, () -> JsepDescription.of("OFFER", "v=0"));
        }

        @Test
        @DisplayName("builds a rollback from a signaling message without an sdp member, and no other type")
        void rollbackWithoutSdp() {
            assertEquals(JsepDescription.rollback(), JsepDescription.of("rollback", null));
            assertThrows(NullPointerException.class, () -> JsepDescription.of("offer", null));
        }
    }

    @Test
    @DisplayName("lifts each limit of an encoding and of a data channel's options")
    void withers() {
        var capped = Encoding.ofRid("h").withMaxBitrate(1000).withMaxFramerate(15).withScaleResolutionDownBy(2)
                .withScalabilityMode("L1T3").withCodec(Codec.vp8());
        assertEquals(Encoding.ofRid("h"), capped.withoutMaxBitrate().withoutMaxFramerate()
                .withoutScaleResolutionDownBy().withoutScalabilityMode().withoutCodec());
        var init = DataChannelInit.reliable().withMaxRetransmits(3).withNegotiatedId(4);
        assertEquals(DataChannelInit.reliable(), init.withoutPartialReliability().withoutNegotiatedId());
    }
}
