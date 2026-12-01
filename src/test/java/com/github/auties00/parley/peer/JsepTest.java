package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.MediaDirection;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SessionDescription;
import com.github.auties00.parley.sdp.SetupRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Exercises the JSEP engine through the public peer connection API over a fake backend: offers and answers, the
/// signaling state machine, BUNDLE policies, codec and direction negotiation, simulcast, ICE restarts, rollback and
/// the remote description checks.
@DisplayName("JSEP")
class JsepTest {
    static Codec codec(String mime, int clock, int channels, Map<String, String> fmtp) {
        return new Codec(mime, clock, channels > 0 ? OptionalInt.of(channels) : OptionalInt.empty(), fmtp);
    }

    @Nested
    @DisplayName("offers")
    class Offers {
        @Test
        @DisplayName("lays out audio, video and data with mids, BUNDLE, actpass and rtcp-mux")
        void layout() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            a.pc().createDataChannel("chat");
            var offer = parse(a.pc().createOffer());
            assertEquals(List.of("audio", "video", "application"),
                    offer.media().stream().map(section -> section.media()).toList());
            assertEquals(List.of("0", "1", "2"), offer.bundleGroups().getFirst().mids());
            for (var section : offer.media()) {
                assertEquals(SetupRole.ACTPASS, offer.attribute(section, SdpAttribute.Setup.class).orElseThrow().role());
                assertTrue(section.attribute(SdpAttribute.IceUfrag.class).isPresent());
                assertTrue(section.attribute(SdpAttribute.Fingerprint.class).isPresent());
            }
            var audio = offer.media().getFirst();
            assertTrue(audio.hasAttribute("rtcp-mux"));
            assertEquals("111", audio.formats().getFirst(), "opus gets the payload type browsers give it");
            assertEquals("s", audio.attribute(SdpAttribute.Msid.class).orElseThrow().streamId());
            assertEquals(2, audio.attributes(SdpAttribute.Ssrc.class).size());
            var video = offer.media().get(1);
            assertTrue(video.attributes(SdpAttribute.Fmtp.class).stream()
                    .anyMatch(fmtp -> fmtp.parameters().startsWith("apt=")), "RTX is offered");
            assertEquals(List.of(SdpAttribute.SsrcGroup.FID, SdpAttribute.SsrcGroup.FEC_FR), video
                    .attributes(SdpAttribute.SsrcGroup.class).stream().map(SdpAttribute.SsrcGroup::semantics).toList(),
                    "RTX and FlexFEC sources are grouped with the media source");
            var data = offer.media().get(2);
            assertEquals("UDP/DTLS/SCTP", data.protocol());
            assertEquals(5000, data.attribute(SdpAttribute.SctpPort.class).orElseThrow().port());
        }

        @Test
        @DisplayName("announces the configured SCTP port and maximum message size of the data channels")
        void configuredDataChannels() {
            var a = peer(builder -> builder.dataChannels(com.github.auties00.parley.datachannel.SctpConfig.defaults()
                    .withLocalPort(5001).withMaxMessageSize(1 << 20)));
            var b = peer();
            a.pc().createDataChannel("chat");
            var data = parse(a.pc().createOffer()).media().getFirst();
            assertEquals(5001, data.attribute(SdpAttribute.SctpPort.class).orElseThrow().port());
            assertEquals(1 << 20, data.attribute(SdpAttribute.MaxMessageSize.class).orElseThrow().size());
            negotiate(a, b);
            var negotiated = a.backend().last().data().orElseThrow();
            assertEquals(5001, negotiated.localPort());
            assertEquals(1 << 20, negotiated.localMaxMessageSize());
            assertEquals(5001, b.backend().last().data().orElseThrow().remotePort());
        }

        @Test
        @DisplayName("marks every RTP section of a new offer a=rtcp-mux-only, never a section an answer multiplexed nor an answer")
        void rtcpMuxOnly() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            a.pc().createDataChannel("chat");
            var initial = parse(a.pc().createOffer());
            for (var section : initial.media()) {
                assertEquals(!section.media().equals("application"), section.hasAttribute("rtcp-mux-only"),
                        section.media());
            }
            negotiate(a, b);
            var answer = parse(b.pc().localDescription().orElseThrow());
            assertTrue(answer.media().stream().noneMatch(section -> section.hasAttribute("rtcp-mux-only")));
            assertTrue(answer.media().getFirst().hasAttribute("rtcp-mux"));
            // RFC 9429 section 5.2.2: a subsequent offer adds no a=rtcp-mux-only to a section the answer kept
            var subsequent = parse(a.pc().createOffer());
            assertFalse(subsequent.media().getFirst().hasAttribute("rtcp-mux-only"));
            assertTrue(subsequent.media().getFirst().hasAttribute("rtcp-mux"));
        }

        @Test
        @DisplayName("keeps the session id and bumps the version only when the offer changes")
        void versions() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var first = parse(a.pc().createOffer()).origin().orElseThrow();
            var same = parse(a.pc().createOffer()).origin().orElseThrow();
            assertEquals(first, same);
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var changed = parse(a.pc().createOffer()).origin().orElseThrow();
            assertEquals(first.sessionId(), changed.sessionId());
            assertEquals(Long.parseLong(first.sessionVersion()) + 1, Long.parseLong(changed.sessionVersion()));
        }

        @Test
        @DisplayName("offers bundle-only sections under max-bundle and balanced, none under max-compat")
        void bundlePolicies() {
            for (var policy : BundlePolicy.values()) {
                var a = peer(builder -> builder.bundlePolicy(policy));
                a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
                a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
                a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
                var sections = parse(a.pc().createOffer()).media();
                var bundleOnly = sections.stream().map(section -> section.hasAttribute("bundle-only")).toList();
                var expected = switch (policy) {
                    case MAX_BUNDLE -> List.of(false, true, true);
                    case BALANCED -> List.of(false, true, false);
                    case MAX_COMPAT -> List.of(false, false, false);
                };
                assertEquals(expected, bundleOnly, policy.name());
                sections.stream().filter(section -> section.hasAttribute("bundle-only"))
                        .forEach(section -> assertEquals(0, section.port()));
            }
        }

        @Test
        @DisplayName("offers three simulcast layers with rid lines and no ssrc lines")
        void simulcast() {
            var a = peer();
            a.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                    .build());
            var video = parse(a.pc().createOffer()).media().getFirst();
            assertEquals(List.of("h", "m", "l"), video.attributes(SdpAttribute.Rid.class).stream()
                    .map(SdpAttribute.Rid::id).toList());
            var simulcast = video.attribute(SdpAttribute.Simulcast.class).orElseThrow();
            assertEquals(3, simulcast.send().size());
            assertTrue(video.attributes(SdpAttribute.Ssrc.class).isEmpty());
            assertTrue(video.attributes(SdpAttribute.Extmap.class).stream()
                    .anyMatch(extmap -> extmap.uri().toString().endsWith("rtp-stream-id")));
        }

        @Test
        @DisplayName("follows the transceiver's codec preferences")
        void codecPreferences() {
            var a = peer();
            var transceiver = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            transceiver.setCodecPreferences(List.of(
                    codec("video/H264", 90000, 0, Map.of("level-asymmetry-allowed", "1", "packetization-mode", "1",
                            "profile-level-id", "42e01f")),
                    codec("video/VP8", 90000, 0, Map.of())));
            var video = parse(a.pc().createOffer()).media().getFirst();
            var names = video.attributes(SdpAttribute.Rtpmap.class).stream().map(SdpAttribute.Rtpmap::encodingName)
                    .toList();
            assertEquals(List.of("H264", "VP8"), names, "no RTX without it in the preferences");
            assertThrows(InvalidModificationException.class, () -> transceiver.setCodecPreferences(
                    List.of(codec("video/Theora", 90000, 0, Map.of()))));
        }

        @Test
        @DisplayName("refuses audio preferences without a media codec: telephone events or comfort noise alone")
        void codecPreferencesWithoutMedia() {
            var a = peer(builder -> builder.codecs(List.of(codec("audio/opus", 48000, 2, Map.of()),
                    codec("audio/CN", 8000, 0, Map.of()), codec("audio/telephone-event", 48000, 0, Map.of()))));
            var transceiver = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var telephoneEvent = com.github.auties00.parley.media.Codec.telephoneEvent(48000);
            var comfortNoise = codec("audio/CN", 8000, 0, Map.of());
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setCodecPreferences(List.of(telephoneEvent)));
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setCodecPreferences(List.of(comfortNoise)));
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setCodecPreferences(List.of(comfortNoise, telephoneEvent)));
            assertEquals(List.of(), transceiver.codecPreferences(), "a refused list leaves the preferences unchanged");
            transceiver.setCodecPreferences(List.of(com.github.auties00.parley.media.Codec.opus(), telephoneEvent));
            assertEquals(2, transceiver.codecPreferences().size());
        }

        @Test
        @DisplayName("takes a loosely matched codec as the capability it matches, keeping its format parameters")
        void codecPreferencesKeepCapability() {
            var a = peer();
            var transceiver = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            transceiver.setCodecPreferences(List.of(com.github.auties00.parley.media.Codec.opus()));
            var capability = a.pc().getCapabilities(MediaKind.AUDIO).codecs().stream()
                    .filter(codec -> codec.name().equalsIgnoreCase("opus")).findFirst().orElseThrow();
            assertEquals(List.of(capability), transceiver.codecPreferences());
            var fmtp = parse(a.pc().createOffer()).media().getFirst().attributes("fmtp");
            assertTrue(fmtp.stream().anyMatch(line -> line.contains("useinbandfec=1")), "a=fmtp lines: " + fmtp);
        }

        @Test
        @DisplayName("lists audio RED before Opus, in the offer and in the answer, when the preferences put it first")
        void redFirst() {
            var redFirst = List.of(codec("audio/red", 48000, 2, Map.of()),
                    codec("audio/opus", 48000, 2, Map.of("minptime", "10", "useinbandfec", "1")));
            var a = peer();
            var b = peer();
            var offerer = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer();
            assertEquals(List.of("opus", "red"), encodingNames(parse(offer).media().getFirst()).subList(0, 2),
                    "without a preference RED follows Opus");
            offerer.setCodecPreferences(redFirst);
            offer = a.pc().createOffer();
            assertEquals(List.of("red", "opus"), encodingNames(parse(offer).media().getFirst()));
            // an offer that lists Opus first, as a browser's default does, answered by a side that prefers RED
            offerer.setCodecPreferences(List.of(redFirst.get(1), redFirst.get(0)));
            offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            b.pc().getTransceivers().getFirst().setCodecPreferences(redFirst);
            var answer = b.pc().createAnswer();
            assertEquals(List.of("red", "opus"), encodingNames(parse(answer).media().getFirst()));
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            var media = a.backend().last().media().getFirst();
            assertEquals("opus", media.codecs().getFirst().codec().mimeType().substring("audio/".length())
                    .toLowerCase(java.util.Locale.ROOT), "the media codec stays Opus");
            assertTrue(media.redPayloadType().isPresent(), "RED is negotiated");
        }

        /// {@return the encoding names of a section's formats, lowercased, in order}
        private static List<String> encodingNames(MediaDescription section) {
            return section.attributes(SdpAttribute.Rtpmap.class).stream()
                    .map(rtpmap -> rtpmap.encodingName().toLowerCase(java.util.Locale.ROOT))
                    .filter(name -> !name.equals("telephone-event")).toList();
        }

        @Test
        @DisplayName("is refused while a remote offer is pending")
        void wrongState() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            b.pc().setRemoteDescription(a.pc().createOffer());
            assertThrows(InvalidStateException.class, () -> b.pc().createOffer());
        }
    }

    @Nested
    @DisplayName("offer/answer")
    class Exchange {
        @Test
        @DisplayName("reaches stable on both sides with complementary roles on one bundled transport")
        void basic() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            negotiate(a, b);
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
            var offerer = a.backend().last();
            var answerer = b.backend().last();
            assertEquals(1, offerer.transports().size());
            assertEquals(1, answerer.transports().size());
            assertEquals(IceRole.CONTROLLING, offerer.transports().getFirst().iceRole());
            assertEquals(IceRole.CONTROLLED, answerer.transports().getFirst().iceRole());
            assertEquals(DtlsRole.SERVER, offerer.transports().getFirst().dtlsRole());
            assertEquals(DtlsRole.CLIENT, answerer.transports().getFirst().dtlsRole());
            assertEquals(offerer.transports().getFirst().local(), answerer.transports().getFirst().remote());
            assertEquals(List.of(FakeBackend.FINGERPRINT), offerer.transports().getFirst().remoteFingerprints());
            assertEquals(2, offerer.media().size());
            for (var transceiver : a.pc().getTransceivers()) {
                assertEquals(Optional.of(TransceiverDirection.SENDONLY), transceiver.currentDirection());
            }
            for (var transceiver : b.pc().getTransceivers()) {
                assertEquals(Optional.of(TransceiverDirection.RECVONLY), transceiver.currentDirection());
            }
        }

        @Test
        @DisplayName("raises a track event on the side that starts receiving, with the stream ids")
        void trackEvents() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("stream-1"));
            b.drain();
            negotiate(a, b);
            var tracks = b.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                    .map(PeerConnectionEvent.Track.class::cast).toList();
            assertEquals(1, tracks.size());
            assertEquals(List.of("stream-1"), tracks.getFirst().streams());
            assertEquals(MediaKind.AUDIO, tracks.getFirst().receiver().track().kind());
            assertEquals(0, a.count(PeerConnectionEvent.Track.class));
        }

        @Test
        @DisplayName("mutes the track a local answer stops receiving and announces it again when it receives again")
        void localAnswerStopsReceiving() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("stream-1"));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            assertEquals(1, b.count(PeerConnectionEvent.Track.class));
            var transceiver = b.pc().getTransceivers().getFirst();
            var track = transceiver.receiver().track();
            track.received();
            assertFalse(track.isMuted(), "media arrived");
            transceiver.setDirection(TransceiverDirection.INACTIVE);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(Optional.of(TransceiverDirection.INACTIVE), transceiver.currentDirection());
            assertTrue(track.isMuted(), "the inactive local answer runs the removal of the remote track");
            transceiver.setDirection(TransceiverDirection.RECVONLY);
            b.drain();
            negotiate(b, a);
            assertEquals(Optional.of(TransceiverDirection.RECVONLY), transceiver.currentDirection());
            var tracks = b.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                    .map(PeerConnectionEvent.Track.class::cast).toList();
            assertEquals(1, tracks.size(), "receiving again fires a new track event");
            assertEquals(List.of("stream-1"), tracks.getFirst().streams());
        }

        @Test
        @DisplayName("negotiates the codecs both sides support with the offerer's payload types")
        void codecs() {
            var a = peer();
            var b = peer(builder -> builder.codecs(List.of(codec("audio/opus", 48000, 2, Map.of()),
                    codec("video/VP9", 90000, 0, Map.of("profile-id", "0")), codec("video/rtx", 90000, 0, Map.of()))));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            negotiate(a, b);
            var video = a.backend().last().media().get(1);
            assertEquals(List.of("video/VP9"), video.codecs().stream().map(entry -> entry.codec().mimeType()).toList());
            assertTrue(video.codecs().getFirst().rtxPayloadType().isPresent());
            var offeredVp9 = parse(a.pc().currentLocalDescription().orElseThrow()).media().get(1)
                    .attributes(SdpAttribute.Rtpmap.class).stream()
                    .filter(rtpmap -> rtpmap.encodingName().equals("VP9")).findFirst().orElseThrow();
            assertEquals(offeredVp9.payloadType(), video.codecs().getFirst().payloadType());
            assertTrue(video.extensions().containsValue(java.net.URI.create("urn:ietf:params:rtp-hdrext:sdes:mid")));
        }

        @Test
        @DisplayName("rejects a section without a common codec")
        void noCommonCodec() {
            var a = peer();
            var b = peer(builder -> builder.codecs(List.of(codec("audio/opus", 48000, 2, Map.of()))));
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            b.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var answer = parse(b.pc().currentLocalDescription().orElseThrow());
            assertEquals(0, answer.media().getFirst().port());
            assertTrue(a.pc().getTransceivers().isEmpty(), "the rejected transceiver is gone");
        }

        @ParameterizedTest
        @EnumSource(value = TransceiverDirection.class, names = {"SENDRECV", "SENDONLY", "RECVONLY", "INACTIVE"})
        @DisplayName("answers each offered direction with its intersection")
        void directions(TransceiverDirection offered) {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(offered));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            b.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.SENDRECV);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            var answered = parse(answer).media().getFirst().direction().orElseThrow();
            assertEquals(MediaDirection.of(offered.receives(), offered.sends()), answered);
            assertEquals(Optional.of(offered), a.pc().getTransceivers().getFirst().currentDirection());
        }

        @Test
        @DisplayName("negotiates simulcast: three receive layers by rid on the answerer")
        void simulcast() {
            var a = peer();
            var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
            a.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l")))
                    .build());
            negotiate(a, b);
            var answer = parse(b.pc().currentLocalDescription().orElseThrow()).media().getFirst();
            assertEquals(3, answer.attribute(SdpAttribute.Simulcast.class).orElseThrow().receive().size());
            var received = b.backend().last().media().getFirst().receiveLayers();
            assertEquals(List.of("h", "m", "l"), received.stream().map(layer -> layer.rid().orElseThrow()).toList());
            var sent = a.backend().last().media().getFirst().sendLayers();
            assertEquals(3, sent.size());
        }

        @Test
        @DisplayName("keeps only the encodings an answer accepts, and the first without its rid when it accepts none")
        void simulcastPruned() {
            for (var accepted : List.of(List.of("h", "l"), List.<String>of())) {
                var a = peer();
                var b = peer();
                var transceiver = a.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                        .direction(TransceiverDirection.SENDONLY)
                        .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                                Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                        .build());
                var offer = a.pc().createOffer();
                a.pc().setLocalDescription(offer);
                b.pc().setRemoteDescription(offer);
                var answer = b.pc().createAnswer();
                b.pc().setLocalDescription(answer);
                var edited = answer.sdp().lines().filter(line -> !line.startsWith("a=simulcast")
                        && !(line.startsWith("a=rid:") && accepted.stream()
                        .noneMatch(rid -> line.startsWith("a=rid:" + rid + " "))))
                        .collect(java.util.stream.Collectors.joining("\r\n", "", "\r\n"));
                if (!accepted.isEmpty()) {
                    edited = edited.replace("a=mid:", "a=simulcast:recv " + String.join(";", accepted) + "\r\na=mid:");
                }
                a.pc().setRemoteDescription(JsepDescription.answer(edited));
                var encodings = transceiver.sender().getParameters().encodings();
                if (accepted.isEmpty()) {
                    assertEquals(1, encodings.size());
                    assertTrue(encodings.getFirst().rid().isEmpty());
                } else {
                    assertEquals(accepted, encodings.stream().map(encoding -> encoding.rid().orElseThrow()).toList());
                }
            }
        }

        @Test
        @DisplayName("answers a Chrome simulcast offer with recv rids")
        void chromeSimulcast() {
            var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_SIMULCAST_OFFER));
            var answer = parse(b.pc().createAnswer()).media().getFirst();
            assertEquals(List.of(SdpAttribute.Rid.Direction.RECV, SdpAttribute.Rid.Direction.RECV,
                    SdpAttribute.Rid.Direction.RECV), answer.attributes(SdpAttribute.Rid.class).stream()
                    .map(SdpAttribute.Rid::direction).toList());
            assertEquals(MediaDirection.RECVONLY, answer.direction().orElseThrow());
        }

        @Test
        @DisplayName("answers a Chrome simulcast offer with one layer when its track is jitter-buffered")
        void chromeSimulcastJitterBuffered() {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_SIMULCAST_OFFER));
            var answer = b.pc().createAnswer();
            var section = parse(answer).media().getFirst();
            assertTrue(section.attributes(SdpAttribute.Rid.class).isEmpty());
            assertTrue(section.attribute(SdpAttribute.Simulcast.class).isEmpty());
            b.pc().setLocalDescription(answer);
            var layers = b.backend().last().media().getFirst().receiveLayers();
            assertEquals(1, layers.size(), "one receive layer: " + layers);
            assertTrue(layers.getFirst().rid().isEmpty());
        }

        @Test
        @DisplayName("negotiates a data section with the peer's SCTP port and message size")
        void data() {
            var a = peer();
            var b = peer();
            a.pc().createDataChannel("chat");
            assertEquals(List.of("chat"), a.backend().channels);
            negotiate(a, b);
            var data = a.backend().last().data().orElseThrow();
            assertEquals(5000, data.remotePort());
            assertEquals(java.util.OptionalLong.of(262144), data.remoteMaxMessageSize());
        }

        @Test
        @DisplayName("treats the peer's ICE-lite flag as a reason to control")
        void liteOfferer() {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.LITE_SFU_OFFER));
            b.pc().setLocalDescription(b.pc().createAnswer());
            var transport = b.backend().last().transports().getFirst();
            assertTrue(transport.remoteLite());
            assertEquals(IceRole.CONTROLLING, transport.iceRole());
            assertEquals(List.of("1775469887 1 udp 2122260223 203.0.113.35 3480 typ host generation 0"),
                    transport.remoteCandidates());
            assertTrue(transport.remoteComplete());
        }

        @Test
        @DisplayName("takes a description without the trickle ICE option as the end of the peer's candidates")
        void vanillaRemoteComplete() {
            var vanilla = peer();
            vanilla.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_OFFER
                    .replace("a=ice-options:trickle\r\n", "").replace("a=end-of-candidates\r\n", "")));
            vanilla.pc().setLocalDescription(vanilla.pc().createAnswer());
            assertTrue(vanilla.backend().last().transports().getFirst().remoteComplete(),
                    "a peer that does not trickle sent every candidate in its description");
            var trickling = peer();
            trickling.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_OFFER
                    .replace("a=end-of-candidates\r\n", "")));
            trickling.pc().setLocalDescription(trickling.pc().createAnswer());
            assertFalse(trickling.backend().last().transports().getFirst().remoteComplete(),
                    "a trickling peer may still send candidates");
        }

        @Test
        @DisplayName("writes a=ice-lite and controls nothing as an ICE-lite answerer")
        void liteAnswerer() {
            var a = peer();
            var b = peer(builder -> builder.iceLite(true));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            assertTrue(parse(b.pc().currentLocalDescription().orElseThrow())
                    .attribute(SdpAttribute.IceLite.class).isPresent());
            assertEquals(IceRole.CONTROLLED, b.backend().last().transports().getFirst().iceRole());
            assertTrue(a.backend().last().transports().getFirst().remoteLite());
            assertEquals(IceRole.CONTROLLING, a.backend().last().transports().getFirst().iceRole());
        }

        @Test
        @DisplayName("makes the offerer controlling when both sides are ICE-lite")
        void liteToLite() {
            var a = peer(builder -> builder.iceLite(true));
            var b = peer(builder -> builder.iceLite(true));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            assertEquals(IceRole.CONTROLLING, a.backend().last().transports().getFirst().iceRole());
            assertEquals(IceRole.CONTROLLED, b.backend().last().transports().getFirst().iceRole());
            assertEquals(IceRole.CONTROLLING, JsepEngine.iceRole(true, true, true));
            assertEquals(IceRole.CONTROLLED, JsepEngine.iceRole(true, true, false));
            assertEquals(IceRole.CONTROLLED, JsepEngine.iceRole(true, false, true));
            assertEquals(IceRole.CONTROLLING, JsepEngine.iceRole(false, true, false));
        }
    }

    @Nested
    @DisplayName("browser offers")
    class Browsers {
        @Test
        @DisplayName("answers a Chrome offer section by section, keeping its payload types and BUNDLE group")
        void chrome() {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_OFFER));
            assertEquals(2, b.pc().getTransceivers().size());
            var answer = parse(b.pc().createAnswer());
            b.pc().setLocalDescription(JsepDescription.answer(answer.encode()));
            assertEquals(List.of("0", "1", "2"), answer.bundleGroups().getFirst().mids());
            var audio = answer.media().getFirst();
            assertEquals("111", audio.formats().getFirst());
            assertEquals(MediaDirection.RECVONLY, audio.direction().orElseThrow());
            assertEquals(SetupRole.ACTIVE, answer.attribute(audio, SdpAttribute.Setup.class).orElseThrow().role());
            var video = b.backend().last().media().get(1);
            assertEquals("video/VP8", video.codecs().getFirst().codec().mimeType());
            assertEquals(OptionalInt.of(97), video.codecs().getFirst().rtxPayloadType());
            var layer = video.receiveLayers().getFirst();
            assertEquals(2231627014L, layer.ssrc().orElseThrow());
            assertEquals(632943048L, layer.rtxSsrc().orElseThrow());
            assertTrue(b.backend().last().data().isPresent());
        }

        @Test
        @DisplayName("answers a Firefox offer whose fingerprint is at the session level")
        void firefox() {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.FIREFOX_OFFER));
            b.pc().setLocalDescription(b.pc().createAnswer());
            var transport = b.backend().last().transports().getFirst();
            assertEquals(BrowserFixtures.FINGERPRINT, transport.remoteFingerprints().getFirst().fingerprint());
            var audio = b.backend().last().media().getFirst();
            assertEquals(109, audio.codecs().getFirst().payloadType());
            assertFalse(audio.telephoneEvents().isEmpty());
        }

        @Test
        @DisplayName("answers a Safari offer with H.264 first and keeps the constrained-high profile apart")
        void safari() {
            var b = peer();
            b.pc().addTrack(LocalTrack.video("cam"), List.of());
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.SAFARI_OFFER));
            var answer = parse(b.pc().createAnswer());
            var video = answer.media().get(1);
            assertFalse(video.formats().contains("96"), "640c1f is constrained high, which Parley does not offer");
            assertTrue(video.formats().contains("98"));
            assertTrue(video.formats().contains("127"), "RED is accepted");
            assertEquals(MediaDirection.SENDONLY, video.direction().orElseThrow());
        }
    }

    @Nested
    @DisplayName("state machine")
    class StateMachine {
        @Test
        @DisplayName("rolls a local offer back to stable and unbinds the transceivers")
        void rollbackLocal() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().setLocalDescription(a.pc().createOffer());
            assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
            assertEquals(Optional.of("0"), a.pc().getTransceivers().getFirst().mid());
            a.pc().setLocalDescription(JsepDescription.rollback());
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            assertEquals(Optional.empty(), a.pc().getTransceivers().getFirst().mid());
            assertTrue(a.pc().localDescription().isEmpty());
        }

        @Test
        @DisplayName("rolls a remote offer back and drops the transceivers it created")
        void rollbackRemote() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            b.pc().setRemoteDescription(a.pc().createOffer());
            assertEquals(1, b.pc().getTransceivers().size());
            b.pc().setRemoteDescription(JsepDescription.rollback());
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
            assertTrue(b.pc().getTransceivers().isEmpty());
        }

        @Test
        @DisplayName("keeps a transceiver added while a local offer is pending across an explicit rollback")
        void rollbackLocalKeepsAddedTransceiver() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            a.pc().setLocalDescription(a.pc().createOffer());
            var added = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            a.pc().setLocalDescription(JsepDescription.rollback());
            assertTrue(a.pc().getTransceivers().contains(added));
            assertEquals(2, a.pc().getTransceivers().size());
            assertEquals(Optional.empty(), added.mid());
            assertFalse(added.receiver().track().isEnded());
            a.drain();
            negotiate(a, b);
            assertTrue(added.mid().isPresent(), "the next offer offers it");
            assertEquals(Optional.of(TransceiverDirection.SENDONLY), added.currentDirection(),
                    "the peer, which has no video to send, receives it");
        }

        @Test
        @DisplayName("stops a transceiver stopped while its first offer is pending once that offer is rolled back")
        void rollbackFinishesStop() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            negotiate(a, b);
            var added = a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            a.pc().setLocalDescription(a.pc().createOffer());
            assertEquals(Optional.of("1"), added.mid());
            added.stop();
            a.pc().setLocalDescription(JsepDescription.rollback());
            assertEquals(Optional.of(TransceiverDirection.STOPPED), added.currentDirection());
            assertFalse(a.pc().getSenders().contains(added.sender()));
            assertFalse(a.pc().getReceivers().contains(added.receiver()));
            var offer = a.pc().createOffer();
            assertEquals(1, parse(offer).media().size(), "the next offer leaves it out");
            a.pc().setLocalDescription(offer);
            assertFalse(a.pc().getTransceivers().contains(added), "the next local description removes it");
            b.pc().setRemoteDescription(offer);
            a.pc().setRemoteDescription(b.pc().createAnswer());
            assertEquals(1, a.pc().getTransceivers().size());
        }

        @Test
        @DisplayName("stops a remote-created transceiver addTrack took that is stopped before the offer is rolled back")
        void rollbackRemoteFinishesStop() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            b.pc().setRemoteDescription(a.pc().createOffer());
            var sender = b.pc().addTrack(LocalTrack.audio("b-mic"), List.of());
            var transceiver = b.pc().getTransceivers().stream()
                    .filter(candidate -> candidate.sender() == sender).findFirst().orElseThrow();
            transceiver.stop();
            b.pc().setRemoteDescription(JsepDescription.rollback());
            assertEquals(Optional.of(TransceiverDirection.STOPPED), transceiver.currentDirection());
            assertFalse(b.pc().getSenders().contains(sender));
            b.pc().setLocalDescription(b.pc().createOffer());
            assertFalse(b.pc().getTransceivers().contains(transceiver), "the next local description removes it");
        }

        @Test
        @DisplayName("keeps a transceiver added while a remote offer is pending across an explicit rollback")
        void rollbackRemoteKeepsAddedTransceiver() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            b.pc().setRemoteDescription(a.pc().createOffer());
            var added = b.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            b.pc().setRemoteDescription(JsepDescription.rollback());
            assertEquals(List.of(added), b.pc().getTransceivers(), "only the transceiver the offer created goes");
            assertEquals(Optional.empty(), added.mid());
            assertFalse(added.receiver().track().isEnded());
        }

        @Test
        @DisplayName("keeps the transceivers a polite peer added while its offer was in flight across glare")
        void glareKeepsAddedTransceiver() {
            var polite = peer();
            var impolite = peer();
            polite.pc().addTrack(LocalTrack.audio("polite-mic"), List.of());
            impolite.pc().addTrack(LocalTrack.audio("impolite-mic"), List.of());
            polite.pc().setLocalDescription();
            var added = polite.pc().addTransceiver(MediaKind.VIDEO,
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            var impoliteOffer = impolite.pc().setLocalDescription();
            polite.pc().setRemoteDescription(impoliteOffer);
            assertTrue(polite.pc().getTransceivers().contains(added), "the implicit rollback keeps it");
            assertFalse(added.receiver().track().isEnded());
            impolite.pc().setRemoteDescription(polite.pc().setLocalDescription());
            assertEquals(Optional.empty(), added.mid(), "the answer has no section for it");
            negotiate(polite, impolite);
            assertTrue(added.mid().isPresent(), "the polite peer's next offer carries it");
            assertEquals(Optional.of(TransceiverDirection.SENDONLY), added.currentDirection());
        }

        @Test
        @DisplayName("rolls a pending local offer back before parsing a remote offer, so a malformed one ends in stable")
        void malformedGlareOfferRollsBack() {
            var a = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().setLocalDescription(a.pc().createOffer());
            a.drain();
            assertThrows(OperationErrorException.class,
                    () -> a.pc().setRemoteDescription(JsepDescription.offer("garbage")));
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            assertEquals(Optional.empty(), a.pc().pendingLocalDescription());
            var events = a.drain();
            assertTrue(events.contains(new PeerConnectionEvent.SignalingStateChanged(SignalingState.STABLE)),
                    "the rollback raises its signaling change: " + events);
            assertTrue(events.contains(new PeerConnectionEvent.NegotiationNeeded()),
                    "the transceiver the rolled-back offer carried still needs negotiating: " + events);
            assertEquals(JsepType.OFFER, a.pc().createOffer().type());
        }

        @Test
        @DisplayName("resolves glare: a remote offer applied over a local offer rolls the local one back")
        void perfectNegotiation() {
            var polite = peer();
            var impolite = peer();
            polite.pc().addTrack(LocalTrack.audio("polite-mic"), List.of());
            impolite.pc().addTrack(LocalTrack.audio("impolite-mic"), List.of());
            polite.pc().setLocalDescription();
            var impoliteOffer = impolite.pc().setLocalDescription();
            polite.pc().setRemoteDescription(impoliteOffer);
            assertEquals(SignalingState.HAVE_REMOTE_OFFER, polite.pc().signalingState());
            var answer = polite.pc().setLocalDescription();
            assertEquals(JsepType.ANSWER, answer.type());
            impolite.pc().setRemoteDescription(answer);
            assertEquals(SignalingState.STABLE, impolite.pc().signalingState());
            assertEquals(1, polite.pc().getTransceivers().size(), "addTrack's transceiver took the offered section");
            assertEquals(Optional.of(TransceiverDirection.SENDRECV),
                    polite.pc().getTransceivers().getFirst().currentDirection());
        }

        @Test
        @DisplayName("passes through provisional answers on both sides")
        void pranswer() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var provisional = JsepDescription.pranswer(b.pc().createAnswer().sdp());
            b.pc().setLocalDescription(provisional);
            assertEquals(SignalingState.HAVE_LOCAL_PRANSWER, b.pc().signalingState());
            a.pc().setRemoteDescription(provisional);
            assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc().signalingState());
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
        }

        @Test
        @DisplayName("refuses descriptions that do not fit the state")
        void invalidTransitions() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            assertThrows(InvalidStateException.class, () -> a.pc().setRemoteDescription(JsepDescription.answer(
                    offer.sdp())));
            assertThrows(InvalidStateException.class, () -> a.pc().createAnswer());
            assertThrows(InvalidStateException.class, () -> a.pc().setLocalDescription(JsepDescription.rollback()));
            assertThrows(InvalidStateException.class,
                    () -> a.pc().setLocalDescription(JsepDescription.answer(offer.sdp())));
        }

        @Test
        @DisplayName("rejects the offer section of a stopped transceiver and recycles it for a new one")
        void stopAndRecycle() {
            var a = peer();
            var b = peer();
            var audio = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            negotiate(a, b);
            audio.stop();
            assertEquals(TransceiverDirection.STOPPED, audio.direction());
            negotiate(a, b);
            assertTrue(a.pc().getTransceivers().isEmpty());
            assertEquals(List.of("0"), a.backend().last().closedMids());
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = parse(a.pc().createOffer());
            assertEquals(1, offer.media().size(), "the rejected section is recycled");
            assertEquals("video", offer.media().getFirst().media());
            assertNotEquals("0", offer.media().getFirst().mid().orElseThrow(), "a recycled section gets a new mid");
        }

        @Test
        @DisplayName("closes for good: states, events and further calls")
        void close() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.drain();
            a.pc().close();
            assertEquals(SignalingState.CLOSED, a.pc().signalingState());
            assertEquals(PeerConnectionState.CLOSED, a.pc().connectionState());
            assertTrue(a.backend().closed);
            assertTrue(a.drain().getLast() instanceof PeerConnectionEvent.SignalingStateChanged(var state)
                    && state == SignalingState.CLOSED);
            assertTrue(a.events().isEnded());
            assertThrows(InvalidStateException.class, () -> a.pc().createOffer());
            a.pc().close();
        }
    }

    @Nested
    @DisplayName("negotiationneeded")
    class NegotiationNeeded {
        @Test
        @DisplayName("fires once for a burst of changes and not after the exchange")
        void once() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
            negotiate(a, b);
            assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        }

        @Test
        @DisplayName("fires for a direction change, a stream change, a stop, a data channel and an ICE restart")
        void triggers() {
            var a = peer();
            var b = peer();
            var transceiver = a.pc().addTransceiver(LocalTrack.audio("mic"), TransceiverInit.of(TransceiverDirection.SENDRECV));
            negotiate(a, b);
            a.drain();
            transceiver.setDirection(TransceiverDirection.RECVONLY);
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
            negotiate(a, b);
            transceiver.setDirection(TransceiverDirection.SENDRECV);
            negotiate(a, b);
            a.drain();
            transceiver.sender().setStreams(List.of("other"));
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
            negotiate(a, b);
            a.pc().createDataChannel("x");
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
            negotiate(a, b);
            a.pc().restartIce();
            assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        }

        @Test
        @DisplayName("fires when an answerer that answered recvonly starts sending through addTrack without streams")
        void sendAfterRecvonlyAnswerAddTrack() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(LocalTrack.audio("mic"), TransceiverInit.of(TransceiverDirection.SENDONLY));
            negotiate(a, b);
            b.drain();
            b.pc().addTrack(LocalTrack.audio("reply"));
            var transceiver = b.pc().getTransceivers().getFirst();
            assertEquals(1, b.pc().getTransceivers().size(), "addTrack reuses the offered transceiver");
            assertEquals(TransceiverDirection.SENDRECV, transceiver.direction());
            assertEquals(1, b.count(PeerConnectionEvent.NegotiationNeeded.class));
            negotiate(b, a);
            assertEquals(0, b.count(PeerConnectionEvent.NegotiationNeeded.class),
                    "the offer announced the track, so nothing is left to negotiate");
            assertTrue(parse(b.pc().currentLocalDescription().orElseThrow()).media().getFirst()
                    .attributes(SdpAttribute.Msid.class).stream()
                    .anyMatch(msid -> msid.streamId().equals("-")));
        }

        @Test
        @DisplayName("fires when an answerer that answered recvonly replaces its track and makes the transceiver send")
        void sendAfterRecvonlyAnswerSetDirection() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(LocalTrack.audio("mic"), TransceiverInit.of(TransceiverDirection.SENDONLY));
            negotiate(a, b);
            b.drain();
            var transceiver = b.pc().getTransceivers().getFirst();
            transceiver.sender().replaceTrack(LocalTrack.audio("reply"));
            transceiver.setDirection(TransceiverDirection.SENDRECV);
            assertEquals(1, b.count(PeerConnectionEvent.NegotiationNeeded.class));
            negotiate(b, a);
            assertEquals(0, b.count(PeerConnectionEvent.NegotiationNeeded.class));
        }

        @Test
        @DisplayName("waits for stable before firing")
        void notWhileNegotiating() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().setLocalDescription(a.pc().createOffer());
            a.drain();
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        }
    }

    @Nested
    @DisplayName("ICE")
    class Ice {
        @Test
        @DisplayName("restarts with fresh credentials on both sides and flags the transport")
        void restart() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var before = a.backend().last().transports().getFirst();
            a.pc().restartIce();
            negotiate(a, b);
            var after = a.backend().last().transports().getFirst();
            assertNotEquals(before.local(), after.local());
            assertNotEquals(before.remote(), after.remote());
            assertFalse(after.dtlsRestart(), "an ICE restart keeps the DTLS association");
            assertEquals(before.localTlsId(), after.localTlsId());
            assertEquals(2, a.backend().gathering.size(), "gathering restarts with the new credentials");
        }

        @Test
        @DisplayName("keeps both ICE roles when the first answerer restarts ICE (RFC 8445 section 6.1.1)")
        void restartKeepsRoles() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            assertEquals(IceRole.CONTROLLING, a.backend().last().transports().getFirst().iceRole());
            b.pc().restartIce();
            negotiate(b, a);
            assertNotEquals(a.backend().applied.getFirst().transports().getFirst().remote(),
                    a.backend().last().transports().getFirst().remote(), "the exchange restarted ICE");
            assertEquals(IceRole.CONTROLLING, a.backend().last().transports().getFirst().iceRole());
            assertEquals(IceRole.CONTROLLED, b.backend().last().transports().getFirst().iceRole());
            a.pc().restartIce();
            negotiate(a, b);
            assertEquals(IceRole.CONTROLLING, a.backend().last().transports().getFirst().iceRole());
            assertEquals(IceRole.CONTROLLED, b.backend().last().transports().getFirst().iceRole());
        }

        @Test
        @DisplayName("keeps the ICE role when a provisional answer completes the peer's ICE restart")
        void restartPranswerKeepsRole() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            assertEquals(IceRole.CONTROLLED, b.backend().last().transports().getFirst().iceRole());
            b.pc().restartIce();
            var offer = b.pc().createOffer();
            b.pc().setLocalDescription(offer);
            a.pc().setRemoteDescription(offer);
            var answer = a.pc().createAnswer();
            b.pc().setRemoteDescription(new JsepDescription(JsepType.PRANSWER, answer.sdp()));
            assertEquals(IceRole.CONTROLLED, b.backend().last().transports().getFirst().iceRole(),
                    "the offerer of a restart does not take control");
        }

        @Test
        @DisplayName("redetermines the ICE role in a restart that turns the peer into an ICE-lite agent")
        void restartToLiteRedetermines() {
            var a = peer();
            var b = peer();
            b.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(b, a);
            assertEquals(IceRole.CONTROLLED, a.backend().last().transports().getFirst().iceRole());
            b.pc().restartIce();
            var offer = b.pc().createOffer();
            b.pc().setLocalDescription(offer);
            var lite = offer.sdp().replaceFirst("\r\nt=0 0\r\n", "\r\nt=0 0\r\na=ice-lite\r\n");
            assertNotEquals(offer.sdp(), lite);
            a.pc().setRemoteDescription(new JsepDescription(JsepType.OFFER, lite));
            a.pc().setLocalDescription(a.pc().createAnswer());
            assertEquals(IceRole.CONTROLLING, a.backend().last().transports().getFirst().iceRole(),
                    "a full agent controls a lite peer");
        }

        @Test
        @DisplayName("restarts on an offer option too")
        void restartOption() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var old = parse(a.pc().currentLocalDescription().orElseThrow()).media().getFirst()
                    .attribute(SdpAttribute.IceUfrag.class).orElseThrow();
            var offer = parse(a.pc().createOffer(new OfferOptions(true))).media().getFirst()
                    .attribute(SdpAttribute.IceUfrag.class).orElseThrow();
            assertNotEquals(old, offer);
        }

        @Test
        @DisplayName("surfaces gathered candidates as events and in the local description")
        void localCandidates() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().setLocalDescription(a.pc().createOffer());
            var transport = a.backend().gathering.getFirst().getKey();
            a.drain();
            a.backend().listener.onLocalCandidate(transport, "1 1 udp 2122260223 192.0.2.1 5000 typ host",
                    Optional.empty(), Optional.empty());
            a.backend().listener.onGatheringState(transport, com.github.auties00.parley.ice.IceGatheringState.COMPLETE);
            var events = a.drain();
            var candidate = events.stream().filter(PeerConnectionEvent.IceCandidateGathered.class::isInstance)
                    .map(PeerConnectionEvent.IceCandidateGathered.class::cast).findFirst().orElseThrow().candidate();
            assertEquals(Optional.of("0"), candidate.sdpMid());
            assertEquals(OptionalInt.of(0), candidate.sdpMLineIndex());
            assertTrue(candidate.candidate().startsWith("candidate:"));
            assertTrue(events.stream().anyMatch(PeerConnectionEvent.EndOfCandidates.class::isInstance));
            var local = a.pc().localDescription().orElseThrow().sdp();
            assertTrue(local.contains("a=candidate:1 1 udp 2122260223 192.0.2.1 5000 typ host"));
            assertTrue(local.contains("a=end-of-candidates"));
        }

        @Test
        @DisplayName("raises an empty candidate for each transport that finishes gathering, then the end of candidates")
        void endOfCandidatesPerTransport() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
            var b = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var transports = a.backend().gathering.stream().map(Map.Entry::getKey).distinct().toList();
            assertEquals(List.of("0", "1"), transports);
            for (var transport : transports) {
                a.backend().listener.onGatheringState(transport,
                        com.github.auties00.parley.ice.IceGatheringState.GATHERING);
            }
            a.drain();
            a.backend().listener.onGatheringState("0", com.github.auties00.parley.ice.IceGatheringState.COMPLETE);
            var first = a.drain();
            var audioEnd = first.stream().filter(PeerConnectionEvent.IceCandidateGathered.class::isInstance)
                    .map(PeerConnectionEvent.IceCandidateGathered.class::cast).toList();
            assertEquals(1, audioEnd.size(), "events: " + first);
            var end = audioEnd.getFirst().candidate();
            assertTrue(end.isEndOfCandidates());
            assertEquals(Optional.of("0"), end.sdpMid());
            assertEquals(OptionalInt.of(0), end.sdpMLineIndex());
            assertEquals(Optional.of(a.backend().gathering.getFirst().getValue().usernameFragment()),
                    end.usernameFragment());
            assertTrue(first.stream().noneMatch(PeerConnectionEvent.EndOfCandidates.class::isInstance),
                    "the video transport still gathers");
            b.pc().addIceCandidate(end);
            a.backend().listener.onGatheringState("0", com.github.auties00.parley.ice.IceGatheringState.COMPLETE);
            assertEquals(0, a.count(PeerConnectionEvent.IceCandidateGathered.class), "raised once per generation");
            a.backend().listener.onGatheringState("1", com.github.auties00.parley.ice.IceGatheringState.COMPLETE);
            var second = a.drain();
            var kinds = second.stream().filter(event -> event instanceof PeerConnectionEvent.IceCandidateGathered
                    || event instanceof PeerConnectionEvent.EndOfCandidates).map(Object::getClass).toList();
            assertEquals(List.of(PeerConnectionEvent.IceCandidateGathered.class,
                    PeerConnectionEvent.EndOfCandidates.class), kinds, "the section's end comes first");
        }

        @Test
        @DisplayName("routes trickled remote candidates to the transport once it runs")
        void remoteCandidates() {
            var a = peer();
            var b = peer();
            assertThrows(InvalidStateException.class, () -> b.pc().addIceCandidate(IceCandidateInit.of("", "0")));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            b.pc().addIceCandidate(IceCandidateInit.of("candidate:1 1 udp 1 192.0.2.7 4000 typ host", "0"));
            assertTrue(b.backend().remoteCandidates.isEmpty(), "no transport before the answer");
            assertTrue(b.pc().remoteDescription().orElseThrow().sdp().contains("a=candidate:1 1 udp 1 192.0.2.7"));
            b.pc().setLocalDescription(b.pc().createAnswer());
            assertTrue(b.backend().last().transports().getFirst().remoteCandidates()
                    .contains("1 1 udp 1 192.0.2.7 4000 typ host"));
            b.pc().addIceCandidate(IceCandidateInit.of("candidate:2 1 udp 1 192.0.2.8 4000 typ host", "0"));
            assertEquals(1, b.backend().remoteCandidates.size());
            b.pc().addIceCandidate(IceCandidateInit.of("", "0"));
            assertEquals(1, b.backend().endedCandidates.size());
            b.pc().addIceCandidate(IceCandidateInit.endOfCandidates());
            assertEquals(2, b.backend().endedCandidates.size(), "the end of candidates for every section");
            assertThrows(OperationErrorException.class,
                    () -> b.pc().addIceCandidate(IceCandidateInit.of("candidate:3 1 udp 1 192.0.2.9 1 typ host", "9")));
            assertThrows(OperationErrorException.class, () -> b.pc().addIceCandidate(new IceCandidateInit(
                    "candidate:3 1 udp 1 192.0.2.9 1 typ host", Optional.of("0"), OptionalInt.empty(),
                    Optional.of("zzzz"))));
        }

        @ParameterizedTest
        @ValueSource(strings = {"candidate:garbage", "candidate:1 1 udp 1 192.0.2.7 4000 typ",
                "candidate:1 1 udp 1 192.0.2.7 4000 host x", "candidate:1 0 udp 1 192.0.2.7 4000 typ host",
                "candidate:1 1 udp 4294967296 192.0.2.7 4000 typ host", "candidate:1 1 udp 1 192.0.2.7 65536 typ host",
                "candidate:1 1 udp 1 192.0.2.7 4000 typ host raddr",
                "candidate:1 1 udp 1 192.0.2.7 4000 typ srflx rport x",
                "candidate:f-o-o 1 udp 1 192.0.2.7 4000 typ host"})
        @DisplayName("refuses a candidate the RFC 8839 grammar refuses and keeps it out of the remote description")
        void malformedCandidate(String candidate) {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            assertThrows(OperationErrorException.class, () -> b.pc().addIceCandidate(IceCandidateInit.of(candidate,
                    "0")));
            var value = candidate.substring("candidate:".length());
            assertFalse(b.pc().remoteDescription().orElseThrow().sdp().contains("a=candidate:" + value),
                    "a refused candidate is not written into the remote description");
        }

        @ParameterizedTest
        @ValueSource(strings = {"candidate:1 1 tls 1 192.0.2.7 4000 typ host",
                "candidate:1 1 udp 1 192.0.2.7 4000 typ future", "candidate:1 1 udp 1 x.local 4000 typ host"})
        @DisplayName("accepts a well-formed candidate of a transport or type it does not know")
        void unknownCandidate(String candidate) {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            b.pc().addIceCandidate(IceCandidateInit.of(candidate, "0"));
        }

        @Test
        @DisplayName("keeps at most a bounded number of trickled candidates per section and generation")
        void boundedTrickle() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var started = System.nanoTime();
            for (var i = 0; i < 20_000; i++) {
                b.pc().addIceCandidate(IceCandidateInit.of("candidate:" + i + " 1 udp 1 10." + (i >>> 16) + "."
                        + ((i >>> 8) & 0xFF) + "." + (i & 0xFF) + " 4000 typ host", "0"));
            }
            var elapsed = Duration.ofNanos(System.nanoTime() - started);
            var lines = b.pc().remoteDescription().orElseThrow().sdp().lines()
                    .filter(line -> line.startsWith("a=candidate:")).count();
            assertEquals(JsepEngine.MAX_TRICKLED_CANDIDATES, lines);
            assertTrue(elapsed.compareTo(Duration.ofSeconds(2)) < 0, "20,000 candidates took " + elapsed);
        }
    }

    @Nested
    @DisplayName("SDP munging")
    class Munging {
        @Test
        @DisplayName("allows removing and reordering codecs, editing fmtp and adding bandwidth")
        void allowed() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = parse(a.pc().createOffer());
            var audio = offer.media().getFirst();
            var lines = new java.util.ArrayList<com.github.auties00.parley.sdp.SdpLine>();
            lines.add(new com.github.auties00.parley.sdp.SdpLine('b', "AS:64"));
            for (var line : audio.lines()) {
                if (line.isAttribute("fmtp") && line.attributeValue().orElse("").startsWith("111 ")) {
                    lines.add(com.github.auties00.parley.sdp.SdpLine.attribute("fmtp", "111 minptime=10;stereo=1"));
                } else if (!(line.type() == 'a' && line.attributeValue().orElse("").startsWith("0 "))) {
                    lines.add(line);
                }
            }
            var munged = offer.withMedia(List.of(audio.withFormats(audio.formats().stream()
                    .filter(format -> !format.equals("0")).toList()).withLines(lines)));
            a.pc().setLocalDescription(JsepDescription.offer(munged.encode()));
            b.pc().setRemoteDescription(a.pc().localDescription().orElseThrow());
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertFalse(parse(answer).media().getFirst().formats().contains("0"));
            assertEquals(64_000 - JsepEngine.AUDIO_PACKETS_PER_SECOND * JsepEngine.PACKET_OVERHEAD_BYTES * 8,
                    b.backend().last().media().getFirst().maxBitrate().orElseThrow(),
                    "b=AS includes the packet overhead, which the payload cap excludes");
        }

        @Test
        @DisplayName("refuses a changed ICE credential, a remapped payload type or an added attribute")
        void forbidden() throws Exception {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer().sdp();
            var ufrag = SessionDescription.parse(offer).media().getFirst().attribute(SdpAttribute.IceUfrag.class)
                    .orElseThrow().ufrag();
            assertThrows(InvalidModificationException.class, () -> a.pc().setLocalDescription(
                    JsepDescription.offer(offer.replace("a=ice-ufrag:" + ufrag, "a=ice-ufrag:abcd"))));
            assertThrows(InvalidModificationException.class, () -> a.pc().setLocalDescription(
                    JsepDescription.offer(offer.replace("a=rtpmap:111 opus/48000/2", "a=rtpmap:111 G722/8000"))));
            assertThrows(InvalidModificationException.class, () -> a.pc().setLocalDescription(
                    JsepDescription.offer(offer.replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=x-custom:1\r\n"))));
            assertThrows(OperationErrorException.class, () -> a.pc().setLocalDescription(
                    JsepDescription.offer("garbage")));
        }

        @Test
        @DisplayName("accepts an edited description that has a data section, whose format has no a=rtpmap")
        void editedWithData() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().createDataChannel("chat");
            var parsed = SessionDescription.parse(a.pc().createOffer().sdp());
            var audio = parsed.media().getFirst();
            var lines = new java.util.ArrayList<com.github.auties00.parley.sdp.SdpLine>();
            lines.add(new com.github.auties00.parley.sdp.SdpLine('b', "AS:64"));
            lines.addAll(audio.lines());
            var media = new java.util.ArrayList<>(parsed.media());
            media.set(0, audio.withLines(lines));
            a.pc().setLocalDescription(JsepDescription.offer(parsed.withMedia(media).encode()));
            b.pc().setRemoteDescription(a.pc().localDescription().orElseThrow());
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
        }

        @Test
        @DisplayName("accepts a data-only description that differs from the created one only by LF line endings")
        void lineFeeds() {
            var a = peer();
            a.pc().createDataChannel("chat");
            var offer = a.pc().createOffer().sdp();
            a.pc().setLocalDescription(JsepDescription.offer(offer.replace("\r\n", "\n")));
            assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
        }

        @Test
        @DisplayName("creates the description anew when the SDP is empty, so it describes the current transceivers")
        void emptySdp() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(JsepDescription.offer(""));
            assertEquals(offer.sdp(), a.pc().localDescription().orElseThrow().sdp());
            var b = peer();
            b.pc().addTrack(LocalTrack.audio("mic"), List.of());
            b.pc().createOffer();
            var video = b.pc().addTransceiver(com.github.auties00.parley.media.MediaKind.VIDEO,
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            b.pc().setLocalDescription(JsepDescription.offer(""));
            assertEquals(2, parse(b.pc().localDescription().orElseThrow()).media().size());
            assertTrue(video.mid().isPresent(), "the transceiver added after createOffer is offered");
        }
    }

    @Nested
    @DisplayName("remote description checks")
    class Validation {
        static String remove(String sdp, String prefix) {
            return String.join("\r\n", sdp.lines().filter(line -> !line.startsWith(prefix)).toList()) + "\r\n";
        }

        /// {@return `description` with the transport and identical attributes RFC 8843 keeps in the tagged section
        /// removed from every other section of its BUNDLE group}
        static JsepDescription rfc8843(JsepDescription description) throws Exception {
            var parsed = SessionDescription.parse(description.sdp());
            var group = parsed.bundleGroups().getFirst().mids();
            var media = new java.util.ArrayList<MediaDescription>();
            for (var section : parsed.media()) {
                var mid = section.mid().orElseThrow();
                if (!group.contains(mid) || mid.equals(group.getFirst())) {
                    media.add(section);
                    continue;
                }
                media.add(section.withLines(section.lines().stream().filter(line -> !(line.type() == 'a'
                        && List.of("rtcp-mux", "rtcp-mux-only", "ice-ufrag", "ice-pwd", "ice-options", "fingerprint",
                        "setup", "tls-id").contains(line.attributeName()))).toList()));
            }
            var text = parsed.withMedia(media).encode();
            assertFalse(text.equals(description.sdp()));
            return description.type() == JsepType.OFFER ? JsepDescription.offer(text) : JsepDescription.answer(text);
        }

        @Test
        @DisplayName("accepts an RFC 8843 answer whose rtcp-mux and transport attributes are only in the tagged section")
        void rfc8843Answer() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            a.pc().createDataChannel("chat");
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(rfc8843(answer));
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            var negotiated = a.backend().last();
            assertEquals(1, negotiated.transports().size(), "one bundled transport");
            assertEquals(3, negotiated.transports().getFirst().mids().size());
        }

        @Test
        @DisplayName("accepts an RFC 8843 subsequent offer whose transport attributes are only in the offerer-tagged "
                + "section, and answers it on the same transport")
        void rfc8843SubsequentOffer() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            negotiate(a, b);
            var transport = b.backend().last().transports().getFirst();
            a.pc().getTransceivers().get(1).setDirection(TransceiverDirection.RECVONLY);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(rfc8843(offer));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
            var renegotiated = b.backend().last().transports();
            assertEquals(1, renegotiated.size());
            assertEquals(transport.remote(), renegotiated.getFirst().remote(), "no ICE restart");
            assertEquals(transport.remoteFingerprints(), renegotiated.getFirst().remoteFingerprints());
            assertEquals(transport.dtlsRole(), renegotiated.getFirst().dtlsRole());
            assertFalse(renegotiated.getFirst().dtlsRestart(), "no DTLS restart");
        }

        @Test
        @DisplayName("still refuses an initial offer whose second bundled section, which may become the tag, lacks "
                + "its transport attributes")
        void rfc8843InitialOffer() throws Exception {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            var offer = a.pc().createOffer();
            var stripped = rfc8843(offer);
            var failure = assertThrows(RuntimeException.class, () -> b.pc().setRemoteDescription(stripped));
            assertTrue(failure instanceof OperationErrorException || failure instanceof InvalidAccessException,
                    failure.toString());
        }

        @Test
        @DisplayName("gives the sections of an unbundled offer without a=mid generated mids it keeps across offers")
        void generatedMids() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            var legacy = remove(remove(a.pc().createOffer().sdp(), "a=mid:"), "a=group:");
            b.pc().setRemoteDescription(JsepDescription.offer(legacy));
            var remote = parse(b.pc().remoteDescription().orElseThrow());
            var mids = remote.media().stream().map(section -> section.mid().orElseThrow()).toList();
            assertEquals(2, mids.stream().distinct().count(), mids.toString());
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            assertTrue(parse(answer).media().stream().allMatch(section -> section.mid().isEmpty()),
                    "the answer writes no generated mid");
            assertEquals(mids, b.pc().getTransceivers().stream().map(transceiver -> transceiver.mid().orElseThrow())
                    .toList());
            b.pc().setRemoteDescription(JsepDescription.offer(legacy));
            assertEquals(mids, parse(b.pc().remoteDescription().orElseThrow()).media().stream()
                    .map(section -> section.mid().orElseThrow()).toList(), "a subsequent offer keeps the mids");
        }

        @Test
        @DisplayName("gives an answer without a=mid and a=group the mids of the offer, by section index")
        void answerWithoutMid() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = remove(remove(b.pc().createAnswer().sdp(), "a=mid:"), "a=group:");
            a.pc().setRemoteDescription(JsepDescription.answer(answer));
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            var offered = parse(offer).media().stream().map(section -> section.mid().orElseThrow()).toList();
            assertEquals(offered, parse(a.pc().remoteDescription().orElseThrow()).media().stream()
                    .map(section -> section.mid().orElseThrow()).toList());
            assertEquals(offered, a.pc().getTransceivers().stream()
                    .map(transceiver -> transceiver.mid().orElseThrow()).toList());
        }

        @Test
        @DisplayName("refuses an answer whose BUNDLE group names a section that carries no a=mid")
        void bundledAnswerWithoutMid() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = remove(b.pc().createAnswer().sdp(), "a=mid:");
            assertThrows(OperationErrorException.class,
                    () -> a.pc().setRemoteDescription(JsepDescription.answer(answer)));
            assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
        }

        @Test
        @DisplayName("refuses an offer without a fingerprint, ICE credentials, rtcp-mux or mids")
        void missingAttributes() {
            for (var prefix : List.of("a=fingerprint", "a=ice-ufrag", "a=ice-pwd", "a=rtcp-mux", "a=mid")) {
                var b = peer();
                var sdp = remove(BrowserFixtures.CHROME_OFFER, prefix);
                // webrtc-pc rejects a description without RTCP multiplexing under the require policy with an
                // InvalidAccessError
                var expected = prefix.equals("a=rtcp-mux") ? InvalidAccessException.class
                        : OperationErrorException.class;
                assertThrows(expected, () -> b.pc().setRemoteDescription(JsepDescription.offer(sdp)), prefix);
                assertEquals(SignalingState.STABLE, b.pc().signalingState());
            }
        }

        @Test
        @DisplayName("refuses a BUNDLE group naming an unknown section and a malformed fingerprint")
        void malformed() {
            var b = peer();
            assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(JsepDescription.offer(
                    BrowserFixtures.CHROME_OFFER.replace("a=group:BUNDLE 0 1 2", "a=group:BUNDLE 0 1 2 9"))));
            assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(JsepDescription.offer(
                    BrowserFixtures.CHROME_OFFER.replace(BrowserFixtures.FINGERPRINT, "XYZ"))));
            assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(JsepDescription.offer(
                    BrowserFixtures.CHROME_OFFER.replace("a=ice-pwd:x9cml/YzichV2+XlhiMu8g8P", "a=ice-pwd:short"))));
        }

        @Test
        @DisplayName("refuses an answer that does not match the offer")
        void mismatchedAnswer() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer().sdp();
            assertThrows(InvalidAccessException.class, () -> a.pc().setRemoteDescription(JsepDescription.answer(
                    answer.replace("a=mid:0", "a=mid:9").replace("a=group:BUNDLE 0", "a=group:BUNDLE 9"))));
            assertThrows(OperationErrorException.class, () -> a.pc().setRemoteDescription(JsepDescription.answer(
                    answer.replace("a=setup:active", "a=setup:actpass"))));
            a.pc().setRemoteDescription(JsepDescription.answer(answer));
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
        }
    }
}
