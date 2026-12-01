package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SdpLine;
import com.github.auties00.parley.sdp.SessionDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.function.UnaryOperator;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the negotiation fixes of the JSEP engine: the shared BUNDLE tag, the remote description checks, `a=tls-id`
/// and DTLS restarts, `a=cryptex`, RFC 8888 feedback, per-transceiver header extensions and bitrate caps.
@DisplayName("JSEP negotiation")
class NegotiationTest {
    /// {@return `sdp` with an SDES `a=crypto` line after the `a=mid` line of the section `mid`}
    static String sdes(String sdp, String mid) {
        return sdp.replaceFirst("a=mid:" + mid + "\r\n", "a=mid:" + mid
                + "\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n");
    }

    /// {@return `sdp` with every line for which `edit` returns `null` removed and the others replaced}
    static String edit(String sdp, UnaryOperator<String> edit) {
        var result = new ArrayList<String>();
        for (var line : sdp.split("\r\n")) {
            var edited = edit.apply(line);
            if (edited != null) {
                result.add(edited);
            }
        }
        return String.join("\r\n", result) + "\r\n";
    }

    /// {@return the header extension ids of a section, by URI}
    static java.util.Map<URI, Integer> extensionIds(MediaDescription section) {
        var result = new java.util.HashMap<URI, Integer>();
        section.attributes(SdpAttribute.Extmap.class).forEach(extmap -> result.put(extmap.uri(), extmap.id()));
        return result;
    }

    /// {@return the attributes named `name` of the first section of a description}
    static List<String> attributes(JsepDescription description, int section, String name) {
        return parse(description).media().get(section).attributes(name);
    }

    @Nested
    @DisplayName("the BUNDLE tag")
    class BundleTag {
        @Test
        @DisplayName("rejects the fuzzed offer whose first bundled section is unusable and whose tag lacks ICE credentials")
        void fuzzedOffer() throws IOException {
            String sdp;
            try (var input = Objects.requireNonNull(NegotiationTest.class.getResourceAsStream(
                    "sdp-remote-offer-NoSuchElementException.sdp"))) {
                sdp = new String(input.readAllBytes(), StandardCharsets.UTF_8);
            }
            var b = peer();
            var offer = JsepDescription.offer(sdp);
            assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(offer));
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
        }

        @Test
        @DisplayName("moves to the first section this side accepts when the first bundled one is unusable")
        void firstAccepted() {
            var sdp = sdes(BrowserFixtures.CHROME_OFFER.replaceFirst("m=audio 9 UDP/TLS/RTP/SAVPF",
                    "m=audio 9 RTP/SAVPF"), "0");
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(sdp));
            var answer = b.pc().createAnswer();
            var parsed = parse(answer);
            assertEquals(0, parsed.media().get(0).port(), "the unsupported profile is rejected");
            assertEquals(List.of("1", "2"), parsed.bundleGroups().getFirst().mids());
            b.pc().setLocalDescription(answer);
            var transport = b.backend().last().transports().getFirst();
            assertEquals("1", transport.id());
            assertEquals(List.of("1", "2"), transport.mids());
        }

        @Test
        @DisplayName("checks the ICE credentials of every bundled section that can become the tag")
        void everyCandidateTag() {
            var withoutVideoCredentials = new StringBuilder();
            var section = 0;
            for (var line : BrowserFixtures.CHROME_OFFER.split("\r\n")) {
                if (line.startsWith("m=")) {
                    section++;
                }
                if (section == 2 && line.startsWith("a=ice-")) {
                    continue;
                }
                withoutVideoCredentials.append(line).append("\r\n");
            }
            var b = peer();
            assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(
                    JsepDescription.offer(withoutVideoCredentials.toString())));
        }
    }

    @Nested
    @DisplayName("remote description checks")
    class Validation {
        @Test
        @DisplayName("answers a section keyed by SDES with port 0")
        void sdesOffer() {
            var sdp = sdes(BrowserFixtures.CHROME_OFFER.replaceFirst("m=video 9 UDP/TLS/RTP/SAVPF",
                    "m=video 9 RTP/SAVP"), "1");
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(sdp));
            var answer = parse(b.pc().createAnswer());
            assertEquals(0, answer.media().get(1).port());
            assertEquals("RTP/SAVP", answer.media().get(1).protocol());
            assertFalse(answer.bundleGroups().getFirst().mids().contains("1"));
        }

        @Test
        @DisplayName("refuses an answer that accepts a section with another RTP profile")
        void sdesAnswer() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer().sdp().replace("UDP/TLS/RTP/SAVPF", "RTP/SAVPF");
            assertThrows(OperationErrorException.class,
                    () -> a.pc().setRemoteDescription(JsepDescription.answer(answer)));
            assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
        }

        @Test
        @DisplayName("refuses an extmap id naming two extensions")
        void duplicateExtensionIds() {
            var sdp = BrowserFixtures.CHROME_OFFER.replace(
                    "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\na=extmap:3",
                    "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n"
                            + "a=extmap:2 urn:ietf:params:rtp-hdrext:toffset\r\na=extmap:3");
            assertNotEquals(BrowserFixtures.CHROME_OFFER, sdp);
            assertThrows(OperationErrorException.class,
                    () -> peer().pc().setRemoteDescription(JsepDescription.offer(sdp)));
        }

        @Test
        @DisplayName("refuses a payload type outside 0..127")
        void payloadTypeRange() {
            var sdp = BrowserFixtures.CHROME_OFFER.replace("m=audio 9 UDP/TLS/RTP/SAVPF 111 ",
                    "m=audio 9 UDP/TLS/RTP/SAVPF 200 111 ");
            assertNotEquals(BrowserFixtures.CHROME_OFFER, sdp);
            assertThrows(OperationErrorException.class,
                    () -> peer().pc().setRemoteDescription(JsepDescription.offer(sdp)));
        }

        @Test
        @DisplayName("refuses fingerprints that all use an unsupported hash, and accepts one supported among them")
        void fingerprintHashes() {
            var md2 = BrowserFixtures.CHROME_OFFER.replace("a=fingerprint:sha-256 " + BrowserFixtures.FINGERPRINT,
                    "a=fingerprint:md2 " + BrowserFixtures.FINGERPRINT.substring(0, 47));
            assertThrows(OperationErrorException.class,
                    () -> peer().pc().setRemoteDescription(JsepDescription.offer(md2)));
            var both = BrowserFixtures.CHROME_OFFER.replace("a=fingerprint:sha-256 " + BrowserFixtures.FINGERPRINT,
                    "a=fingerprint:md2 " + BrowserFixtures.FINGERPRINT.substring(0, 47) + "\r\na=fingerprint:sha-256 "
                            + BrowserFixtures.FINGERPRINT);
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(both));
            assertEquals(SignalingState.HAVE_REMOTE_OFFER, b.pc().signalingState());
        }
    }

    @Nested
    @DisplayName("tls-id and DTLS restarts")
    class TlsId {
        @Test
        @DisplayName("writes one stable tls-id per transport in offers and answers")
        void written() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            var ids = new ArrayList<String>();
            for (var section : parse(offer).media()) {
                ids.addAll(section.attributes("tls-id"));
            }
            assertEquals(2, ids.size());
            assertNotEquals(ids.getFirst(), ids.get(1), "each section that may run alone has its own tls-id");
            assertTrue(ids.getFirst().length() >= 20);
            assertEquals(ids, List.of(attributes(a.pc().createOffer(), 0, "tls-id").getFirst(),
                    attributes(a.pc().createOffer(), 1, "tls-id").getFirst()));
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            assertEquals(1, attributes(answer, 0, "tls-id").size());
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            var transport = a.backend().last().transports().getFirst();
            assertEquals(ids.getFirst(), transport.localTlsId());
            assertEquals(java.util.Optional.of(attributes(answer, 0, "tls-id").getFirst()), transport.remoteTlsId());
            assertFalse(transport.dtlsRestart());
            a.pc().restartIce();
            negotiate(a, b);
            assertFalse(a.backend().last().transports().getFirst().dtlsRestart(), "an ICE restart keeps DTLS");
            assertEquals(ids.getFirst(), a.backend().last().transports().getFirst().localTlsId());
        }

        @Test
        @DisplayName("flags a DTLS restart and answers with a new tls-id when the offerer changes its tls-id")
        void remoteRestart() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var before = b.backend().last().transports().getFirst();
            var offer = a.pc().createOffer();
            var oldId = attributes(offer, 0, "tls-id").getFirst();
            var restarted = JsepDescription.offer(offer.sdp().replace("a=tls-id:" + oldId,
                    "a=tls-id:abcdefghijklmnopqrstuvwxyz012345"));
            b.pc().setRemoteDescription(restarted);
            var answer = b.pc().createAnswer();
            assertNotEquals(before.localTlsId(), attributes(answer, 0, "tls-id").getFirst());
            b.pc().setLocalDescription(answer);
            var after = b.backend().last().transports().getFirst();
            assertTrue(after.dtlsRestart());
            assertNotEquals(before.localTlsId(), after.localTlsId());
        }

        @Test
        @DisplayName("answers passive to a re-offer that takes the active role this side held, and becomes the server")
        void roleSwap() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            assertEquals(com.github.auties00.parley.dtls.DtlsRole.CLIENT,
                    b.backend().last().transports().getFirst().dtlsRole());
            var offer = a.pc().createOffer();
            var oldId = attributes(offer, 0, "tls-id").getFirst();
            var swapped = JsepDescription.offer(offer.sdp().replace("a=setup:actpass", "a=setup:active")
                    .replace("a=tls-id:" + oldId, "a=tls-id:abcdefghijklmnopqrstuvwxyz012345"));
            b.pc().setRemoteDescription(swapped);
            var answer = b.pc().createAnswer();
            assertEquals(List.of("passive"), attributes(answer, 0, "setup"));
            b.pc().setLocalDescription(answer);
            var after = b.backend().last().transports().getFirst();
            assertEquals(com.github.auties00.parley.dtls.DtlsRole.SERVER, after.dtlsRole());
            assertTrue(after.dtlsRestart());
        }

        @org.junit.jupiter.params.ParameterizedTest(name = "tls-id removed: {0}")
        @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
        @DisplayName("answers a re-offer that swaps the DTLS role alone with a new tls-id, written only when the offer has one")
        void roleSwapAlone(boolean dropTlsId) {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var before = b.backend().last().transports().getFirst();
            assertEquals(com.github.auties00.parley.dtls.DtlsRole.CLIENT, before.dtlsRole());
            var sdp = a.pc().createOffer().sdp().replace("a=setup:actpass", "a=setup:active");
            if (dropTlsId) {
                sdp = sdp.replaceAll("a=tls-id:[^\r\n]*\r\n", "");
            }
            b.pc().setRemoteDescription(JsepDescription.offer(sdp));
            var answer = b.pc().createAnswer();
            assertEquals(List.of("passive"), attributes(answer, 0, "setup"));
            if (dropTlsId) {
                assertEquals(List.of(), attributes(answer, 0, "tls-id"),
                        "an offer without tls-id is answered without one (RFC 8842 section 5.3)");
            } else {
                assertNotEquals(before.localTlsId(), attributes(answer, 0, "tls-id").getFirst(),
                        "a new association needs a new tls-id (RFC 8842 section 5)");
            }
            b.pc().setLocalDescription(answer);
            var after = b.backend().last().transports().getFirst();
            assertEquals(com.github.auties00.parley.dtls.DtlsRole.SERVER, after.dtlsRole());
            assertTrue(after.dtlsRestart());
            assertNotEquals(before.localTlsId(), after.localTlsId());
        }

        @Test
        @DisplayName("answers active to a re-offer that takes the passive role this side held, and keeps actpass re-offers on the established role")
        void roleSwapBack() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var first = a.pc().createOffer();
            a.pc().setLocalDescription(first);
            b.pc().setRemoteDescription(JsepDescription.offer(first.sdp().replace("a=setup:actpass", "a=setup:active")));
            var firstAnswer = b.pc().createAnswer();
            assertEquals(List.of("passive"), attributes(firstAnswer, 0, "setup"));
            b.pc().setLocalDescription(firstAnswer);
            assertEquals(com.github.auties00.parley.dtls.DtlsRole.SERVER,
                    b.backend().last().transports().getFirst().dtlsRole());
            b.pc().setRemoteDescription(JsepDescription.offer(a.pc().createOffer().sdp()));
            assertEquals(List.of("passive"), attributes(b.pc().createAnswer(), 0, "setup"),
                    "an actpass re-offer keeps the established role");
            b.pc().setRemoteDescription(JsepDescription.rollback());
            var offer = a.pc().createOffer();
            var oldId = attributes(offer, 0, "tls-id").getFirst();
            b.pc().setRemoteDescription(JsepDescription.offer(offer.sdp().replace("a=setup:actpass", "a=setup:passive")
                    .replace("a=tls-id:" + oldId, "a=tls-id:abcdefghijklmnopqrstuvwxyz012345")));
            var answer = b.pc().createAnswer();
            assertEquals(List.of("active"), attributes(answer, 0, "setup"));
            b.pc().setLocalDescription(answer);
            assertEquals(com.github.auties00.parley.dtls.DtlsRole.CLIENT,
                    b.backend().last().transports().getFirst().dtlsRole());
        }

        @Test
        @DisplayName("flags a DTLS restart when the answerer changes its fingerprint")
        void fingerprintChange() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            negotiate(a, b);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var other = SdpAttribute.Fingerprint.of("sha-256", new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                    13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32});
            a.pc().setRemoteDescription(JsepDescription.answer(answer.sdp().replace(
                    FakeBackend.FINGERPRINT.toLine().value(), other.toLine().value())));
            assertTrue(a.backend().last().transports().getFirst().dtlsRestart());
        }
    }

    @Nested
    @DisplayName("cryptex and congestion control feedback")
    class SectionFlags {
        @Test
        @DisplayName("offers cryptex and ack ccfb, and the answer echoes them")
        void echoed() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            var offer = a.pc().createOffer();
            assertTrue(parse(offer).media().getFirst().hasAttribute("cryptex"));
            assertTrue(attributes(offer, 0, "rtcp-fb").contains("* ack ccfb"));
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            assertTrue(parse(answer).media().getFirst().hasAttribute("cryptex"));
            assertTrue(attributes(answer, 0, "rtcp-fb").contains("* ack ccfb"));
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            for (var media : List.of(a.backend().last().media().getFirst(), b.backend().last().media().getFirst())) {
                assertTrue(media.cryptex());
                assertTrue(media.congestionControlFeedback());
                media.codecs().forEach(codec -> assertFalse(codec.feedback().contains(CodecCatalog.CCFB)));
            }
        }

        @Test
        @DisplayName("negotiates neither when the offer omits them")
        void omitted() {
            var b = peer();
            b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_OFFER));
            var answer = b.pc().createAnswer();
            assertFalse(parse(answer).media().getFirst().hasAttribute("cryptex"));
            assertFalse(attributes(answer, 0, "rtcp-fb").contains("* ack ccfb"));
            b.pc().setLocalDescription(answer);
            var media = b.backend().last().media().getFirst();
            assertFalse(media.cryptex());
            assertFalse(media.congestionControlFeedback());
        }

        @Test
        @DisplayName("negotiates ack ccfb that an answer writes once per payload type, as Chrome does")
        void perPayloadTypeAnswer() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(JsepDescription.answer(perPayloadType(answer.sdp())));
            assertTrue(a.backend().last().media().getFirst().congestionControlFeedback());
        }

        @Test
        @DisplayName("answers and negotiates ack ccfb that an offer writes once per payload type, as Chrome does")
        void perPayloadTypeOffer() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(JsepDescription.offer(perPayloadType(offer.sdp())));
            var answer = b.pc().createAnswer();
            assertTrue(attributes(answer, 0, "rtcp-fb").contains("* ack ccfb"));
            b.pc().setLocalDescription(answer);
            assertTrue(b.backend().last().media().getFirst().congestionControlFeedback());
        }

        @Test
        @DisplayName("ignores ack ccfb written for a payload type the section does not list")
        void foreignPayloadType() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(JsepDescription.offer(offer.sdp()
                    .replace("a=rtcp-fb:* ack ccfb\r\n", "a=rtcp-fb:0 ack ccfb\r\n")));
            var answer = b.pc().createAnswer();
            assertFalse(attributes(answer, 0, "rtcp-fb").contains("* ack ccfb"));
        }

        @Test
        @DisplayName("answers ack ccfb alone when the offer also lists transport-cc and goog-remb, on every re-offer")
        void oneMechanism() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            for (var round = 0; round < 2; round++) {
                var offer = a.pc().createOffer();
                assertTrue(attributes(offer, 1, "rtcp-fb").stream().anyMatch(line -> line.endsWith(" goog-remb")));
                assertTrue(attributes(offer, 1, "rtcp-fb").stream().anyMatch(line -> line.endsWith(" transport-cc")));
                assertTrue(attributes(offer, 1, "rtcp-fb").contains("* ack ccfb"));
                a.pc().setLocalDescription(offer);
                b.pc().setRemoteDescription(offer);
                var answer = b.pc().createAnswer();
                for (var section = 0; section < 2; section++) {
                    var feedback = attributes(answer, section, "rtcp-fb");
                    assertTrue(feedback.contains("* ack ccfb"), "section " + section + ": " + feedback);
                    assertTrue(feedback.stream().noneMatch(line -> line.endsWith(" transport-cc")
                            || line.endsWith(" goog-remb")), "section " + section + ": " + feedback);
                    assertTrue(attributes(answer, section, "extmap").stream().noneMatch(line -> line.endsWith(
                            CodecCatalog.TRANSPORT_WIDE_CC.toString())), "the transport-wide sequence number");
                }
                assertTrue(attributes(answer, 1, "rtcp-fb").stream().anyMatch(line -> line.endsWith(" nack pli")),
                        "the other feedback stays");
                b.pc().setLocalDescription(answer);
                a.pc().setRemoteDescription(answer);
                for (var peer : List.of(a, b)) {
                    for (var media : peer.backend().last().media()) {
                        assertTrue(media.congestionControlFeedback());
                        media.codecs().forEach(codec -> assertTrue(codec.feedback().stream().noneMatch(
                                fb -> fb.type().equals("transport-cc") || fb.type().equals("goog-remb")),
                                "negotiated feedback: " + codec.feedback()));
                        assertFalse(media.extensions().containsValue(CodecCatalog.TRANSPORT_WIDE_CC));
                    }
                }
            }
        }

        @Test
        @DisplayName("answers transport-cc without goog-remb when the offer lists both and no ack ccfb")
        void transportCcOverRemb() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.video("cam"), List.of());
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(JsepDescription.offer(offer.sdp().replace("a=rtcp-fb:* ack ccfb\r\n", "")));
            var answer = b.pc().createAnswer();
            var feedback = attributes(answer, 0, "rtcp-fb");
            assertTrue(feedback.stream().anyMatch(line -> line.endsWith(" transport-cc")), feedback.toString());
            assertTrue(feedback.stream().noneMatch(line -> line.endsWith(" goog-remb")), feedback.toString());
            assertTrue(attributes(answer, 0, "extmap").stream().anyMatch(line -> line.endsWith(
                    CodecCatalog.TRANSPORT_WIDE_CC.toString())), "transport-cc needs its sequence number");
            b.pc().setLocalDescription(answer);
            b.backend().last().media().getFirst().codecs().forEach(codec -> {
                assertTrue(codec.feedback().contains(CodecCatalog.fb("transport-cc", null)));
                assertFalse(codec.feedback().contains(CodecCatalog.fb("goog-remb", null)));
            });
        }
    }

    /// {@return `sdp` with each `a=rtcp-fb:* ack ccfb` replaced by one line per format of its section, and without
    /// transport-wide feedback, the feedback a Chrome that negotiates RFC 8888 writes}
    private static String perPayloadType(String sdp) {
        var result = new StringBuilder();
        var formats = List.<String>of();
        for (var line : sdp.split("\r\n")) {
            if (line.startsWith("m=")) {
                var tokens = line.split(" ");
                formats = List.of(tokens).subList(3, tokens.length);
            }
            if (line.equals("a=rtcp-fb:* ack ccfb")) {
                formats.forEach(format -> result.append("a=rtcp-fb:").append(format).append(" ack ccfb\r\n"));
            } else if (!line.endsWith(" transport-cc")) {
                result.append(line).append("\r\n");
            }
        }
        return result.toString();
    }

    @Nested
    @DisplayName("header extensions per transceiver")
    class HeaderExtensions {
        @Test
        @DisplayName("offers what headerExtensionsToNegotiate lists, in its directions, and reports the outcome")
        void negotiated() {
            var a = peer();
            var b = peer();
            var transceiver = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var extensions = transceiver.headerExtensionsToNegotiate();
            assertTrue(extensions.stream().allMatch(extension -> extension.direction() == TransceiverDirection.SENDRECV));
            assertFalse(extensions.stream().anyMatch(extension -> extension.uri().equals(CodecCatalog.RTP_STREAM_ID)));
            var edited = new ArrayList<RtpHeaderExtensionCapability>();
            for (var extension : extensions) {
                if (extension.uri().equals(CodecCatalog.AUDIO_LEVEL)) {
                    edited.add(extension.withDirection(TransceiverDirection.STOPPED));
                } else if (extension.uri().equals(CodecCatalog.ABS_SEND_TIME)) {
                    edited.add(extension.withDirection(TransceiverDirection.SENDONLY));
                } else {
                    edited.add(extension);
                }
            }
            transceiver.setHeaderExtensionsToNegotiate(edited);
            assertEquals(edited, transceiver.headerExtensionsToNegotiate());
            assertTrue(transceiver.negotiatedHeaderExtensions().stream()
                    .allMatch(extension -> extension.direction() == TransceiverDirection.STOPPED));
            var offer = a.pc().createOffer();
            var extmaps = parse(offer).media().getFirst().attributes(SdpAttribute.Extmap.class);
            assertFalse(extmaps.stream().anyMatch(extmap -> extmap.uri().equals(CodecCatalog.AUDIO_LEVEL)));
            var absSendTime = extmaps.stream().filter(extmap -> extmap.uri().equals(CodecCatalog.ABS_SEND_TIME))
                    .findFirst().orElseThrow();
            assertEquals(java.util.Optional.of(com.github.auties00.parley.sdp.MediaDirection.SENDONLY),
                    absSendTime.direction());
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            var answered = parse(answer).media().getFirst().attributes(SdpAttribute.Extmap.class);
            assertEquals(java.util.Optional.of(com.github.auties00.parley.sdp.MediaDirection.RECVONLY),
                    answered.stream().filter(extmap -> extmap.uri().equals(CodecCatalog.ABS_SEND_TIME))
                            .findFirst().orElseThrow().direction());
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            var outcome = transceiver.negotiatedHeaderExtensions();
            assertEquals(TransceiverDirection.STOPPED, outcome.stream()
                    .filter(extension -> extension.uri().equals(CodecCatalog.AUDIO_LEVEL)).findFirst().orElseThrow()
                    .direction());
            assertEquals(TransceiverDirection.SENDONLY, outcome.stream()
                    .filter(extension -> extension.uri().equals(CodecCatalog.ABS_SEND_TIME)).findFirst().orElseThrow()
                    .direction());
            assertEquals(TransceiverDirection.SENDRECV, outcome.stream()
                    .filter(extension -> extension.uri().equals(CodecCatalog.MID)).findFirst().orElseThrow()
                    .direction());
        }

        @Test
        @DisplayName("keeps the negotiated ids and never gives one id two extensions after a glare rollback")
        void glareKeepsIds() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            a.pc().createDataChannel("a");
            b.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            a.pc().setLocalDescription();
            var offer = b.pc().setLocalDescription();
            // a is polite: the remote offer rolls its own back
            a.pc().setRemoteDescription(offer);
            b.pc().setRemoteDescription(a.pc().setLocalDescription());
            var negotiated = extensionIds(parse(offer).media().getFirst());
            var renegotiation = a.pc().setLocalDescription();
            for (var section : parse(renegotiation).media()) {
                var ids = new java.util.HashMap<Integer, URI>();
                for (var extmap : section.attributes(SdpAttribute.Extmap.class)) {
                    var other = ids.put(extmap.id(), extmap.uri());
                    assertTrue(other == null, "id " + extmap.id() + " names " + other + " and " + extmap.uri());
                }
            }
            assertEquals(negotiated, extensionIds(parse(renegotiation).media().getFirst()),
                    "the ids negotiated for the video section");
            b.pc().setRemoteDescription(renegotiation);
            a.pc().setRemoteDescription(b.pc().setLocalDescription());
        }

        @Test
        @DisplayName("lets streams mix the extension forms only when both sides wrote a=extmap-allow-mixed")
        void allowMixed() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            negotiate(a, b);
            assertTrue(a.backend().last().media().getFirst().extmapAllowMixed());
            assertTrue(b.backend().last().media().getFirst().extmapAllowMixed());
            var c = peer();
            var d = peer();
            c.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = c.pc().createOffer();
            c.pc().setLocalDescription(offer);
            d.pc().setRemoteDescription(JsepDescription.offer(edit(offer.sdp(),
                    line -> line.equals("a=extmap-allow-mixed") ? null : line)));
            var answer = d.pc().createAnswer();
            assertFalse(answer.sdp().contains("a=extmap-allow-mixed"));
            d.pc().setLocalDescription(answer);
            c.pc().setRemoteDescription(answer);
            assertFalse(c.backend().last().media().getFirst().extmapAllowMixed());
            assertFalse(d.backend().last().media().getFirst().extmapAllowMixed());
        }

        @Test
        @DisplayName("an offer created and never applied allocates no id")
        void discardedOffer() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            b.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            a.pc().createOffer();
            var offer = b.pc().setLocalDescription();
            a.pc().setRemoteDescription(offer);
            b.pc().setRemoteDescription(a.pc().setLocalDescription());
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var renegotiation = a.pc().setLocalDescription();
            var video = extensionIds(parse(renegotiation).media().getFirst());
            assertEquals(extensionIds(parse(offer).media().getFirst()), video);
            var audio = extensionIds(parse(renegotiation).media().get(1));
            audio.forEach((uri, id) -> {
                var owner = video.entrySet().stream().filter(entry -> entry.getValue().equals(id)).findFirst();
                owner.ifPresent(entry -> assertEquals(entry.getKey(), uri, "id " + id + " in the BUNDLE group"));
            });
            b.pc().setRemoteDescription(renegotiation);
            a.pc().setRemoteDescription(b.pc().setLocalDescription());
        }

        @Test
        @DisplayName("refuses a list that is not the current one with other directions, stopping sdes:mid, and a stopped transceiver")
        void refused() {
            var transceiver = peer().pc().addTransceiver(MediaKind.VIDEO,
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            var current = transceiver.headerExtensionsToNegotiate();
            var mid = new RtpHeaderExtensionCapability(CodecCatalog.MID);
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setHeaderExtensionsToNegotiate(List.of(mid)), "a partial list");
            var reordered = new ArrayList<>(current);
            java.util.Collections.swap(reordered, 0, 1);
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setHeaderExtensionsToNegotiate(reordered), "a reordered list");
            var unknown = new ArrayList<>(current);
            unknown.set(0, new RtpHeaderExtensionCapability(URI.create("urn:example:unknown")));
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setHeaderExtensionsToNegotiate(unknown), "an unknown extension");
            var stoppedMid = new ArrayList<RtpHeaderExtensionCapability>();
            current.forEach(extension -> stoppedMid.add(extension.uri().equals(CodecCatalog.MID)
                    ? extension.withDirection(TransceiverDirection.STOPPED) : extension));
            assertThrows(InvalidModificationException.class,
                    () -> transceiver.setHeaderExtensionsToNegotiate(stoppedMid));
            var stopped = new ArrayList<RtpHeaderExtensionCapability>();
            current.forEach(extension -> stopped.add(extension.uri().equals(CodecCatalog.MID) ? extension
                    : extension.withDirection(TransceiverDirection.STOPPED)));
            transceiver.setHeaderExtensionsToNegotiate(stopped);
            assertEquals(1, transceiver.headerExtensionsToNegotiate().stream()
                    .filter(extension -> extension.direction() != TransceiverDirection.STOPPED).count());
            transceiver.stop();
            assertThrows(InvalidStateException.class,
                    () -> transceiver.setHeaderExtensionsToNegotiate(stopped), "a stopping transceiver");
        }
    }

    @Nested
    @DisplayName("bitrate caps")
    class Bitrates {
        /// {@return a remote offer with `line` written after the `c=` line of its section `index`}
        static String withBandwidth(int index, String line) {
            var section = new int[1];
            return edit(BrowserFixtures.CHROME_OFFER, text -> {
                if (text.startsWith("m=")) {
                    section[0]++;
                }
                return section[0] == index + 1 && text.startsWith("c=") ? text + "\r\n" + line : text;
            });
        }

        /// {@return the cap of the `kind` section the answerer negotiates against `offer`}
        static OptionalLong cap(String offer, MediaKind kind) {
            var b = peer();
            b.pc().addTrack(LocalTrack.video("cam"), List.of());
            b.pc().addTrack(LocalTrack.audio("mic"), List.of());
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            b.pc().setLocalDescription(b.pc().createAnswer());
            return b.backend().last().media().stream().filter(media -> media.kind() == kind)
                    .findFirst().orElseThrow().maxBitrate();
        }

        @Test
        @DisplayName("takes TIAS as is, converts AS to a payload rate, and falls back to the session level")
        void conversions() {
            assertEquals(OptionalLong.of(500_000), cap(withBandwidth(1, "b=TIAS:500000"), MediaKind.VIDEO));
            var as = 1_000_000L;
            var packets = Math.ceilDiv(as, JsepEngine.VIDEO_PACKET_BYTES * 8L);
            assertEquals(OptionalLong.of(as - packets * JsepEngine.PACKET_OVERHEAD_BYTES * 8),
                    cap(withBandwidth(1, "b=AS:1000"), MediaKind.VIDEO));
            assertEquals(OptionalLong.of(300_000), cap(withBandwidth(1, "b=AS:2000\r\nb=TIAS:300000"),
                    MediaKind.VIDEO));
            var session = BrowserFixtures.CHROME_OFFER.replace("t=0 0\r\n", "t=0 0\r\nb=TIAS:700000\r\n");
            assertEquals(OptionalLong.of(700_000), cap(session, MediaKind.VIDEO));
            assertEquals(OptionalLong.of(700_000), cap(session, MediaKind.AUDIO));
            assertEquals(OptionalLong.empty(), cap(BrowserFixtures.CHROME_OFFER, MediaKind.VIDEO));
            assertEquals(OptionalLong.of(64_000 - JsepEngine.AUDIO_PACKETS_PER_SECOND
                    * JsepEngine.PACKET_OVERHEAD_BYTES * 8), cap(withBandwidth(0, "b=AS:64"), MediaKind.AUDIO));
            assertEquals(OptionalLong.of(10_000), cap(withBandwidth(0, "b=AS:20"), MediaKind.AUDIO),
                    "the overhead never takes more than half of a small cap");
        }

        @Test
        @DisplayName("writes the receive cap as b=TIAS, which the peer applies to what it sends")
        void receiveCap() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                    .direction(TransceiverDirection.RECVONLY).receiveBitrateCap(800_000).build());
            var offer = a.pc().createOffer();
            assertTrue(parse(offer).media().getFirst().lines().contains(new SdpLine('b', "TIAS:800000")));
            a.pc().setLocalDescription(offer);
            b.pc().addTrack(LocalTrack.video("cam"), List.of());
            b.pc().setRemoteDescription(offer);
            b.pc().setLocalDescription(b.pc().createAnswer());
            assertEquals(OptionalLong.of(800_000), b.backend().last().media().getFirst().maxBitrate());
            assertThrows(IllegalArgumentException.class, () -> TransceiverInit.builder().receiveBitrateCap(0));
        }
    }

    @Test
    @DisplayName("keeps a remote track mode and a receive cap on the transceiver options")
    void transceiverInit() {
        var init = TransceiverInit.builder().remoteTrackMode(RemoteTrackMode.RAW_PACKETS)
                .receiveBitrateCap(64_000).build();
        assertEquals(java.util.Optional.of(RemoteTrackMode.RAW_PACKETS), init.remoteTrackMode());
        assertEquals(OptionalLong.of(64_000), init.receiveBitrateCap());
        var defaults = TransceiverInit.of(TransceiverDirection.SENDONLY);
        assertTrue(defaults.remoteTrackMode().isEmpty());
        assertTrue(defaults.receiveBitrateCap().isEmpty());
        var transceiver = peer().pc().addTransceiver(MediaKind.AUDIO, init);
        assertEquals(java.util.Optional.of(RemoteTrackMode.RAW_PACKETS), transceiver.remoteTrackMode());
    }

    @Nested
    @DisplayName("video repair formats")
    class RepairFormats {
        @Test
        @DisplayName("negotiate the RTX format of RED, which carries the retransmissions of RED-wrapped packets")
        void redRetransmission() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            negotiate(a, b);
            for (var peer : List.of(a, b)) {
                var media = peer.backend().last().media().getFirst();
                var red = media.redPayloadType().orElseThrow();
                var rtx = media.redRtxPayloadType().orElseThrow();
                var answer = peer == a ? a.pc().remoteDescription() : b.pc().localDescription();
                var fmtp = parse(answer.orElseThrow()).media().getFirst().attributes(SdpAttribute.Fmtp.class)
                        .stream().filter(line -> line.payloadType() == rtx).findFirst().orElseThrow();
                assertEquals("apt=" + red, fmtp.parameters(), "the RTX format repairs RED");
                assertTrue(media.codecs().stream().allMatch(entry -> entry.rtxPayloadType().isEmpty()
                        || entry.rtxPayloadType().getAsInt() != rtx), "RED's RTX repairs no media codec");
            }
        }
    }

    /// {@return the media section of a description by index, for readability}
    static MediaDescription section(SessionDescription description, int index) {
        return description.media().get(index);
    }

    @Test
    @DisplayName("offers no toffset by default, which Parley never writes, so every default extension gets a one-byte id")
    void noTransmissionOffset() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var offer = a.pc().createOffer();
        assertFalse(offer.sdp().contains("toffset"), offer.sdp());
        for (var section : parse(offer).media()) {
            for (var extmap : section.attributes(SdpAttribute.Extmap.class)) {
                assertTrue(extmap.id() <= 14, "a=extmap:" + extmap.id() + " " + extmap.uri());
            }
        }
    }
}
