package com.github.auties00.parley.peer;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SdpFormatException;
import com.github.auties00.parley.sdp.SessionDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.stream.Collectors;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Offers and answers at the edges of RFC 8285, RFC 9429 and the webrtc-pc algorithms: extended-range header
/// extension ids, the error type of a description without RTCP multiplexing, which transceiver an offered section
/// takes, session-level directions in an answer, `removeTrack` on a removed transceiver, and a configuration with no
/// codec of a kind.
@DisplayName("JSEP conformance")
class JsepConformanceTest {
    private static final URI MID = URI.create("urn:ietf:params:rtp-hdrext:sdes:mid");

    /// {@return the extmap lines of every media section of a description}
    private static List<SdpAttribute.Extmap> extmaps(SessionDescription description) {
        return description.media().stream().flatMap(section -> section.attributes(SdpAttribute.Extmap.class).stream())
                .toList();
    }

    @Nested
    @DisplayName("extended-range header extension ids")
    class ExtendedRange {
        @Test
        @DisplayName("remaps an offered extended-range id to a free valid-range id in the answer and the media wiring")
        void remapped() throws SdpFormatException {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            a.pc().addTrack(LocalTrack.video("cam"));
            var offer = BrowserFixtures.CHROME_OFFER.replace("a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
                    "a=extmap:4096 urn:ietf:params:rtp-hdrext:sdes:mid");
            a.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = a.pc().createAnswer();
            a.pc().setLocalDescription(answer);
            var parsed = parse(answer);
            var mids = extmaps(parsed).stream().filter(extmap -> extmap.uri().equals(MID)).toList();
            assertEquals(2, mids.size(), "both sections answer sdes:mid: " + answer.sdp());
            assertTrue(mids.stream().allMatch(extmap -> extmap.id() >= 1 && extmap.id() <= 14),
                    "at a one-byte id: " + mids);
            assertEquals(1, mids.stream().map(SdpAttribute.Extmap::id).distinct().count(), "one id across BUNDLE");
            var offered = new java.util.HashSet<Integer>();
            extmaps(SessionDescription.parse(offer)).forEach(extmap -> offered.add(extmap.id()));
            assertFalse(offered.contains(mids.getFirst().id()), "an id the offer does not use");
            for (var media : a.backend().last().media()) {
                assertTrue(media.extensions().keySet().stream().allMatch(id -> id >= 1 && id <= 255),
                        "negotiated " + media.extensions());
                assertTrue(media.extensions().containsValue(MID));
                assertDoesNotThrow(() -> HeaderExtensionMap.of(media.extensions()));
            }
        }

        @Test
        @DisplayName("accepts several offered alternatives at one extended-range id and answers at most one")
        void alternatives() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            a.pc().addTrack(LocalTrack.video("cam"));
            var offer = BrowserFixtures.CHROME_OFFER.replace("a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
                    "a=extmap:4096 urn:x:unknown\r\na=extmap:4096 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
                            + "a=extmap:4096 urn:ietf:params:rtp-hdrext:toffset");
            a.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = parse(a.pc().createAnswer());
            for (var section : answer.media().subList(0, 2)) {
                var uris = section.attributes(SdpAttribute.Extmap.class).stream().map(SdpAttribute.Extmap::uri)
                        .toList();
                assertTrue(uris.contains(MID), "the supported alternative is selected: " + uris);
                assertFalse(uris.contains(URI.create("urn:x:unknown")));
                assertTrue(section.attributes(SdpAttribute.Extmap.class).stream()
                        .allMatch(extmap -> extmap.id() <= 255));
                var ids = section.attributes(SdpAttribute.Extmap.class).stream().map(SdpAttribute.Extmap::id)
                        .toList();
                assertEquals(ids.size(), ids.stream().distinct().count(), "one extension per id: " + ids);
            }
        }

        @Test
        @DisplayName("answers an extension offered at two extended-range ids once")
        void twoExtendedIds() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            a.pc().addTrack(LocalTrack.video("cam"));
            var offer = BrowserFixtures.CHROME_OFFER.replace("a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
                    "a=extmap:4096 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
                            + "a=extmap:4097 urn:ietf:params:rtp-hdrext:sdes:mid");
            a.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = parse(a.pc().createAnswer());
            for (var section : answer.media().subList(0, 2)) {
                assertEquals(1, section.attributes(SdpAttribute.Extmap.class).stream()
                        .filter(extmap -> extmap.uri().equals(MID)).count(), section.toString());
            }
        }

        @Test
        @DisplayName("leaves out of the wiring an extension a remote answer keeps on an extended-range id")
        void answerFiltered() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var id = extmaps(parse(answer)).stream().filter(extmap -> extmap.uri().equals(MID)).findFirst()
                    .orElseThrow().id();
            var edited = answer.sdp().replace("a=extmap:" + id + " " + MID, "a=extmap:4100 " + MID);
            a.pc().setRemoteDescription(JsepDescription.answer(edited));
            var media = a.backend().last().media().getFirst();
            assertFalse(media.extensions().containsKey(4100));
            assertFalse(media.extensions().containsValue(MID));
            assertDoesNotThrow(() -> HeaderExtensionMap.of(media.extensions()));
        }

        @Test
        @DisplayName("answers every random mix of valid and extended ids with valid ids only")
        void fuzz() {
            var random = FuzzInputs.random(8285);
            var known = List.of(MID, URI.create("urn:ietf:params:rtp-hdrext:ssrc-audio-level"),
                    URI.create("http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"),
                    URI.create("http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"),
                    URI.create("urn:ietf:params:rtp-hdrext:toffset"), URI.create("urn:x:unknown"));
            for (var round = 0; round < FuzzInputs.iterations(300); round++) {
                var allowMixed = random.nextBoolean();
                var lines = new StringBuilder();
                var taken = new HashMap<Integer, URI>();
                for (var uri : known) {
                    if (random.nextInt(4) == 0) {
                        continue;
                    }
                    int id;
                    if (random.nextBoolean()) {
                        id = 4096 + random.nextInt(4);
                    } else {
                        do {
                            id = 1 + random.nextInt(allowMixed && random.nextBoolean() ? 255 : 14);
                        } while (id == 15 || taken.containsKey(id));
                        taken.put(id, uri);
                    }
                    lines.append("a=extmap:").append(id).append(' ').append(uri).append("\r\n");
                }
                var section0 = BrowserFixtures.CHROME_OFFER.lines()
                        .filter(line -> !line.startsWith("a=extmap:"))
                        .collect(Collectors.joining("\r\n", "", "\r\n"))
                        .replace("a=mid:0\r\n", "a=mid:0\r\n" + lines)
                        .replace("a=mid:1\r\n", "a=mid:1\r\n" + lines);
                var offer = allowMixed ? section0 : section0.replace("a=extmap-allow-mixed\r\n", "");
                var a = peer();
                a.pc().addTrack(LocalTrack.audio("mic"));
                a.pc().addTrack(LocalTrack.video("cam"));
                a.pc().setRemoteDescription(JsepDescription.offer(offer));
                var answer = a.pc().createAnswer();
                a.pc().setLocalDescription(answer);
                var answered = parse(answer);
                var byUri = new HashMap<URI, Integer>();
                for (var extmap : extmaps(answered)) {
                    assertTrue(extmap.id() >= 1 && extmap.id() <= (allowMixed ? 255 : 14),
                            "id " + extmap.id() + " in " + answer.sdp());
                    var previous = byUri.putIfAbsent(extmap.uri(), extmap.id());
                    assertTrue(previous == null || previous == extmap.id(), "one id per extension across BUNDLE");
                }
                var owners = new HashMap<Integer, URI>();
                for (var extmap : extmaps(answered)) {
                    var owner = owners.putIfAbsent(extmap.id(), extmap.uri());
                    assertTrue(owner == null || owner.equals(extmap.uri()), "one extension per id: " + answer.sdp());
                }
                for (var media : a.backend().last().media()) {
                    assertDoesNotThrow(() -> HeaderExtensionMap.of(media.extensions()));
                }
            }
        }
    }

    @Test
    @DisplayName("refuses a remote description without a=rtcp-mux with InvalidAccessException, as webrtc-pc requires")
    void rtcpMuxRequired() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"));
        var offer = a.pc().createOffer().sdp().replace("a=rtcp-mux\r\n", "");
        assertThrows(InvalidAccessException.class, () -> b.pc().setRemoteDescription(JsepDescription.offer(offer)));
    }

    @Nested
    @DisplayName("association of a remote offer")
    class Association {
        @Test
        @DisplayName("binds an addTrack transceiver only to a section the peer receives on")
        void receivingSectionOnly() {
            var a = peer();
            var b = peer();
            b.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY).build());
            b.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDRECV).build());
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(b, a);
            var mine = a.pc().getTransceivers().stream().filter(transceiver -> transceiver.sender() == sender)
                    .findFirst().orElseThrow();
            assertEquals(java.util.Optional.of("1"), mine.mid(), "the track goes on the sendrecv section");
            assertEquals(java.util.Optional.of(TransceiverDirection.SENDRECV), mine.currentDirection());
            var answer = parse(a.pc().currentLocalDescription().orElseThrow());
            assertEquals(java.util.Optional.of(com.github.auties00.parley.sdp.MediaDirection.RECVONLY),
                    answer.media().get(0).direction());
            assertEquals(java.util.Optional.of(com.github.auties00.parley.sdp.MediaDirection.SENDRECV),
                    answer.media().get(1).direction());
        }

        @Test
        @DisplayName("leaves an addTrack transceiver unassociated by an inactive offered section")
        void inactiveSection() {
            var a = peer();
            var b = peer();
            b.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.builder()
                    .direction(TransceiverDirection.INACTIVE).build());
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(b, a);
            var mine = a.pc().getTransceivers().stream().filter(transceiver -> transceiver.sender() == sender)
                    .findFirst().orElseThrow();
            assertTrue(mine.mid().isEmpty(), "offered again in the next negotiation instead");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"inactive", "sendonly"})
    @DisplayName("negotiates the session-level direction of a remote answer that has no media-level one")
    void sessionLevelAnswerDirection(String direction) {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        var edited = answer.sdp().replaceAll("a=(sendrecv|sendonly|recvonly|inactive)\r\n", "")
                .replaceFirst("t=0 0\r\n", "t=0 0\r\na=" + direction + "\r\n");
        a.pc().setRemoteDescription(JsepDescription.answer(edited));
        var media = a.backend().last().media().getFirst();
        var expected = direction.equals("inactive") ? TransceiverDirection.INACTIVE : TransceiverDirection.RECVONLY;
        assertEquals(expected, media.direction(), "Parley must not send to a peer that declined it");
        assertEquals(java.util.Optional.of(expected), a.pc().getTransceivers().getFirst().currentDirection());
    }

    @Nested
    @DisplayName("removeTrack")
    class RemoveTrack {
        @Test
        @DisplayName("returns silently for a sender whose stopped transceiver a negotiation removed")
        void afterStop() {
            var a = peer();
            var b = peer();
            var sender = a.pc().addTrack(LocalTrack.audio("mic"));
            negotiate(a, b);
            a.pc().getTransceivers().getFirst().stop();
            negotiate(a, b);
            assertTrue(a.pc().getTransceivers().isEmpty());
            assertDoesNotThrow(() -> a.pc().removeTrack(sender));
        }

        @Test
        @DisplayName("returns silently for a sender whose transceiver a rollback removed")
        void afterRollback() {
            var a = peer();
            var b = peer();
            b.pc().addTrack(LocalTrack.audio("mic"));
            a.pc().setRemoteDescription(b.pc().createOffer());
            var transceiver = a.pc().getTransceivers().getFirst();
            var sender = transceiver.sender();
            a.pc().setRemoteDescription(JsepDescription.rollback());
            assertTrue(a.pc().getTransceivers().isEmpty());
            assertDoesNotThrow(() -> a.pc().removeTrack(sender));
        }

        @Test
        @DisplayName("still refuses a sender of another connection")
        void foreign() {
            var a = peer();
            var b = peer();
            var sender = b.pc().addTrack(LocalTrack.audio("mic"));
            assertThrows(InvalidAccessException.class, () -> a.pc().removeTrack(sender));
        }
    }

    @Nested
    @DisplayName("a configuration without a codec of a kind")
    class NoCodec {
        @Test
        @DisplayName("refuses a track or transceiver of that kind instead of offering an m= line with no format")
        void refused() {
            var a = peer(builder -> builder.codecs(List.of(Codec.vp8())));
            assertThrows(OperationErrorException.class, () -> a.pc().addTrack(LocalTrack.audio("mic")));
            assertThrows(OperationErrorException.class, () -> a.pc().addTransceiver(MediaKind.AUDIO));
            assertThrows(OperationErrorException.class, () -> a.pc().addTransceiver(LocalTrack.audio("mic")));
            assertTrue(a.pc().getTransceivers().isEmpty());
            a.pc().addTrack(LocalTrack.video("cam"));
            var offer = parse(a.pc().createOffer());
            assertTrue(offer.media().stream().noneMatch(section -> section.formats().isEmpty()));
        }

        @Test
        @DisplayName("rejects an offered section of that kind with the offered formats")
        void answered() {
            var a = peer(builder -> builder.codecs(List.of(Codec.vp8())));
            var b = peer();
            b.pc().addTrack(LocalTrack.audio("mic"));
            b.pc().addTrack(LocalTrack.video("cam"));
            a.pc().setRemoteDescription(b.pc().createOffer());
            var answer = parse(a.pc().createAnswer());
            assertEquals(0, answer.media().getFirst().port());
            assertFalse(answer.media().getFirst().formats().isEmpty());
        }

        @Test
        @DisplayName("refuses an m= line with no format, which the RFC 8866 grammar forbids")
        void emptyFormats() {
            assertThrows(IllegalArgumentException.class, () -> new MediaDescription("audio", 9, "UDP/TLS/RTP/SAVPF",
                    List.of(), List.of()));
            var random = FuzzInputs.random(8866);
            var media = List.of("audio", "video", "application", "text");
            var protocols = List.of("UDP/TLS/RTP/SAVPF", "RTP/AVP", "UDP/DTLS/SCTP", "x");
            for (var round = 0; round < FuzzInputs.iterations(500); round++) {
                var mline = "m=" + media.get(random.nextInt(media.size())) + " " + random.nextInt(65536) + " "
                        + protocols.get(random.nextInt(protocols.size())) + " ".repeat(random.nextInt(3));
                var sdp = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n" + mline + "\r\na=mid:0\r\n";
                assertThrows(SdpFormatException.class, () -> SessionDescription.parse(sdp), mline);
            }
            var formats = new ArrayList<String>();
            for (var round = 0; round < 200; round++) {
                formats.add(Integer.toString(random.nextInt(128)));
                var sdp = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 RTP/AVP "
                        + String.join(" ", formats) + "\r\n";
                assertDoesNotThrow(() -> assertEquals(formats, SessionDescription.parse(sdp).media().getFirst()
                        .formats()));
            }
        }
    }

    @Nested
    @DisplayName("a mid the sdes:mid header extension cannot carry")
    class UnsendableMid {
        @ParameterizedTest
        @ValueSource(strings = {"x y", "a\u0001b", "a b", "a\uD800b", "\uDC00"})
        @DisplayName("is refused by setRemoteDescription instead of leaving the bundle unwired")
        void refused(String mid) {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"));
            var offer = BrowserFixtures.CHROME_OFFER.replace("a=group:BUNDLE 0 1 2", "a=group:BUNDLE " + mid + " 1 2")
                    .replace("a=mid:0\r\n", "a=mid:" + mid + "\r\n");
            assertTrue(offer.contains("a=mid:" + mid + "\r\n"), "the fixture's first section is a=mid:0");
            assertThrows(OperationErrorException.class,
                    () -> a.pc().setRemoteDescription(JsepDescription.offer(offer)));
        }
    }
}
