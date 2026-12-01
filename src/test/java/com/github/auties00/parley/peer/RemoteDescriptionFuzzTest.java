package com.github.auties00.parley.peer;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Random;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Mutates valid offers and answers at random and applies them as remote descriptions: every failure must be one of
/// the W3C exceptions `setRemoteDescription` documents, and a rejected description must leave the signaling state as
/// it was, so the connection can go on negotiating.
@DisplayName("remote description fuzzing")
class RemoteDescriptionFuzzTest {
    /// Hostile lines inserted at random positions.
    private static final List<String> HOSTILE = List.of(
            "a=rtpmap:999 VP8/90000", "a=rtpmap:96 VP8/0", "a=rtpmap:96", "a=rtpmap:96 /90000", "a=fmtp:96",
            "a=fmtp:300 x=1", "a=mid:", "a=mid:0", "a=mid:x y", "a=ssrc:abc cname:x", "a=ssrc:99999999999 cname:x",
            "a=ssrc-group:FID 1", "a=ssrc-group:FID", "a=group:BUNDLE nonexistent", "a=group:BUNDLE",
            "a=fingerprint:sha-256 zz", "a=fingerprint:md5 00", "a=fingerprint:", "a=setup:bogus", "a=setup:",
            "a=rid:h send pt=999", "a=rid:", "a=rid:h", "a=rid:a b c d", "a=simulcast:send", "a=simulcast:send ~;;",
            "a=simulcast:recv h;l send h", "a=rid:l recv pt=97;max-width=320;max-height=180",
            "a=rid:h recv max-br=0;max-fps=x", "a=rid:h recv max-br=99999999999999999999;max-fps=1.5e9",
            "a=rid:l recv pt=999;depend=h", "a=simulcast:recv h;l", "b=AS:-1", "b=TIAS:99999999999999999999",
            "b=AS:x", "a=extmap:0 urn:x",
            "a=extmap:300 urn:x", "a=extmap:1 not a uri", "a=extmap:1/bogus urn:x", "a=max-message-size:-1",
            "a=max-message-size:x", "a=sctp-port:0", "a=sctp-port:999999", "a=sctp-port:", "a=ice-ufrag:",
            "a=ice-pwd:", "a=ice-ufrag:a b", "a=ice-options:", "a=ice-lite:yes", "a=candidate:",
            "a=candidate:1 1 udp 1 999.1.1.1 1 typ host", "a=candidate:x", "a=end-of-candidates:1", "a=msid:",
            "a=msid:- -", "a=msid:a b c", "a=rtcp:x", "a=rtcp:99999", "a=crypto:1 AES_CM_128_HMAC_SHA1_80",
            "a=crypto:", "a=tls-id:", "a=ice-pacing:x", "a=remote-candidates:1 a", "a=ptime:0", "a=maxptime:-5",
            "a=sendrecv:1", "a=inactive", "a=sendonly", "a=bundle-only", "a=rtcp-mux-only", "a=cryptex:1",
            "m=video 0 UDP/TLS/RTP/SAVPF 96", "m=video 9 UDP/TLS/RTP/SAVPF", "m=video x y z", "m=audio",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "m=application 9 DTLS/SCTP 5000",
            "m=text 9 RTP/AVP 0", "c=IN IP4", "c=IN IP9 1.2.3.4", "o=- x y IN IP4 1", "v=1", "s=", "t=x y",
            "x=unknown", "a=", "a=:", "=", "", "a=ssrc:1 msid:a b", "a=rtcp-fb:96", "a=rtcp-fb:* nack pli",
            "a=rtcp-fb:999 nack");

    /// A connection that offers audio, video with three simulcast layers, and a data channel.
    private static Peers.Peer offerer() {
        var peer = peer();
        peer.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        peer.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l"))).build());
        peer.pc().createDataChannel("chat", new DataChannelInit(true, OptionalInt.empty(), Optional.empty(), "",
                false, OptionalInt.empty(), Priority.LOW));
        return peer;
    }

    /// {@return `sdp` with one random mutation}
    private static String mutate(String sdp, Random random) {
        var lines = new ArrayList<>(Arrays.asList(sdp.split("\r\n", -1)));
        if (!lines.isEmpty() && lines.getLast().isEmpty()) {
            lines.removeLast();
        }
        var count = 1 + random.nextInt(3);
        for (var step = 0; step < count && !lines.isEmpty(); step++) {
            var index = random.nextInt(lines.size());
            switch (random.nextInt(8)) {
                case 0 -> lines.remove(index);
                case 1 -> lines.add(index, lines.get(random.nextInt(lines.size())));
                case 2 -> lines.add(index, HOSTILE.get(random.nextInt(HOSTILE.size())));
                case 3 -> {
                    var line = lines.get(index);
                    if (!line.isEmpty()) {
                        var chars = line.toCharArray();
                        chars[random.nextInt(chars.length)] = (char) (32 + random.nextInt(95));
                        lines.set(index, new String(chars));
                    }
                }
                case 4 -> {
                    var other = random.nextInt(lines.size());
                    var swap = lines.get(index);
                    lines.set(index, lines.get(other));
                    lines.set(other, swap);
                }
                case 5 -> lines.set(index, lines.get(index).substring(0,
                        random.nextInt(lines.get(index).length() + 1)));
                case 6 -> lines.set(index, lines.get(index).replaceAll("\\d+",
                        Integer.toString(random.nextInt(3) == 0 ? -1 : random.nextInt(1 << 20))));
                default -> lines.set(index, lines.get(index) + " " + (char) (33 + random.nextInt(94)));
            }
        }
        var joined = String.join("\r\n", lines) + "\r\n";
        return random.nextInt(20) == 0 ? joined.replace("\r\n", "\n") : joined;
    }

    /// Applies `description` and fails on anything but a documented exception; returns whether it was accepted.
    private static boolean apply(PeerConnection pc, JsepDescription description) {
        var before = pc.signalingState();
        try {
            pc.setRemoteDescription(description);
            return true;
        } catch (InvalidStateException | InvalidAccessException | InvalidModificationException
                 | OperationErrorException exception) {
            assertEquals(before, pc.signalingState(), "a rejected description changed the signaling state: "
                    + exception + "\n" + description.sdp());
            return false;
        } catch (RuntimeException exception) {
            throw new AssertionError("undocumented " + exception + " for\n" + description.sdp(), exception);
        }
    }

    @Test
    @DisplayName("mutated offers fail only with the documented W3C exceptions, and an accepted one can be answered")
    void offers() {
        var random = FuzzInputs.random(20261121L);
        var template = offerer();
        var offer = template.pc().createOffer().sdp();
        var accepted = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(1500); iteration++) {
            var answerer = peer();
            if (apply(answerer.pc(), JsepDescription.offer(mutate(offer, random)))) {
                accepted++;
                try {
                    answerer.pc().setLocalDescription(answerer.pc().createAnswer());
                } catch (OperationErrorException | InvalidAccessException exception) {
                    // The answer may be impossible for a section the offer left inconsistent; it must still be a
                    // documented failure.
                } catch (RuntimeException exception) {
                    fail("answering an accepted offer threw " + exception, exception);
                }
            }
            answerer.pc().close();
        }
        assertEquals(true, accepted > 0, "some mutations are harmless and accepted");
    }

    /// {@return `sdp` with its `a=extmap` lines renumbered, copied into other sections or given another section's URI
    /// at random}
    private static String mutateExtmaps(String sdp, Random random) {
        var lines = new ArrayList<>(sdp.lines().toList());
        var extmaps = new ArrayList<Integer>();
        var sections = new ArrayList<Integer>();
        for (var index = 0; index < lines.size(); index++) {
            if (lines.get(index).startsWith("a=extmap:")) {
                extmaps.add(index);
            } else if (lines.get(index).startsWith("m=")) {
                sections.add(index);
            }
        }
        var count = 1 + random.nextInt(3);
        for (var step = 0; step < count && !extmaps.isEmpty(); step++) {
            var index = extmaps.get(random.nextInt(extmaps.size()));
            var line = lines.get(index);
            var space = line.indexOf(' ');
            var uri = line.substring(space + 1);
            switch (random.nextInt(3)) {
                case 0 -> lines.set(index, "a=extmap:" + (1 + random.nextInt(14)) + " " + uri);
                case 1 -> {
                    var target = sections.get(random.nextInt(sections.size())) + 1;
                    lines.add(target, "a=extmap:" + (1 + random.nextInt(14)) + " " + uri);
                    extmaps.replaceAll(position -> position >= target ? position + 1 : position);
                    sections.replaceAll(position -> position >= target ? position + 1 : position);
                }
                default -> {
                    var other = lines.get(extmaps.get(random.nextInt(extmaps.size())));
                    lines.set(index, line.substring(0, space + 1) + other.substring(other.indexOf(' ') + 1));
                }
            }
        }
        return lines.stream().map(line -> line + "\r\n").collect(java.util.stream.Collectors.joining());
    }

    /// Fails when a negotiation a connection applied gives a transport a header extension map its RTP session cannot
    /// hold, as the transport builds it from every section on it.
    private static void assertWireable(Peers.Peer peer, String sdp) {
        for (var negotiated : peer.backend().applied) {
            var byTransport = new java.util.HashMap<String, java.util.Map<Integer, java.net.URI>>();
            for (var media : negotiated.media()) {
                var merged = byTransport.computeIfAbsent(media.transportId(), id -> new java.util.HashMap<>());
                media.extensions().forEach((id, uri) -> {
                    var previous = merged.putIfAbsent(id, uri);
                    if (previous != null && !previous.equals(uri)) {
                        throw new AssertionError("id " + id + " names " + previous + " and " + uri
                                + " on one transport\n" + sdp);
                    }
                });
            }
            for (var extensions : byTransport.values()) {
                try {
                    com.github.auties00.parley.rtp.extension.HeaderExtensionMap.of(extensions);
                } catch (IllegalArgumentException exception) {
                    throw new AssertionError("an accepted description cannot be wired: " + exception + "\n" + sdp,
                            exception);
                }
            }
        }
    }

    @Test
    @DisplayName("offers and answers with mutated a=extmap ids are refused or negotiate transports that can be wired")
    void extmapIds() {
        var random = FuzzInputs.random(20261129L);
        var refused = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(300); iteration++) {
            var offerer = offerer();
            var answerer = peer();
            var offer = offerer.pc().createOffer();
            offerer.pc().setLocalDescription(offer);
            var mutatedOffer = mutateExtmaps(offer.sdp(), random);
            if (apply(answerer.pc(), JsepDescription.offer(mutatedOffer))) {
                try {
                    answerer.pc().setLocalDescription(answerer.pc().createAnswer());
                } catch (OperationErrorException | InvalidAccessException exception) {
                    // The answer may be impossible for a section the offer left inconsistent
                }
                assertWireable(answerer, mutatedOffer);
            } else {
                refused++;
            }
            var other = peer();
            other.pc().setRemoteDescription(offer);
            var answer = other.pc().createAnswer().sdp();
            var mutatedAnswer = mutateExtmaps(answer, random);
            if (apply(offerer.pc(), JsepDescription.answer(mutatedAnswer))) {
                assertWireable(offerer, mutatedAnswer);
            } else {
                refused++;
            }
            offerer.pc().close();
            answerer.pc().close();
            other.pc().close();
        }
        assertTrue(refused > 0, "some mutations break the one-id-per-extension rule and are refused");
    }

    @Test
    @DisplayName("mutated answers fail only with the documented W3C exceptions and leave the offer pending")
    void answers() {
        var random = FuzzInputs.random(7L);
        for (var iteration = 0; iteration < FuzzInputs.iterations(500); iteration++) {
            var offerer = offerer();
            var answerer = peer();
            var offer = offerer.pc().createOffer();
            offerer.pc().setLocalDescription(offer);
            answerer.pc().setRemoteDescription(offer);
            var answer = answerer.pc().createAnswer().sdp();
            if (!apply(offerer.pc(), JsepDescription.answer(mutate(answer, random)))) {
                assertEquals(SignalingState.HAVE_LOCAL_OFFER, offerer.pc().signalingState());
                offerer.pc().setRemoteDescription(JsepDescription.answer(answer));
                assertEquals(SignalingState.STABLE, offerer.pc().signalingState(),
                        "the unmutated answer still completes the exchange");
            }
            offerer.pc().close();
            answerer.pc().close();
        }
    }

    @Test
    @DisplayName("answers without some or all of their a=mid lines fail only with the documented W3C exceptions, and "
            + "one without any a=mid or a=group completes the exchange")
    void midlessAnswers() {
        var random = FuzzInputs.random(20261125L);
        for (var iteration = 0; iteration < FuzzInputs.iterations(300); iteration++) {
            var offerer = offerer();
            var answerer = peer();
            var offer = offerer.pc().createOffer();
            offerer.pc().setLocalDescription(offer);
            answerer.pc().setRemoteDescription(offer);
            var answer = answerer.pc().createAnswer().sdp();
            var dropAll = random.nextBoolean();
            var dropGroup = dropAll || random.nextBoolean();
            var kept = new ArrayList<String>();
            for (var line : answer.lines().toList()) {
                if ((line.startsWith("a=mid:") && (dropAll || random.nextBoolean()))
                        || (line.startsWith("a=group:") && dropGroup)) {
                    continue;
                }
                kept.add(line);
            }
            var midless = kept.stream().map(line -> line + "\r\n").collect(java.util.stream.Collectors.joining());
            var mutated = !dropAll && random.nextInt(4) == 0;
            var accepted = apply(offerer.pc(), JsepDescription.answer(mutated ? mutate(midless, random) : midless));
            if (dropAll && !mutated) {
                assertEquals(true, accepted, "an answer without the MID extension is accepted: " + midless);
                assertEquals(SignalingState.STABLE, offerer.pc().signalingState());
            } else if (!accepted) {
                assertEquals(SignalingState.HAVE_LOCAL_OFFER, offerer.pc().signalingState());
            }
            offerer.pc().close();
            answerer.pc().close();
        }
    }

    @Test
    @DisplayName("mutated local offers with a data section fail only with the documented W3C exceptions")
    void localOffers() {
        var random = FuzzInputs.random(20261123L);
        var accepted = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(800); iteration++) {
            var offerer = offerer();
            var offer = offerer.pc().createOffer().sdp();
            var mutated = mutate(offer, random);
            var before = offerer.pc().signalingState();
            try {
                offerer.pc().setLocalDescription(JsepDescription.offer(mutated));
                accepted++;
            } catch (InvalidStateException | InvalidAccessException | InvalidModificationException
                     | OperationErrorException exception) {
                assertEquals(before, offerer.pc().signalingState(), "a rejected description changed the state");
            } catch (RuntimeException exception) {
                throw new AssertionError("undocumented " + exception + " for\n" + mutated, exception);
            }
            offerer.pc().close();
        }
        assertEquals(true, accepted > 0, "some mutations are allowed edits and accepted");
    }

    @Test
    @DisplayName("mutated RFC 8843 subsequent offers, transport attributes only in the tagged section, fail only "
            + "with the documented W3C exceptions")
    void subsequentOffers() throws Exception {
        var random = FuzzInputs.random(8843L);
        var accepted = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(300); iteration++) {
            var offerer = offerer();
            var answerer = peer();
            Peers.negotiate(offerer, answerer);
            var offer = offerer.pc().createOffer();
            var stripped = JsepTest.Validation.rfc8843(offer).sdp();
            if (apply(answerer.pc(), JsepDescription.offer(mutate(stripped, random)))) {
                accepted++;
                try {
                    answerer.pc().setLocalDescription(answerer.pc().createAnswer());
                } catch (OperationErrorException | InvalidAccessException exception) {
                    // an answer may be impossible for a section the offer left inconsistent
                } catch (RuntimeException exception) {
                    fail("answering an accepted offer threw " + exception, exception);
                }
            }
            offerer.pc().close();
            answerer.pc().close();
        }
        assertEquals(true, accepted > 0, "some mutations are harmless and accepted");
    }

    @Test
    @DisplayName("mutated trickled candidates fail only with OperationError and never reach the remote description")
    void candidates() throws Exception {
        var random = FuzzInputs.random(11L);
        var offerer = offerer();
        var offer = offerer.pc().createOffer();
        var answerer = peer();
        answerer.pc().setRemoteDescription(offer);
        var template = "candidate:842163049 1 udp 1677729535 192.0.2.7 46154 typ srflx raddr 10.0.0.2 rport 46154"
                + " generation 0 ufrag x9cm network-cost 999";
        var alphabet = " \t:0123456789abcdefxyz.-+/typhostrelayudptcprportraddr\u00e9\u3000";
        for (var iteration = 0; iteration < FuzzInputs.iterations(3000); iteration++) {
            var builder = new StringBuilder(template);
            for (var edits = 1 + random.nextInt(4); edits > 0 && !builder.isEmpty(); edits--) {
                var at = random.nextInt(builder.length());
                switch (random.nextInt(3)) {
                    case 0 -> builder.deleteCharAt(at);
                    case 1 -> builder.insert(at, alphabet.charAt(random.nextInt(alphabet.length())));
                    default -> builder.setCharAt(at, alphabet.charAt(random.nextInt(alphabet.length())));
                }
            }
            try {
                answerer.pc().addIceCandidate(IceCandidateInit.of(builder.toString(), "0"));
            } catch (OperationErrorException exception) {
                // the documented rejection of a malformed candidate
            } catch (RuntimeException exception) {
                throw new AssertionError("undocumented " + exception + " for " + builder, exception);
            }
        }
        var remote = com.github.auties00.parley.sdp.SessionDescription.parse(
                answerer.pc().remoteDescription().orElseThrow().sdp());
        for (var section : remote.media()) {
            for (var candidate : section.attributes("candidate")) {
                assertEquals(true, JsepEngine.isWellFormedCandidate(candidate), candidate);
            }
        }
        answerer.pc().setLocalDescription(answerer.pc().createAnswer());
        offerer.pc().close();
        answerer.pc().close();
    }

    @Test
    @DisplayName("the in-place candidate grammar check agrees with the split-based reading on mutated candidates")
    void candidateGrammar() {
        var random = FuzzInputs.random(12L);
        var templates = List.of(
                "candidate:842163049 1 udp 1677729535 192.0.2.7 46154 typ srflx raddr 10.0.0.2 rport 46154"
                        + " generation 0 ufrag x9cm network-cost 999",
                "candidate:1 1 UDP 2122260223 10.0.0.1 4000 typ host",
                "candidate:a+/Z 256 tcp 4294967295 example.local 65535 typ host tcptype passive",
                " \tcandidate:3 2 udp 1 ::1 9 typ relay rport 0 raddr ::\u2003");
        var alphabet = " \t\f\u000b:0123456789abcdefxyz.-+/typhostrelayudptcprportraddr\u00e9\u2003\u3000\u007f";
        var checked = 0;
        var wellFormed = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(20_000); iteration++) {
            var builder = new StringBuilder(templates.get(random.nextInt(templates.size())));
            for (var edits = random.nextInt(5); edits > 0 && !builder.isEmpty(); edits--) {
                var at = random.nextInt(builder.length());
                switch (random.nextInt(3)) {
                    case 0 -> builder.deleteCharAt(at);
                    case 1 -> builder.insert(at, alphabet.charAt(random.nextInt(alphabet.length())));
                    default -> builder.setCharAt(at, alphabet.charAt(random.nextInt(alphabet.length())));
                }
            }
            var candidate = builder.toString();
            var expected = splitReading(candidate);
            assertEquals(expected, JsepEngine.isWellFormedCandidate(candidate), candidate);
            checked++;
            wellFormed += expected ? 1 : 0;
        }
        assertTrue(wellFormed > 0 && wellFormed < checked, "the mutations reach both answers: " + wellFormed);
    }

    @Test
    @DisplayName("IceCandidate.parse accepts only candidates addIceCandidate finds well formed, with or without a= and candidate:")
    void parserAgreement() {
        var random = FuzzInputs.random(20L);
        var templates = List.of(
                "candidate:842163049 1 udp 1677729535 192.0.2.7 46154 typ srflx raddr 10.0.0.2 rport 46154"
                        + " generation 0 ufrag x9cm network-cost 999",
                "candidate:1 1 UDP 2122260223 10.0.0.1 4000 typ host",
                "a=candidate:a+/Z 256 tcp 4294967295 example.local 65535 typ host tcptype passive",
                "Candidate:3 1 udp 1 ::1 9 typ relay rport 0 raddr ::");
        var alphabet = " \t:0123456789abcdefxyz.-+/=typhostrelayudptcprportraddrC\u00e9\u2003\u007f";
        var accepted = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(20_000); iteration++) {
            var builder = new StringBuilder(templates.get(random.nextInt(templates.size())));
            for (var edits = random.nextInt(4); edits > 0 && !builder.isEmpty(); edits--) {
                var at = random.nextInt(builder.length());
                switch (random.nextInt(3)) {
                    case 0 -> builder.deleteCharAt(at);
                    case 1 -> builder.insert(at, alphabet.charAt(random.nextInt(alphabet.length())));
                    default -> builder.setCharAt(at, alphabet.charAt(random.nextInt(alphabet.length())));
                }
            }
            var candidate = builder.toString();
            com.github.auties00.parley.ice.IceCandidate parsed;
            try {
                parsed = com.github.auties00.parley.ice.IceCandidate.parse(candidate);
            } catch (IllegalArgumentException refused) {
                continue;
            }
            accepted++;
            var value = IceCandidateInit.of(candidate, "0").candidateValue();
            assertTrue(JsepEngine.isWellFormedCandidate(value), () -> "parsed but malformed: " + candidate);
            assertTrue(JsepEngine.isWellFormedCandidate(parsed.toSdp().substring("candidate:".length())),
                    () -> "written back malformed: " + parsed.toSdp());
        }
        assertTrue(accepted > 0, "the mutations reach accepted candidates");
        for (var refused : List.of("candidate:a:b 1 udp 1 1.2.3.4 5 typ host", "candidate:\u00e9 1 udp 1 1.2.3.4 5 typ host",
                "Candidate:1 1 udp 1 1.2.3.4 5 typ host", "candidate:1 +1 udp 1 1.2.3.4 5 typ host",
                "candidate:1 1 udp +1 1.2.3.4 5 typ host", "candidate:1 1 udp 1 1.2.3.4 +5 typ host",
                "candidate:1 1 udp 1 1.2.3.4 5 typ host rport 99999", "candidate:1 1 udp 1 1.2.3.4 5 typ host ufrag",
                "candidate:1 1 udp 1 1.2.3.\u00e9 5 typ host")) {
            assertThrows(IllegalArgumentException.class, () -> com.github.auties00.parley.ice.IceCandidate.parse(refused),
                    refused);
            assertFalse(JsepEngine.isWellFormedCandidate(IceCandidateInit.of(refused, "0").candidateValue()), refused);
        }
        var prefixed = "a=candidate:1 1 udp 1 1.2.3.4 5 typ host";
        assertEquals("1 1 udp 1 1.2.3.4 5 typ host", IceCandidateInit.of(prefixed, "0").candidateValue());
        assertTrue(JsepEngine.isWellFormedCandidate(IceCandidateInit.of(prefixed, "0").candidateValue()));
        assertEquals("1", com.github.auties00.parley.ice.IceCandidate.parse(prefixed).foundation());
        // "typ", "raddr" and "rport" are ABNF literals, case-insensitive
        assertTrue(JsepEngine.isWellFormedCandidate("1 1 UDP 1 1.2.3.4 5 TYP srflx RADDR 1.2.3.5 RPORT 6"));
        assertFalse(JsepEngine.isWellFormedCandidate("1 1 udp 1 1.2.3.4 5 typ host RPORT 99999"));
    }

    /// {@return whether `value` is well formed, read by splitting it into tokens: the reference the in-place
    /// [JsepEngine#isWellFormedCandidate(String)] must agree with}
    private static boolean splitReading(String value) {
        if (value.isEmpty() || value.length() > JsepEngine.MAX_CANDIDATE_LENGTH || value.indexOf('\n') >= 0
                || value.indexOf('\r') >= 0) {
            return false;
        }
        var tokens = value.strip().split("[ \t]+");
        if (tokens.length < 8 || tokens.length % 2 != 0 || !tokens[6].equalsIgnoreCase("typ")) {
            return false;
        }
        if (tokens[0].length() > 32 || !tokens[0].chars().allMatch(c -> c >= 'a' && c <= 'z'
                || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/')) {
            return false;
        }
        var component = digits(tokens[1], 3);
        var priority = digits(tokens[3], 10);
        var port = digits(tokens[5], 5);
        if (component < 1 || component > 256 || priority < 0 || priority > 0xFFFF_FFFFL || port < 0 || port > 0xFFFF
                || !visible(tokens[2]) || !visible(tokens[4]) || !visible(tokens[7])) {
            return false;
        }
        for (var i = 8; i < tokens.length; i += 2) {
            if (!visible(tokens[i])) {
                return false;
            }
            if (tokens[i].equalsIgnoreCase("rport")) {
                var relatedPort = digits(tokens[i + 1], 5);
                if (relatedPort < 0 || relatedPort > 0xFFFF) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean visible(String text) {
        return !text.isEmpty() && text.chars().allMatch(c -> c > 0x20 && c < 0x7F);
    }

    private static long digits(String text, int maxDigits) {
        if (text.isEmpty() || text.length() > maxDigits || !text.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return -1;
        }
        return Long.parseLong(text);
    }

    @Test
    @DisplayName("arbitrary text never escapes as an undocumented exception")
    void garbage() {
        var random = FuzzInputs.random(3L);
        var pc = peer().pc();
        for (var iteration = 0; iteration < FuzzInputs.iterations(2000); iteration++) {
            var length = random.nextInt(200);
            var builder = new StringBuilder();
            for (var index = 0; index < length; index++) {
                builder.append(random.nextInt(10) == 0 ? "\r\n" : String.valueOf((char) random.nextInt(0x3000)));
            }
            apply(pc, JsepDescription.offer(builder.toString()));
            apply(pc, JsepDescription.answer(builder.toString()));
            apply(pc, JsepDescription.pranswer(builder.toString()));
        }
        assertEquals(SignalingState.STABLE, pc.signalingState());
        pc.addTransceiver(MediaKind.AUDIO);
    }

    /// {@return `sdp` with `count` distinct wildcard `a=rtcp-fb` lines of unknown mechanisms after its first video
    /// section's media line}
    private static String withFeedbackLines(String sdp, int count) {
        var lines = new StringBuilder();
        for (var index = 0; index < count; index++) {
            lines.append("a=rtcp-fb:* x").append(index).append("\r\n");
        }
        var video = sdp.indexOf("m=video");
        var end = sdp.indexOf("\r\n", video) + 2;
        return sdp.substring(0, end) + lines + sdp.substring(end);
    }

    @Test
    @DisplayName("applies and answers a description with thousands of a=rtcp-fb lines in time linear in its size")
    void manyFeedbackLines() {
        // 8000 lines took about 10 s to apply as an answer, and about 5 s to answer as an offer, when each codec's
        // feedback was deduplicated with a list search; linear handling takes a few milliseconds
        var lines = 8000;
        var bound = 2_000_000_000L;
        var offerer = offerer();
        var answerer = peer();
        var offer = offerer.pc().createOffer();
        offerer.pc().setLocalDescription(offer);
        var start = System.nanoTime();
        answerer.pc().setRemoteDescription(JsepDescription.offer(withFeedbackLines(offer.sdp(), lines)));
        var answer = answerer.pc().createAnswer();
        var answering = System.nanoTime() - start;
        assertTrue(answering < bound, "answering took " + answering / 1_000_000 + " ms");
        assertFalse(answer.sdp().contains(" x1\r\n"), "unknown mechanisms are not answered");

        start = System.nanoTime();
        offerer.pc().setRemoteDescription(JsepDescription.answer(withFeedbackLines(answer.sdp(), lines)));
        var applying = System.nanoTime() - start;
        assertTrue(applying < bound, "applying the answer took " + applying / 1_000_000 + " ms");
        assertEquals(SignalingState.STABLE, offerer.pc().signalingState());
        offerer.pc().close();
        answerer.pc().close();
    }
}
