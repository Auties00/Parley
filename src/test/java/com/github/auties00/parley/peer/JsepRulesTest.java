package com.github.auties00.parley.peer;

import com.github.auties00.parley.harness.trace.TraceViolation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Tests the rules of the JSEP sequence fuzzer on descriptions written here by hand, not by Parley: a clean offer and
/// answer keep every rule, and each case breaks one rule in one place, which must fail with that rule's check and no
/// other. This is what keeps a rule able to fail: a rule that a planted break does not trip catches nothing.
@DisplayName("JSEP sequence rules on hand-written descriptions")
class JsepRulesTest {
    private static final String FINGERPRINT = "a=fingerprint:sha-256 AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:"
            + "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";

    /// An offer of audio and video in one BUNDLE group, in the shape RFC 9429 section 5.2.1 gives an initial offer.
    private static final String OFFER = String.join("\r\n",
            "v=0",
            "o=- 4611731400430051336 2 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0 1",
            "a=extmap-allow-mixed",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 0",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:offeruf1",
            "a=ice-pwd:offerpassword1offerpass1",
            FINGERPRINT,
            "a=setup:actpass",
            "a=mid:0",
            "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
            "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
            "a=sendrecv",
            "a=msid:s1 t1",
            "a=rtcp-mux",
            "a=rtpmap:111 opus/48000/2",
            "a=fmtp:111 minptime=10;useinbandfec=1",
            "a=rtpmap:63 red/48000/2",
            "a=rtpmap:0 PCMU/8000",
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:offeruf1",
            "a=ice-pwd:offerpassword1offerpass1",
            FINGERPRINT,
            "a=setup:actpass",
            "a=mid:1",
            "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
            "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
            "a=sendonly",
            "a=msid:s1 t2",
            "a=rtcp-mux",
            "a=rtpmap:96 VP8/90000",
            "a=rtpmap:97 rtx/90000",
            "a=fmtp:97 apt=96",
            "");

    /// The answer of a side whose audio transceiver is `sendrecv` and video transceiver `recvonly`.
    private static final String ANSWER = String.join("\r\n",
            "v=0",
            "o=- 7337180931530118220 2 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0 1",
            "a=extmap-allow-mixed",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 0",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:answeruf",
            "a=ice-pwd:answerpassword1answerpas",
            FINGERPRINT,
            "a=setup:active",
            "a=mid:0",
            "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
            "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
            "a=sendrecv",
            "a=msid:s2 t3",
            "a=rtcp-mux",
            "a=rtpmap:111 opus/48000/2",
            "a=fmtp:111 minptime=10;useinbandfec=1",
            "a=rtpmap:63 red/48000/2",
            "a=rtpmap:0 PCMU/8000",
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
            "c=IN IP4 0.0.0.0",
            "a=mid:1",
            "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
            "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
            "a=recvonly",
            "a=rtcp-mux",
            "a=rtpmap:96 VP8/90000",
            "a=rtpmap:97 rtx/90000",
            "a=fmtp:97 apt=96",
            "");

    private static final Map<String, String> DIRECTIONS = Map.of("0", "sendrecv", "1", "recvonly");

    /// [#OFFER] with an `a=tls-id` in each section (RFC 8842 section 5.2).
    private static final String OFFER_TLS = OFFER.replace("a=setup:actpass", "a=setup:actpass\r\na=tls-id:offertls1");

    /// [#ANSWER] with an `a=tls-id` in its tagged section.
    private static final String ANSWER_TLS = ANSWER.replace("a=setup:active", "a=setup:active\r\na=tls-id:answertls1");

    /// [#OFFER] with its video section rejected: the current description of a session whose video was stopped.
    private static final String OFFER_VIDEO_REJECTED = OFFER.replace("m=video 9 UDP/TLS/RTP/SAVPF 96 97",
            "m=video 0 UDP/TLS/RTP/SAVPF 96 97");

    private static JsepSdp sdp(String text) {
        return JsepSdp.parse(text);
    }

    /// {@return `text` with the first line equal to `line` replaced by `replacement`, or removed when it is `null`}
    private static String edit(String text, String line, String replacement) {
        var lines = new ArrayList<>(List.of(text.split("\r\n", -1)));
        var index = lines.indexOf(line);
        assertTrue(index >= 0, () -> "no line " + line);
        if (replacement == null) {
            lines.remove(index);
        } else {
            lines.set(index, replacement);
        }
        return String.join("\r\n", lines);
    }

    /// {@return `text` with `addition` inserted after the first line equal to `after`}
    private static String insert(String text, String after, String addition) {
        return edit(text, after, after + "\r\n" + addition);
    }

    /// One planted break: a rule run on descriptions that break it.
    private record Plant(String name, String check, Runnable rule) {
    }

    @Test
    @DisplayName("the clean offer and answer keep every rule")
    void clean() {
        var offer = sdp(OFFER);
        var answer = sdp(ANSWER);
        JsepRules.description("offer", offer);
        JsepRules.description("answer", answer);
        JsepRules.answerShape("answer", offer, answer);
        JsepRules.answerBundle("answer", offer, answer, true);
        JsepRules.answerDirection("answer", offer, answer, DIRECTIONS);
        JsepRules.answerExtmaps("answer", offer, answer);
        for (var index = 0; index < 2; index++) {
            JsepRules.answerFormats("answer", offer.sections().get(index), answer.sections().get(index));
        }
        JsepRules.offerSections("offer", offer, offer, answer, Set.of("0", "1"));
        JsepRules.offerCredentials("offer", offer, offer, answer, false);
        JsepRules.answerCredentials("answer", offer, answer, answer, offer, answer);
        JsepRules.offerFormats("offer", answer.sections().getFirst(), offer.sections().getFirst());
        JsepRules.msidStable("offer", offer.sections().getFirst(), offer.sections().getFirst(), "0");
        JsepRules.origin("A", List.of(Map.entry(true, offer), Map.entry(true, offer)), List.of(offer, offer));
        var payloadTypes = new HashMap<String, Map<String, JsepSdp.CodecId>>();
        var extensions = new HashMap<String, Map<String, Integer>>();
        JsepRules.mappingStable("offer", offer, payloadTypes, extensions);
        JsepRules.mappingStable("answer", answer, payloadTypes, extensions);
        JsepRules.codecPreferences("answer", answer.sections().getFirst(), List.of(
                new JsepSdp.CodecId("opus", 48000, 2), new JsepSdp.CodecId("red", 48000, 2),
                new JsepSdp.CodecId("pcmu", 8000, 1)));
        // a rejected section not recycled keeps its MID, rejected
        JsepRules.offerSections("offer", sdp(OFFER_VIDEO_REJECTED), sdp(OFFER_VIDEO_REJECTED), answer,
                Set.of("0", "1"));
        // recycled with a new MID
        JsepRules.offerSections("offer", sdp(OFFER_VIDEO_REJECTED.replace("m=video 0", "m=video 9")
                .replace("a=mid:1", "a=mid:2").replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 2")),
                sdp(OFFER_VIDEO_REJECTED), answer, Set.of("0", "1"));
        JsepRules.sectionAgrees("0", Optional.of(new JsepRules.Endpoint("audio", Optional.of("sendonly"))),
                Optional.of(new JsepRules.Endpoint("audio", Optional.of("recvonly"))));
        JsepRules.offerGrowth("offer", offer, offer);
        // candidates gathered between two offers are not growth
        JsepRules.offerGrowth("offer", offer, sdp(insert(OFFER, "a=mid:0",
                "a=candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host")));
        // the answerer answered before and keeps its role (active), its a=tls-id and its fingerprint
        JsepRules.dtlsRole("answer", sdp(OFFER_TLS), sdp(ANSWER_TLS), sdp(ANSWER_TLS), sdp(OFFER_TLS), true);
        // a new a=tls-id in the offer: a new association, with a new a=tls-id and any role
        JsepRules.dtlsRole("answer", sdp(OFFER_TLS.replace("offertls1", "offertls2")), sdp(ANSWER_TLS
                .replace("answertls1", "answertls2").replace("a=setup:active", "a=setup:passive")), sdp(ANSWER_TLS),
                sdp(OFFER_TLS), true);
        // the answerer offered before, and the other side's answer made it passive: it stays passive
        JsepRules.dtlsRole("answer", sdp(OFFER_TLS.replace("offertls1", "answertls1")), sdp(ANSWER_TLS
                .replace("answertls1", "offertls1").replace("a=setup:active", "a=setup:passive")), sdp(OFFER_TLS),
                sdp(ANSWER_TLS), false);
    }

    @TestFactory
    @DisplayName("each planted break fails its rule, by its check")
    Stream<DynamicTest> plants() {
        var offer = sdp(OFFER);
        var answer = sdp(ANSWER);
        var plants = List.of(
                new Plant("lines ended by LF only", "sdp.grammar",
                        () -> JsepRules.grammar("offer", sdp(OFFER.replace("\r\n", "\n")))),
                new Plant("an a= line before t=", "sdp.grammar",
                        () -> JsepRules.grammar("offer", sdp(edit(edit(OFFER, "a=group:BUNDLE 0 1", null), "s=-",
                                "s=-\r\na=group:BUNDLE 0 1")))),
                new Plant("a line that is no <type>=<value>", "sdp.grammar",
                        () -> JsepRules.grammar("offer", sdp(insert(OFFER, "a=mid:0", "bogus")))),
                new Plant("two sections with a=mid:0", "jsep.mid-unique",
                        () -> JsepRules.midsUnique("offer", sdp(edit(OFFER, "a=mid:1", "a=mid:0")))),
                new Plant("one extmap id twice in a section", "rtp.extmap-ids",
                        () -> JsepRules.extmapIds("offer", sdp(edit(OFFER,
                                "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                                "a=extmap:4 urn:ietf:params:rtp-hdrext:ssrc-audio-level")))),
                new Plant("sdes:mid with two ids in one BUNDLE group", "rtp.extmap-ids",
                        () -> JsepRules.extmapIds("offer", sdp(OFFER.replaceFirst(
                                "a=mid:1\r\na=extmap:4 ", "a=mid:1\r\na=extmap:5 ")))),
                new Plant("one id for two extensions in one BUNDLE group", "rtp.extmap-ids",
                        () -> JsepRules.extmapIds("offer", sdp(edit(OFFER,
                                "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
                                "a=extmap:1 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time")))),
                new Plant("payload type 0 PCMU in audio and VP8 in video, bundled", "bundle.single-session",
                        () -> JsepRules.bundleSingleSession("offer", sdp(edit(edit(OFFER, "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                "m=video 9 UDP/TLS/RTP/SAVPF 0 97"), "a=rtpmap:96 VP8/90000", "a=rtpmap:0 VP8/90000")))),
                new Plant("a bundled section without the MID extension", "bundle.single-session",
                        () -> JsepRules.bundleSingleSession("offer", sdp(OFFER.replaceFirst(
                                "a=mid:1\r\na=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n", "a=mid:1\r\n")))),
                new Plant("an ice-pwd of 16 characters", "ice.credentials-grammar",
                        () -> JsepRules.iceCredentialsGrammar("offer", sdp(OFFER.replace("offerpassword1offerpass1",
                                "offerpassword1of")))),
                new Plant("an ice-ufrag of 3 characters", "ice.credentials-grammar",
                        () -> JsepRules.iceCredentialsGrammar("offer", sdp(OFFER.replace("offeruf1", "ouf")))),
                new Plant("an ice-ufrag with a character that is no ice-char", "ice.credentials-grammar",
                        () -> JsepRules.iceCredentialsGrammar("offer", sdp(OFFER.replace("offeruf1", "offer_u1")))),
                new Plant("an a=rtcp-fb line twice in one section", "sdp.no-duplicate-lines",
                        () -> JsepRules.noDuplicateLines("offer", sdp(insert(insert(OFFER, "a=rtpmap:96 VP8/90000",
                                "a=rtcp-fb:96 nack"), "a=rtcp-fb:96 nack", "a=rtcp-fb:96 nack")))),
                new Plant("an offer created right after another with one line more", "sdp.offer-growth",
                        () -> JsepRules.offerGrowth("offer", offer, sdp(insert(OFFER, "a=rtpmap:96 VP8/90000",
                                "a=rtcp-fb:96 nack")))),
                new Plant("an answer with one m= line less", "jsep.answer-shape",
                        () -> JsepRules.answerShape("answer", offer, sdp(ANSWER.substring(0,
                                ANSWER.indexOf("m=video"))))),
                new Plant("an answer with another t=", "jsep.answer-shape",
                        () -> JsepRules.answerShape("answer", offer, sdp(edit(ANSWER, "t=0 0", "t=1 0")))),
                new Plant("an answer without the offered a=mid", "jsep.answer-shape",
                        () -> JsepRules.answerShape("answer", offer, sdp(edit(ANSWER, "a=mid:1", null)))),
                new Plant("an answer accepting a section offered with port 0", "jsep.answer-shape",
                        () -> JsepRules.answerShape("answer", sdp(edit(OFFER, "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                "m=video 0 UDP/TLS/RTP/SAVPF 96 97")), answer)),
                new Plant("an answer with a=bundle-only", "jsep.answer-shape",
                        () -> JsepRules.answerShape("answer", offer, sdp(insert(ANSWER, "a=mid:1", "a=bundle-only")))),
                new Plant("an answer group with a MID the offer does not bundle", "bundle.answer-group",
                        () -> JsepRules.answerBundle("answer", sdp(edit(OFFER, "a=group:BUNDLE 0 1",
                                "a=group:BUNDLE 0")), answer, false)),
                new Plant("a rejected section in the answer's group", "bundle.answer-group",
                        () -> JsepRules.answerBundle("answer", offer, sdp(edit(ANSWER,
                                "m=video 9 UDP/TLS/RTP/SAVPF 96 97", "m=video 0 UDP/TLS/RTP/SAVPF 96 97")), false)),
                new Plant("an accepted member left out of the answer's group", "bundle.answer-group",
                        () -> JsepRules.answerBundle("answer", offer, sdp(edit(ANSWER, "a=group:BUNDLE 0 1",
                                "a=group:BUNDLE 0")), false)),
                new Plant("the negotiated tag rejected while another member is accepted", "bundle.answer-group",
                        () -> JsepRules.answerBundle("answer", offer, sdp(edit(edit(ANSWER,
                                "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 0", "m=audio 0 UDP/TLS/RTP/SAVPF 111 63 0"),
                                "a=group:BUNDLE 0 1", "a=group:BUNDLE 1")), true)),
                new Plant("sendrecv answered to an offered sendonly, for a recvonly transceiver", "jsep.answer-direction",
                        () -> JsepRules.answerDirection("answer", offer, sdp(ANSWER.replace("a=recvonly",
                                "a=sendrecv")), DIRECTIONS)),
                new Plant("a stopped transceiver's section accepted", "jsep.answer-direction",
                        () -> JsepRules.answerDirection("answer", offer, answer, Map.of("0", "stopped",
                                "1", "recvonly"))),
                new Plant("an answered extension with another id", "rtp.extmap-answer",
                        () -> JsepRules.answerExtmaps("answer", offer, sdp(ANSWER.replace(
                                "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                                "a=extmap:3 urn:ietf:params:rtp-hdrext:ssrc-audio-level")))),
                new Plant("an extension offered sendonly answered sendonly", "rtp.extmap-answer",
                        () -> JsepRules.answerExtmaps("answer", sdp(OFFER.replace(
                                "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                                "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:ssrc-audio-level")), sdp(ANSWER.replace(
                                "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                                "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:ssrc-audio-level")))),
                new Plant("an answered extension the offered section does not have", "rtp.extmap-answer",
                        () -> JsepRules.answerExtmaps("answer", offer, sdp(insert(ANSWER,
                                "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                                "a=extmap:14 urn:ietf:params:rtp-hdrext:ntp-64")))),
                new Plant("a renegotiation answer that flips the DTLS role and keeps its a=tls-id", "jsep.dtls-role",
                        () -> JsepRules.dtlsRole("answer", sdp(OFFER_TLS), sdp(ANSWER_TLS.replace("a=setup:active",
                                "a=setup:passive")), sdp(ANSWER_TLS), sdp(OFFER_TLS), true)),
                new Plant("an answer of the former offerer that takes the role of the other side", "jsep.dtls-role",
                        () -> JsepRules.dtlsRole("answer", sdp(OFFER_TLS.replace("offertls1", "answertls1")),
                                sdp(ANSWER_TLS.replace("answertls1", "offertls1")), sdp(OFFER_TLS), sdp(ANSWER_TLS),
                                false)),
                new Plant("a renegotiation answer with another fingerprint and the same a=tls-id", "jsep.dtls-role",
                        () -> JsepRules.dtlsRole("answer", sdp(OFFER_TLS), sdp(ANSWER_TLS.replaceFirst(
                                "a=fingerprint:sha-256 AB:", "a=fingerprint:sha-256 AC:")), sdp(ANSWER_TLS),
                                sdp(OFFER_TLS), true)),
                new Plant("an offer with a new a=tls-id answered with the old one", "jsep.dtls-role",
                        () -> JsepRules.dtlsRole("answer", sdp(OFFER_TLS.replace("offertls1", "offertls2")),
                                sdp(ANSWER_TLS), sdp(ANSWER_TLS), sdp(OFFER_TLS), true)),
                new Plant("a codec the preferences exclude", "jsep.codec-preferences/audio/pcmu",
                        () -> JsepRules.codecPreferences("answer", answer.sections().getFirst(), List.of(
                                new JsepSdp.CodecId("opus", 48000, 2), new JsepSdp.CodecId("red", 48000, 2)))),
                new Plant("media codecs against the preferences' order", "jsep.codec-preferences/audio/pcmu",
                        () -> JsepRules.codecPreferences("answer", answer.sections().getFirst(), List.of(
                                new JsepSdp.CodecId("pcmu", 8000, 1), new JsepSdp.CodecId("opus", 48000, 2),
                                new JsepSdp.CodecId("red", 48000, 2)))),
                new Plant("answered formats against the offer's order", "jsep.answer-formats/audio/red",
                        () -> JsepRules.answerFormats("answer", offer.sections().getFirst(), sdp(edit(ANSWER,
                                "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 0", "m=audio 9 UDP/TLS/RTP/SAVPF 111 0 63"))
                                .sections().getFirst())),
                new Plant("an answered section with no offered format", "jsep.answer-formats/audio/none-offered",
                        () -> JsepRules.answerFormats("answer", offer.sections().getFirst(), sdp(edit(ANSWER,
                                "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 0", "m=audio 9 UDP/TLS/RTP/SAVPF 8"))
                                .sections().getFirst())),
                new Plant("video formats against the offer's order: a check of its own beside the audio one",
                        "jsep.answer-formats/video/vp8", () -> JsepRules.answerFormats("answer",
                        offer.sections().get(1), sdp(edit(ANSWER, "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                "m=video 9 UDP/TLS/RTP/SAVPF 97 96")).sections().get(1))),
                new Plant("a re-offer against the last answer's order", "jsep.offer-formats/audio/red",
                        () -> JsepRules.offerFormats("offer", answer.sections().getFirst(), sdp(edit(OFFER,
                                "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 0", "m=audio 9 UDP/TLS/RTP/SAVPF 63 111 0"))
                                .sections().getFirst())),
                new Plant("a re-offer with one m= line less", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(OFFER.substring(0, OFFER.indexOf("m=video"))),
                                offer, answer, Set.of("0", "1"))),
                new Plant("a re-offer that changes a live section's MID", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(edit(OFFER, "a=mid:1", "a=mid:7")), offer, answer,
                                Set.of("0", "1"))),
                new Plant("a recycled section with a MID used before", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(edit(OFFER, "a=mid:1", "a=mid:9")),
                                offer, sdp(edit(ANSWER, "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                        "m=video 0 UDP/TLS/RTP/SAVPF 96 97")), Set.of("0", "1", "9"))),
                new Plant("a new media section appended while a rejected slot is free", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(edit(OFFER, "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                "m=video 0 UDP/TLS/RTP/SAVPF 96 97") + "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\na=mid:2\r\n"),
                                offer, sdp(edit(ANSWER, "m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                        "m=video 0 UDP/TLS/RTP/SAVPF 96 97")), Set.of("0", "1"))),
                new Plant("a rejected section offered live again with its MID", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(OFFER), sdp(OFFER_VIDEO_REJECTED), answer,
                                Set.of("0", "1"))),
                new Plant("a rejected section's MID on a live section of other media", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(OFFER.replace("m=video 9 UDP/TLS/RTP/SAVPF 96 97",
                                        "m=audio 9 UDP/TLS/RTP/SAVPF 0").replace("a=sendonly", "a=sendrecv")),
                                sdp(OFFER_VIDEO_REJECTED), answer, Set.of("0", "1"))),
                new Plant("a rejected section's MID on a rejected section of other media", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(OFFER_VIDEO_REJECTED.replace(
                                        "m=video 0 UDP/TLS/RTP/SAVPF 96 97", "m=audio 0 UDP/TLS/RTP/SAVPF 0")),
                                sdp(OFFER_VIDEO_REJECTED), answer, Set.of("0", "1"))),
                new Plant("an accepted section with a transceiver on A only", "jsep.sides-agree",
                        () -> JsepRules.sectionAgrees("1", Optional.of(new JsepRules.Endpoint("video",
                                Optional.of("sendonly"))), Optional.empty())),
                new Plant("an accepted section with a transceiver on B only", "jsep.sides-agree",
                        () -> JsepRules.sectionAgrees("1", Optional.empty(), Optional.of(new JsepRules.Endpoint(
                                "video", Optional.of("recvonly"))))),
                new Plant("an accepted section with a transceiver on neither side", "jsep.sides-agree",
                        () -> JsepRules.sectionAgrees("1", Optional.empty(), Optional.empty())),
                new Plant("an accepted section whose directions are not each other's reverse", "jsep.sides-agree",
                        () -> JsepRules.sectionAgrees("1", Optional.of(new JsepRules.Endpoint("video",
                                Optional.of("sendonly"))), Optional.of(new JsepRules.Endpoint("video",
                                Optional.of("sendonly"))))),
                new Plant("an accepted section of two kinds", "jsep.sides-agree",
                        () -> JsepRules.sectionAgrees("1", Optional.of(new JsepRules.Endpoint("video",
                                Optional.of("sendonly"))), Optional.of(new JsepRules.Endpoint("audio",
                                Optional.of("recvonly"))))),
                new Plant("a re-offer with another s=", "jsep.offer-sections",
                        () -> JsepRules.offerSections("offer", sdp(edit(OFFER, "s=-", "s=other")), offer, answer,
                                Set.of("0", "1"))),
                new Plant("a stopped transceiver's section offered with a port", "jsep.offer-stopped",
                        () -> JsepRules.offerStopped("offer", offer, "1")),
                new Plant("a re-offer that changes a=msid", "jsep.msid-stable",
                        () -> JsepRules.msidStable("offer", offer.sections().getFirst(), sdp(edit(OFFER,
                                "a=msid:s1 t1", "a=msid:s1 t9")).sections().getFirst(), "0")),
                new Plant("new ICE credentials without a restart", "jsep.ice-credentials",
                        () -> JsepRules.offerCredentials("offer", sdp(OFFER.replace("offeruf1", "offeruf2")), offer,
                                answer, false)),
                new Plant("the same ICE credentials for a restart", "jsep.ice-credentials",
                        () -> JsepRules.offerCredentials("offer", offer, offer, answer, true)),
                new Plant("new ICE credentials in an answer to an offer that does not restart", "jsep.ice-credentials",
                        () -> JsepRules.answerCredentials("answer", offer, sdp(ANSWER.replace("answeruf", "answerux")),
                                answer, offer, answer)),
                new Plant("the same ICE credentials in an answer to a restarting offer", "jsep.ice-credentials",
                        () -> JsepRules.answerCredentials("answer", sdp(OFFER.replace("offeruf1", "offeruf2")), answer,
                                answer, offer, answer)),
                new Plant("another session id in the o= line", "jsep.origin",
                        () -> JsepRules.origin("A", List.of(Map.entry(true, offer), Map.entry(false,
                                sdp(OFFER.replace("4611731400430051336", "1")))), List.of())),
                new Plant("two offers in a row two versions apart", "jsep.origin",
                        () -> JsepRules.origin("A", List.of(Map.entry(true, offer), Map.entry(true,
                                sdp(OFFER.replace(" 2 IN IP4", " 4 IN IP4")))), List.of())),
                new Plant("two offers in a row with one version and two texts", "jsep.origin",
                        () -> JsepRules.origin("A", List.of(Map.entry(true, offer), Map.entry(true,
                                sdp(OFFER.replace("a=sendonly", "a=sendrecv")))), List.of())),
                new Plant("an applied version lower than the one before", "jsep.origin",
                        () -> JsepRules.origin("A", List.of(Map.entry(true, offer)), List.of(offer,
                                sdp(OFFER.replace(" 2 IN IP4", " 1 IN IP4"))))),
                new Plant("payload type 111 remapped in the session", "jsep.mapping-stable", () -> {
                    var payloadTypes = new HashMap<String, Map<String, JsepSdp.CodecId>>();
                    var extensions = new HashMap<String, Map<String, Integer>>();
                    JsepRules.mappingStable("offer", offer, payloadTypes, extensions);
                    JsepRules.mappingStable("offer", sdp(OFFER.replace("a=rtpmap:111 opus/48000/2",
                            "a=rtpmap:111 G722/8000")), payloadTypes, extensions);
                }),
                new Plant("an extension id remapped in the session", "jsep.mapping-stable", () -> {
                    var payloadTypes = new HashMap<String, Map<String, JsepSdp.CodecId>>();
                    var extensions = new HashMap<String, Map<String, Integer>>();
                    JsepRules.mappingStable("offer", offer, payloadTypes, extensions);
                    JsepRules.mappingStable("offer", sdp(OFFER.replace(
                            "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
                            "a=extmap:3 urn:ietf:params:rtp-hdrext:ssrc-audio-level")), payloadTypes, extensions);
                }));
        return plants.stream().map(plant -> DynamicTest.dynamicTest(plant.name() + " fails " + plant.check(), () -> {
            try {
                plant.rule().run();
            } catch (TraceViolation violation) {
                assertEquals(plant.check(), violation.check(), violation::getMessage);
                return;
            }
            fail(plant.name() + " passed " + plant.check());
        }));
    }

    @Test
    @DisplayName("an exception of a run joins the violations it recorded, under a harness check, with its cause")
    void crashKeepsViolations() {
        var violations = new JsepSequenceSubject.Violations();
        violations.record(new TraceViolation("jsep.sides-agree", "the accepted section 1 has a transceiver on A only"));
        violations.record(new TraceViolation("bundle.answer-group", "the answer leaves 1 out of its group"));
        violations.record(new TraceViolation("jsep.sides-agree", "a second message of a recorded check"));
        var thrown = new java.util.NoSuchElementException("No value present");
        var failure = violations.composite(JsepSequenceSubject.Violations.crashed("the end of the run", thrown));
        assertEquals("bundle.answer-group+harness.exception/java.util.NoSuchElementException+jsep.sides-agree",
                failure.check());
        assertTrue(failure.getMessage().contains("transceiver on A only"), failure::getMessage);
        assertTrue(failure.getMessage().contains("leaves 1 out of its group"), failure::getMessage);
        assertTrue(!failure.getMessage().contains("a second message"), failure::getMessage);
        assertSame(thrown, failure.getCause());
        // alone, the exception is the failure
        var alone = new JsepSequenceSubject.Violations().composite(JsepSequenceSubject.Violations.crashed("x", thrown));
        assertEquals("harness.exception/java.util.NoSuchElementException", alone.check());
        assertSame(thrown, alone.getCause());
    }

    @Test
    @DisplayName("credentials of a bundled section are those of its group's tagged section")
    void bundledTransport() {
        // the answer bundles 0 and 1, so section 1 uses the transport of section 0, whatever credentials it carries
        var current = sdp(OFFER.replace(
                "a=ice-ufrag:offeruf1\r\na=ice-pwd:offerpassword1offerpass1\r\n" + FINGERPRINT
                        + "\r\na=setup:actpass\r\na=mid:1",
                "a=ice-ufrag:otheruf1\r\na=ice-pwd:otherpassword1otherpass1\r\n" + FINGERPRINT
                        + "\r\na=setup:actpass\r\na=mid:1"));
        assertEquals(List.of("offeruf1", "offerpassword1offerpass1"),
                JsepRules.transport(current, sdp(ANSWER), current.sections().get(1)));
        assertEquals(List.of("otheruf1", "otherpassword1otherpass1"),
                JsepRules.transport(current, sdp(edit(ANSWER, "a=group:BUNDLE 0 1", "a=group:BUNDLE 0")),
                        current.sections().get(1)));
    }
}
