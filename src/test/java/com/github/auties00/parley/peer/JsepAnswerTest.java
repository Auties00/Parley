package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertSame;

/// Checks the media sections an answerer writes for offers that browsers, SFUs and gateways send: simulcast in both
/// directions, rid payload type restrictions, codec configurations and legacy RTP profiles.
@DisplayName("JSEP answers")
class JsepAnswerTest {
    /// {@return the description with its lines filtered and `extra` inserted before the first `a=mid:` line}
    static String edit(String sdp, java.util.function.Predicate<String> keep, String extra) {
        var kept = sdp.lines().filter(keep).collect(Collectors.joining("\r\n", "", "\r\n"));
        return kept.replaceFirst("a=mid:", java.util.regex.Matcher.quoteReplacement(extra + "a=mid:"));
    }

    /// {@return the payload type an offer's first section maps `encoding` to}
    static int payloadType(String sdp, String encoding) {
        var matcher = Pattern.compile("a=rtpmap:(\\d+) " + encoding + "/").matcher(sdp);
        assertTrue(matcher.find(), encoding);
        return Integer.parseInt(matcher.group(1));
    }

    /// {@return `sdp` with payload type `from` renumbered `to` in the `m=` lines and the attributes that name it}
    static String renumber(String sdp, int from, int to) {
        return sdp.lines().map(line -> {
            if (line.startsWith("m=")) {
                var tokens = new java.util.ArrayList<>(List.of(line.split(" ")));
                for (var index = 3; index < tokens.size(); index++) {
                    if (tokens.get(index).equals(Integer.toString(from))) {
                        tokens.set(index, Integer.toString(to));
                    }
                }
                return String.join(" ", tokens);
            }
            for (var attribute : List.of("a=rtpmap:", "a=fmtp:", "a=rtcp-fb:")) {
                if (line.startsWith(attribute + from + " ")) {
                    return attribute + to + line.substring(attribute.length() + Integer.toString(from).length());
                }
            }
            return line.replace("apt=" + from, "apt=" + to);
        }).collect(Collectors.joining("\r\n", "", "\r\n"));
    }

    @Nested
    @DisplayName("payload types under RTCP multiplexing")
    class RtcpMuxPayloadTypes {
        @Test
        @DisplayName("leaves out an offered codec whose payload type is in 64..95, which RTCP packets overlap")
        void offeredCollidingPayloadType() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer().sdp();
            var vp8 = payloadType(offer, "VP8");
            assertFalse(offer.contains("a=rtpmap:72 "), offer);
            b.pc().setRemoteDescription(JsepDescription.offer(renumber(offer, vp8, 72)));
            var answer = b.pc().createAnswer();
            var section = parse(answer).media().getFirst();
            assertFalse(section.formats().contains("72"), answer.sdp());
            assertFalse(section.isRejected(), "the other codecs are still accepted");
            assertTrue(section.attributes(SdpAttribute.Fmtp.class).stream()
                    .noneMatch(fmtp -> fmtp.parameters().equals("apt=72")), "nor its retransmission format");
            b.pc().setLocalDescription(answer);
            assertTrue(b.backend().last().media().getFirst().codecs().stream()
                    .noneMatch(codec -> codec.payloadType() == 72));
        }

        @Test
        @DisplayName("refuses an answer that accepts a payload type in 64..95 with an OperationError")
        void answeredCollidingPayloadType() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer().sdp();
            var vp8 = payloadType(answer, "VP8");
            org.junit.jupiter.api.Assertions.assertThrows(OperationErrorException.class,
                    () -> a.pc().setRemoteDescription(JsepDescription.answer(renumber(answer, vp8, 72))));
            assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
        }
    }

    @Nested
    @DisplayName("simulcast")
    class Simulcast {
        @Test
        @DisplayName("writes one a=simulcast line for both directions and sends the layers it advertised")
        void bothDirections() {
            var a = peer();
            var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
            b.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDRECV)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2)))
                    .build());
            negotiate(b, a);
            a.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.SENDRECV);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            var edited = edit(offer.sdp(), line -> !line.startsWith("a=ssrc"),
                    "a=rid:x send\r\na=rid:y send\r\na=rid:h recv\r\na=rid:m recv\r\na=simulcast:send x;y recv h;m\r\n");
            b.pc().setRemoteDescription(JsepDescription.offer(edited));
            var answer = b.pc().createAnswer();
            var section = parse(answer).media().getFirst();
            assertEquals(1, answer.sdp().lines().filter(line -> line.startsWith("a=simulcast")).count(),
                    answer.sdp());
            var simulcast = section.attribute(SdpAttribute.Simulcast.class).orElseThrow();
            assertEquals(List.of("h", "m"), simulcast.send().stream().map(streams -> streams.getFirst().rid()).toList());
            assertEquals(List.of("x", "y"), simulcast.receive().stream().map(streams -> streams.getFirst().rid())
                    .toList());
            b.pc().setLocalDescription(answer);
            var media = b.backend().last().media().getFirst();
            assertEquals(List.of("h", "m"), media.sendLayers().stream().map(layer -> layer.rid().orElseThrow())
                    .toList());
            assertEquals(List.of("x", "y"), media.receiveLayers().stream().map(layer -> layer.rid().orElseThrow())
                    .toList());
        }

        @Test
        @DisplayName("never marks a stream the offer sends initially paused, having no RTP stream pause and resume")
        void pausedStreamsAnsweredUnpaused() {
            var a = peer();
            var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = edit(a.pc().createOffer().sdp(), line -> !line.startsWith("a=ssrc"),
                    "a=rid:h send\r\na=rid:m send\r\na=simulcast:send ~h;m\r\n");
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = b.pc().createAnswer();
            var simulcast = parse(answer).media().getFirst().attribute(SdpAttribute.Simulcast.class).orElseThrow();
            assertEquals(List.of("h", "m"), simulcast.receive().stream().map(streams -> streams.getFirst().rid())
                    .toList(), answer.sdp());
            assertTrue(simulcast.receive().stream().flatMap(List::stream)
                    .noneMatch(SdpAttribute.Simulcast.Stream::paused), answer.sdp());
            assertFalse(answer.sdp().contains("~"), answer.sdp());
        }

        @Test
        @DisplayName("sends the simulcast an offer asks to receive from a sender that set no encodings, until rollback")
        void proposedBySfuOffer() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            var offer = edit(a.pc().createOffer().sdp(), line -> true,
                    "a=rid:f recv\r\na=rid:h recv\r\na=rid:q recv\r\na=simulcast:recv q;h;f\r\n");
            var sender = b.pc().addTrack(LocalTrack.video("cam"));
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            assertEquals(List.of("q", "h", "f"), sender.getParameters().encodings().stream()
                    .map(encoding -> encoding.rid().orElseThrow()).toList());
            assertEquals(List.of(4.0, 2.0, 1.0), sender.getParameters().encodings().stream()
                    .map(encoding -> encoding.scaleResolutionDownBy().orElseThrow()).toList());
            b.pc().setRemoteDescription(JsepDescription.rollback());
            assertEquals(1, sender.getParameters().encodings().size(), "a rollback restores the sole encoding");
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = parse(b.pc().createAnswer()).media().getFirst();
            assertEquals(List.of("q", "h", "f"), answer.attribute(SdpAttribute.Simulcast.class).orElseThrow().send()
                    .stream().map(streams -> streams.getFirst().rid()).toList());
            b.pc().setLocalDescription(b.pc().createAnswer());
            assertEquals(List.of("q", "h", "f"), b.backend().last().media().getFirst().sendLayers().stream()
                    .map(layer -> layer.rid().orElseThrow()).toList());
        }

        @Test
        @DisplayName("disables simulcast for a section with several a=simulcast lines (RFC 8853 section 5.3.2)")
        void repeatedSimulcastLines() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            var offer = edit(a.pc().createOffer().sdp(), line -> true,
                    "a=rid:a recv\r\na=rid:b recv\r\na=rid:c recv\r\na=simulcast:recv a;b\r\na=simulcast:recv c\r\n");
            var sender = b.pc().addTrack(LocalTrack.video("cam"));
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            assertEquals(1, sender.getParameters().encodings().size(), "the sender keeps a single encoding");
            var answer = b.pc().createAnswer();
            var section = parse(answer).media().getFirst();
            assertTrue(section.attributes("simulcast").isEmpty(), answer.sdp());
            assertTrue(section.attributes("rid").isEmpty(), answer.sdp());
            b.pc().setLocalDescription(answer);
            assertTrue(b.backend().last().media().getFirst().sendLayers().size() <= 1);
            assertEquals(1, sender.getParameters().encodings().size());
        }

        @Test
        @DisplayName("answers a recv rid with the restrictions and pt= list it meets, and discards the others")
        void recvRidRestrictions() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            var plain = a.pc().createOffer().sdp();
            var rtpmaps = Pattern.compile("a=rtpmap:(\\d+) ([^/]+)/").matcher(plain);
            var media = new java.util.ArrayList<Integer>();
            var names = new java.util.ArrayList<String>();
            var used = new java.util.HashSet<Integer>();
            while (rtpmaps.find()) {
                var type = Integer.parseInt(rtpmaps.group(1));
                used.add(type);
                var name = rtpmaps.group(2).toLowerCase(java.util.Locale.ROOT);
                if (!List.of("rtx", "red", "ulpfec", "flexfec-03", "flexfec").contains(name)) {
                    media.add(type);
                    names.add(name);
                }
            }
            assertTrue(media.size() >= 2, plain);
            var second = media.get(1);
            var unused = java.util.stream.IntStream.rangeClosed(96, 127).filter(type -> !used.contains(type))
                    .findFirst().orElseThrow();
            var offer = edit(plain, line -> true,
                    "a=rid:h recv\r\n"
                            + "a=rid:m recv max-br=200000;max-fps=15\r\n"
                            + "a=rid:l recv max-width=320;max-height=180\r\n"
                            + "a=rid:p recv pt=" + second + "\r\n"
                            + "a=rid:z recv pt=" + unused + "\r\n"
                            + "a=simulcast:recv h;m;l;p;z\r\n");
            var sender = b.pc().addTrack(LocalTrack.video("cam"));
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = b.pc().createAnswer();
            var section = parse(answer).media().getFirst();
            assertEquals(List.of("h", "m", "p"), section.attribute(SdpAttribute.Simulcast.class).orElseThrow().send()
                    .stream().map(streams -> streams.getFirst().rid()).toList(), answer.sdp());
            var rids = section.attributes(SdpAttribute.Rid.class).stream()
                    .collect(Collectors.toMap(SdpAttribute.Rid::id, rid -> rid));
            assertEquals(java.util.Set.of("h", "m", "p"), rids.keySet(), "the unmet rids are discarded");
            assertEquals(java.util.Map.of("max-br", "200000", "max-fps", "15"), rids.get("m").restrictions());
            assertEquals(List.of(second), rids.get("p").payloadTypes());
            b.pc().setLocalDescription(answer);
            var layers = b.backend().last().media().getFirst().sendLayers();
            assertEquals(List.of("h", "m", "p"), layers.stream().map(layer -> layer.rid().orElseThrow()).toList());
            var encodings = layers.stream().map(Negotiated.SendLayer::encoding).toList();
            assertEquals(java.util.OptionalLong.of(200_000), encodings.get(1).maxBitrate());
            assertEquals(java.util.OptionalDouble.of(15), encodings.get(1).maxFramerate());
            assertTrue(encodings.get(0).maxBitrate().isEmpty(), "an unrestricted rid keeps its encoding");
            assertEquals(names.get(1), encodings.get(2).codec().orElseThrow().name().toLowerCase(java.util.Locale.ROOT),
                    "the pt= list moves the layer off the section's default codec");
            var own = sender.getParameters().encodings();
            assertEquals(List.of("h", "m", "p"), own.stream().map(encoding -> encoding.rid().orElseThrow()).toList());
            assertTrue(own.get(1).maxBitrate().isEmpty() && own.get(1).maxFramerate().isEmpty()
                    && own.get(2).codec().isEmpty(), "the restrictions leave the sender's own encodings as they were");
        }

        @Test
        @DisplayName("receives one layer per accepted stream: declared rids, first alternative, at most eight")
        void boundedReceiveLayers() {
            var a = peer();
            var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDONLY));
            var rids = new StringBuilder();
            var streams = new java.util.ArrayList<String>();
            for (var i = 0; i < 12; i++) {
                rids.append("a=rid:r").append(i).append(" send\r\n");
                streams.add(i == 0 ? "r0,zz" : "r" + i);
            }
            rids.append("a=rid:x send\r\n");
            streams.add(1, "undeclared");
            var offer = edit(a.pc().createOffer().sdp(), line -> !line.startsWith("a=ssrc"),
                    rids + "a=simulcast:send " + String.join(";", streams) + "\r\n");
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var section = parse(answer).media().getFirst();
            var received = section.attribute(SdpAttribute.Simulcast.class).orElseThrow().receive();
            var expected = List.of("r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7");
            assertEquals(expected, received.stream().map(alternatives -> {
                assertEquals(1, alternatives.size(), "one alternative per stream");
                return alternatives.getFirst().rid();
            }).toList());
            assertEquals(expected, section.attributes(SdpAttribute.Rid.class).stream().map(SdpAttribute.Rid::id)
                    .toList());
            assertEquals(expected, b.backend().last().media().getFirst().receiveLayers().stream()
                    .map(layer -> layer.rid().orElseThrow()).toList());
        }

        @Test
        @DisplayName("keeps only the answered payload types in recv rids and drops a rid left with none")
        void ridPayloadTypes() {
            var a = peer();
            var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
            a.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l")))
                    .build());
            var offer = a.pc().createOffer().sdp();
            var vp8 = payloadType(offer, "VP8");
            var edited = offer.lines().map(line -> {
                if (line.startsWith("m=video")) {
                    return line + " 110";
                }
                if (line.equals("a=rid:h send")) {
                    return "a=rid:h send pt=" + vp8 + ",110\r\na=rtpmap:110 XYZ/90000";
                }
                if (line.equals("a=rid:m send")) {
                    return "a=rid:m send pt=110";
                }
                return line;
            }).collect(Collectors.joining("\r\n", "", "\r\n"));
            b.pc().setRemoteDescription(JsepDescription.offer(edited));
            var answer = parse(b.pc().createAnswer()).media().getFirst();
            assertTrue(answer.formats().stream().noneMatch(format -> format.equals("110")));
            var rids = answer.attributes(SdpAttribute.Rid.class);
            assertEquals(List.of("h", "l"), rids.stream().map(SdpAttribute.Rid::id).toList());
            assertEquals(List.of(vp8), rids.getFirst().payloadTypes());
            assertEquals(List.of("h", "l"), answer.attribute(SdpAttribute.Simulcast.class).orElseThrow().receive()
                    .stream().map(streams -> streams.getFirst().rid()).toList());
        }
    }

    /// {@return `sdp` with the `a=fmtp` line of payload type `payloadType` replaced by `parameters`}
    static String withFmtp(String sdp, int payloadType, String parameters) {
        return sdp.lines().map(line -> line.startsWith("a=fmtp:" + payloadType + " ")
                        ? "a=fmtp:" + payloadType + " " + parameters : line)
                .collect(Collectors.joining("\r\n", "", "\r\n"));
    }

    /// {@return the `a=fmtp` text the first section of `description` gives payload type `payloadType`}
    static String fmtpOf(JsepDescription description, int payloadType) {
        return parse(description).media().getFirst().attributes(SdpAttribute.Fmtp.class).stream()
                .filter(fmtp -> fmtp.payloadType() == payloadType).map(SdpAttribute.Fmtp::parameters)
                .findFirst().orElse("");
    }

    @Nested
    @DisplayName("format parameters")
    class FormatParameters {
        @Test
        @DisplayName("answers Opus with its own receive preferences, not the offerer's or its sender properties")
        void opusOwnParameters() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer().sdp();
            var opus = payloadType(offer, "opus");
            b.pc().setRemoteDescription(JsepDescription.offer(withFmtp(offer, opus,
                    "maxaveragebitrate=16000;sprop-stereo=1;stereo=1;usedtx=1")));
            var answer = b.pc().createAnswer();
            assertEquals("minptime=10;useinbandfec=1", fmtpOf(answer, opus), answer.sdp());
        }

        @Test
        @DisplayName("answers H.264 with its own level under level asymmetry and never echoes sprop-parameter-sets")
        void h264OwnLevel() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer().sdp();
            var h264 = Integer.parseInt(Pattern.compile("a=fmtp:(\\d+) [^\r\n]*profile-level-id=64001f")
                    .matcher(offer).results().findFirst().orElseThrow().group(1));
            b.pc().setRemoteDescription(JsepDescription.offer(withFmtp(offer, h264,
                    "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640034;"
                            + "sprop-parameter-sets=Z0LAH9oBQBbpqAgICgAAAwACAAADAHkeMGVA,aM4NiA==")));
            var answer = b.pc().createAnswer();
            assertEquals("level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=64001f",
                    fmtpOf(answer, h264), answer.sdp());
        }

        @Test
        @DisplayName("answers H.264 at the offered level when it is lower and level asymmetry is not allowed")
        void h264LowerLevel() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer().sdp();
            var h264 = Integer.parseInt(Pattern.compile("a=fmtp:(\\d+) [^\r\n]*profile-level-id=42e01f")
                    .matcher(offer).results().findFirst().orElseThrow().group(1));
            b.pc().setRemoteDescription(JsepDescription.offer(withFmtp(offer, h264,
                    "packetization-mode=1;profile-level-id=42e00a")));
            var answer = b.pc().createAnswer();
            assertTrue(fmtpOf(answer, h264).contains("profile-level-id=42e00a"), answer.sdp());
        }

        @Test
        @DisplayName("sends under the answerer's receive preferences when it offered")
        void offererTakesAnswerParameters() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            var opus = payloadType(offer.sdp(), "opus");
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(JsepDescription.answer(withFmtp(answer.sdp(), opus,
                    "maxplaybackrate=16000;stereo=1")));
            var codec = a.backend().last().media().getFirst().codecs().getFirst().codec();
            assertEquals(java.util.Map.of("maxplaybackrate", "16000", "stereo", "1"), codec.formatParameters());
        }

        @Test
        @DisplayName("keeps the offered parameters of a payload type the answer writes no a=fmtp for")
        void answerWithoutFmtp() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var stripped = answer.sdp().lines()
                    .filter(line -> !line.startsWith("a=fmtp:") || line.contains(" apt="))
                    .collect(Collectors.joining("\r\n", "", "\r\n"));
            a.pc().setRemoteDescription(JsepDescription.answer(stripped));
            var codecs = a.backend().last().media().getFirst().codecs();
            assertTrue(codecs.stream().anyMatch(entry -> CodecCatalog.subtype(entry.codec()).equals("h264")));
            for (var negotiated : codecs) {
                assertEquals(fmtpOf(offer, negotiated.payloadType()),
                        CodecCatalog.fmtpLine(negotiated.codec()).orElse(""), negotiated.toString());
            }
        }

        @Test
        @DisplayName("maps the offer's a=ptime and a=maxptime to the negotiated Opus codec, as RFC 7587 section 7 does")
        void packetDurationAttributes() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = edit(a.pc().createOffer().sdp(), line -> true, "a=ptime:20\r\na=maxptime:40\r\n");
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            b.pc().setLocalDescription(b.pc().createAnswer());
            var codec = b.backend().last().media().getFirst().codecs().getFirst().codec();
            var parameters = com.github.auties00.parley.payload.OpusParameters.parse(codec.formatParameters());
            assertEquals(java.util.OptionalInt.of(20), parameters.ptime(), codec.toString());
            assertEquals(java.util.OptionalInt.of(40), parameters.maxPtime(), codec.toString());
        }

        @Test
        @DisplayName("writes a configured ptime and maxptime as a=ptime and a=maxptime, never inside a=fmtp")
        void packetDurationsWrittenAsAttributes() {
            var opus = Codec.opus().withFormatParameters(java.util.Map.of("useinbandfec", "1", "ptime", "40",
                    "maxptime", "60"));
            var a = peer(builder -> builder.codecs(List.of(opus)));
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer();
            var section = parse(offer).media().getFirst();
            assertEquals(java.util.Optional.of(new SdpAttribute.Ptime(40)),
                    section.attribute(SdpAttribute.Ptime.class), offer.sdp());
            assertEquals(java.util.Optional.of(new SdpAttribute.MaxPtime(60)),
                    section.attribute(SdpAttribute.MaxPtime.class), offer.sdp());
            assertEquals("useinbandfec=1", fmtpOf(offer, payloadType(offer.sdp(), "opus")), offer.sdp());
        }

        @Test
        @DisplayName("sends under the offerer's receive preferences when it answered")
        void answererTakesOfferParameters() {
            var a = peer();
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = a.pc().createOffer().sdp();
            var opus = payloadType(offer, "opus");
            b.pc().setRemoteDescription(JsepDescription.offer(withFmtp(offer, opus, "stereo=1;usedtx=1")));
            b.pc().setLocalDescription(b.pc().createAnswer());
            var codec = b.backend().last().media().getFirst().codecs().getFirst().codec();
            assertEquals(java.util.Map.of("stereo", "1", "usedtx", "1"), codec.formatParameters());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"tier-flag=1", "tx-mode=MSST", "profile-space=1"})
    @DisplayName("refuses an H.265 configuration that differs in a parameter RFC 7798 has both sides use alike")
    void h265Symmetric(String parameter) {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var offer = a.pc().createOffer().sdp();
        var h265 = payloadType(offer, "H265");
        var name = parameter.substring(0, parameter.indexOf('='));
        var edited = offer.lines().map(line -> {
            if (!line.startsWith("a=fmtp:" + h265 + " ")) {
                return line;
            }
            var fields = new java.util.ArrayList<>(List.of(line.substring(line.indexOf(' ') + 1).split(";")));
            fields.removeIf(field -> field.startsWith(name + "="));
            fields.add(parameter);
            return "a=fmtp:" + h265 + " " + String.join(";", fields);
        }).collect(Collectors.joining("\r\n", "", "\r\n"));
        b.pc().setRemoteDescription(JsepDescription.offer(edited));
        var answer = b.pc().createAnswer().sdp();
        assertFalse(answer.contains("H265/"), answer);
        assertFalse(CodecCatalog.matches(Codec.of("video/H265", 90000), new Codec("video/H265", 90000,
                java.util.OptionalInt.empty(), java.util.Map.of(name, parameter.substring(name.length() + 1)))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"RTP/SAVPF", "RTP/SAVP", "RTP/AVPF", "RTP/AVP"})
    @DisplayName("accepts a legacy RTP profile keyed by a=fingerprint and echoes it")
    void legacyProfile(String profile) {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        var offer = a.pc().createOffer().sdp().replace("UDP/TLS/RTP/SAVPF", profile);
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = b.pc().createAnswer();
        var section = parse(answer).media().getFirst();
        assertEquals(profile, section.protocol());
        assertNotEquals(0, section.port());
        b.pc().setLocalDescription(answer);
        assertEquals(1, b.backend().last().media().size());
    }

    @Test
    @DisplayName("rejects a legacy RTP profile without any a=fingerprint")
    void legacyProfileWithoutFingerprint() {
        var a = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        var offer = a.pc().createOffer().sdp().replace("UDP/TLS/RTP/SAVPF", "RTP/AVP").lines()
                .filter(line -> !line.startsWith("a=fingerprint")).collect(Collectors.joining("\r\n", "", "\r\n"));
        var b = peer();
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        assertEquals(0, parse(b.pc().createAnswer()).media().getFirst().port());
    }
    @Nested
    @DisplayName("answers without the MID extension")
    class WithoutMid {
        @Test
        @DisplayName("connects on an answer whose endpoint writes no a=mid, a=group or sdes:mid extension")
        void connects() throws Exception {
            var timeout = Duration.ofSeconds(10);
            try (var a = loopback(BundlePolicy.BALANCED); var b = loopback(BundlePolicy.BALANCED)) {
                var transceiver = a.addTransceiver(MediaKind.AUDIO);
                a.setLocalDescription(a.createOffer());
                assertTrue(a.awaitIceGatheringComplete(timeout));
                b.setRemoteDescription(a.localDescription().orElseThrow());
                b.setLocalDescription(b.createAnswer());
                assertTrue(b.awaitIceGatheringComplete(timeout));
                var legacy = b.localDescription().orElseThrow().sdp().lines()
                        .filter(line -> !line.startsWith("a=mid:") && !line.startsWith("a=group:")
                                && !(line.startsWith("a=extmap:") && line.contains("sdes:mid")))
                        .collect(Collectors.joining("\r\n", "", "\r\n"));
                a.setRemoteDescription(JsepDescription.answer(legacy));
                assertEquals(SignalingState.STABLE, a.signalingState());
                assertEquals(parse(a.localDescription().orElseThrow()).media().getFirst().mid(),
                        transceiver.mid(), "the transceiver keeps the mid it offered");
                assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, timeout), "a connects");
                assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, timeout), "b connects");
                assertSame(transceiver.sender().transport().orElseThrow(),
                        transceiver.receiver().transport().orElseThrow());
            }
        }

        /// {@return a connection gathering loopback UDP candidates only, under `policy`}
        private static PeerConnection loopback(BundlePolicy policy) {
            return PeerConnection.create(Configuration.builder()
                    .bundlePolicy(policy)
                    .loopbackCandidates(true)
                    .tcpCandidates(false)
                    .networkStack(new LoopbackStack())
                    .build());
        }
    }
}
