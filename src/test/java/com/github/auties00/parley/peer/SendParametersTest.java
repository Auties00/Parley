package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The webrtc-extensions members of the send parameters: `adaptivePtime` on encodings and the sender's
/// `degradationPreference`, their validation and how the track's encoder learns them.
@DisplayName("send parameters extensions")
class SendParametersTest {
    /// The SDP line separator.
    private static final String CRLF = "\r\n";

    @Test
    @DisplayName("addTransceiver refuses an encoding codec that is not a capability, and keeps a capability one")
    void encodingCodec() {
        var a = peer();
        var foo = com.github.auties00.parley.media.Codec.of("video/FOO", 90000);
        assertThrows(OperationErrorException.class, () -> a.pc().addTransceiver(MediaKind.VIDEO,
                TransceiverInit.builder().sendEncodings(List.of(Encoding.defaults().withCodec(foo))).build()));
        assertThrows(OperationErrorException.class, () -> a.pc().addTransceiver(LocalTrack.video("cam"),
                TransceiverInit.builder().sendEncodings(List.of(Encoding.defaults().withCodec(foo))).build()));
        assertEquals(0, a.pc().getTransceivers().size(), "a refused transceiver is not added");
        var vp8 = a.pc().getCapabilities(MediaKind.VIDEO).codecs().stream()
                .filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP8")).findFirst().orElseThrow();
        var sender = a.pc().addTransceiver(MediaKind.VIDEO,
                TransceiverInit.builder().sendEncodings(List.of(Encoding.defaults().withCodec(vp8))).build()).sender();
        sender.setParameters(sender.getParameters());
    }

    @Test
    @DisplayName("adaptivePtime is accepted on audio and rejected on video, in addTransceiver and setParameters")
    void adaptivePtime() throws InterruptedException {
        var a = peer();
        var mic = LocalTrack.audio("mic");
        var audio = a.pc().addTransceiver(mic, TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.defaults().withAdaptivePtime(true))).build()).sender();
        assertTrue(audio.getParameters().encodings().getFirst().adaptivePtime());
        assertThrows(IllegalArgumentException.class, () -> a.pc().addTransceiver(MediaKind.VIDEO,
                TransceiverInit.builder().sendEncodings(List.of(Encoding.defaults().withAdaptivePtime(true)))
                        .build()));
        var video = a.pc().addTransceiver(MediaKind.VIDEO).sender();
        var videoParameters = video.getParameters();
        assertThrows(InvalidModificationException.class, () -> video.setParameters(videoParameters.withEncodings(
                List.of(videoParameters.encodings().getFirst().withAdaptivePtime(true)))));
        try (var events = mic.events()) {
            events.next();
            var parameters = audio.getParameters();
            var off = parameters.encodings().getFirst().withAdaptivePtime(false);
            audio.setParameters(parameters.withEncodings(List.of(off)));
            assertEquals(new LocalTrackEvent.EncodingChanged(Optional.empty(), off,
                    Optional.empty(), Optional.empty()), events.next());
        }
    }

    @Test
    @DisplayName("removes the rid of a lone send encoding of either kind, as webrtc-pc addTransceiver does")
    void loneEncodingLosesRid() {
        var a = peer();
        var cam = LocalTrack.video("cam");
        var video = a.pc().addTransceiver(cam, TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.ofRid("a").withMaxBitrate(500_000))).build()).sender();
        var encoding = video.getParameters().encodings().getFirst();
        assertEquals(Optional.empty(), encoding.rid());
        assertEquals(java.util.OptionalLong.of(500_000), encoding.maxBitrate(), "the other settings are kept");
        assertThrows(IllegalArgumentException.class, () -> video.generateKeyFrame("a"));
        var audio = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.ofRid("x"))).build()).sender();
        assertEquals(Optional.empty(), audio.getParameters().encodings().getFirst().rid());
        Peers.negotiate(a, peer());
        assertEquals(Optional.empty(), video.getParameters().encodings().getFirst().rid());
    }

    @Test
    @DisplayName("names its static factories apart from the accessors, so no factory call reads as a wither")
    void factoryNames() {
        assertThrows(NoSuchMethodException.class, () -> Encoding.class.getMethod("rid", String.class));
        assertEquals(Optional.of("h"), Encoding.ofRid("h").rid());
        assertThrows(NoSuchMethodException.class, () -> com.github.auties00.parley.ice.IceCandidate.class
                .getMethod("priority", int.class, int.class, int.class));
        assertEquals(2130706431L, com.github.auties00.parley.ice.IceCandidate.computePriority(126, 65535, 1));
    }

    @Test
    @DisplayName("keeps each stream id once, in first-seen order, in addTrack, addTransceiver and setStreams")
    void distinctStreams() {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of("s", "t", "s"));
        assertEquals(List.of("s", "t"), sender.streams());
        var msid = Peers.parse(a.pc().createOffer()).media().getFirst().attributes("msid");
        assertEquals(2, msid.size(), "one a=msid per stream: " + msid);
        sender.setStreams(List.of("u", "u"));
        assertEquals(List.of("u"), sender.streams());
        var init = TransceiverInit.builder().streams(List.of("v", "v", "w")).build();
        assertEquals(List.of("v", "w"), init.streams());
        assertEquals(List.of("v", "w"), a.pc().addTransceiver(MediaKind.VIDEO, init).sender().streams());
    }

    @Test
    @DisplayName("degradationPreference round-trips through getParameters and reaches every encoding's event")
    void degradationPreference() throws InterruptedException {
        var a = peer();
        var cam = LocalTrack.video("cam");
        var sender = a.pc().addTransceiver(cam, TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l"))).build()).sender();
        assertEquals(Optional.empty(), sender.getParameters().degradationPreference());
        try (var events = cam.events()) {
            events.next();
            events.next();
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withDegradationPreference(DegradationPreference.MAINTAIN_RESOLUTION));
            var preference = Optional.of(DegradationPreference.MAINTAIN_RESOLUTION);
            assertEquals(new LocalTrackEvent.EncodingChanged(Optional.of("h"),
                    Encoding.ofRid("h").withScaleResolutionDownBy(2), preference, Optional.empty()), events.next(),
                    "a new preference concerns every encoding");
            assertEquals(new LocalTrackEvent.EncodingChanged(Optional.of("l"),
                    Encoding.ofRid("l").withScaleResolutionDownBy(1), preference, Optional.empty()), events.next());
            assertEquals(preference, sender.getParameters().degradationPreference());
            var same = sender.getParameters();
            sender.setParameters(same);
            assertTrue(events.next(Duration.ZERO).isEmpty(), "an unchanged preference raises nothing");
            var cleared = sender.getParameters().withoutDegradationPreference();
            sender.setParameters(cleared);
            assertEquals(Optional.empty(), ((LocalTrackEvent.EncodingChanged) events.next()).degradationPreference());
            var replacement = LocalTrack.video("other");
            var again = sender.getParameters().withDegradationPreference(DegradationPreference.BALANCED);
            sender.setParameters(again);
            try (var replacementEvents = replacement.events()) {
                sender.replaceTrack(replacement);
                var first = (LocalTrackEvent.EncodingChanged) replacementEvents.next();
                assertEquals(Optional.of(DegradationPreference.BALANCED), first.degradationPreference(),
                        "a replacement track learns the current preference");
            }
        }
    }

    @Test
    @DisplayName("addTransceiver refuses an unknown scalability mode as setParameters does")
    void addTransceiverScalabilityMode() {
        var pc = peer().pc();
        assertThrows(OperationErrorException.class, () -> pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.defaults().withScalabilityMode("XYZ")))
                .build()));
        assertThrows(OperationErrorException.class, () -> pc.addTransceiver(MediaKind.AUDIO, TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.defaults().withScalabilityMode("L1T2")))
                .build()));
        var video = pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.defaults().withScalabilityMode("L1T3")))
                .build());
        assertEquals(Optional.of("L1T3"), video.sender().getParameters().encodings().getFirst().scalabilityMode());
    }

    @Test
    @DisplayName("addTransceiver gives audio one encoding without video members, as webrtc-pc does")
    void addTransceiverAudio() {
        var pc = peer().pc();
        var audio = pc.addTransceiver(MediaKind.AUDIO, TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.ofRid("a").withScaleResolutionDownBy(2).withMaxFramerate(5),
                        Encoding.ofRid("b")))
                .build());
        var encodings = audio.sender().getParameters().encodings();
        assertEquals(1, encodings.size());
        assertTrue(encodings.getFirst().scaleResolutionDownBy().isEmpty());
        assertTrue(encodings.getFirst().maxFramerate().isEmpty());
        assertTrue(encodings.getFirst().rid().isEmpty());
        var offer = Peers.parse(pc.createOffer()).media().getFirst();
        assertTrue(offer.attribute(com.github.auties00.parley.sdp.SdpAttribute.Simulcast.class).isEmpty(),
                "no audio simulcast offered");
    }

    @Test
    @DisplayName("setParameters removes scaleResolutionDownBy and maxFramerate from audio, so 0 fps never mutes it")
    void setParametersAudioVideoMembers() {
        var pc = peer().pc();
        var sender = pc.addTransceiver(LocalTrack.audio("mic")).sender();
        var parameters = sender.getParameters();
        var encoding = parameters.encodings().getFirst().withMaxFramerate(0).withScaleResolutionDownBy(4);
        sender.setParameters(parameters.withEncodings(List.of(encoding)));
        var stored = sender.getParameters().encodings().getFirst();
        assertTrue(stored.maxFramerate().isEmpty(), "maxFramerate is a video member");
        assertTrue(stored.scaleResolutionDownBy().isEmpty(), "scaleResolutionDownBy is a video member");
        assertTrue(sender.isLayerActive(""), "an audio sender keeps sending");
    }

    @Test
    @DisplayName("before the first negotiation, refuses an encoding codec the codec preferences leave out")
    void preferencesBeforeNegotiation() {
        var a = peer();
        var transceiver = a.pc().addTransceiver(LocalTrack.video("cam"));
        var sender = transceiver.sender();
        var capabilities = a.pc().getCapabilities(MediaKind.VIDEO).codecs();
        var vp8 = capabilities.stream().filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP8")).findFirst()
                .orElseThrow();
        var vp9 = capabilities.stream().filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP9")).findFirst()
                .orElseThrow();
        transceiver.setCodecPreferences(List.of(vp9));
        var parameters = sender.getParameters();
        assertThrows(InvalidModificationException.class, () -> sender.setParameters(
                parameters.withEncodings(List.of(parameters.encodings().getFirst().withCodec(vp8)))));
        assertEquals(Optional.empty(), sender.getParameters().encodings().getFirst().codec());
        var again = sender.getParameters();
        sender.setParameters(again.withEncodings(List.of(again.encodings().getFirst().withCodec(vp9))));
        assertEquals(Optional.of(vp9), sender.getParameters().encodings().getFirst().codec());
        transceiver.setCodecPreferences(List.of());
        var restored = sender.getParameters();
        sender.setParameters(restored.withEncodings(List.of(restored.encodings().getFirst().withCodec(vp8))));
        assertEquals(Optional.of(vp8), sender.getParameters().encodings().getFirst().codec(),
                "without preferences every capability can be chosen");
    }

    @Test
    @DisplayName("removes an encoding codec the renegotiation no longer allows, so setParameters(getParameters()) works")
    void renegotiationDropsCodec() {
        var a = peer();
        var b = peer();
        var sender = a.pc().addTrack(LocalTrack.video("cam"), "s");
        Peers.negotiate(a, b);
        var vp9 = sender.getParameters().codecs().stream().map(com.github.auties00.parley.media.RtpCodecParameters::codec)
                .filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP9")).findFirst().orElseThrow();
        var parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst().withCodec(vp9))));
        assertEquals(Optional.of(vp9), sender.getParameters().encodings().getFirst().codec());
        b.pc().getTransceivers().getFirst().setCodecPreferences(List.of(com.github.auties00.parley.media.Codec.vp8()));
        Peers.negotiate(b, a);
        var renegotiated = sender.getParameters();
        assertTrue(renegotiated.codecs().stream().noneMatch(codec -> codec.codec().mimeType().equalsIgnoreCase("video/VP9")),
                "VP9 is no longer negotiated: " + renegotiated.codecs());
        assertEquals(Optional.empty(), renegotiated.encodings().getFirst().codec(), "the stale codec is removed");
        sender.setParameters(renegotiated);
    }

    @Test
    @DisplayName("the receiver reports the extensions negotiated for receiving and its own fmtp, the sender those for sending")
    void receiverParametersOwnDirection() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(LocalTrack.audio("mic"));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        var lines = new java.util.ArrayList<>(offer.sdp().lines().toList());
        var extmap = lines.stream().filter(line -> line.startsWith("a=extmap:")).findFirst().orElseThrow();
        var uri = extmap.substring(extmap.indexOf(' ') + 1);
        var id = Integer.parseInt(extmap.substring("a=extmap:".length(), extmap.indexOf(' ')));
        lines.set(lines.indexOf(extmap), "a=extmap:" + id + "/recvonly " + uri);
        var fmtp = lines.stream().filter(line -> line.startsWith("a=fmtp:111 ")).findFirst().orElseThrow();
        lines.set(lines.indexOf(fmtp), fmtp + ";stereo=1");
        b.pc().setRemoteDescription(JsepDescription.offer(String.join(CRLF, lines) + CRLF));
        var transceiver = b.pc().getTransceivers().getFirst();
        transceiver.sender().replaceTrack(LocalTrack.audio("b"));
        transceiver.setDirection(TransceiverDirection.SENDRECV);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        assertTrue(answer.sdp().contains("a=extmap:" + id + "/sendonly " + uri), answer.sdp());
        var received = transceiver.receiver().getParameters();
        var sent = transceiver.sender().getParameters();
        assertTrue(received.headerExtensions().stream().noneMatch(extension -> extension.id() == id),
                "the receiver never receives a sendonly extension: " + received.headerExtensions());
        assertTrue(sent.headerExtensions().stream().anyMatch(extension -> extension.id() == id),
                "the sender sends it: " + sent.headerExtensions());
        var receivedOpus = received.codecs().stream().filter(codec -> codec.payloadType() == 111).findFirst()
                .orElseThrow().codec().formatParameters();
        assertTrue(!receivedOpus.containsKey("stereo"), "the receiver reports its own fmtp: " + receivedOpus);
        var sentOpus = sent.codecs().stream().filter(codec -> codec.payloadType() == 111).findFirst()
                .orElseThrow().codec().formatParameters();
        assertEquals("1", sentOpus.get("stereo"), "the sender honours the peer's receive preferences");
    }
}
