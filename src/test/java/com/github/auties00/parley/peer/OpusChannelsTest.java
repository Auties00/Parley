package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An Opus codec written without its channel count, `Codec.of("audio/opus", 48000)`: RFC 7587 section 7 has every
/// Opus `a=rtpmap` state two channels, so it must be the two-channel Opus every browser offers.
@DisplayName("an Opus codec without a channel count")
class OpusChannelsTest {
    private static List<String> rtpmaps(JsepDescription description) {
        return description.sdp().lines().filter(line -> line.startsWith("a=rtpmap:")).toList();
    }

    @Test
    @DisplayName("is the two-channel Opus and matches it")
    void normalized() {
        var bare = Codec.of("audio/opus", 48000);
        assertEquals(OptionalInt.of(2), bare.channels());
        assertEquals(Codec.opus(), bare);
        assertTrue(Codec.opus().matches(bare));
        assertEquals(OptionalInt.of(2), Codec.of("audio/OPUS", 48000).channels());
        assertEquals(OptionalInt.empty(), Codec.of("audio/opusx", 48000).channels(), "only Opus is normalised");
    }

    @Test
    @DisplayName("is offered as opus/48000/2 and answers a browser-style offer with audio")
    void negotiates() {
        var configuration = Configuration.builder().codecs(List.of(Codec.of("audio/opus", 48000), Codec.vp8())).build();
        try (var offerer = PeerConnection.create(configuration)) {
            offerer.addTransceiver(MediaKind.AUDIO);
            var rtpmaps = rtpmaps(offerer.createOffer());
            assertTrue(rtpmaps.stream().anyMatch(line -> line.endsWith(" opus/48000/2")), rtpmaps.toString());
            assertTrue(rtpmaps.stream().noneMatch(line -> line.endsWith(" opus/48000")), rtpmaps.toString());
        }
        try (var browser = PeerConnection.create(); var answerer = PeerConnection.create(configuration)) {
            browser.addTransceiver(MediaKind.AUDIO);
            var offer = browser.createOffer();
            browser.setLocalDescription(offer);
            answerer.setRemoteDescription(offer);
            var answer = answerer.createAnswer();
            assertTrue(answer.sdp().lines().anyMatch(line -> line.startsWith("m=audio ")
                    && !line.startsWith("m=audio 0 ")), answer.sdp());
            assertTrue(rtpmaps(answer).stream().anyMatch(line -> line.endsWith(" opus/48000/2")), answer.sdp());
        }
    }

    @Test
    @DisplayName("is accepted by setCodecPreferences as the Opus capability")
    void preferences() {
        try (var connection = PeerConnection.create()) {
            var transceiver = connection.addTransceiver(MediaKind.AUDIO);
            transceiver.setCodecPreferences(List.of(Codec.of("audio/opus", 48000)));
            assertTrue(rtpmaps(connection.createOffer()).stream().anyMatch(line -> line.endsWith(" opus/48000/2")));
        }
    }

    @Test
    @DisplayName("stated with one channel is refused by the configuration, citing RFC 7587")
    void monoRefused() {
        var builder = Configuration.builder().codecs(List.of(Codec.of("audio/opus", 48000, 1)));
        var error = assertThrows(IllegalArgumentException.class, builder::build);
        assertTrue(error.getMessage().contains("RFC 7587"), error.getMessage());
    }

    @Test
    @DisplayName("a preference that differs from a capability only in a field names that field")
    void preferenceErrorNamesField() {
        try (var connection = PeerConnection.create()) {
            var transceiver = connection.addTransceiver(MediaKind.AUDIO);
            var channels = assertThrows(InvalidModificationException.class,
                    () -> transceiver.setCodecPreferences(List.of(Codec.of("audio/opus", 48000, 1))));
            assertTrue(channels.getMessage().contains("channels"), channels.getMessage());
            var rate = assertThrows(InvalidModificationException.class,
                    () -> transceiver.setCodecPreferences(List.of(Codec.of("audio/opus", 16000))));
            assertTrue(rate.getMessage().contains("clock rate"), rate.getMessage());
            var unknown = assertThrows(InvalidModificationException.class,
                    () -> transceiver.setCodecPreferences(List.of(Codec.of("audio/iLBC", 8000))));
            assertNotEquals(-1, unknown.getMessage().indexOf("not a AUDIO capability"), unknown.getMessage());
        }
    }
}
