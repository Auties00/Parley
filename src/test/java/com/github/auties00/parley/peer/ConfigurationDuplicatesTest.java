package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The configuration lists that name one entity per entry: a repeated codec or SRTP profile is refused, so no offer
/// lists a payload type twice.
@DisplayName("configuration duplicates")
class ConfigurationDuplicatesTest {
    @Test
    @DisplayName("refuses two equal codecs, so no offer lists one payload type twice with two rtpmap lines")
    void repeatedCodec() {
        var builder = Configuration.builder()
                .codecs(List.of(Codec.of("audio/opus", 48000, 2), Codec.of("audio/opus", 48000, 2)));
        assertThrowsExactly(IllegalArgumentException.class, builder::build);
    }

    @Test
    @DisplayName("refuses two codecs that differ only in the case of their media type, which compare equal")
    void repeatedCodecCase() {
        var builder = Configuration.builder()
                .codecs(List.of(Codec.of("audio/opus", 48000, 2), Codec.of("audio/OPUS", 48000, 2)));
        assertThrowsExactly(IllegalArgumentException.class, builder::build);
    }

    @Test
    @DisplayName("refuses an SRTP profile listed twice, which use_srtp lists once")
    void repeatedProfile() {
        var builder = Configuration.builder()
                .srtpProfiles(List.of(SrtpProfile.AEAD_AES_128_GCM, SrtpProfile.AEAD_AES_128_GCM));
        assertThrowsExactly(IllegalArgumentException.class, builder::build);
    }

    @Test
    @DisplayName("lists each payload type once, with one rtpmap, in an offer of the default codecs")
    void offerListsEachPayloadTypeOnce() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var sdp = a.pc().createOffer().sdp();
        var sections = sdp.split("\r\nm=");
        var checked = 0;
        for (var i = 1; i < sections.length; i++) {
            var lines = sections[i].split("\r\n");
            var formats = Arrays.asList(lines[0].split(" ")).subList(3, lines[0].split(" ").length);
            assertEquals(formats.size(), new HashSet<>(formats).size(), "m=" + lines[0]);
            var rtpmaps = new HashMap<String, Integer>();
            for (var line : lines) {
                if (line.startsWith("a=rtpmap:")) {
                    rtpmaps.merge(line.substring(9, line.indexOf(' ')), 1, Integer::sum);
                }
            }
            rtpmaps.forEach((type, count) -> assertEquals(1, count, "a=rtpmap:" + type + " in m=" + lines[0]));
            checked++;
        }
        assertTrue(checked >= 2, sdp);
    }
}
