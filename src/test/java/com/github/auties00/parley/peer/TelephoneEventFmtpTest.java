package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// A format parameter without a name, which [Codec] stores under the empty name (telephone-event's `0-15`, RED's
/// `111/111`), is written as its bare value in `a=fmtp` lines and in the codec statistics' `sdpFmtpLine`.
@DisplayName("telephone-event format parameters")
class TelephoneEventFmtpTest {
    @Test
    @DisplayName("offers Codec.telephoneEvent's event list as a=fmtp:<pt> 0-15, as RFC 4733 writes it")
    void offerFmtp() {
        var a = peer(builder -> builder.codecs(List.of(Codec.opus(), Codec.telephoneEvent(8000))));
        a.pc().addTransceiver(MediaKind.AUDIO);
        var section = parse(a.pc().createOffer()).media().getFirst();
        var pt = section.attributes("rtpmap").stream().filter(value -> value.contains("telephone-event"))
                .map(value -> value.substring(0, value.indexOf(' '))).findFirst().orElseThrow();
        var fmtp = section.attributes("fmtp").stream().filter(value -> value.startsWith(pt + " ")).toList();
        assertEquals(List.of(pt + " 0-15"), fmtp);
    }

    @Test
    @DisplayName("reports the event list as the sdpFmtpLine of the codec statistics, as the a=fmtp line carries it")
    void statsFmtpLine() {
        assertEquals(Optional.of("0-15"), CodecCatalog.fmtpLine(Codec.telephoneEvent(8000)));
    }

    @Test
    @DisplayName("writes RED's nameless redundancy list as its bare value")
    void redFmtpLine() {
        var red = new Codec("audio/red", 48000, OptionalInt.of(2), Codec.parseFormatParameters("111/111"));
        assertEquals(Optional.of("111/111"), CodecCatalog.fmtpLine(red));
    }
}
