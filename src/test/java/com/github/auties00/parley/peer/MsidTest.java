package com.github.auties00.parley.peer;

import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashSet;
import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the `a=msid` lines of a connection: a sender's track id stays fixed across track replacements and is
/// unique among the senders, stream ids are checked where they enter the API, and a remote description that gives
/// two sections the same stream and track id is refused.
@DisplayName("a=msid")
class MsidTest {
    /// {@return the `a=msid` values of the sections of `description`, in order}
    private static List<String> msids(JsepDescription description) {
        return parse(description).media().stream().flatMap(section -> section.attributes("msid").stream()).toList();
    }

    @Test
    @DisplayName("keeps a sender's track id across replaceTrack, so two senders never announce the same pair")
    void replaceTrack() {
        var a = peer();
        var b = peer();
        var t1 = LocalTrack.audio("t1");
        var s1 = a.pc().addTrack(t1, "s");
        var s2 = a.pc().addTrack(LocalTrack.audio("t2"), "s");
        negotiate(a, b);
        assertEquals(List.of("s t1", "s t2"), msids(a.pc().createOffer()));
        s2.replaceTrack(LocalTrack.audio("t3"));
        assertEquals(List.of("s t1", "s t2"), msids(a.pc().createOffer()), "the appdata does not follow the track");
        s2.replaceTrack(t1);
        var offer = a.pc().createOffer();
        assertEquals(List.of("s t1", "s t2"), msids(offer));
        assertTrue(s1.track().isPresent());
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        assertEquals(SignalingState.HAVE_REMOTE_OFFER, b.pc().signalingState());
    }

    @Test
    @DisplayName("gives a second sender of the same track its own track id")
    void sameTrack() {
        var a = peer();
        var track = LocalTrack.video("cam");
        var init = TransceiverInit.builder().streams(List.of("s")).build();
        a.pc().addTransceiver(track, init);
        a.pc().addTransceiver(track, init);
        var values = msids(a.pc().createOffer());
        assertEquals(2, values.size());
        assertEquals(2, new HashSet<>(values).size(), "pairs: " + values);
        assertEquals("s cam", values.getFirst());
    }

    @Test
    @DisplayName("refuses a remote description whose sections repeat an a=msid stream and track id")
    void remoteDuplicate() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("t1"), "s");
        a.pc().addTrack(LocalTrack.audio("t2"), "s");
        var offer = a.pc().createOffer();
        var duplicated = offer.sdp().replace("a=msid:s t2", "a=msid:s t1");
        assertTrue(!duplicated.equals(offer.sdp()));
        assertThrows(OperationErrorException.class,
                () -> b.pc().setRemoteDescription(JsepDescription.offer(duplicated)));
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
        b.pc().setRemoteDescription(offer);
        assertEquals(SignalingState.HAVE_REMOTE_OFFER, b.pc().signalingState());
    }

    @ParameterizedTest
    @ValueSource(strings = {"my stream", "", "café", "-", "x\ty",
            "0123456789012345678901234567890123456789012345678901234567890123456789"})
    @DisplayName("refuses a stream id that is not an a=msid id where it enters the API")
    void invalidStreamIds(String id) {
        var a = peer();
        assertThrows(IllegalArgumentException.class, () -> a.pc().addTrack(LocalTrack.audio("mic"), id));
        assertTrue(a.pc().getTransceivers().isEmpty(), "a refused addTrack adds no transceiver");
        assertThrows(IllegalArgumentException.class, () -> TransceiverInit.builder().streams(List.of(id)));
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), "valid");
        assertThrows(IllegalArgumentException.class, () -> sender.setStreams(List.of(id)));
        assertEquals(List.of("valid"), sender.streams());
        var offer = parse(a.pc().createOffer());
        assertEquals(List.of(new SdpAttribute.Msid("valid", java.util.Optional.of("mic"))),
                offer.media().getFirst().attributes(SdpAttribute.Msid.class));
    }

    @Test
    @DisplayName("puts the tracks of sections without a=msid in one default stream, and those of a=msid:- in none")
    void defaultStream() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), "s");
        a.pc().addTrack(LocalTrack.video("cam"), "s");
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        // A legacy or SIP endpoint signals no stream at all
        var legacy = offer.sdp().replaceAll("a=msid:[^\r\n]*\r\n", "")
                .replaceAll("a=ssrc:[0-9]+ msid:[^\r\n]*\r\n", "");
        assertTrue(!legacy.contains("msid:"), legacy);
        b.drain();
        b.pc().setRemoteDescription(JsepDescription.offer(legacy));
        var tracks = b.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                .map(PeerConnectionEvent.Track.class::cast).toList();
        assertEquals(2, tracks.size(), "tracks: " + tracks);
        assertEquals(1, tracks.getFirst().streams().size());
        assertEquals(tracks.getFirst().streams(), tracks.getLast().streams(), "audio and video share the stream");
        var stream = tracks.getFirst().streams().getFirst();
        assertTrue(stream.matches("[0-9a-z]{16}"), stream);
        b.pc().setLocalDescription(b.pc().createAnswer());
        a.pc().setRemoteDescription(b.pc().localDescription().orElseThrow());
        // A later description keeps the stream, so no track is announced again
        var next = a.pc().createOffer();
        a.pc().setLocalDescription(next);
        b.pc().setRemoteDescription(JsepDescription.offer(next.sdp().replaceAll("a=msid:[^\r\n]*\r\n", "")
                .replaceAll("a=ssrc:[0-9]+ msid:[^\r\n]*\r\n", "")));
        assertEquals(0, b.count(PeerConnectionEvent.Track.class));
        b.pc().setLocalDescription(b.pc().createAnswer());
        a.pc().setRemoteDescription(b.pc().localDescription().orElseThrow());
        // A stream id of "-" says the track belongs to no stream
        var c = peer();
        var none = a.pc().createOffer().sdp().replaceAll("a=msid:s ", "a=msid:- ");
        assertTrue(none.contains("a=msid:- "), none);
        c.drain();
        c.pc().setRemoteDescription(JsepDescription.offer(none));
        var unassociated = c.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                .map(PeerConnectionEvent.Track.class::cast).toList();
        assertEquals(2, unassociated.size());
        assertTrue(unassociated.stream().allMatch(track -> track.streams().isEmpty()), "tracks: " + unassociated);
    }
}
