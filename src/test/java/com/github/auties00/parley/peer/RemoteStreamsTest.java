package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the remote media streams of a receiver's track, the W3C associated remote streams: what
/// [RtpReceiver#streams()] reports, and the [PeerConnectionEvent.TrackStreamsChanged] and re-raised
/// [PeerConnectionEvent.Track] a renegotiation that moves the track between streams produces.
@DisplayName("remote streams of a track")
class RemoteStreamsTest {
    private static List<PeerConnectionEvent> streamEvents(Peers.Peer peer) {
        return peer.drain().stream().filter(event -> event instanceof PeerConnectionEvent.Track
                || event instanceof PeerConnectionEvent.TrackStreamsChanged).toList();
    }

    @Test
    @DisplayName("reports a stream the track leaves, and one it joins followed by the track again")
    void removalAndAddition() {
        var a = peer();
        var b = peer();
        var sender = a.pc().addTransceiver(LocalTrack.video("v"), TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY).streams(List.of("s1", "s2")).build()).sender();
        negotiate(a, b);
        var receiver = b.pc().getReceivers().getFirst();
        var transceiver = b.pc().getTransceivers().getFirst();
        assertEquals(List.of(new PeerConnectionEvent.Track(receiver, List.of("s1", "s2"), transceiver)),
                streamEvents(b));
        assertEquals(List.of("s1", "s2"), receiver.streams());

        sender.setStreams(List.of("s1"));
        negotiate(a, b);
        assertEquals(List.of(new PeerConnectionEvent.TrackStreamsChanged(receiver, List.of("s1"), List.of(),
                List.of("s2"), transceiver)), streamEvents(b), "the removal of s2 is reported");
        assertEquals(List.of("s1"), receiver.streams());

        sender.setStreams(List.of("s1", "s3"));
        negotiate(a, b);
        assertEquals(List.of(
                new PeerConnectionEvent.TrackStreamsChanged(receiver, List.of("s1", "s3"), List.of("s3"), List.of(),
                        transceiver),
                new PeerConnectionEvent.Track(receiver, List.of("s1", "s3"), transceiver)), streamEvents(b));
        assertEquals(List.of("s1", "s3"), receiver.streams());

        negotiate(a, b);
        assertEquals(List.of(), streamEvents(b), "an unchanged association raises nothing");
    }

    @Test
    @DisplayName("removes every stream when the peer stops sending, and a rollback restores them")
    void stopAndRollback() {
        var a = peer();
        var b = peer();
        var transceiver = a.pc().addTransceiver(LocalTrack.audio("t"), TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY).streams(List.of("s")).build());
        negotiate(a, b);
        var receiver = b.pc().getReceivers().getFirst();
        var remote = b.pc().getTransceivers().getFirst();
        b.drain();

        transceiver.setDirection(TransceiverDirection.INACTIVE);
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        assertEquals(List.of(new PeerConnectionEvent.TrackStreamsChanged(receiver, List.of(), List.of(),
                List.of("s"), remote)), streamEvents(b));
        assertEquals(List.of(), receiver.streams());

        b.pc().setLocalDescription(JsepDescription.rollback());
        assertEquals(List.of(new PeerConnectionEvent.TrackStreamsChanged(receiver, List.of("s"), List.of("s"),
                List.of(), remote)), streamEvents(b));
        assertEquals(List.of("s"), receiver.streams());
    }

    @Test
    @DisplayName("reports the streams a track joins again when the peer resumes sending after a pause")
    void pauseAndResume() {
        var a = peer();
        var b = peer();
        var transceiver = a.pc().addTransceiver(LocalTrack.audio("t"), TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY).streams(List.of("s")).build());
        negotiate(a, b);
        var receiver = b.pc().getReceivers().getFirst();
        var remote = b.pc().getTransceivers().getFirst();
        assertEquals(List.of(new PeerConnectionEvent.Track(receiver, List.of("s"), remote)), streamEvents(b),
                "the first announcement is a Track alone");

        transceiver.setDirection(TransceiverDirection.INACTIVE);
        negotiate(a, b);
        assertEquals(List.of(new PeerConnectionEvent.TrackStreamsChanged(receiver, List.of(), List.of(),
                List.of("s"), remote)), streamEvents(b));

        transceiver.setDirection(TransceiverDirection.SENDONLY);
        negotiate(a, b);
        assertEquals(List.of(
                new PeerConnectionEvent.TrackStreamsChanged(receiver, List.of("s"), List.of("s"), List.of(), remote),
                new PeerConnectionEvent.Track(receiver, List.of("s"), remote)), streamEvents(b));
        assertEquals(List.of("s"), receiver.streams());
    }
}
