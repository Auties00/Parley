package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the restriction of the DTMF events sent to the event list the receiver declares in its telephone-event
/// `a=fmtp` (RFC 4733 section 2.5.1.1), with Parley answering an offer that narrows the list.
@DisplayName("DTMF event list of the receiver")
class DtmfEventListTest {
    @Test
    @DisplayName("sends only the events the remote offer's telephone-event fmtp lists")
    void restrictsEvents() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            b.pc.addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            b.pc.setLocalDescription(b.pc.createOffer());
            var offer = b.gatheredDescription();
            // A gateway that accepts the digits, * and # only
            var narrowed = offer.sdp().replaceAll("(a=fmtp:\\d+ )0-15", "$10-11");
            assertTrue(!narrowed.equals(offer.sdp()), "the offer lists telephone-event 0-15");
            a.pc.setRemoteDescription(JsepDescription.offer(narrowed));
            var sender = a.pc.addTrack(LocalTrack.audio("mic"), List.of());
            a.pc.setLocalDescription(a.pc.createAnswer());
            b.pc.setRemoteDescription(a.gatheredDescription());
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var payloadTypes = b.pc.getReceivers().getFirst().getParameters().codecs().stream()
                    .filter(codec -> codec.codec().mimeType().equalsIgnoreCase("audio/telephone-event"))
                    .map(codec -> codec.payloadType()).collect(Collectors.toSet());
            var dtmf = sender.dtmf().orElseThrow();
            assertTrue(dtmf.canInsertDtmf());
            dtmf.insertDtmf("1A#", Duration.ofMillis(100), Duration.ofMillis(50));
            var events = eventCodes(remote, payloadTypes, 6, Duration.ofSeconds(3));
            assertEquals(Set.of(1, 11), Set.copyOf(events), "events sent " + events);
        }
    }

    /// {@return the event code of every telephone-event packet a raw-packet track receives until `ends` end packets
    /// arrived or `window` elapsed}
    private static List<Integer> eventCodes(com.github.auties00.parley.peer.RemoteTrack remote,
                                            Set<Integer> payloadTypes, int ends, Duration window) throws Exception {
        var result = new ArrayList<Integer>();
        var seen = 0;
        var deadline = System.nanoTime() + window.toNanos();
        var packets = remote.packets();
        while (seen < ends && System.nanoTime() < deadline) {
            var packet = packets.next(Duration.ofMillis(200));
            if (packet.isEmpty() || !payloadTypes.contains(packet.get().packet().payloadType())) {
                continue;
            }
            var payload = packet.get().packet().payload();
            result.add(payload.get(payload.position()) & 0xFF);
            if ((payload.get(payload.position() + 1) & 0x80) != 0) {
                seen++;
            }
        }
        // Wait out the end copies of a tone sent after the last one counted
        var tail = System.nanoTime() + Duration.ofMillis(400).toNanos();
        while (System.nanoTime() < tail) {
            var packet = packets.next(Duration.ofMillis(100));
            if (packet.isPresent() && payloadTypes.contains(packet.get().packet().payloadType())) {
                var payload = packet.get().packet().payload();
                result.add(payload.get(payload.position()) & 0xFF);
            }
        }
        return result;
    }
}
