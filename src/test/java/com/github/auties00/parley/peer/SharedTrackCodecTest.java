package com.github.auties00.parley.peer;

import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A local track shared by the senders of several connections: the senders must send the codec the track's encoder
/// produces, so one that negotiated another codec takes no frames and raises no encoding change.
@DisplayName("a local track shared by several senders")
class SharedTrackCodecTest {
    /// A sender that counts the frames it takes.
    private static final class CountingSink implements FrameSink {
        private final AtomicInteger frames = new AtomicInteger();

        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid) {
            frames.incrementAndGet();
            return true;
        }

        @Override
        public boolean forward(Forwarded packet) {
            return true;
        }

        @Override
        public boolean isSending() {
            return true;
        }
    }

    private static EncodedFrame frame() {
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[10]), 0, true)
                .withMetadata(Vp8FrameMetadata.none());
    }

    /// {@return the encoding changes the track raised since the last call}
    private static List<LocalTrackEvent.EncodingChanged> changes(EventStream<LocalTrackEvent> events)
            throws InterruptedException {
        var result = new ArrayList<LocalTrackEvent.EncodingChanged>();
        for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
            if (event.get() instanceof LocalTrackEvent.EncodingChanged change) {
                result.add(change);
            }
        }
        return result;
    }

    @Test
    @DisplayName("feeds only the senders of the first sender's codec and hands the codec on when it detaches")
    void mixedCodecs() throws InterruptedException {
        var track = LocalTrack.video("cam");
        var events = track.events();
        var vp8 = new CountingSink();
        var h264 = new CountingSink();
        var vp8Too = new CountingSink();
        track.attach(vp8, MonotonicClock.system());
        track.attach(h264, MonotonicClock.system());
        track.attach(vp8Too, MonotonicClock.system());
        var encoding = Encoding.defaults();
        track.encodingChanged(vp8, Optional.empty(), encoding, Optional.empty(), Optional.of(Codec.vp8()));
        track.encodingChanged(h264, Optional.empty(), encoding, Optional.empty(), Optional.of(Codec.h264()));
        track.encodingChanged(vp8Too, Optional.empty(), encoding, Optional.empty(), Optional.of(Codec.vp8()));
        assertEquals(List.of(Optional.of(Codec.vp8())), changes(events).stream()
                .map(LocalTrackEvent.EncodingChanged::codec).toList(), "only the first sender's encoding is raised");
        track.write(frame());
        assertEquals(1, vp8.frames.get());
        assertEquals(0, h264.frames.get(), "an H.264 sender never gets VP8 frames");
        assertEquals(1, vp8Too.frames.get());
        track.detach(vp8);
        assertEquals(List.of(Optional.of(Codec.h264())), changes(events).stream()
                .map(LocalTrackEvent.EncodingChanged::codec).toList(), "the next attached sender's codec is raised");
        track.write(frame());
        assertEquals(1, h264.frames.get());
        assertEquals(1, vp8Too.frames.get(), "the remaining VP8 sender no longer matches the track's codec");
    }

    /// {@return the name of the codec of the last encoding change raised since the last call, or `none`}
    private static String lastCodec(EventStream<LocalTrackEvent> events) throws InterruptedException {
        return changes(events).stream().map(LocalTrackEvent.EncodingChanged::codec)
                .flatMap(Optional::stream).map(Codec::name).reduce((first, second) -> second).orElse("none");
    }

    /// {@return a connection that sends `track` with `codec` only, negotiated with a fresh peer}
    private static Peers.Peer sending(LocalTrack track, Codec codec) {
        var offerer = Peers.peer();
        var transceiver = offerer.pc().addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
        transceiver.setCodecPreferences(RtpSender.getCapabilities(MediaKind.AUDIO).codecs().stream()
                .filter(candidate -> candidate.mimeType().equalsIgnoreCase(codec.mimeType())).toList());
        Peers.negotiate(offerer, Peers.peer());
        // The fake transports install no pipeline, so the test installs the one the real backend would
        var sender = transceiver.sender();
        sender.setPipeline(new CountingSink(), sender.layers(), List.of(codec));
        return offerer;
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "{0}")
    @org.junit.jupiter.params.provider.ValueSource(strings = {"connection closed", "transceiver stopped"})
    @DisplayName("hands the codec to a live sender and releases the connection once the first sender stops for good")
    void stoppedSenderDetaches(String how) throws InterruptedException {
        var mic = LocalTrack.audio("mic");
        var events = mic.events();
        var first = sending(mic, Codec.pcmu());
        var second = sending(mic, Codec.opus());
        assertEquals("PCMU", lastCodec(events), "the first sender sets the codec");
        if (how.equals("connection closed")) {
            first.pc().close();
        } else {
            first.pc().getTransceivers().getFirst().stop();
        }
        assertEquals("opus", lastCodec(events), "the live sender's codec is raised");
        var released = new java.lang.ref.WeakReference<>(first.pc().getSenders().isEmpty()
                ? first.pc().getTransceivers().getFirst().sender() : first.pc().getSenders().getFirst());
        first = null;
        for (var attempt = 0; attempt < 50 && released.get() != null; attempt++) {
            System.gc();
            Thread.sleep(20);
        }
        assertEquals(null, released.get(), "the track no longer keeps the stopped sender reachable");
        second.pc().close();
    }

    /// {@return how many senders `track` feeds}
    private static int sinks(LocalTrack track) throws ReflectiveOperationException {
        var field = LocalTrack.class.getDeclaredField("sinks");
        field.setAccessible(true);
        return ((java.util.Collection<?>) field.get(track)).size();
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "rejected by a {0}")
    @org.junit.jupiter.params.provider.ValueSource(strings = {"remote offer", "remote answer"})
    @DisplayName("hands the codec to a live sender and drops the sender of a transceiver the peer stopped")
    void remotelyStoppedSenderDetaches(String how) throws Exception {
        var mic = LocalTrack.audio("mic");
        var events = mic.events();
        var first = Peers.peer();
        var remote = Peers.peer();
        // Owns the BUNDLE tag, so an answer may reject the section of the shared track
        first.pc().addTransceiver(MediaKind.VIDEO);
        var transceiver = first.pc().addTransceiver(mic, TransceiverInit.of(TransceiverDirection.SENDONLY));
        transceiver.setCodecPreferences(RtpSender.getCapabilities(MediaKind.AUDIO).codecs().stream()
                .filter(candidate -> candidate.mimeType().equalsIgnoreCase(Codec.pcmu().mimeType())).toList());
        Peers.negotiate(first, remote);
        var sender = transceiver.sender();
        sender.setPipeline(new CountingSink(), sender.layers(), List.of(Codec.pcmu()));
        var second = sending(mic, Codec.opus());
        assertEquals("PCMU", lastCodec(events), "the first sender sets the codec");
        assertEquals(2, sinks(mic));
        if (how.equals("remote offer")) {
            remote.pc().getTransceivers().get(1).stop();
            Peers.negotiate(remote, first);
        } else {
            var offer = first.pc().createOffer();
            first.pc().setLocalDescription(offer);
            remote.pc().setRemoteDescription(offer);
            var answer = remote.pc().createAnswer();
            remote.pc().setLocalDescription(answer);
            var rejected = answer.sdp().replace("m=audio 9 ", "m=audio 0 ");
            assertEquals(false, rejected.equals(answer.sdp()), answer.sdp());
            first.pc().setRemoteDescription(JsepDescription.answer(rejected));
        }
        assertEquals(TransceiverDirection.STOPPED, transceiver.direction());
        assertEquals(false, first.pc().getTransceivers().contains(transceiver));
        assertEquals("opus", lastCodec(events), "the live sender's codec is raised");
        assertEquals(1, sinks(mic), "the track no longer feeds the stopped sender");
        assertEquals(Optional.of(mic), sender.track(), "the sender keeps naming its track");
        first.pc().close();
        second.pc().close();
        assertEquals(0, sinks(mic));
    }
}
