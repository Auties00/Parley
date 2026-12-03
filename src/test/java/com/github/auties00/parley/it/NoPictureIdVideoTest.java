package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.JsepType;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Sends H.264 and H.265, whose frames carry no picture id, between two Parley peers on a lossless loopback link,
/// with the repair formats that take numbers in the media sequence space: ULPFEC in RED (sent only without NACK, as
/// with NACK a receiver cannot tell an FEC gap from a loss) and padding on the media SSRC when there is no RTX.
/// Every frame must arrive, with no key frame request and no dropped frame.
@DisplayName("video without picture ids between two Parley peers")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class NoPictureIdVideoTest {
    /// The frames written.
    private static final int FRAMES = 150;

    @ParameterizedTest(name = "{0} with {1}")
    @CsvSource({
            "H264, rtx", "H264, red ulpfec rtx", "H264, red ulpfec without nack", "H264, no rtx",
            "H265, rtx", "H265, red ulpfec rtx", "H265, red ulpfec without nack", "H265, no rtx"
    })
    @DisplayName("delivers every frame with no key frame request over each repair setup")
    void delivers(String codecName, String setup) throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            var transceiver = a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            var preferences = new ArrayList<Codec>();
            for (var codec : a.pc.getCapabilities(MediaKind.VIDEO).codecs()) {
                var name = codec.name().toLowerCase(Locale.ROOT);
                if (name.equals(codecName.toLowerCase(Locale.ROOT)) && preferences.stream()
                        .noneMatch(chosen -> chosen.name().equalsIgnoreCase(codecName))
                        && codec.formatParameters().getOrDefault("packetization-mode", "1").equals("1")) {
                    preferences.addFirst(codec);
                } else if (name.equals("rtx") && !setup.equals("no rtx")
                        || (name.equals("red") || name.equals("ulpfec")) && setup.startsWith("red")) {
                    preferences.add(codec);
                }
            }
            transceiver.setCodecPreferences(preferences);
            negotiate(a, b, setup.endsWith("without nack"));
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var received = 0;
            try (var frames = remote.frames()) {
                var writer = Thread.ofVirtual().start(() -> {
                    try {
                        for (var index = 0; index < FRAMES; index++) {
                            track.write(frame(codecName, index * 3000L, index % 30 == 0));
                            Thread.sleep(33);
                        }
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                });
                var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
                while (received < FRAMES && System.nanoTime() < deadline) {
                    if (frames.next(Duration.ofMillis(200)).isPresent()) {
                        received++;
                    }
                }
                writer.join();
            }
            var inbound = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
            var outbound = a.pc.getStats().all(OutboundRtpStreamStats.class).getFirst();
            var report = setup + ": received " + received + " of " + FRAMES + ", " + inbound + ", " + outbound;
            assertEquals(FRAMES, received, report);
            assertEquals(java.util.OptionalLong.of(0), inbound.pliCount(), report);
            assertEquals(java.util.OptionalLong.of(0), inbound.firCount(), report);
            assertEquals(java.util.OptionalLong.of(0), inbound.framesDropped(), report);
            if (setup.equals("red ulpfec without nack")) {
                assertTrue(inbound.fecPacketsReceived() > 0, "no ULPFEC reached the receiver: " + report);
            } else if (setup.equals("red ulpfec rtx")) {
                assertEquals(0, inbound.fecPacketsReceived(), "ULPFEC was sent with NACK: " + report);
            }
        }
    }

    /// Runs a non-trickle exchange, removing the generic NACK feedback from the offer the answerer sees when
    /// `withoutNack`, so neither side negotiates it.
    private static void negotiate(Loopback.Peer offerer, Loopback.Peer answerer, boolean withoutNack)
            throws Exception {
        offerer.pc.setLocalDescription(offerer.pc.createOffer());
        var offer = offerer.gatheredDescription();
        var sdp = withoutNack ? offer.sdp().lines().filter(line -> !line.matches("a=rtcp-fb:\\S+ nack"))
                .collect(Collectors.joining("\r\n", "", "\r\n")) : offer.sdp();
        answerer.pc.setRemoteDescription(new JsepDescription(JsepType.OFFER, sdp));
        answerer.pc.setLocalDescription(answerer.pc.createAnswer());
        offerer.pc.setRemoteDescription(answerer.gatheredDescription());
        offerer.awaitState(PeerConnectionState.CONNECTED);
        answerer.awaitState(PeerConnectionState.CONNECTED);
    }

    /// {@return an access unit of about 3000 bytes in Annex B form: parameter sets and an IDR slice for a key frame,
    /// a trailing slice otherwise}
    private static EncodedFrame frame(String codec, long timestamp, boolean key) {
        var h265 = codec.equals("H265");
        var nals = new ArrayList<byte[]>();
        if (key) {
            if (h265) {
                nals.add(new byte[]{0x40, 0x01, 0x0C, 0x01});
                // vps 0, one sub-layer, a profile_tier_level, sps 0
                nals.add(new byte[]{0x42, 0x01, 0x01, 0x01, 0x60, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                        0x77, 0x5D, (byte) 0x80});
                nals.add(new byte[]{0x44, 0x01, (byte) 0xC1, 0x72});
            } else {
                nals.add(new byte[]{0x67, 0x42, (byte) 0xC0, 0x1F, (byte) 0xDA, 0x01, 0x40, 0x16, (byte) 0xEC});
                nals.add(new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80});
            }
        }
        var slice = new byte[3000];
        java.util.Arrays.fill(slice, (byte) 0x5A);
        if (h265) {
            slice[0] = (byte) ((key ? 19 : 1) << 1);
            slice[1] = 0x01;
            // first_slice_segment_in_pic_flag, no_output_of_prior_pics_flag clear, slice_pic_parameter_set_id 0
            slice[2] = (byte) 0xA0;
        } else {
            slice[0] = (byte) (key ? 0x65 : 0x41);
            // first_mb_in_slice 0, slice_type 7, pic_parameter_set_id 0
            slice[1] = (byte) 0x88;
            slice[2] = (byte) 0x80;
        }
        nals.add(slice);
        var out = new ByteArrayOutputStream();
        for (var nal : nals) {
            out.writeBytes(new byte[]{0, 0, 0, 1});
            out.writeBytes(nal);
        }
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), timestamp, key);
    }
}
