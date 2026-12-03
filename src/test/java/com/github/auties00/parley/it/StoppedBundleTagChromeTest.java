package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.RtpSender;
import com.github.auties00.parley.peer.RtpTransceiver;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.BrowserPage.js;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Parley sends video to Chrome beside an audio section that is the BUNDLE tag, then the audio transceiver is
/// stopped and the section rejected, by Parley's offer or by Chrome's. The tag moves to the video section and Chrome
/// runs the group on a new transport of its own, with new ports and a new DTLS association in which it is the client,
/// without `a=tls-id`; when Chrome answers it also changes its ICE credentials, when it offers it keeps them and
/// signals no candidate for the new transport. Parley has to restart DTLS and take the new path for video to keep
/// reaching Chrome.
@Tag("chrome")
@DisplayName("stopping the transceiver of the BUNDLE tag in a call with Chrome keeps the call connected")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class StoppedBundleTagChromeTest {
    private static final Duration WAIT = Duration.ofSeconds(20);

    /// The script that sums Chrome's inbound video packets.
    private static final String INBOUND_VIDEO = """
            const s = (await ctx.stats()).filter(s => s.type === 'inbound-rtp' && s.kind === 'video');
            return String(s.reduce((sum, x) => sum + (x.packetsReceived || 0), 0));
            """;

    private static void preferOpusAndVp8(PeerConnection pc) {
        for (RtpTransceiver transceiver : pc.getTransceivers()) {
            if (transceiver.direction() == TransceiverDirection.STOPPED) {
                continue;
            }
            transceiver.setCodecPreferences(RtpSender.getCapabilities(transceiver.kind()).codecs().stream()
                    .filter(codec -> transceiver.kind() == MediaKind.AUDIO
                            ? codec.mimeType().equalsIgnoreCase("audio/opus")
                            : codec.mimeType().equalsIgnoreCase("video/VP8")
                            || codec.mimeType().equalsIgnoreCase("video/rtx")).toList());
        }
    }

    /// {@return the local description once gathering completed}
    private static String gathered(PeerConnection pc) throws InterruptedException {
        assertTrue(pc.awaitIceGatheringComplete(WAIT), "Parley did not finish gathering");
        return pc.localDescription().orElseThrow().sdp();
    }

    /// Parley offers and Chrome answers.
    private static void parleyOffers(BrowserPage page, PeerConnection pc) throws InterruptedException {
        preferOpusAndVp8(pc);
        pc.setLocalDescription(pc.createOffer());
        pc.setRemoteDescription(JsepDescription.answer(page.run("return await ctx.answer(%s);".formatted(
                js(gathered(pc))))));
    }

    /// Chrome offers and Parley answers.
    private static void chromeOffers(BrowserPage page, PeerConnection pc, String script) throws InterruptedException {
        pc.setRemoteDescription(JsepDescription.offer(page.run(script)));
        preferOpusAndVp8(pc);
        pc.setLocalDescription(pc.createAnswer());
        page.run("await ctx.accept(%s); return 'ok';".formatted(js(gathered(pc))));
    }

    /// Waits until Chrome received 20 more video packets and is connected, failing with both sides' states.
    private static void assertVideoFlows(BrowserPage page, PeerConnection pc, String when) throws InterruptedException {
        var start = Long.parseLong(page.run(INBOUND_VIDEO));
        try {
            page.poll(INBOUND_VIDEO, text -> Long.parseLong(text) >= start + 20, WAIT, "video from Parley " + when);
            page.poll("return ctx.pc.connectionState;", state -> state.equals("connected"), WAIT, "connected");
        } catch (AssertionError stalled) {
            throw new AssertionError("no video reaches Chrome " + when + ": its packets stay at "
                    + page.run(INBOUND_VIDEO) + ", Chrome is " + page.run("return ctx.pc.connectionState;")
                    + ", Parley is " + pc.connectionState() + " with transports " + pc.getStats()
                    .all(TransportStats.class).stream().map(t -> t.id() + " dtls " + t.dtlsState() + " ice "
                            + t.iceState()).toList(), stalled);
        }
    }

    @Test
    @DisplayName("video keeps reaching Chrome after Parley stops its audio transceiver and offers")
    void parleyStopsFirstTransceiver() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            var pc = parley.pc;
            page.run("ctx.create(); return 'ok';");
            var audio = pc.addTransceiver(LocalTrack.audio("parley-audio"),
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            var video = LocalTrack.video("parley-video");
            pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            parleyOffers(page, pc);
            parley.awaitConnected();
            try (var _ = Fixture.video("vp8.bin").loop(video)) {
                assertVideoFlows(page, pc, "before the audio transceiver is stopped");
                audio.stop();
                parleyOffers(page, pc);
                assertVideoFlows(page, pc, "after the audio section was rejected");
            }
        }
    }

    @Test
    @DisplayName("video keeps reaching Chrome after Chrome stops its first transceiver and re-offers")
    void chromeStopsFirstTransceiver() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            var pc = parley.pc;
            page.run("ctx.create(); return 'ok';");
            pc.addTransceiver(LocalTrack.audio("parley-audio"), TransceiverInit.of(TransceiverDirection.SENDRECV));
            var video = LocalTrack.video("parley-video");
            pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            parleyOffers(page, pc);
            parley.awaitConnected();
            try (var _ = Fixture.video("vp8.bin").loop(video)) {
                assertVideoFlows(page, pc, "before Chrome stops its audio transceiver");
                chromeOffers(page, pc, """
                        ctx.pc.getTransceivers()[0].stop();
                        return await ctx.offer();
                        """);
                assertVideoFlows(page, pc, "after Chrome rejected the audio section");
            }
        }
    }
}
