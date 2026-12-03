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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.BrowserPage.js;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Parley sends video to Chrome beside an audio section that is then stopped and rejected; a new transceiver then
/// recycles the rejected first section, which takes the BUNDLE tag over. Chrome runs the group on a new transport of
/// its own for the new tag: other ICE credentials and another port, and a new DTLS association in which it is the
/// client, without `a=tls-id`; Parley must take that for a new DTLS association (RFC 8842 section 4) and keep the
/// video reaching Chrome.
@Tag("chrome")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
@DisplayName("a recycled first section that takes the BUNDLE tag over in a call with Chrome")
class RecycledTagNewTransportChromeTest {
    private static final Duration WAIT = Duration.ofSeconds(20);

    /// The script that reports the ICE username fragment and port of Chrome's local description.
    private static final String CHROME_TRANSPORT = """
            const lines = ctx.pc.localDescription.sdp.split('\\r\\n');
            const ufrag = lines.find(l => l.startsWith('a=ice-ufrag:'));
            const candidate = lines.find(l => l.startsWith('a=candidate:'));
            return ufrag + ' ' + (candidate ? candidate.split(' ').slice(4, 6).join(':') : 'no candidate');
            """;

    /// The script that sums Chrome's inbound packets on a mid.
    private static String inbound(String mid) {
        return """
                const s = (await ctx.stats()).filter(s => s.type === 'inbound-rtp' && s.mid === %s);
                return String(s.reduce((sum, x) => sum + (x.packetsReceived || 0), 0));
                """.formatted(js(mid));
    }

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

    private static String gathered(PeerConnection pc) throws InterruptedException {
        var deadline = System.nanoTime() + WAIT.toNanos();
        while (System.nanoTime() < deadline) {
            pc.awaitIceGatheringComplete(Duration.ofMillis(200));
            var sdp = pc.localDescription().orElseThrow().sdp();
            if (sdp.contains("a=candidate:")) {
                return sdp;
            }
        }
        throw new AssertionError("Parley gathered no candidate");
    }

    /// Parley offers and Chrome answers.
    private static void parleyOffers(BrowserPage page, PeerConnection pc) throws InterruptedException {
        preferOpusAndVp8(pc);
        pc.setLocalDescription(pc.createOffer());
        var answer = page.run("return await ctx.answer(%s);".formatted(js(gathered(pc))));
        pc.setRemoteDescription(JsepDescription.answer(answer));
    }

    /// Chrome offers and Parley answers.
    private static void chromeOffers(BrowserPage page, PeerConnection pc) throws InterruptedException {
        pc.setRemoteDescription(JsepDescription.offer(page.run("return await ctx.offer();")));
        preferOpusAndVp8(pc);
        pc.setLocalDescription(pc.createAnswer());
        page.run("await ctx.accept(%s); return 'ok';".formatted(js(gathered(pc))));
    }

    @ParameterizedTest(name = "the transceiver that recycles the section is added by {0}")
    @ValueSource(strings = {"chrome", "parley"})
    @DisplayName("the call keeps its DTLS association and its video after the tag moves to the recycled section")
    void recycledTag(String recycler) throws Exception {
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
            var videoMid = pc.getTransceivers().get(1).mid().orElseThrow();
            try (var _ = Fixture.video("vp8.bin").loop(video)) {
                var start = Long.parseLong(page.run(inbound(videoMid)));
                page.poll(inbound(videoMid), text -> Long.parseLong(text) >= start + 20, WAIT,
                        "video from Parley before the change");

                // the audio section is stopped and rejected
                audio.stop();
                parleyOffers(page, pc);

                var chromeTransport = page.run(CHROME_TRANSPORT);
                // a new transceiver recycles the rejected first section and takes the BUNDLE tag over
                if (recycler.equals("chrome")) {
                    page.run("""
                            const m = await ctx.media({audio: true});
                            ctx.pc.addTrack(m.getAudioTracks()[0], m);
                            return 'ok';
                            """);
                    chromeOffers(page, pc);
                } else {
                    pc.addTransceiver(MediaKind.AUDIO);
                    parleyOffers(page, pc);
                }
                var chromeTransportAfter = page.run(CHROME_TRANSPORT);
                var sections = page.run("return ctx.pc.remoteDescription.sdp.split('\\r\\n')"
                        + ".filter(l => l.startsWith('a=group:BUNDLE')).join(' ');");
                String chromeState;
                try {
                    chromeState = page.poll("return ctx.pc.connectionState;", state -> state.equals("connected"),
                            WAIT, "connected");
                } catch (AssertionError notConnected) {
                    chromeState = page.run("return ctx.pc.connectionState;");
                }
                var after = Long.parseLong(page.run(inbound(videoMid)));
                var flowing = true;
                try {
                    page.poll(inbound(videoMid), text -> Long.parseLong(text) >= after + 20, WAIT,
                            "video from Parley after the change");
                } catch (AssertionError stalled) {
                    flowing = false;
                }
                var dtls = page.run("""
                        return (await ctx.stats()).filter(s => s.type === 'transport')
                            .map(s => s.id + ':' + s.dtlsState + '/' + s.dtlsRole).join(' ');
                        """);
                assertTrue(flowing && chromeState.equals("connected"), "after " + sections + " Chrome moved from ("
                        + chromeTransport + ") to (" + chromeTransportAfter + ") and is "
                        + chromeState + " with transports " + dtls + ", video from Parley "
                        + (flowing ? "flows" : "stopped at " + after + " packets") + "; Parley "
                        + pc.connectionState() + ", its transports " + pc.getStats()
                        .all(com.github.auties00.parley.stats.TransportStats.class).stream()
                        .map(t -> t.id() + ":" + t.dtlsState() + "/" + t.iceState()).toList());
            }
        }
    }
}
