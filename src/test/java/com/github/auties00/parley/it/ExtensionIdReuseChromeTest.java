package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A header extension id the session bound to one extension must not be offered for another one later: Parley
/// offers `csrc-audio-level` (which Chrome never accepts) at the first free id, Chrome then binds that id to
/// `playout-delay` on a video section, and once Chrome stops the video transceiver Parley's next offer moves
/// `csrc-audio-level` back onto that id. Chrome refuses the offer ("RTP extension ID reassignment not supported"),
/// so the renegotiation fails.
@Tag("chrome")
@DisplayName("Parley never reuses a header extension id the session bound to another extension")
class ExtensionIdReuseChromeTest {
    private static String chromeOffers(BrowserPage page, PeerConnection pc) throws InterruptedException {
        var offer = page.run("await ctx.rs.setLocalDescription(); return ctx.rs.localDescription.sdp;");
        pc.setRemoteDescription(JsepDescription.offer(offer));
        var answer = pc.setLocalDescription();
        page.run("await ctx.rs.setRemoteDescription({type: 'answer', sdp: " + BrowserPage.js(answer.sdp())
                + "}); return 'ok';");
        return offer;
    }

    private static String parleyOffers(BrowserPage page, PeerConnection pc) throws InterruptedException {
        var offer = pc.setLocalDescription();
        var answer = page.run("try { await ctx.rs.setRemoteDescription({type: 'offer', sdp: "
                + BrowserPage.js(offer.sdp()) + "}); await ctx.rs.setLocalDescription();"
                + " return ctx.rs.localDescription.sdp; } catch (e) { return 'refused: ' + e.message; }");
        if (answer.startsWith("refused: ")) {
            return answer + "\noffer:\n" + offer.sdp();
        }
        pc.setRemoteDescription(JsepDescription.answer(answer));
        return "accepted";
    }

    @Test
    @DisplayName("Chrome accepts Parley's offer after Chrome stopped its video transceiver")
    void offerAfterVideoStopped() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var closer = new AutoCloseable() {
                 final PeerConnection pc = PeerConnection.create(Configuration.builder().tcpCandidates(false).build());

                 @Override
                 public void close() {
                     pc.close();
                 }
             }) {
            var pc = closer.pc;
            page.run("ctx.rs = new RTCPeerConnection(); ctx.rs.addTransceiver('audio'); return 'ok';");
            // Chrome's audio section takes ids 1 to 4; Parley's offer adds csrc-audio-level at the next free id
            chromeOffers(page, pc);
            assertEquals("accepted", parleyOffers(page, pc));
            // Chrome's video section binds that id to playout-delay, which Parley's answer accepts
            page.run("ctx.rs.addTransceiver('video'); return 'ok';");
            chromeOffers(page, pc);
            assertEquals("accepted", parleyOffers(page, pc));
            // Chrome stops the video transceiver: its section is rejected
            page.run("ctx.rs.getTransceivers()[1].stop(); return 'ok';");
            chromeOffers(page, pc);
            assertEquals("accepted", parleyOffers(page, pc));
        }
    }
}
