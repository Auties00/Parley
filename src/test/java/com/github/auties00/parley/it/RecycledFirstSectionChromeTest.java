package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.BundlePolicy;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.SignalingState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Chrome answers an offer in which a new transceiver recycles the rejected first section: Chrome refuses one whose
/// BUNDLE group stays tagged on a later section ("Failed to setup RTCP mux"), so the recycled section takes the tag
/// over on the BUNDLE transport.
@Tag("chrome")
@DisplayName("Chrome answers an offer whose recycled first section joins the BUNDLE group")
class RecycledFirstSectionChromeTest {
    static String offer(BrowserPage page, PeerConnection pc) throws InterruptedException {
        var offer = pc.setLocalDescription();
        var answer = page.run("await ctx.rs.setRemoteDescription({type: 'offer', sdp: " + BrowserPage.js(offer.sdp())
                + "}); await ctx.rs.setLocalDescription(); return ctx.rs.localDescription.sdp;");
        pc.setRemoteDescription(JsepDescription.answer(answer));
        return answer;
    }

    @ParameterizedTest
    @EnumSource(BundlePolicy.class)
    @DisplayName("an audio transceiver added after the first audio section was rejected is answered by Chrome")
    void recycledFirstSection(BundlePolicy policy) throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var closer = new AutoCloseable() {
                 final PeerConnection pc = PeerConnection.create(Configuration.builder().tcpCandidates(false)
                         .bundlePolicy(policy).build());

                 @Override
                 public void close() {
                     pc.close();
                 }
             }) {
            var pc = closer.pc;
            page.run("ctx.rs = new RTCPeerConnection(); return 'ok';");
            var first = pc.addTransceiver(MediaKind.AUDIO);
            pc.addTransceiver(MediaKind.AUDIO);
            offer(page, pc);
            first.stop();
            offer(page, pc);
            pc.addTransceiver(MediaKind.AUDIO);
            offer(page, pc);
            assertEquals(SignalingState.STABLE, pc.signalingState());
            assertEquals(2, pc.getTransceivers().size());
        }
    }
}
