package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.LocalTrack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.time.Duration;

/// Parley replaces the only transceiver of a call with Chrome in one renegotiation: the stopped section is rejected and
/// the new one takes the BUNDLE tag over, and the media of the new track must reach Chrome.
@Tag("chrome")
@DisplayName("Chrome and a BUNDLE group whose only section Parley replaces")
class ReplacedBundleGroupChromeTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @Test
    @DisplayName("Chrome receives the audio of a track Parley adds while stopping the only transceiver")
    void parleyReplacesTheGroup() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            var first = LocalTrack.audio("first");
            parley.pc.addTrack(first, "parley");
            parley.accept(page.run("ctx.create(); return await ctx.answer(%s);".formatted(BrowserPage.js(parley.offer()))));
            parley.awaitConnected();
            parley.pc.getTransceivers().getFirst().stop();
            var second = LocalTrack.audio("second");
            var sender = parley.pc.addTrack(second, "parley");
            parley.accept(page.run("return await ctx.answer(%s);".formatted(BrowserPage.js(parley.offer()))));
            var mid = parley.pc.getTransceivers().stream().filter(t -> t.sender() == sender).findFirst()
                    .orElseThrow().mid().orElseThrow();
            try (var _ = Fixture.opus().loop(second)) {
                page.poll("""
                        const s = (await ctx.inbound('audio')).find(s => s.mid === %s);
                        return String(s ? s.packetsReceived : 0);
                        """.formatted(BrowserPage.js(mid)), text -> Long.parseLong(text) > 25, TIMEOUT,
                        "the audio of the new track at a=mid:" + mid);
            }
        }
    }
}
