package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.peer.Configuration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// A peer connection configured with several certificates presents the first one that suits the peer, which for
/// Chrome is always the first configured, while Chrome keeps only the last `a=fingerprint` line of a section: the
/// suite checks that Parley writes the first certificate's fingerprints last, so Chrome accepts the certificate it is
/// shown, with either side offering.
@Tag("chrome")
@DisplayName("A Parley peer with two certificates against Chrome")
class MultipleCertificatesChromeTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @ParameterizedTest(name = "parley offers: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("connects and carries a data channel message")
    void connects(boolean parleyOffers) throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        var certificates = List.of(DtlsCertificate.generateEcdsa(), DtlsCertificate.generateRsa());
        var configuration = Configuration.builder().tcpCandidates(false).certificates(certificates).build();
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, false);
             var parley = ParleyPeer.create(configuration)) {
            DataChannel channel;
            if (parleyOffers) {
                channel = parley.createDataChannel("chat");
                parley.accept(page.run("const pc = ctx.create(); return await ctx.answer("
                        + BrowserPage.js(parley.offer()) + ");"));
            } else {
                var offer = page.run("const pc = ctx.create(); ctx.setupChannel(pc.createDataChannel('chat'));"
                        + " return await ctx.offer();");
                var answer = parley.answer(offer, () -> {
                });
                page.run("await ctx.accept(" + BrowserPage.js(answer) + ");");
                channel = null;
            }
            try {
                parley.awaitConnected();
            } catch (AssertionError error) {
                fail("not connected: Parley's DTLS transport is " + parley.transport().dtlsState()
                        + ", Chrome's connection is " + page.run("return ctx.pc.connectionState;"), error);
            }
            var chat = channel != null ? channel : parley.awaitChannel("chat");
            assertTrue(chat.awaitOpen(TIMEOUT), "the data channel did not open");
            chat.send("ping");
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline) {
                var reply = chat.receive(Duration.ofSeconds(2));
                if (reply.isPresent() && reply.get().equals(new DataChannelMessage.Text("echo:ping"))) {
                    return;
                }
            }
            fail("Chrome did not echo the message");
        }
    }
}
