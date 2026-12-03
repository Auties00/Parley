package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.JsepType;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionState;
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

/// A call with Chrome carries an audio section, which is the BUNDLE tag, a video section and the data section in one
/// BUNDLE group, and an open data channel. The audio transceiver is stopped, by Parley or by Chrome, and the answer
/// rejects the tagged section; Chrome moves the group onto the video section, on a new transport and DTLS association.
/// RFC 8841 section 10.5 has the SCTP association survive a replaced DTLS association, and Chrome keeps its side of the
/// channel open, as two Chrome peers do in the same exchange, so Parley's side must stay open and carry messages once
/// the call has reconnected. When Chrome applies the answer first, it aborts the association over the DTLS association
/// it leaves before Parley applies the answer. A genuine ABORT, Chrome closing its connection while Parley's offer
/// waits for an answer, still ends Parley's channel.
@Tag("chrome")
@DisplayName("stopping the transceiver of the BUNDLE tag in a call with Chrome keeps the data channel")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class StoppedBundleTagDataChannelChromeTest {
    private static final Duration WAIT = Duration.ofSeconds(15);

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

    /// Parley offers and Chrome answers, without trickling.
    private static void parleyOffers(BrowserPage page, ParleyPeer parley) throws InterruptedException {
        preferOpusAndVp8(parley.pc);
        parley.accept(page.run("return await ctx.answer(%s);".formatted(js(parley.offer()))));
    }

    /// Chrome runs `script`, offers, and Parley answers, without trickling.
    private static void chromeOffers(BrowserPage page, ParleyPeer parley, String script) throws InterruptedException {
        var offer = page.run(script + " return await ctx.offer();");
        var answer = parley.answer(offer, () -> preferOpusAndVp8(parley.pc));
        page.run("await ctx.accept(%s); return 'ok';".formatted(js(answer)));
    }

    /// Sends `text` on `channel`, again every second, until Chrome echoes it: Chrome moves the data section by
    /// starting a new SCTP association, which Parley's takes as a restart that drops the messages in flight.
    private static boolean echoes(DataChannel channel, String text) throws Exception {
        var deadline = System.nanoTime() + WAIT.toNanos();
        var nextSend = System.nanoTime();
        while (System.nanoTime() < deadline) {
            if (channel.readyState() != DataChannelState.OPEN) {
                return false;
            }
            if (System.nanoTime() >= nextSend) {
                channel.send(text);
                nextSend = System.nanoTime() + Duration.ofSeconds(1).toNanos();
            }
            var message = channel.receive(Duration.ofMillis(250));
            if (message.isPresent() && message.get() instanceof DataChannelMessage.Text(var value)
                    && value.equals("echo:" + text)) {
                return true;
            }
        }
        return false;
    }

    @Test
    @DisplayName("the data channel keeps echoing after Parley stops its audio transceiver and offers")
    void parleyStopsTaggedTransceiver() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            page.run("ctx.create(); return 'ok';");
            var audio = parley.pc.addTransceiver(LocalTrack.audio("parley-audio"),
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.pc.addTransceiver(LocalTrack.video("parley-video"),
                    TransceiverInit.of(TransceiverDirection.SENDONLY));
            var channel = parley.createDataChannel("live");
            parleyOffers(page, parley);
            parley.awaitConnected();
            assertTrue(channel.awaitOpen(WAIT), "the data channel opens");
            assertTrue(echoes(channel, "before"), "Chrome echoes before the audio transceiver is stopped");

            audio.stop();
            parleyOffers(page, parley);
            assertTrue(parley.pc.awaitConnectionState(PeerConnectionState.CONNECTED, WAIT), "the call reconnects");
            page.poll("return ctx.pc.connectionState;", state -> state.equals("connected"), WAIT, "connected");
            assertTrue(echoes(channel, "after"), "Chrome no longer echoes after the BUNDLE tag moved: the channel is "
                    + channel.readyState() + ", Parley is " + parley.pc.connectionState() + " with transports "
                    + parley.pc.getStats().all(TransportStats.class).stream().map(t -> t.id() + " dtls "
                    + t.dtlsState() + " ice " + t.iceState()).toList() + ", Chrome is "
                    + page.run("return ctx.pc.connectionState;") + ", Chrome's channels "
                    + page.run("return Object.values(ctx.channels).map(c => c.label + ' ' + c.readyState).join(', ');"));
        }
    }

    @Test
    @DisplayName("the data channel keeps echoing after Chrome stops its first transceiver and offers")
    void chromeStopsTaggedTransceiver() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            page.run("ctx.create(); return 'ok';");
            parley.pc.addTransceiver(LocalTrack.audio("parley-audio"), TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.pc.addTransceiver(LocalTrack.video("parley-video"),
                    TransceiverInit.of(TransceiverDirection.SENDONLY));
            var channel = parley.createDataChannel("live");
            parleyOffers(page, parley);
            parley.awaitConnected();
            assertTrue(channel.awaitOpen(WAIT), "the data channel opens");
            assertTrue(echoes(channel, "before"), "Chrome echoes before its first transceiver is stopped");

            chromeOffers(page, parley, "ctx.pc.getTransceivers()[0].stop();");
            assertTrue(parley.pc.awaitConnectionState(PeerConnectionState.CONNECTED, WAIT), "the call reconnects");
            page.poll("return ctx.pc.connectionState;", state -> state.equals("connected"), WAIT, "connected");
            assertTrue(echoes(channel, "after"), "Chrome no longer echoes after the BUNDLE tag moved: the channel is "
                    + channel.readyState() + ", Parley is " + parley.pc.connectionState() + " with transports "
                    + parley.pc.getStats().all(TransportStats.class).stream().map(t -> t.id() + " dtls "
                    + t.dtlsState() + " ice " + t.iceState()).toList() + ", Chrome is "
                    + page.run("return ctx.pc.connectionState;") + ", Chrome's channels "
                    + page.run("return Object.values(ctx.channels).map(c => c.label + ' ' + c.readyState).join(', ');"));
        }
    }

    @Test
    @DisplayName("the data channel closes when Chrome closes while Parley's offer waits for an answer")
    void chromeClosesWhileOfferPending() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            page.run("ctx.create(); return 'ok';");
            parley.pc.addTransceiver(LocalTrack.audio("parley-audio"), TransceiverInit.of(TransceiverDirection.SENDRECV));
            var channel = parley.createDataChannel("live");
            parleyOffers(page, parley);
            parley.awaitConnected();
            assertTrue(channel.awaitOpen(WAIT), "the data channel opens");

            parley.offer();
            page.run("ctx.pc.close(); return 'ok';");
            assertTrue(channel.awaitClosed(WAIT), "the channel is " + channel.readyState() + " after Chrome closed");
        }
    }

    @Test
    @DisplayName("the data channel closes when Chrome closes while Parley's offer moving the BUNDLE tag waits, once it is"
            + " rolled back")
    void chromeClosesWhileTagMovingOfferPending() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, true);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            page.run("ctx.create(); return 'ok';");
            var audio = parley.pc.addTransceiver(LocalTrack.audio("parley-audio"),
                    TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.pc.addTransceiver(LocalTrack.video("parley-video"),
                    TransceiverInit.of(TransceiverDirection.SENDONLY));
            var channel = parley.createDataChannel("live");
            parleyOffers(page, parley);
            parley.awaitConnected();
            assertTrue(channel.awaitOpen(WAIT), "the data channel opens");

            audio.stop();
            parley.offer();
            page.run("ctx.pc.close(); return 'ok';");
            parley.pc.setLocalDescription(new JsepDescription(JsepType.ROLLBACK, ""));
            assertTrue(channel.awaitClosed(WAIT), "the channel is " + channel.readyState() + " after Chrome closed and"
                    + " the offer was rolled back");
        }
    }
}
