package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalVideoTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An audio and video call whose selected ICE pair moves to another network route (a failover to the standby pair
/// after the selected route dies, or an ICE restart that selects another interface) restarts its congestion
/// estimate; on the new, clean route the video target must climb back, but it halves every second down to zero and
/// stays there, the video encoding suspended for good (a video-only call recovers at once). Two loopback aliases,
/// `127.0.0.1` and `127.0.0.2`, stand for two interfaces.
@Timeout(value = 300, unit = TimeUnit.SECONDS)
class CongestionStuckAfterRouteChangeTest {
    private static boolean on(InetSocketAddress address, String ip) {
        return address.getAddress().getHostAddress().equals(ip);
    }

    private static String selectedLocalAddress(Loopback.Peer peer) {
        var stats = peer.pc.getStats();
        var transport = stats.all(TransportStats.class).getFirst();
        return transport.selectedCandidatePairId().flatMap(id -> stats.get(id, IceCandidatePairStats.class))
                .flatMap(pair -> stats.get(pair.localCandidateId(), IceCandidateStats.class))
                .flatMap(IceCandidateStats::address).orElse("none");
    }

    /// Waits until the connection raised `state` after its first `from` events.
    private static void awaitStateAfter(Loopback.Peer peer, PeerConnectionState state, int from) throws Exception {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            var events = peer.events;
            for (var index = from; index < events.size(); index++) {
                if (events.get(index) instanceof PeerConnectionEvent.ConnectionStateChanged changed
                        && changed.state() == state) {
                    return;
                }
            }
            Thread.sleep(50);
        }
        throw new AssertionError("no " + state + " after the restart: " + peer.summary());
    }

    /// {@return a writer of video frames at 30 fps sized as an encoder following the track's target would size them}
    private static PeerConnectionScenariosTest.Writer encoder(LocalVideoTrack video) {
        var count = new int[1];
        return new PeerConnectionScenariosTest.Writer(() -> {
            var size = (int) Math.clamp(video.targetBitrate().orElse(0) / 8 / 30, 100, 20_000);
            video.write(PeerConnectionScenariosTest.videoFrame(count[0] * 3000L, size, count[0] % 30 == 0));
            count[0]++;
        }, Duration.ofMillis(33));
    }

    /// Follows the video target for `window`, returning the last; the trace names each second, a `*` marking the
    /// seconds the sender's selected pair was off `route`.
    private static long followTarget(LocalVideoTrack video, Loopback.Peer sender, String route, long bps,
                                     Duration window, StringBuilder trace) throws InterruptedException {
        var last = -1L;
        for (var second = 0; second < window.toSeconds(); second++) {
            last = video.targetBitrate().orElse(-1);
            trace.append(' ').append(last / 1000).append('k').append(selectedLocalAddress(sender).equals(route) ? "" : "*");
            Thread.sleep(1000);
        }
        return last;
    }

    @Test
    @DisplayName("climbs back to a usable video target after ICE fails over to the standby route")
    void failover() throws Exception {
        var sa = new TwoRouteStack();
        var sb = new TwoRouteStack();
        try (var a = peer(x -> x.networkStack(sa).loopbackCandidates(false));
             var b = peer(x -> x.networkStack(sb).loopbackCandidates(false))) {
            var audio = LocalTrack.audio("mic");
            var video = LocalTrack.video("cam");
            a.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDONLY));
            a.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, e -> e.receiver().track().kind() == MediaKind.VIDEO);
            try (var _ = PeerConnectionScenariosTest.audioWriter(audio); var _ = encoder(video)) {
                var up = PeerConnectionScenariosTest.waitForTarget(video, t -> t > 1_000_000);
                assertTrue(up > 1_000_000, "the target rose only to " + up);
                var before = selectedLocalAddress(a);
                // the selected route dies both ways; the other route stays clean
                sa.drop((from, to) -> on(from, before) || on(to, before));
                sb.drop((from, to) -> on(from, before) || on(to, before));
                var trace = new StringBuilder();
                var after = followTarget(video, a, before, 300_000, Duration.ofSeconds(45), trace);
                assertTrue(after > 300_000, "video target each second after the route " + before + " died (* = moved"
                        + " to the other route):" + trace + "; it was " + up + " before, state "
                        + a.pc.connectionState());
            }
        }
    }

    @Test
    @DisplayName("climbs back to a usable video target after an ICE restart selects another route")
    void restartOnAnotherRoute() throws Exception {
        var sa = new TwoRouteStack();
        var sb = new TwoRouteStack();
        sa.drop((from, to) -> on(from, "127.0.0.2") || on(to, "127.0.0.2"));
        sb.drop((from, to) -> on(from, "127.0.0.2") || on(to, "127.0.0.2"));
        try (var a = peer(x -> x.networkStack(sa).loopbackCandidates(false));
             var b = peer(x -> x.networkStack(sb).loopbackCandidates(false))) {
            var audio = LocalTrack.audio("mic");
            var video = LocalTrack.video("cam");
            a.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDONLY));
            a.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, e -> e.receiver().track().kind() == MediaKind.VIDEO);
            try (var _ = PeerConnectionScenariosTest.audioWriter(audio); var _ = encoder(video)) {
                var up = PeerConnectionScenariosTest.waitForTarget(video, t -> t > 1_000_000);
                assertTrue(up > 1_000_000, "the target rose only to " + up);
                sa.drop((from, to) -> true);
                sb.drop((from, to) -> true);
                assertTrue(a.pc.awaitConnectionState(PeerConnectionState.FAILED, Duration.ofSeconds(120)),
                        "the outage did not fail the connection: " + a.pc.connectionState());
                sa.drop((from, to) -> on(from, "127.0.0.1") || on(to, "127.0.0.1"));
                sb.drop((from, to) -> on(from, "127.0.0.1") || on(to, "127.0.0.1"));
                var mark = a.events.size();
                a.pc.restartIce();
                negotiate(a, b);
                awaitStateAfter(a, PeerConnectionState.CONNECTED, mark);
                var trace = new StringBuilder();
                var after = followTarget(video, a, "127.0.0.1", 300_000, Duration.ofSeconds(30), trace);
                assertTrue(after > 300_000, "video target each second after the restart onto "
                        + selectedLocalAddress(a) + ":" + trace + "; it was " + up + " before the outage");
            }
        }
    }
}
