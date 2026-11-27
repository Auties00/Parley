package com.github.auties00.parley.sdp;

import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Applying and answering a remote offer looks up a dozen attributes per media section with a fallback to the session
/// level ([SessionDescription#attribute(MediaDescription, Class)] and the like), so a description that searched its
/// session-level lines on every lookup cost its sections times those lines: an offer of 1000 sections and 40,000
/// unknown session-level lines took over 10 seconds of CPU, against half a second for the same lines inside the
/// sections. The suite checks that both placements cost about the same.
@DisplayName("session-level attribute lookups of a remote offer")
@Timeout(value = 300, unit = TimeUnit.SECONDS)
class SessionLevelAttributeLookupQuadraticTest {
    private static final int SECTIONS = 1000;
    private static final int FILLER = 40_000;

    /// {@return a bundled offer of `SECTIONS` audio sections with `FILLER` unknown attribute lines, at the session
    /// level or spread over the sections}
    private static String offer(boolean sessionLevel) {
        var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE");
        for (var index = 0; index < SECTIONS; index++) {
            builder.append(' ').append(index);
        }
        builder.append("\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 ")
                .append("AB:".repeat(31)).append("AB\r\na=setup:actpass\r\n");
        if (sessionLevel) {
            for (var line = 0; line < FILLER; line++) {
                builder.append("a=x-filler").append(line).append("\r\n");
            }
        }
        for (var index = 0; index < SECTIONS; index++) {
            builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:").append(index)
                    .append("\r\na=rtcp-mux\r\na=sendrecv\r\na=rtpmap:111 opus/48000/2\r\n");
            if (!sessionLevel) {
                for (var line = 0; line < FILLER / SECTIONS; line++) {
                    builder.append("a=x-filler").append(index * (FILLER / SECTIONS) + line).append("\r\n");
                }
            }
        }
        return builder.toString();
    }

    /// {@return the best of two timings, in nanoseconds, of applying `sdp` as a remote offer and answering it}
    private static long time(String sdp) {
        var best = Long.MAX_VALUE;
        for (var round = 0; round < 2; round++) {
            try (var pc = PeerConnection.create(Configuration.builder().loopbackCandidates(true)
                    .tcpCandidates(false).build())) {
                var start = System.nanoTime();
                pc.setRemoteDescription(JsepDescription.offer(sdp));
                pc.setLocalDescription(pc.createAnswer());
                best = Math.min(best, System.nanoTime() - start);
            }
        }
        return best;
    }

    @Test
    @DisplayName("cost about the same whether the lines sit at the session level or in the sections")
    void sameCost() {
        var sectionLevel = offer(false);
        var sessionLevel = offer(true);
        time(sectionLevel);
        var inSections = time(sectionLevel);
        var atSession = time(sessionLevel);
        assertTrue(atSession < Math.max(inSections, 1_000_000_000L) * 4,
                "an offer of " + sectionLevel.length() + " bytes with the lines in its sections takes "
                        + inSections / 1_000_000 + " ms, one of " + sessionLevel.length()
                        + " bytes with them at the session level " + atSession / 1_000_000 + " ms");
    }
}
