package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.HashSet;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An offer may carry several BUNDLE groups (RFC 9143 section 7), and the answer bundles only the first. A
/// `bundle-only` section of another group cannot be moved out of it (RFC 9143 section 7.3.2): the offerer has no
/// transport for it, so the answer rejects it, while the group's other sections run on transports of their own.
@DisplayName("an answer to an offer with a second BUNDLE group")
class SecondBundleGroupAnswerTest {
    /// {@return a media section with the transport attributes of `ufrag`}
    private static String section(String media, int port, String mid, String ufrag, boolean bundleOnly, String format,
                                  String rtpmap) {
        return "m=" + media + " " + port + " UDP/TLS/RTP/SAVPF " + format + "\r\nc=IN IP4 0.0.0.0\r\n"
                + "a=ice-ufrag:" + ufrag + "\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n"
                + "a=fingerprint:sha-256 " + String.join(":", Collections.nCopies(32, "AB")) + "\r\n"
                + "a=setup:actpass\r\na=mid:" + mid + "\r\n" + (bundleOnly ? "a=bundle-only\r\n" : "")
                + "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
                + "a=sendrecv\r\na=rtcp-mux\r\na=rtpmap:" + format + " " + rtpmap + "\r\n";
    }

    @Test
    @DisplayName("rejects the bundle-only section of a group it does not bundle")
    void secondGroup() {
        var b = peer();
        var offer = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n"
                + "a=group:BUNDLE a0 a1\r\na=group:BUNDLE v0 v1\r\n"
                + section("audio", 9, "a0", "aaaa", false, "111", "opus/48000/2")
                + section("audio", 0, "a1", "aaaa", true, "111", "opus/48000/2")
                + section("video", 9, "v0", "vvvv", false, "96", "VP8/90000")
                + section("video", 0, "v1", "vvvv", true, "96", "VP8/90000");
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        var parsed = parse(answer);
        var grouped = new HashSet<String>();
        parsed.bundleGroups().forEach(group -> grouped.addAll(group.mids()));
        var v1 = parsed.mediaByMid("v1").orElseThrow();
        var transports = b.backend().last().transports().stream()
                .map(transport -> transport.id() + "=" + transport.mids() + " remote ufrag "
                        + transport.remote().usernameFragment()).toList();
        assertTrue(v1.isRejected() || grouped.contains("v1"), "the bundle-only a=mid:v1 is accepted outside any "
                + "BUNDLE group, on transports " + transports + ": " + answer.sdp().lines()
                .filter(line -> line.startsWith("m=") || line.startsWith("a=group:")).toList());
        var v0 = parsed.mediaByMid("v0").orElseThrow();
        assertTrue(v0.isRejected() || grouped.contains("v0") || transports.contains("v0=[v0] remote ufrag vvvv"),
                "a=mid:v0 runs on no transport of the offered v0: " + transports);
    }
}
