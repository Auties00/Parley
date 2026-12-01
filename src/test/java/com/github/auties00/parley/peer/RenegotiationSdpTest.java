package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SessionDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what offers and answers carry once a session runs (RFC 9429 sections 5.2.2 and 5.3.2, RFC 9143 section
/// 7.1.3): the default candidate and the gathered candidates, the attributes a bundled section repeats from the
/// tagged one, `a=rtcp`, `a=ice-options`, `a=tls-id`, and the format order of a subsequent offer. The candidates are
/// fed to the engine through the fake backend's listener, as an ICE agent reports them.
@DisplayName("renegotiation descriptions")
class RenegotiationSdpTest {
    private static final String HOST = "1 1 udp 2122260223 192.0.2.1 50000 typ host";
    private static final String SRFLX = "2 1 udp 1686052607 198.51.100.7 60000 typ srflx raddr 192.0.2.1 rport 50000";
    private static final String TCP = "3 1 tcp 1518280447 192.0.2.1 9 typ host tcptype active";
    private static final List<String> TRANSPORT = List.of("ice-ufrag", "ice-pwd", "ice-options", "fingerprint",
            "setup", "tls-id");

    /// {@return two connections that negotiated audio, video and data, `a` having offered}
    private static Peers.Peer[] connected() {
        var a = peer();
        var b = peer();
        for (var peer : List.of(a, b)) {
            peer.pc().addTrack(LocalTrack.audio("mic-" + System.identityHashCode(peer)), List.of("s"));
            peer.pc().addTrack(LocalTrack.video("cam-" + System.identityHashCode(peer)), List.of("s"));
        }
        a.pc().createDataChannel("chat");
        negotiate(a, b);
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        return new Peers.Peer[]{a, b};
    }

    /// Reports a host, a server-reflexive and a TCP candidate on every transport of `peer`, then the end of them.
    private static List<String> gather(Peers.Peer peer) {
        var transports = new ArrayList<String>();
        for (var entry : peer.backend().gathering) {
            if (!transports.contains(entry.getKey())) {
                transports.add(entry.getKey());
            }
        }
        for (var transport : transports) {
            for (var candidate : List.of(HOST, SRFLX, TCP)) {
                peer.backend().listener.onLocalCandidate(transport, candidate, Optional.empty(), Optional.empty());
            }
            peer.backend().listener.onGatheringState(transport, IceGatheringState.COMPLETE);
        }
        return transports;
    }

    private static MediaDescription section(SessionDescription description, int index) {
        return description.media().get(index);
    }

    private static String connection(MediaDescription section) {
        return section.lines().stream().filter(line -> line.type() == 'c').findFirst().orElseThrow().value();
    }

    @Nested
    @DisplayName("default and gathered candidates")
    class Candidates {
        @Test
        @DisplayName("a subsequent offer carries the default candidate and every gathered candidate in its tagged section")
        void subsequentOffer() {
            var peers = connected();
            var a = peers[0];
            gather(a);
            var offer = parse(a.pc().createOffer());
            var tag = section(offer, 0);
            assertEquals(60000, tag.port(), "the server-reflexive candidate is the default before nomination");
            assertEquals("IN IP4 198.51.100.7", connection(tag));
            assertEquals(List.of(HOST, SRFLX, TCP), tag.attributes("candidate"));
            assertTrue(tag.hasAttribute("end-of-candidates"));
            for (var index = 1; index < offer.media().size(); index++) {
                var bundled = section(offer, index);
                assertEquals(60000, bundled.port(), "a bundled section takes the BUNDLE address");
                assertEquals("IN IP4 198.51.100.7", connection(bundled));
                assertTrue(bundled.attributes("candidate").isEmpty());
            }
        }

        @Test
        @DisplayName("after nomination the m= and c= lines of offers and of the local description name the selected candidate")
        void nominated() {
            var peers = connected();
            var a = peers[0];
            gather(a);
            var transport = a.backend().last().transports().getFirst().id();
            a.backend().selected.put(transport, IceCandidate.parse(HOST));
            var offer = parse(a.pc().createOffer());
            assertEquals(50000, section(offer, 0).port());
            assertEquals("IN IP4 192.0.2.1", connection(section(offer, 0)));
            var local = parse(a.pc().localDescription().orElseThrow());
            assertEquals(50000, section(local, 0).port());
            assertEquals("IN IP4 192.0.2.1", connection(section(local, 1)));
        }

        @Test
        @DisplayName("a subsequent answer carries the answerer's default candidate and gathered candidates")
        void subsequentAnswer() {
            var peers = connected();
            var a = peers[0];
            var b = peers[1];
            gather(b);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = parse(b.pc().createAnswer());
            assertEquals(60000, section(answer, 0).port());
            assertEquals(List.of(HOST, SRFLX, TCP), section(answer, 0).attributes("candidate"));
            assertTrue(section(answer, 0).hasAttribute("end-of-candidates"));
            assertEquals("IN IP4 198.51.100.7", connection(section(answer, 2)));
        }

        @Test
        @DisplayName("an offer that restarts ICE carries no candidate and the placeholder address")
        void restart() {
            var peers = connected();
            var a = peers[0];
            gather(a);
            a.pc().restartIce();
            var offer = parse(a.pc().createOffer());
            for (var section : offer.media()) {
                assertEquals(9, section.port());
                assertEquals("IN IP4 0.0.0.0", connection(section));
                assertTrue(section.attributes("candidate").isEmpty());
            }
        }

        @Test
        @DisplayName("an applied subsequent offer that carries candidates renegotiates with a Parley peer")
        void renegotiates() {
            var peers = connected();
            gather(peers[0]);
            gather(peers[1]);
            negotiate(peers[0], peers[1]);
            negotiate(peers[1], peers[0]);
            assertEquals(SignalingState.STABLE, peers[0].pc().signalingState());
            assertEquals(SignalingState.STABLE, peers[1].pc().signalingState());
            var local = parse(peers[0].pc().localDescription().orElseThrow());
            assertEquals(List.of(HOST, SRFLX, TCP), section(local, 0).attributes("candidate"), "each candidate once");
        }
    }

    @Nested
    @DisplayName("BUNDLE attributes")
    class Bundle {
        @Test
        @DisplayName("answers and subsequent offers repeat the tagged section's transport attributes, which Firefox needs")
        void repeated() {
            var peers = connected();
            var a = peers[0];
            var b = peers[1];
            var reoffer = a.pc().createOffer();
            a.pc().setLocalDescription(reoffer);
            b.pc().setRemoteDescription(reoffer);
            var answer = b.pc().createAnswer();
            for (var description : List.of(parse(reoffer), parse(answer))) {
                assertEquals("0", description.bundleGroups().getFirst().mids().getFirst());
                var tagged = section(description, 0);
                assertTrue(tagged.hasAttribute("ice-ufrag"));
                for (var index = 1; index < description.media().size(); index++) {
                    var bundled = section(description, index);
                    for (var name : TRANSPORT) {
                        assertEquals(tagged.attributes(name), bundled.attributes(name),
                                "a=" + name + " in bundled section " + index);
                    }
                    for (var name : List.of("candidate", "end-of-candidates", "rtcp")) {
                        assertFalse(bundled.hasAttribute(name), "a=" + name + " in bundled section " + index);
                    }
                    assertFalse(bundled.hasAttribute("bundle-only"));
                }
            }
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
            assertEquals(1, a.backend().last().transports().size());
        }

        @Test
        @DisplayName("an answer that lists ICE credentials without a fingerprint in a bundled section is accepted")
        void credentialsWithoutFingerprint() {
            var peers = connected();
            var a = peers[0];
            var b = peers[1];
            var reoffer = a.pc().createOffer();
            a.pc().setLocalDescription(reoffer);
            b.pc().setRemoteDescription(reoffer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            // as Chrome 158 answers an offer that leaves the transport attributes to the tag: credentials in every
            // section, a fingerprint only in the tagged one
            var tagged = section(parse(answer), 0);
            var credentials = tagged.lines().stream()
                    .filter(line -> line.type() == 'a' && (line.value().startsWith("ice-ufrag:")
                            || line.value().startsWith("ice-pwd:")))
                    .map(line -> "a=" + line.value() + "\r\n")
                    .reduce("", String::concat);
            var sections = answer.sdp().split("(?=m=)");
            var rewritten = new StringBuilder(sections[0]).append(sections[1]);
            for (var index = 2; index < sections.length; index++) {
                rewritten.append(sections[index]).append(credentials);
            }
            a.pc().setRemoteDescription(JsepDescription.answer(rewritten.toString()));
            assertEquals(SignalingState.STABLE, a.pc().signalingState());
        }

        @Test
        @DisplayName("a bundle-only section of an initial offer repeats the tagged section's transport attributes")
        void bundleOnly() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_BUNDLE));
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            var offer = parse(a.pc().createOffer());
            assertTrue(section(offer, 0).hasAttribute("ice-ufrag"));
            assertTrue(section(offer, 1).hasAttribute("bundle-only"));
            for (var name : TRANSPORT) {
                assertEquals(section(offer, 0).attributes(name), section(offer, 1).attributes(name),
                        "a=" + name + " in the bundle-only section");
            }
            var b = peer();
            negotiate(a, b);
            assertEquals(SignalingState.STABLE, b.pc().signalingState());
        }
    }

    @Nested
    @DisplayName("a=rtcp, a=ice-options and a=tls-id")
    class Attributes {
        @Test
        @DisplayName("an answer and an offer after a multiplexing answer carry no a=rtcp, the offer no a=rtcp-mux-only")
        void rtcp() {
            var a = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            var initial = parse(a.pc().createOffer());
            assertTrue(section(initial, 0).hasAttribute("rtcp"), "a first offer keeps the RTCP fallback");
            var b = peer();
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            assertFalse(section(parse(answer), 0).hasAttribute("rtcp"));
            assertTrue(section(parse(answer), 0).hasAttribute("rtcp-mux"));
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            var reoffer = section(parse(a.pc().createOffer()), 0);
            assertFalse(reoffer.hasAttribute("rtcp"));
            assertFalse(reoffer.hasAttribute("rtcp-mux-only"));
            assertTrue(reoffer.hasAttribute("rtcp-mux"));
        }

        @Test
        @DisplayName("every a=ice-options line names trickle and ice2")
        void iceOptions() {
            var peers = connected();
            var offer = parse(peers[0].pc().createOffer());
            var answer = parse(peers[1].pc().localDescription().orElseThrow());
            for (var description : List.of(offer, answer)) {
                var options = description.media().stream().flatMap(section -> section.attributes("ice-options")
                        .stream()).toList();
                assertFalse(options.isEmpty());
                options.forEach(value -> assertEquals("trickle ice2", value));
            }
        }

        @Test
        @DisplayName("each section of an initial offer that runs its own transport has its own a=tls-id")
        void tlsIds() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            a.pc().createDataChannel("chat");
            var offer = a.pc().createOffer();
            var ids = new ArrayList<String>();
            parse(offer).media().forEach(section -> ids.addAll(section.attributes("tls-id")));
            assertEquals(3, ids.size());
            assertEquals(3, new HashSet<>(ids).size(), "one tls-id per DTLS association: " + ids);
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertEquals(ids.getFirst(), a.backend().last().transports().getFirst().localTlsId());
            var reoffer = parse(a.pc().createOffer());
            assertEquals(List.of(ids.getFirst()), section(reoffer, 0).attributes("tls-id"),
                    "the group keeps the tagged section's tls-id");
            negotiate(a, b);
            assertFalse(a.backend().last().transports().getFirst().dtlsRestart());
            assertEquals(ids.getFirst(), a.backend().last().transports().getFirst().localTlsId());
        }

        @Test
        @DisplayName("a refused BUNDLE leaves a transport per section, each with its own local tls-id")
        void refusedBundle() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(JsepDescription.offer(offer.sdp().replaceAll("a=group:BUNDLE[^\r]*\r\n", "")));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            var transports = a.backend().last().transports();
            assertEquals(2, transports.size());
            assertNotEquals(transports.get(0).localTlsId(), transports.get(1).localTlsId());
        }
    }

    @Nested
    @DisplayName("subsequent offers and the most recent answer")
    class MostRecentAnswer {
        @Test
        @DisplayName("lists the formats in the order of the most recent answer, then the others")
        void formatOrder() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var formats = new ArrayList<>(section(parse(answer), 0).formats());
            assertTrue(formats.size() > 2);
            var moved = formats.remove(1);
            formats.add(moved);
            var dropped = formats.remove(formats.size() - 2);
            var original = section(parse(answer), 0).formats();
            var reordered = answer.sdp().replace(" " + String.join(" ", original) + "\r\n",
                    " " + String.join(" ", formats) + "\r\n");
            assertNotEquals(answer.sdp(), reordered);
            a.pc().setRemoteDescription(JsepDescription.answer(reordered));
            var reoffer = section(parse(a.pc().createOffer()), 0).formats();
            var expected = new ArrayList<>(formats);
            expected.add(dropped);
            assertEquals(expected, reoffer);
        }

        @Test
        @DisplayName("adds a=rtcp-rsize only when the most recent answer had it")
        void reducedSize() {
            var a = peer();
            var b = peer();
            a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(JsepDescription.answer(answer.sdp().replace("a=rtcp-rsize\r\n", "")));
            assertFalse(section(parse(a.pc().createOffer()), 0).hasAttribute("rtcp-rsize"));
        }
    }
}
