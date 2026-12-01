package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SessionDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The transports of a BUNDLE group in offers and answers: the answerer keeps the offerer-tagged section or rejects
/// the whole group (RFC 9143 sections 7.3.1 and 7.3.3), takes the group's candidates from the tagged section alone,
/// and every section that may run its own transport carries its own ICE credentials (RFC 9429 section 5.2.1).
@DisplayName("BUNDLE transports of offers and answers")
class BundleTransportAnswerTest {
    /// {@return `sdp` with the first `m=audio` section offering only a codec no one supports}
    private static String unknownAudioCodec(String sdp) {
        var result = new ArrayList<String>();
        var audio = false;
        for (var line : sdp.split("\r\n")) {
            if (line.startsWith("m=")) {
                audio = line.startsWith("m=audio");
                if (audio) {
                    line = line.replaceAll("SAVPF .*", "SAVPF 120");
                }
            } else if (audio && (line.startsWith("a=rtpmap:") || line.startsWith("a=fmtp:")
                    || line.startsWith("a=rtcp-fb:"))) {
                continue;
            } else if (audio && line.startsWith("a=mid:")) {
                result.add(line);
                result.add("a=rtpmap:120 unknown/8000");
                continue;
            }
            result.add(line);
        }
        return String.join("\r\n", result) + "\r\n";
    }

    /// {@return `sdp` with `candidate` added to the section `mid`}
    private static String withCandidate(String sdp, String mid, String candidate) {
        return sdp.replace("a=mid:" + mid + "\r\n", "a=mid:" + mid + "\r\na=candidate:" + candidate + "\r\n");
    }

    /// {@return `sdp` with its first section rejected as an offerer writes a stopped one: port `0` and no attributes
    /// but its identification tag}
    private static String rejectFirstSection(String sdp) {
        var result = new ArrayList<String>();
        var section = 0;
        for (var line : sdp.split("\r\n")) {
            if (line.startsWith("m=")) {
                section++;
                if (section == 1) {
                    line = line.replaceFirst("^(m=\\S+) [0-9]+ ", "$1 0 ");
                }
            } else if (section == 1 && line.startsWith("a=") && !line.startsWith("a=mid:")) {
                continue;
            }
            result.add(line);
        }
        return String.join("\r\n", result) + "\r\n";
    }

    /// {@return the `a=ice-ufrag` of each section of `description` that has one, by identification tag}
    private static Map<String, String> ufrags(SessionDescription description) {
        return description.media().stream().filter(section -> section.hasAttribute("ice-ufrag"))
                .collect(Collectors.toMap(section -> section.mid().orElseThrow(), section -> description
                        .attribute(section, SdpAttribute.IceUfrag.class).orElseThrow().ufrag()));
    }

    /// {@return the identification tags of the first BUNDLE group of `description`, or none}
    private static List<String> group(SessionDescription description) {
        return description.bundleGroups().stream().findFirst().map(SdpAttribute.Group::mids).orElse(List.of());
    }

    @Nested
    @DisplayName("an offerer-tagged section the answerer cannot accept")
    class UnanswerableTag {
        @ParameterizedTest
        @EnumSource(value = BundlePolicy.class, names = {"MAX_BUNDLE", "BALANCED", "MAX_COMPAT"})
        @DisplayName("rejects every section of the group and tags no other one")
        void rejectsGroup(BundlePolicy policy) {
            var a = peer(builder -> builder.bundlePolicy(policy));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(JsepDescription.offer(unknownAudioCodec(offer.sdp())));
            var answer = parse(b.pc().createAnswer());
            assertEquals(List.of(), group(answer), "no BUNDLE group: " + answer.encode());
            assertTrue(answer.media().stream().allMatch(MediaDescription::isRejected),
                    "every bundled section is rejected with the offerer-tagged one: " + answer.encode());
        }

        @Test
        @DisplayName("tags the offerer-tagged section first even when the group lists a bundle-only one before it")
        void tagsOfferedTag() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_BUNDLE));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var sdp = a.pc().createOffer().sdp();
            // the bundle-only video section, port 0, listed first in the group; the audio section stays the tagged one
            var edited = sdp.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 1 0");
            assertNotEquals(sdp, edited, sdp);
            b.pc().setRemoteDescription(JsepDescription.offer(edited));
            var answer = parse(b.pc().createAnswer());
            assertEquals(List.of("0", "1"), group(answer), answer.encode());
            assertFalse(answer.mediaByMid("0").orElseThrow().isRejected());
        }
    }

    @Nested
    @DisplayName("the candidates of an answerer's BUNDLE transport")
    class Candidates {
        @Test
        @DisplayName("come from the offerer-tagged section only, in the offer and trickled")
        void taggedSectionOnly() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.BALANCED));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            var tagCandidate = "1 1 udp 2122260223 192.0.2.1 50000 typ host";
            var videoCandidate = "2 1 udp 2122260223 192.0.2.1 50002 typ host";
            var edited = withCandidate(withCandidate(offer.sdp(), "0", tagCandidate), "1", videoCandidate);
            b.pc().setRemoteDescription(JsepDescription.offer(edited));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            assertEquals(List.of("0", "1"), group(parse(answer)));
            var transports = b.backend().last().transports();
            assertEquals(1, transports.size(), transports.toString());
            assertEquals(List.of(tagCandidate), transports.getFirst().remoteCandidates(),
                    "the video section's candidate names the offerer's video transport, which BUNDLE closes");
            var trickledTag = "3 1 udp 2122260223 192.0.2.1 50004 typ host";
            var trickledVideo = "4 1 udp 2122260223 192.0.2.1 50006 typ host";
            b.pc().addIceCandidate(IceCandidateInit.of("candidate:" + trickledVideo, "1"));
            b.pc().addIceCandidate(IceCandidateInit.of("candidate:" + trickledTag, "0"));
            var added = b.backend().remoteCandidates.stream().map(Map.Entry::getValue).toList();
            assertEquals(List.of(trickledTag), added, "only the tagged section's trickled candidate is used");
        }

        @Test
        @DisplayName("come from every section of an answer, which describes the group's one transport")
        void everyAnswerSection() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_BUNDLE));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var offer = a.pc().createOffer();
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var first = "1 1 udp 2122260223 192.0.2.1 50000 typ host";
            var second = "2 1 udp 2122260223 192.0.2.1 50002 typ host";
            a.pc().setRemoteDescription(JsepDescription.answer(withCandidate(withCandidate(answer.sdp(), "0", first),
                    "1", second)));
            var transports = a.backend().last().transports();
            assertEquals(1, transports.size(), transports.toString());
            assertEquals(List.of(first, second), transports.getFirst().remoteCandidates());
        }
    }

    @Nested
    @DisplayName("the ICE credentials of the sections")
    class Credentials {
        @ParameterizedTest
        @EnumSource(value = BundlePolicy.class, names = {"BALANCED", "MAX_COMPAT"})
        @DisplayName("are unique to each section that may run its own transport, and match what the transport gathers"
                + " with")
        void uniquePerTransport(BundlePolicy policy) {
            var a = peer(builder -> builder.bundlePolicy(policy));
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            a.pc().createDataChannel("chat");
            var offer = a.pc().createOffer();
            var description = parse(offer);
            var owners = description.media().stream().filter(section -> section.port() != 0).toList();
            var ufrags = ufrags(description);
            var own = owners.stream().map(section -> ufrags.get(section.mid().orElseThrow())).toList();
            assertEquals(own.size(), new HashSet<>(own).size(), "one set per transport: " + offer.sdp());
            var passwords = owners.stream().map(section -> description.attribute(section, SdpAttribute.IcePwd.class)
                    .orElseThrow().password()).collect(Collectors.toSet());
            assertEquals(own.size(), passwords.size());
            a.pc().setLocalDescription(offer);
            for (var gathering : a.backend().gathering) {
                assertEquals(gathering.getValue().usernameFragment(), ufrags.get(gathering.getKey()),
                        "transport " + gathering.getKey() + " gathers with its section's credentials");
            }
        }

        @Test
        @DisplayName("keep the tagged transport's credentials across offers until an ICE restart replaces every set")
        void stableUntilRestart() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.BALANCED));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var first = ufrags(parse(a.pc().createOffer()));
            negotiate(a, b);
            var negotiated = a.backend().last().transports();
            assertEquals(1, negotiated.size());
            assertEquals(first.get("0"), negotiated.getFirst().local().usernameFragment());
            var next = ufrags(parse(a.pc().createOffer()));
            assertEquals(first.get("0"), next.get("0"), "no restart without a request");
            a.pc().restartIce();
            var restarted = ufrags(parse(a.pc().createOffer()));
            assertNotEquals(first.get("0"), restarted.get("0"));
        }

        @Test
        @DisplayName("are unique to each section of an answer to an offer without BUNDLE")
        void answerWithoutBundle() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var offer = a.pc().createOffer().sdp().replaceAll("a=group:BUNDLE[^\r]*\r\n", "");
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = parse(b.pc().createAnswer());
            var ufrags = ufrags(answer);
            assertEquals(2, ufrags.size(), answer.encode());
            assertNotEquals(ufrags.get("0"), ufrags.get("1"), answer.encode());
        }

        @Test
        @DisplayName("stay those of a remote transport when the peer's first section goes away")
        void remoteFirstSectionRemoved() {
            var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
            var b = peer();
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var offer = a.pc().createOffer().sdp().replaceAll("a=group:BUNDLE[^\r]*\r\n", "");
            b.pc().setRemoteDescription(JsepDescription.offer(offer));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var before = ufrags(parse(answer));
            // the peer stops its audio transceiver: its next offer rejects the first section and keeps the video
            // transport's credentials
            var stopped = rejectFirstSection(offer);
            b.pc().setRemoteDescription(JsepDescription.offer(stopped));
            var after = ufrags(parse(b.pc().createAnswer()));
            assertEquals(before.get("1"), after.get("1"), "no ICE restart of the video transport");
        }
    }
}
