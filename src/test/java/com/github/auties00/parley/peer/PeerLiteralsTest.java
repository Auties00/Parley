package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.harness.literals.CapProbe;
import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.security.AlgorithmParameters;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;

/// The defaults the README promises for a peer connection's configuration, the W3C `insertDTMF` bounds, the bound on
/// undelivered events and the bound on the media sections of a remote description.
///
/// Defaults are read from a configuration built with no option set, and the bundle and RTCP multiplexing policies are
/// also observed in what a connection built with no option does: the offer it writes and the remote offer it refuses.
/// The curve of the default certificate is compared with the JDK's own `secp256r1` parameters. The transport bound is
/// counted from the transports the connection asks its backend for and the sections its answer rejects.
@DisplayName("peer connection literals")
@Timeout(300)
class PeerLiteralsTest {
    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(PeerLiteralsTest.class, Probes.of()
                .value("peer.default.ice-transport-policy", () -> defaults().iceTransportPolicy().name())
                .value("peer.default.ice-candidate-pool-size", () -> defaults().iceCandidatePoolSize())
                .value("peer.default.host-candidate-policy", () -> defaults().hostCandidatePolicy().name())
                .value("peer.default.ice-lite", () -> defaults().iceLite() ? 1 : 0)
                .value("peer.default.tcp-candidates", () -> defaults().tcpCandidates() ? 1 : 0)
                .value("peer.default.loopback-candidates", () -> defaults().loopbackCandidates() ? 1 : 0)
                .value("peer.default.link-local-candidates", () -> defaults().linkLocalCandidates() ? 1 : 0)
                .value("peer.default.virtual-interface-candidates", () -> defaults().virtualInterfaceCandidates() ? 1 : 0)
                .value("peer.default.network-poll-interval", () -> defaults().networkPollInterval().isPresent() ? 1 : 0)
                .value("peer.default.max-candidate-pairs", () -> defaults().maxCandidatePairs())
                .value("peer.default.dtls-versions", () -> defaults().dtlsVersions().stream().map(Enum::name).toList())
                .value("peer.default.srtp-profiles", () -> defaults().srtpProfiles().stream().map(profile -> profile.id()).toList())
                .value("peer.default.remote-track-mode", () -> defaults().remoteTrackMode().name())
                .value("peer.default.bundle-policy", PeerLiteralsTest::observedBundlePolicy)
                .value("peer.default.rtcp-mux-policy", PeerLiteralsTest::observedRtcpMuxPolicy)
                .value("peer.default.handshake-timeout", () -> defaults().handshakeTimeout())
                .value("peer.default.bitrate.min", () -> defaults().bitrates().minBps())
                .value("peer.default.bitrate.start", () -> defaults().bitrates().startBps())
                .value("peer.default.bitrate.max", () -> defaults().bitrates().maxBps())
                .value("peer.default.certificate.curve", PeerLiteralsTest::certificateCurve)
                .value("dtmf.gap.default", () -> gap(null))
                .value("dtmf.gap.min", () -> gap(Duration.ofMillis(1)))
                .value("dtmf.gap.max", () -> gap(Duration.ofHours(1)))
                .cap("event.cap.undelivered", PeerLiteralsTest::undelivered)
                .cap("peer.cap.media-sections", PeerLiteralsTest::mediaSections)
                .cap("peer.cap.transports", PeerLiteralsTest::transports));
    }

    /// {@return the bundle policy the offer of a connection built with no option shows, or what the offer is when it
    /// matches none}
    ///
    /// The offer has two audio sections and one video section. RFC 9429 section 5.2.1: under `max-bundle` every section
    /// but the first is bundle-only; under `balanced` every section but the first of its media type is; under
    /// `max-compat` none is. Bundle-only means port 0 and `a=bundle-only` (section 5.2.1).
    private static String observedBundlePolicy() {
        var a = peer();
        try {
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.AUDIO);
            a.pc().addTransceiver(MediaKind.VIDEO);
            var offer = Peers.parse(a.pc().createOffer());
            var bundleOnly = new ArrayList<Boolean>();
            for (var section : offer.media()) {
                var only = section.port() == 0 && !section.attributes("bundle-only").isEmpty();
                bundleOnly.add(only);
            }
            var shape = bundleOnly.toString();
            return switch (shape) {
                case "[false, true, true]" -> "MAX_BUNDLE";
                case "[false, true, false]" -> "BALANCED";
                case "[false, false, false]" -> "MAX_COMPAT";
                default -> "bundle-only " + shape;
            };
        } finally {
            a.pc().close();
        }
    }

    /// {@return `REQUIRE` when a connection built with no option offers `a=rtcp-mux` and refuses a remote offer
    /// without it (RFC 9429 sections 4.1.1 and 5.8: under `require` a description without `a=rtcp-mux` is refused),
    /// `NEGOTIATE` when it accepts such an offer, or what it does when neither}
    private static String observedRtcpMuxPolicy() {
        var a = peer();
        try {
            a.pc().addTransceiver(MediaKind.AUDIO);
            var offered = !Peers.parse(a.pc().createOffer()).media().getFirst().attributes("rtcp-mux").isEmpty();
            if (!offered) {
                return "no a=rtcp-mux in the offer";
            }
        } finally {
            a.pc().close();
        }
        var b = peer();
        try {
            b.pc().setRemoteDescription(JsepDescription.offer(unbundledOffer(1).replace("a=rtcp-mux\r\n", "")));
            return "NEGOTIATE";
        } catch (InvalidAccessException | OperationErrorException refused) {
            return "REQUIRE";
        } finally {
            b.pc().close();
        }
    }

    /// Applies a remote offer of `units` unbundled audio sections, each with its own transport, under `max-compat`
    /// and answers it: the answer opens a transport for each section within the bound and rejects the others.
    private static CapProbe.Outcome transports(int units) {
        var b = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        try {
            b.pc().setRemoteDescription(JsepDescription.offer(unbundledOffer(units)));
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            var opened = b.backend().last().transports().size();
            var rejected = Peers.parse(answer).media().stream().filter(section -> section.port() == 0).count();
            return new CapProbe.Outcome(opened, rejected, opened);
        } finally {
            b.pc().close();
        }
    }

    /// {@return an offer of `count` unbundled audio sections, each with its own transport attributes}
    private static String unbundledOffer(int count) {
        var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n");
        for (var index = 0; index < count; index++) {
            builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n")
                    .append("a=ice-ufrag:abcd").append(index).append("\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n")
                    .append("a=fingerprint:sha-256 ").append(String.join(":", java.util.Collections.nCopies(32, "AB")))
                    .append("\r\na=setup:actpass\r\na=mid:").append(index).append("\r\n")
                    .append("a=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n");
        }
        return builder.toString();
    }

    private static Configuration defaults() {
        return Configuration.builder().build();
    }

    /// {@return `secp256r1` when the default certificate's key is on that curve, its parameters otherwise}
    private static String certificateCurve() throws Exception {
        var key = (ECPublicKey) DtlsCertificate.generateEcdsa().certificate().getPublicKey();
        var parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        var p256 = parameters.getParameterSpec(ECParameterSpec.class);
        var spec = key.getParams();
        var same = spec.getCurve().equals(p256.getCurve()) && spec.getOrder().equals(p256.getOrder())
                && spec.getGenerator().equals(p256.getGenerator()) && spec.getCofactor() == p256.getCofactor();
        return same ? "secp256r1" : spec.toString();
    }

    /// {@return the gap `insertDtmf` settles on for a requested gap, or for none}
    private static Duration gap(Duration requested) {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        if (requested == null) {
            dtmf.insertDtmf("1");
        } else {
            dtmf.insertDtmf("1", Duration.ofMillis(100), requested);
        }
        var gap = dtmf.interToneGap();
        dtmf.insertDtmf("");
        a.pc().close();
        return gap;
    }

    /// Publishes `units` events to a stream nobody reads: every event is accepted, the oldest past the bound are
    /// dropped and counted, and the stream keeps the newest ones in order.
    private static CapProbe.Outcome undelivered(int units) throws Exception {
        var source = new EventSource<Integer>();
        try (var stream = source.open()) {
            for (var index = 0; index < units; index++) {
                source.publish(index);
            }
            var kept = new ArrayList<Integer>();
            for (var event = stream.next(Duration.ZERO); event.isPresent(); event = stream.next(Duration.ZERO)) {
                kept.add(event.get());
            }
            for (var index = 0; index < kept.size(); index++) {
                if (kept.get(index) != units - kept.size() + index) {
                    throw new AssertionError("the stream kept " + kept.get(index) + " at " + index + ", not the newest events in order");
                }
            }
            return new CapProbe.Outcome(units, stream.dropped(), kept.size());
        }
    }

    /// Applies a remote offer of `units` bundled media sections: an offer within the bound is applied whole, a
    /// larger one is refused whole and leaves no remote description.
    private static CapProbe.Outcome mediaSections(int units) {
        var b = peer();
        try {
            b.pc().setRemoteDescription(JsepDescription.offer(taggedOffer(units)));
            var applied = Peers.parse(b.pc().remoteDescription().orElseThrow()).media().size();
            return new CapProbe.Outcome(applied, 0, applied);
        } catch (OperationErrorException refused) {
            var retained = b.pc().remoteDescription().map(description -> Peers.parse(description).media().size()).orElse(0);
            return new CapProbe.Outcome(0, units, retained);
        } finally {
            b.pc().close();
        }
    }

    /// {@return an offer of `count` sections in one BUNDLE group, all but the first bundle-only}
    private static String taggedOffer(int count) {
        var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE");
        for (var index = 0; index < count; index++) {
            builder.append(' ').append(index);
        }
        builder.append("\r\n");
        for (var index = 0; index < count; index++) {
            if (index == 0) {
                builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\n")
                        .append("a=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 ")
                        .append(String.join(":", java.util.Collections.nCopies(32, "AB")))
                        .append("\r\na=setup:actpass\r\n");
            } else {
                builder.append("m=audio 0 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n");
            }
            builder.append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                    .append("a=rtpmap:111 opus/48000/2\r\n");
        }
        return builder.toString();
    }
}
