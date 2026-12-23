package com.github.auties00.parley.transport;

import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.ice.CustomPairSelectionPolicy;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidatePair;
import com.github.auties00.parley.ice.IceCandidatePairState;
import com.github.auties00.parley.ice.IceCandidatePairStatistics;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceCredentials;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.DatagramDemux;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.PathMigration;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.RtpSendStream;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.rtp.session.SendStreamConfig;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// One media leg composed by hand, without SDP, on one simulated clock: a client checks a pool of two servers, each
/// with credentials of its own, and an application ranking elects the lower-priority one; DTLS without SRTP, an SCTP
/// data channel used as a datagram path, a demultiplexer and keyed SRTP carry an RTP session to it; then a second
/// leg to a third server comes up while the media flows and [PathMigration] moves the session's path to it
/// make-before-break.
///
/// Every layer of the client and the servers runs its timers on one [DeterministicScheduler], which the test thread
/// advances; datagrams cross an in-memory network on its reader threads.
@DisplayName("Composition end to end")
@Timeout(180)
class CompositionEndToEndTest {
    /// The payload protocol identifier of the media channel.
    private static final int PPID = 53;

    /// The negotiated stream id of the media channel, the same on every leg.
    private static final int CHANNEL_ID = 0;

    /// The SSRC the client sends from.
    private static final long SSRC = 0x5EED_0001L;

    /// The Opus payload type.
    private static final int OPUS = 111;

    /// The longest simulated time a handshake may take.
    private static final Duration SETUP = Duration.ofSeconds(120);

    /// The simulated time one step of the pump advances.
    private static final Duration STEP = Duration.ofMillis(20);

    /// The grace period the old path keeps delivering after the switch.
    private static final Duration GRACE = Duration.ofSeconds(1);

    /// One server: a lite ICE agent with credentials of its own, and, when it serves media, the server end of the
    /// stack (DTLS without SRTP, SCTP, the channel's datagram view, a demultiplexer, keyed SRTP) in an assembly.
    private static final class Edge implements AutoCloseable {
        final TransportAssembly assembly;
        final IceAgent ice;
        final DtlsCertificate certificate = DtlsCertificate.generateEcdsa();
        final List<Integer> received = new CopyOnWriteArrayList<>();
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        volatile boolean ready;
        private Thread setup;

        Edge(Scheduler scheduler, MemoryNetworkStack.Network network, String address) {
            var stack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                    InetAddress.ofLiteral(address), 24, false, false, false)));
            var runtime = ParleyRuntime.builder().scheduler(scheduler).networkStack(stack).build();
            this.assembly = TransportAssembly.create(runtime);
            this.ice = assembly.ice(IceAgent.builder().lite(true).tcpCandidates(false));
        }

        /// {@return this server's host candidate with `priority` and a foundation of its own, as a server list hands
        /// it out}
        IceCandidate candidate(String foundation, long priority) {
            var host = ice.localCandidates().getFirst();
            return new IceCandidate(foundation, 1, IceProtocol.UDP, priority, host.address(), host.port(),
                    IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        }

        /// {@return the credentials a client checks this server with}
        IceCredentials credentials() {
            return IceCredentials.strict(ice.localParameters());
        }

        /// Starts the server end of the media stack on a thread of its own, for the client `clientCertificate`.
        void serve(DtlsCertificate clientCertificate, SrtpKeying keying) {
            setup = Thread.ofPlatform().name("edge-setup").start(() -> {
                try {
                    var dtls = assembly.dtls(ice, DtlsConfig.of(certificate).withSrtpProfiles(List.of()));
                    dtls.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(), SETUP);
                    var sctp = assembly.sctp(dtls, SctpConfig.defaults());
                    sctp.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, SETUP);
                    var carrier = openCarrier(assembly, sctp);
                    var demux = assembly.demux(carrier, PacketClassifier.RFC7983);
                    var srtp = assembly.srtpKeyed(demux.route(PacketClassifier.RTP_RTCP), keying, SrtpOptions.DEFAULT);
                    srtp.setRtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF));
                    ready = true;
                } catch (Throwable exception) {
                    failure.set(exception);
                }
            });
        }

        @Override
        public void close() throws InterruptedException {
            assembly.close();
            if (setup != null) {
                setup.join();
            }
        }
    }

    /// The client end of one leg, in an assembly of its own: the ICE agent, DTLS without SRTP, SCTP, the channel's
    /// datagram view and a demultiplexer, whose RTP and RTCP route the media path runs over.
    private static final class Leg {
        final TransportAssembly assembly;
        final IceAgent ice;
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        volatile DatagramTransport route;

        Leg(ParleyRuntime runtime, IceAgent.Builder builder) {
            this.assembly = TransportAssembly.create(runtime);
            this.ice = assembly.ice(builder.role(IceRole.CONTROLLING).tcpCandidates(false));
        }

        /// Keys the leg with the server's certificate on a thread of its own, once ICE is connected.
        Thread connect(DtlsCertificate certificate, DtlsCertificate serverCertificate) {
            return Thread.ofPlatform().name("leg-setup").start(() -> {
                try {
                    var dtls = assembly.dtls(ice, DtlsConfig.of(certificate).withSrtpProfiles(List.of()));
                    dtls.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), SETUP);
                    var sctp = assembly.sctp(dtls, SctpConfig.defaults());
                    sctp.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, SETUP);
                    var carrier = openCarrier(assembly, sctp);
                    DatagramDemux demux = assembly.demux(carrier, PacketClassifier.RFC7983);
                    route = demux.route(PacketClassifier.RTP_RTCP);
                } catch (Throwable exception) {
                    failure.set(exception);
                }
            });
        }
    }

    /// Ranks servers as an application's own load report does, and lets the agent nominate and select only the
    /// best-ranked server, whatever the ICE priorities say.
    private static final class RankedServers implements CustomPairSelectionPolicy {
        private final Map<Integer, Integer> rankByPort;
        final AtomicInteger consultations = new AtomicInteger();

        RankedServers(Map<Integer, Integer> rankByPort) {
            this.rankByPort = rankByPort;
        }

        private int rank(IceCandidatePair pair) {
            return rankByPort.getOrDefault(pair.remote().port(), Integer.MAX_VALUE);
        }

        private int best() {
            return rankByPort.values().stream().mapToInt(Integer::intValue).min().orElse(Integer.MAX_VALUE);
        }

        @Override
        public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
            consultations.incrementAndGet();
            return rank(pair) == best();
        }

        @Override
        public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
            consultations.incrementAndGet();
            IceCandidatePairStatistics best = null;
            for (var pair : validPairs) {
                if (best == null || rank(pair.pair()) < rank(best.pair())) {
                    best = pair;
                }
            }
            return best == null || best.selected() ? Optional.empty() : Optional.of(best.pair());
        }
    }

    /// Opens the unordered, unretransmitted media channel on `sctp` and adds its datagram view to `assembly`.
    private static DatagramTransport openCarrier(TransportAssembly assembly, SctpTransport sctp) throws Exception {
        var channel = sctp.createDataChannel("media", DataChannelInit.reliable()
                .withNegotiatedId(CHANNEL_ID).withOrdered(false).withMaxRetransmits(0));
        assertTrue(channel.awaitOpen(Duration.ofSeconds(30)), "the media channel did not open");
        return assembly.add("carrier", channel.asDatagramTransport(PPID));
    }

    /// Advances `scheduler` a step at a time, letting the network's readers run between steps, until `done` holds.
    private static void pump(DeterministicScheduler scheduler, BooleanSupplier done, String what) throws Exception {
        for (var step = 0; step < 20_000; step++) {
            if (done.getAsBoolean()) {
                return;
            }
            scheduler.advance(STEP);
            Thread.sleep(1);
        }
        throw new AssertionError("timed out waiting for " + what);
    }

    /// Sends the next audio frame of `stream` and advances the clock by one frame.
    private static void sendFrame(DeterministicScheduler scheduler, RtpSendStream stream, Packetizer packetizer,
                                  int frame) throws Exception {
        var payload = new byte[80];
        payload[0] = 0x78;
        stream.send(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), frame * 960L, true), packetizer,
                OutgoingPacketScheduler.Priority.AUDIO);
        scheduler.advance(STEP);
        Thread.sleep(1);
    }

    @Test
    @DisplayName("elects a server from a pool, carries keyed SRTP in a data channel, and migrates to another server under media")
    void poolKeyingAndMigration() throws Exception {
        var scheduler = Scheduler.deterministic();
        var network = new MemoryNetworkStack.Network();
        var clientStack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false)));
        var runtime = ParleyRuntime.builder().scheduler(scheduler).networkStack(clientStack).build();
        var localKey = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 31);
        var remoteKey = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 32);
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var packetizer = PayloadFormat.of(Codec.opus()).packetizer();
        try (var first = new Edge(scheduler, network, "10.0.0.2");
             var second = new Edge(scheduler, network, "10.0.0.3");
             var third = new Edge(scheduler, network, "10.0.0.4");
             var media = TransportAssembly.create(runtime)) {
            for (var edge : List.of(first, second, third)) {
                edge.ice.gather();
            }
            pump(scheduler, () -> first.ice.gatheringState() == IceGatheringState.COMPLETE
                    && second.ice.gatheringState() == IceGatheringState.COMPLETE
                    && third.ice.gatheringState() == IceGatheringState.COMPLETE, "the servers' candidates");

            // the pool: the first server has the higher ICE priority, the application ranks the second one better
            var high = IceCandidate.computePriority(126, 65535, 1);
            var low = IceCandidate.computePriority(126, 60000, 1);
            var firstCandidate = first.candidate("pool1", high);
            var secondCandidate = second.candidate("pool2", low);
            var policy = new RankedServers(Map.of(firstCandidate.port(), 2, secondCandidate.port(), 1));
            var leg = new Leg(runtime, IceAgent.builder().pairSelectionPolicy(policy));
            first.ice.setRemoteParameters(leg.ice.localParameters());
            second.ice.setRemoteParameters(leg.ice.localParameters());
            leg.ice.addRemoteCandidate(firstCandidate, first.credentials());
            leg.ice.addRemoteCandidate(secondCandidate, second.credentials());
            leg.ice.endOfRemoteCandidates();
            leg.ice.gather();
            pump(scheduler, () -> leg.ice.selectedPair().isPresent()
                    && second.ice.state() == IceTransportState.CONNECTED, "the pool's election");
            pump(scheduler, () -> leg.ice.statistics().pairs().stream()
                    .anyMatch(pair -> pair.pair().remote().equals(firstCandidate)
                            && pair.state() == IceCandidatePairState.SUCCEEDED), "the other server's answer");
            assertEquals(secondCandidate, leg.ice.selectedPair().orElseThrow().remote(),
                    "the agent kept the higher ICE priority over the application's ranking");
            assertTrue(policy.consultations.get() > 0);
            assertTrue(leg.ice.statistics().pairs().stream()
                    .filter(pair -> pair.pair().remote().equals(firstCandidate)).noneMatch(IceCandidatePairStatistics::nominated),
                    "the pool nominated the server the application ranked lower");

            // DTLS without SRTP, SCTP, the channel's datagram view, a demultiplexer and keyed SRTP on its media route
            second.serve(clientCertificate, SrtpKeying.directional(remoteKey, localKey));
            var connecting = leg.connect(clientCertificate, second.certificate);
            pump(scheduler, () -> (second.ready || second.failure.get() != null)
                    && (leg.route != null || leg.failure.get() != null), "the first leg's keying");
            connecting.join();
            assertNull(leg.failure.get());
            assertNull(second.failure.get());
            assertEquals(TransportAssembly.State.CONNECTED, leg.assembly.state());

            var path = media.switchable(leg.route);
            var srtp = media.srtpKeyed(path, SrtpKeying.directional(localKey, remoteKey), SrtpOptions.DEFAULT);
            var session = media.rtpSession(RtpSession.builder(srtp).localSsrc(SSRC).cname("client"));
            var stream = session.createSendStream(SendStreamConfig.builder("0", SSRC, OPUS, 48_000).build());
            var frame = 0;
            for (; frame < 50; frame++) {
                sendFrame(scheduler, stream, packetizer, frame);
            }

            // the second leg comes up while the media keeps flowing on the first
            var nextLeg = new Leg(runtime, IceAgent.builder());
            third.ice.setRemoteParameters(nextLeg.ice.localParameters());
            nextLeg.ice.addRemoteCandidate(third.candidate("next", high), third.credentials());
            nextLeg.ice.endOfRemoteCandidates();
            nextLeg.ice.gather();
            while (nextLeg.ice.selectedPair().isEmpty() || third.ice.state() != IceTransportState.CONNECTED) {
                sendFrame(scheduler, stream, packetizer, frame++);
                assertTrue(frame < 5_000, "the second leg's ICE did not connect");
            }
            third.serve(clientCertificate, SrtpKeying.directional(remoteKey, localKey));
            var reconnecting = nextLeg.connect(clientCertificate, third.certificate);
            while (!(third.ready || third.failure.get() != null) || nextLeg.route == null && nextLeg.failure.get() == null) {
                sendFrame(scheduler, stream, packetizer, frame++);
                assertTrue(frame < 10_000, "the second leg's keying did not complete");
            }
            reconnecting.join();
            assertNull(nextLeg.failure.get());
            assertNull(third.failure.get());

            // make-before-break: sends move at once, the old route delivers through the grace period
            var switchedAt = frame;
            var migration = PathMigration.move(path, nextLeg.route, GRACE, runtime);
            assertSame(nextLeg.route, path.current());
            assertFalse(migration.isDone(), "the grace period ended before the clock moved");
            var graceFrames = (int) (GRACE.toMillis() / STEP.toMillis()) + 10;
            for (var sent = 0; sent < graceFrames; sent++) {
                sendFrame(scheduler, stream, packetizer, frame++);
            }
            assertTrue(migration.awaitDone(Duration.ofSeconds(10)));
            assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
            assertTrue(path.draining().isEmpty(), "the old route outlived the grace period");

            // the old leg goes away; the media keeps flowing on the new one
            leg.assembly.close();
            assertEquals(TransportAssembly.State.CLOSED, leg.assembly.state());
            for (var sent = 0; sent < 25; sent++) {
                sendFrame(scheduler, stream, packetizer, frame++);
            }
            var total = frame;
            pump(scheduler, () -> second.received.size() + third.received.size() >= total, "every packet");

            assertEquals(switchedAt, second.received.size(), "the first server missed or gained packets");
            assertEquals(total - switchedAt, third.received.size(), "the second server missed or gained packets");
            var sequences = new ArrayList<Integer>(second.received);
            sequences.addAll(third.received);
            for (var index = 1; index < sequences.size(); index++) {
                assertEquals((sequences.get(index - 1) + 1) & 0xFFFF, sequences.get(index),
                        "the stream was reordered or lost a packet at " + index);
            }
            assertTrue(first.received.isEmpty());
            assertEquals(TransportAssembly.State.CONNECTED, nextLeg.assembly.state());
            assertEquals(TransportAssembly.State.CONNECTED, media.state());
            assertEquals(total, srtp.statistics().rtpPacketsSent());
            nextLeg.assembly.close();
        }
        assertEquals(0, scheduler.pendingTasks(), "a closed layer left tasks on the shared scheduler");
    }
}
