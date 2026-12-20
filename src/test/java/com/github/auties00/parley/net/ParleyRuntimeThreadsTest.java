package com.github.auties00.parley.net;

import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionController;
import com.github.auties00.parley.cc.TransportFeedbackGenerator;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.transport.SrtpTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Counts the threads each layer of a composed stack starts, by role, against the formula of the `net` package
/// documentation: two peers, each with a runtime of its own whose factories count, run ICE over several loopback
/// interfaces, DTLS, SRTP with an RTP session, SCTP with listeners attached, a pacer and a feedback generator.
@DisplayName("threads a composed stack starts, by role")
class ParleyRuntimeThreadsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("each layer starts the threads of the roles the package documentation lists")
    void composedStack() throws Exception {
        var first = new CountingRuntime();
        var second = new CountingRuntime();
        var interfaces = loopbackInterfaces();
        var gathered = new CountDownLatch(2);
        var firstAgent = new AtomicReference<IceAgent>();
        var secondAgent = new AtomicReference<IceAgent>();
        var resources = new ArrayList<AutoCloseable>();
        try {
            var before = List.of(first.snapshot(), second.snapshot());
            var a = agent(first, interfaces, IceRole.CONTROLLING, secondAgent, gathered);
            resources.add(a);
            firstAgent.set(a);
            var b = agent(second, interfaces, IceRole.CONTROLLED, firstAgent, gathered);
            resources.add(b);
            secondAgent.set(b);
            for (var counter : List.of(first, second)) {
                var created = counter.since(before.get(counter == first ? 0 : 1));
                assertEquals(Map.of(ParleyThreadRole.TIMER, 1, ParleyThreadRole.DISPATCHER, 1), created,
                        "an ICE agent starts one scheduler and one dispatcher when it is built");
            }
            a.setRemoteParameters(b.localParameters());
            b.setRemoteParameters(a.localParameters());
            var beforeGathering = List.of(first.snapshot(), second.snapshot());
            a.gather();
            b.gather();
            assertTrue(gathered.await(TIMEOUT.toSeconds(), TimeUnit.SECONDS), "gathering did not complete");
            assertTrue(a.awaitConnected(TIMEOUT) && b.awaitConnected(TIMEOUT), "ICE did not connect");
            for (var agent : List.of(a, b)) {
                var counter = agent == a ? first : second;
                var created = counter.since(beforeGathering.get(agent == a ? 0 : 1));
                var hosts = (int) agent.localCandidates().stream()
                        .filter(candidate -> candidate.type() == IceCandidateType.HOST
                                && candidate.protocol() == IceProtocol.UDP)
                        .count();
                assertTrue(hosts >= 1, "no host candidate was gathered");
                assertEquals(hosts, created.getOrDefault(ParleyThreadRole.READER, 0),
                        "one reader per gathered socket: " + created);
                assertTrue(created.getOrDefault(ParleyThreadRole.SHORT_LIVED, 0) >= 1,
                        "gathering runs on short-lived threads: " + created);
                assertEquals(Set.of(ParleyThreadRole.READER, ParleyThreadRole.SHORT_LIVED), created.keySet(),
                        "gathering and checks start only readers and short-lived threads: " + created);
            }

            var firstCertificate = DtlsCertificate.generateEcdsa();
            var secondCertificate = DtlsCertificate.generateEcdsa();
            var firstDtls = DtlsTransport.over(a, DtlsConfig.of(firstCertificate)
                    .withVersions(Set.of(DtlsVersion.DTLS_1_2)).withRuntime(first.runtime()));
            resources.add(firstDtls);
            var secondDtls = DtlsTransport.over(b, DtlsConfig.of(secondCertificate)
                    .withVersions(Set.of(DtlsVersion.DTLS_1_2)).withRuntime(second.runtime()));
            resources.add(secondDtls);
            var beforeDtls = List.of(first.snapshot(), second.snapshot());
            var server = Thread.ofVirtual().start(() -> {
                try {
                    secondDtls.handshake(DtlsRole.SERVER, firstCertificate.fingerprints(), TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            firstDtls.handshake(DtlsRole.CLIENT, secondCertificate.fingerprints(), TIMEOUT);
            server.join();
            for (var counter : List.of(first, second)) {
                var created = counter.since(beforeDtls.get(counter == first ? 0 : 1));
                assertTrue(created.getOrDefault(ParleyThreadRole.TIMER, 0) <= 1 && created.keySet().stream()
                                .allMatch(role -> role == ParleyThreadRole.TIMER),
                        "a DTLS handshake starts at most one retransmission timer: " + created);
            }

            var beforeMedia = List.of(first.snapshot(), second.snapshot());
            var firstSession = RtpSession.builder(SrtpTransport.dtlsSrtp(firstDtls)).runtime(first.runtime()).build();
            resources.add(firstSession);
            var secondSession = RtpSession.builder(SrtpTransport.dtlsSrtp(secondDtls)).runtime(second.runtime()).build();
            resources.add(secondSession);
            var firstController = CongestionController.gcc(CongestionConfig.defaults().withRuntime(first.runtime()));
            resources.add(firstController);
            var secondController = CongestionController.gcc(CongestionConfig.defaults().withRuntime(second.runtime()));
            resources.add(secondController);
            var firstFeedback = TransportFeedbackGenerator.create(1, first.runtime().clock(), _ -> {
            });
            firstFeedback.start(first.runtime());
            resources.add(firstFeedback);
            var secondFeedback = TransportFeedbackGenerator.create(2, second.runtime().clock(), _ -> {
            });
            secondFeedback.start(second.runtime());
            resources.add(secondFeedback);
            for (var counter : List.of(first, second)) {
                assertEquals(Map.of(ParleyThreadRole.TIMER, 2, ParleyThreadRole.PACER, 1),
                        counter.since(beforeMedia.get(counter == first ? 0 : 1)),
                        "an RTP session and a started feedback generator start a timer each, a pacer its own thread");
            }

            var firstSctp = SctpTransport.over(firstDtls, SctpConfig.defaults().withRuntime(first.runtime()));
            resources.add(firstSctp);
            var secondSctp = SctpTransport.over(secondDtls, SctpConfig.defaults().withRuntime(second.runtime()));
            resources.add(secondSctp);
            var beforeListeners = List.of(first.snapshot(), second.snapshot());
            for (var sctp : List.of(firstSctp, secondSctp)) {
                resources.add(sctp.addListener(_ -> {
                }));
                resources.add(sctp.addListener(_ -> {
                }));
            }
            for (var counter : List.of(first, second)) {
                assertEquals(Map.of(ParleyThreadRole.LISTENER, 2),
                        counter.since(beforeListeners.get(counter == first ? 0 : 1)),
                        "an event source starts one thread per listener");
            }
            var beforeSctp = List.of(first.snapshot(), second.snapshot());
            var accepting = Thread.ofVirtual().start(() -> {
                try {
                    secondSctp.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, TIMEOUT);
                } catch (Exception exception) {
                    throw new AssertionError(exception);
                }
            });
            firstSctp.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, TIMEOUT);
            accepting.join();
            for (var counter : List.of(first, second)) {
                assertEquals(Map.of(ParleyThreadRole.TIMER, 2), counter.since(beforeSctp.get(counter == first ? 0 : 1)),
                        "an SCTP association starts its timer and its writer");
            }

            for (var counter : List.of(first, second)) {
                assertEquals(0, counter.count(ParleyThreadRole.WRITER), "no stream connection was written");
            }
        } finally {
            for (var index = resources.size() - 1; index >= 0; index--) {
                resources.get(index).close();
            }
        }
    }

    /// {@return an agent over the system stack restricted to `interfaces`, with the counted runtime}
    private static IceAgent agent(CountingRuntime counter, List<NetworkInterfaceAddress> interfaces, IceRole role,
                                  AtomicReference<IceAgent> other, CountDownLatch gathered) {
        return IceAgent.builder()
                .runtime(counter.runtime())
                .networkStack(new InterfacesStack(NetworkStack.system(counter.runtime().threads(ParleyThreadRole.SHORT_LIVED)),
                        interfaces, counter.runtime().threads(ParleyThreadRole.READER)))
                .role(role)
                .tcpCandidates(false)
                .loopbackCandidates(true)
                .eventListener(event -> {
                    var peer = other.get();
                    switch (event) {
                        case IceEvent.CandidateGathered(var candidate, var _) when peer != null ->
                                peer.addRemoteCandidate(candidate);
                        case IceEvent.GatheringStateChanged(var state) when state == IceGatheringState.COMPLETE -> {
                            if (peer != null) {
                                peer.endOfRemoteCandidates();
                            }
                            gathered.countDown();
                        }
                        default -> {
                        }
                    }
                })
                .build();
    }

    /// {@return the loopback addresses a socket can be bound to here, each as an interface of its own: `127.0.0.1`,
    /// `127.0.0.2` where loopback aliases work, and `::1` where IPv6 does}
    private static List<NetworkInterfaceAddress> loopbackInterfaces() {
        var interfaces = new ArrayList<NetworkInterfaceAddress>();
        interfaces.add(new NetworkInterfaceAddress("lo-a", InetAddress.ofLiteral("127.0.0.1"), 8, true, false, false));
        if (bindable("127.0.0.2")) {
            interfaces.add(new NetworkInterfaceAddress("lo-b", InetAddress.ofLiteral("127.0.0.2"), 8, true, false,
                    false));
        }
        if (bindable("::1")) {
            interfaces.add(new NetworkInterfaceAddress("lo-c", InetAddress.ofLiteral("::1"), 128, true, false, false));
        }
        return interfaces;
    }

    private static boolean bindable(String address) {
        try (var socket = new java.net.DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral(address), 0))) {
            return true;
        } catch (IOException exception) {
            return false;
        }
    }

    /// A stack of the application's own over the system stack: it lists the interfaces it is given and hands out a
    /// reader factory, which [ParleyRuntime#readerThreads(NetworkStack)] uses for its socket readers.
    private record InterfacesStack(NetworkStack delegate, List<NetworkInterfaceAddress> interfaces,
                                   ThreadFactory threadFactory) implements NetworkStack {
        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return interfaces;
        }
    }
}
