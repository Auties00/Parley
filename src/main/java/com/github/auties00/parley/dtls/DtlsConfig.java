package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ThreadFactory;

/// The settings of a [DtlsTransport]: the certificates it authenticates with, the SRTP profiles, versions, cipher
/// suites, groups and signature schemes it negotiates, its retransmission timer, its clock and threads, whether a
/// server demands a cookie exchange, the exporter labels it keeps secrets for, and the hello extensions of the
/// application's own.
///
/// [#of(DtlsCertificate)] gives the defaults WebRTC needs; the `with` methods change one setting:
///
/// {@snippet lang = java :
/// var config = DtlsConfig.of(DtlsCertificate.generateEcdsa())
///         .withVersions(Set.of(DtlsVersion.DTLS_1_2))
///         .withSrtpProfiles(List.of(SrtpProfile.AES128_CM_HMAC_SHA1_80))
///         .withCipherSuites(List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
///         .withExporterLabels(Set.of("EXPERIMENTAL-my-keys"));
/// }
///
/// The suites, groups and schemes restrict what a transport offers and accepts, in the order given, which is also
/// its order of preference. Every value they can take is one this library considers secure, so a restriction never
/// weakens a handshake; a peer that has none of the remaining values in common fails it, with `handshake_failure` or
/// the alert its own side sends.
///
/// @param certificates      the certificates, in preference order; a server picks the first whose key type suits a
///                          cipher suite the client offers (in DTLS 1.2, an ECDSA one only on a curve the client's
///                          `supported_groups` lists), a client the first whose key type the server accepts.
///                          Unmodifiable, not empty
/// @param srtpProfiles      the SRTP profiles to negotiate with `use_srtp`, in preference order; empty negotiates no
///                          SRTP, for a transport that carries only application data
/// @param versions          the versions to negotiate, unmodifiable, not empty
/// @param initialRetransmit the first handshake retransmission timeout, doubled on each retransmission up to 60
///                          seconds; positive, at most one day
/// @param clock             the clock of the retransmission timers and statistics
/// @param threadFactory     the factory of the one timer thread a transport starts when it must retransmit after its
///                          handshake returned (the final DTLS 1.3 flight, a key update); one taken from a
///                          [ParleyRuntime] starts it from the runtime's [ParleyThreadRole#TIMER] role
/// @param cookieExchange    whether a server demands a cookie (`HelloVerifyRequest` in DTLS 1.2, a
///                          `HelloRetryRequest` cookie in DTLS 1.3) before it commits state, which costs one round trip
/// @param classifier        how a datagram of the lower transport is told apart by its first byte: one of class
///                          [PacketClassifier#DTLS] is a DTLS record, one of class [PacketClassifier#RTP_RTCP] or of a
///                          custom class goes to the transport's media path (the receiver of
///                          [DtlsTransport#mediaPath()]), and any other is dropped; [PacketClassifier#RFC7983] by
///                          default
/// @param cipherSuites      the cipher suites to offer and accept, in preference order, no suite twice; a version of
///                          `versions` none of whose suites is listed is not negotiated. Unmodifiable, holding a
///                          suite of at least one of `versions`
/// @param namedGroups       the ECDHE groups to offer and accept, in preference order, no group twice; a DTLS 1.3
///                          client shares a key for the first. Unmodifiable, not empty
/// @param signatureSchemes  the signature schemes to offer, sign with and accept, in preference order, no scheme
///                          twice. Unmodifiable, not empty
/// @param exporterLabels    the labels [DtlsTransport#exportKeyingMaterial(String,byte\[\],int)] may export under;
///                          the transport keeps only the secrets they need once the handshake completes, and wipes
///                          the rest. Unmodifiable, empty by default, which keeps no exporter secret
/// @param extensions        the hello extensions of the application's own, no type twice and none
///                          [reserved][DtlsExtension#isReserved(int)]. Unmodifiable, empty by default
/// @param scheduler         the scheduler the retransmission, acknowledgement and handshake timers run on instead
///                          of the timed waits of the handshaking thread and the timer thread of `threadFactory`,
///                          which is then never started; the handshake timeout elapses on real time as well. Empty
///                          by default
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
public record DtlsConfig(List<DtlsCertificate> certificates, List<SrtpProfile> srtpProfiles, Set<DtlsVersion> versions,
                         Duration initialRetransmit, MonotonicClock clock, ThreadFactory threadFactory,
                         boolean cookieExchange, PacketClassifier classifier, List<DtlsCipherSuite> cipherSuites,
                         List<DtlsNamedGroup> namedGroups, List<DtlsSignatureScheme> signatureSchemes,
                         Set<String> exporterLabels, List<DtlsExtension> extensions, Optional<Scheduler> scheduler) {
    /// The default first retransmission timeout, the 400 ms RFC 9147 recommends for DTLS-SRTP.
    public static final Duration DEFAULT_INITIAL_RETRANSMIT = Duration.ofMillis(400);

    /// The default timer thread factory, shared by every configuration that keeps it, so [#withRuntime(ParleyRuntime)]
    /// tells it apart from one set on purpose.
    private static final ThreadFactory DEFAULT_THREAD_FACTORY = Thread.ofVirtual().name("parley-dtls-", 0).factory();

    /// The default cipher suites: every one, in declaration order.
    private static final List<DtlsCipherSuite> DEFAULT_CIPHER_SUITES = List.of(DtlsCipherSuite.values());

    /// The default groups: every one, in declaration order.
    private static final List<DtlsNamedGroup> DEFAULT_NAMED_GROUPS = List.of(DtlsNamedGroup.values());

    /// The default signature schemes: every one, in declaration order.
    private static final List<DtlsSignatureScheme> DEFAULT_SIGNATURE_SCHEMES = List.of(DtlsSignatureScheme.values());

    /// Creates a configuration, copying the collections.
    ///
    /// @param certificates      the certificates
    /// @param srtpProfiles      the SRTP profiles
    /// @param versions          the versions
    /// @param initialRetransmit the first retransmission timeout
    /// @param clock             the clock
    /// @param threadFactory     the timer thread factory
    /// @param cookieExchange    whether a server demands a cookie exchange
    /// @param classifier        the classifier of the lower transport's datagrams
    /// @param cipherSuites      the cipher suites
    /// @param namedGroups       the groups
    /// @param signatureSchemes  the signature schemes
    /// @param exporterLabels    the exporter labels
    /// @param extensions        the hello extensions
    /// @param scheduler         the scheduler of the timers, or empty for the handshaking thread and a timer thread
    /// @throws IllegalArgumentException if `certificates`, `versions`, `namedGroups` or `signatureSchemes` is empty,
    ///                                  `cipherSuites` holds no suite of the `versions`, a list repeats a value,
    ///                                  `initialRetransmit` is not positive, an exporter label is not printable ASCII
    ///                                  of 1 to 249 characters or is a DTLS 1.2 PRF label (`master secret`,
    ///                                  `key expansion`, `extended master secret`, `client finished`,
    ///                                  `server finished`), or an extension type repeats, is out of range or is
    ///                                  [reserved][DtlsExtension#isReserved(int)]
    public DtlsConfig {
        certificates = List.copyOf(certificates);
        srtpProfiles = List.copyOf(srtpProfiles);
        versions = Set.copyOf(versions);
        cipherSuites = distinct(cipherSuites, "cipherSuites");
        namedGroups = distinct(namedGroups, "namedGroups");
        signatureSchemes = distinct(signatureSchemes, "signatureSchemes");
        exporterLabels = Set.copyOf(exporterLabels);
        extensions = List.copyOf(extensions);
        Objects.requireNonNull(initialRetransmit, "initialRetransmit cannot be null");
        Objects.requireNonNull(clock, "clock cannot be null");
        Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        Objects.requireNonNull(classifier, "classifier cannot be null");
        Objects.requireNonNull(scheduler, "scheduler cannot be null");
        if (certificates.isEmpty()) {
            throw new IllegalArgumentException("certificates cannot be empty");
        }
        if (versions.isEmpty()) {
            throw new IllegalArgumentException("versions cannot be empty");
        }
        var negotiable = false;
        for (var suite : cipherSuites) {
            negotiable |= versions.contains(suite.version());
        }
        if (!negotiable) {
            throw new IllegalArgumentException("cipherSuites holds no suite of the configured versions");
        }
        if (namedGroups.isEmpty()) {
            throw new IllegalArgumentException("namedGroups cannot be empty");
        }
        if (signatureSchemes.isEmpty()) {
            throw new IllegalArgumentException("signatureSchemes cannot be empty");
        }
        for (var label : exporterLabels) {
            KeyingMaterialExporter.checkLabel(label);
        }
        var types = new HashSet<Integer>();
        for (var extension : extensions) {
            var type = extension.type();
            if (type < 0 || type > 0xFFFF) {
                throw new IllegalArgumentException("extension type " + type + " out of range");
            }
            if (DtlsExtension.isReserved(type)) {
                throw new IllegalArgumentException("extension type " + type + " is processed by this library");
            }
            if (!types.add(type)) {
                throw new IllegalArgumentException("extension type " + type + " repeated");
            }
        }
        if (initialRetransmit.isNegative() || initialRetransmit.isZero()) {
            throw new IllegalArgumentException("initialRetransmit must be positive");
        }
        Timeouts.checkSetting(initialRetransmit, "initialRetransmit");
    }

    /// Creates a configuration with virtual timer threads, the cookie exchange on, the [PacketClassifier#RFC7983]
    /// classifier, every cipher suite, group and signature scheme, no exporter label and no extension.
    ///
    /// @param certificates      the certificates
    /// @param srtpProfiles      the SRTP profiles
    /// @param versions          the versions
    /// @param initialRetransmit the first retransmission timeout
    /// @param clock             the clock
    public DtlsConfig(List<DtlsCertificate> certificates, List<SrtpProfile> srtpProfiles, Set<DtlsVersion> versions,
                      Duration initialRetransmit, MonotonicClock clock) {
        this(certificates, srtpProfiles, versions, initialRetransmit, clock, DEFAULT_THREAD_FACTORY, true,
                PacketClassifier.RFC7983, DEFAULT_CIPHER_SUITES, DEFAULT_NAMED_GROUPS, DEFAULT_SIGNATURE_SCHEMES,
                Set.of(), List.of(), Optional.empty());
    }

    /// {@return the WebRTC defaults for one certificate}
    ///
    /// Every SRTP profile in [SrtpProfile] order, DTLS 1.2 and 1.3, every cipher suite, group and signature scheme in
    /// declaration order, a 400 ms first retransmission timeout, the system clock, virtual timer threads named
    /// `parley-dtls-<n>`, the cookie exchange on, the RFC 7983 classifier, no exporter label and no extension.
    ///
    /// @param certificate the certificate
    public static DtlsConfig of(DtlsCertificate certificate) {
        return new DtlsConfig(List.of(certificate), List.of(SrtpProfile.values()), EnumSet.allOf(DtlsVersion.class),
                DEFAULT_INITIAL_RETRANSMIT, MonotonicClock.system());
    }

    /// {@return a copy with other certificates}
    ///
    /// @param certificates the certificates
    public DtlsConfig withCertificates(List<DtlsCertificate> certificates) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy with other SRTP profiles}
    ///
    /// @param srtpProfiles the profiles, in preference order
    public DtlsConfig withSrtpProfiles(List<SrtpProfile> srtpProfiles) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy with other versions}
    ///
    /// @param versions the versions
    /// @throws IllegalArgumentException if the cipher suites hold no suite of `versions`
    public DtlsConfig withVersions(Set<DtlsVersion> versions) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy with another first retransmission timeout}
    ///
    /// @param initialRetransmit the timeout, positive; 1.5 times an RTT known from ICE is a good value
    public DtlsConfig withInitialRetransmit(Duration initialRetransmit) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy with another clock}
    ///
    /// @param clock the clock
    public DtlsConfig withClock(MonotonicClock clock) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy with another timer thread factory}
    ///
    /// @param threadFactory the factory
    public DtlsConfig withThreadFactory(ThreadFactory threadFactory) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy taking from `runtime` the settings still at their defaults: the clock when it is
    /// [MonotonicClock#system()], the timer thread factory, from the runtime's [ParleyThreadRole#TIMER] role, when
    /// it is the default one, and the runtime's [scheduler][ParleyRuntime#scheduler()] when none is set}
    ///
    /// A clock or a factory set with [#withClock(MonotonicClock)] or [#withThreadFactory(ThreadFactory)], before or
    /// after this call, wins over the runtime's. A record cannot tell a component set to its default from one left
    /// there, so a clock set to [MonotonicClock#system()] before this call counts as unset and is replaced.
    ///
    /// @param runtime the runtime
    public DtlsConfig withRuntime(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit,
                clock == MonotonicClock.system() ? runtime.clock() : clock,
                threadFactory == DEFAULT_THREAD_FACTORY ? runtime.threads(ParleyThreadRole.TIMER) : threadFactory,
                cookieExchange, classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions,
                scheduler.isPresent() ? scheduler : runtime.scheduler());
    }

    /// {@return a copy running the retransmission timers on `scheduler` instead of a timer thread}
    ///
    /// @param scheduler the scheduler, which should read [#clock()]
    public DtlsConfig withScheduler(Scheduler scheduler) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions,
                Optional.of(scheduler));
    }

    /// {@return a copy that demands, or not, a cookie exchange as a server}
    ///
    /// Turning it off saves a round trip where ICE already proved that the client receives at its address, as RFC 9147
    /// allows.
    ///
    /// @param cookieExchange whether a server demands a cookie exchange
    public DtlsConfig withCookieExchange(boolean cookieExchange) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy that tells the lower transport's datagrams apart with `classifier`}
    ///
    /// A datagram of class [PacketClassifier#DTLS] is a DTLS record; one of class [PacketClassifier#RTP_RTCP] or of
    /// a custom class goes to the media path, so a protocol of the application's own sharing the path reaches it
    /// there; any other is dropped.
    ///
    /// @param classifier the classifier
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    public DtlsConfig withClassifier(PacketClassifier classifier) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy that offers and accepts only `cipherSuites`, in that order of preference}
    ///
    /// A client lists the DTLS 1.3 suites before the DTLS 1.2 ones, each version's in the given order; a server picks
    /// the first given suite the client lists that its certificate can authenticate. A version none of whose suites
    /// is given is not negotiated.
    ///
    /// @param cipherSuites the suites, in preference order
    /// @throws IllegalArgumentException if a suite repeats or none belongs to the configured versions
    public DtlsConfig withCipherSuites(List<DtlsCipherSuite> cipherSuites) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy that offers and accepts only `namedGroups`, in that order of preference}
    ///
    /// A client lists them in `supported_groups` and, in DTLS 1.3, shares a key for the first; a server picks the
    /// first given group the client shares a key for, asking for another share with a `HelloRetryRequest` when it
    /// shares none of them. In DTLS 1.2 a peer's ECDSA certificate must also be on one of the given curves.
    ///
    /// @param namedGroups the groups, in preference order
    /// @throws IllegalArgumentException if `namedGroups` is empty or a group repeats
    /// @spec https://www.rfc-editor.org/rfc/rfc8422.html RFC 8422: Elliptic Curve Cryptography (ECC) Cipher Suites for Transport Layer Security (TLS) Versions 1.2 and Earlier
    public DtlsConfig withNamedGroups(List<DtlsNamedGroup> namedGroups) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy that offers, signs with and accepts only `signatureSchemes`, in that order of preference}
    ///
    /// They are listed in `signature_algorithms` and in certificate requests, so the peer must sign with one of them;
    /// this side signs with the first one the peer lists that fits its certificate's key. A certificate whose key no
    /// given scheme fits cannot be presented.
    ///
    /// @param signatureSchemes the schemes, in preference order
    /// @throws IllegalArgumentException if `signatureSchemes` is empty or a scheme repeats
    public DtlsConfig withSignatureSchemes(List<DtlsSignatureScheme> signatureSchemes) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy that keeps the secrets to export keying material under `exporterLabels`}
    ///
    /// A transport wipes its handshake secrets once the handshake completes. For each listed label it keeps what
    /// [DtlsTransport#exportKeyingMaterial(String,byte\[\],int)] needs: in DTLS 1.3 one secret derived for that label,
    /// from which no other label's material can be computed; in DTLS 1.2 the master secret itself, since its exporter
    /// is the PRF over it. Either is wiped when the association closes or fails. Listing no label, the default,
    /// keeps nothing.
    ///
    /// A label is printable ASCII of 1 to 249 characters. RFC 5705 reserves labels beginning with `EXPERIMENTAL` for
    /// private use; others are registered with IANA.
    ///
    /// @param exporterLabels the labels
    /// @throws IllegalArgumentException if a label is not printable ASCII of 1 to 249 characters, or is one of the
    ///                                  DTLS 1.2 PRF labels, which RFC 5705 forbids
    /// @spec https://www.rfc-editor.org/rfc/rfc5705.html RFC 5705: Keying Material Exporters for Transport Layer Security (TLS)
    public DtlsConfig withExporterLabels(Set<String> exporterLabels) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return a copy that carries `extensions` in its hellos}
    ///
    /// @param extensions the extensions, sent after this library's own in the given order
    /// @throws IllegalArgumentException if a type repeats, is outside 0 to 65535, or is
    ///                                  [reserved][DtlsExtension#isReserved(int)]
    public DtlsConfig withExtensions(List<DtlsExtension> extensions) {
        return new DtlsConfig(certificates, srtpProfiles, versions, initialRetransmit, clock, threadFactory, cookieExchange,
                classifier, cipherSuites, namedGroups, signatureSchemes, exporterLabels, extensions, scheduler);
    }

    /// {@return an unmodifiable copy of `values`}
    ///
    /// @throws IllegalArgumentException if a value repeats
    private static <T> List<T> distinct(List<T> values, String name) {
        var copy = List.copyOf(values);
        if (new HashSet<>(copy).size() != copy.size()) {
            throw new IllegalArgumentException(name + " repeats a value");
        }
        return copy;
    }
}
