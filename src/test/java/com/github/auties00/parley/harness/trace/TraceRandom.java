package com.github.auties00.parley.harness.trace;

import java.security.Provider;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.random.RandomGenerator;

/// The seeded randomness of a trace: what Parley's random draws return on the threads of a trace.
///
/// Parley draws the randomness that drives its timing (the ICE consent jitter, the tie-breakers that decide who
/// controls, the RTCP interval, the mDNS response delays) and its identifiers (transaction ids, credentials, SSRCs,
/// DTLS randoms, mDNS names, track ids) from `ThreadLocalRandom.current()`, `new SecureRandom()`,
/// `SecureRandom.getInstance(...)`, `new SplittableRandom()` and `UUID.randomUUID()`. The trace
/// harness rewrites every such call site of Parley's main classes, when they load or at once when they loaded
/// already ([TraceRandomTransformer], installed by [#install()]), into a call of this class, which returns:
///
/// - on a thread that runs inside a trace ([#enter(long)], inherited by every thread that thread creates, as an
///   [InheritableThreadLocal] is), a stream of its own for each call site, seeded from the trace's seed and the
///   site's name, so a site draws the same values in the same order whenever its draws happen in the same order;
/// - on any other thread, the JDK's own randomness, as without the rewrite.
///
/// A [SecureRandom] a site creates is decided at each draw, not at its creation, so the static generators created
/// once per JVM draw from the trace on the trace's threads and from a real [SecureRandom] elsewhere. A
/// [SplittableRandom] cannot be subclassed, so the one a site creates inside a trace is seeded once at its creation.
///
/// Not covered: randomness the JDK draws on its own (the default [SecureRandom] of a JCA signature when Parley passes
/// none, `UUID.randomUUID()`), and draws whose order between threads the scheduler does not decide: a trace replays
/// exactly only when its draws happen in the same order, as on a [com.github.auties00.parley.net.DeterministicScheduler]
/// with [Delivery#SCHEDULED] delivery.
public final class TraceRandom {
    /// The trace of the current thread, inherited by the threads it creates; `null` outside a trace.
    private static final InheritableThreadLocal<Source> ACTIVE = new InheritableThreadLocal<>();

    private TraceRandom() {
        throw new AssertionError("TraceRandom cannot be instantiated");
    }

    /// A trace's seed and the streams of its call sites.
    static final class Source {
        private final long seed;
        private final Map<String, SiteStream> streams = new ConcurrentHashMap<>();

        Source(long seed) {
            this.seed = seed;
        }

        SiteStream stream(String site) {
            return streams.computeIfAbsent(site, name -> new SiteStream(name, mix(seed ^ mix(name.hashCode()))));
        }

        Map<String, Long> draws() {
            var draws = new TreeMap<String, Long>();
            streams.forEach((site, stream) -> draws.put(site, stream.draws()));
            return draws;
        }
    }

    /// The draws of one call site in one trace, safe for use by several threads at once.
    static final class SiteStream implements RandomGenerator {
        private final String site;
        private final SplittableRandom random;
        private long draws;

        SiteStream(String site, long seed) {
            this.site = site;
            this.random = new SplittableRandom(seed);
        }

        @Override
        public synchronized long nextLong() {
            draws++;
            return random.nextLong();
        }

        synchronized long draws() {
            return draws;
        }

        synchronized void nextBytes(byte[] bytes, int length) {
            draws++;
            for (var index = 0; index < length; ) {
                var word = random.nextLong();
                for (var shift = 0; shift < 64 && index < length; shift += 8) {
                    bytes[index++] = (byte) (word >>> shift);
                }
            }
        }

        @Override
        public String toString() {
            return "trace random of " + site;
        }
    }

    /// The scope of a trace on the thread that entered it.
    public static final class Scope implements AutoCloseable {
        private final Source previous;
        private final Source source;

        private Scope(Source previous, Source source) {
            this.previous = previous;
            this.source = source;
        }

        /// {@return the draws of each call site so far, by site}
        public Map<String, Long> draws() {
            return source.draws();
        }

        /// Leaves the trace on this thread; threads created inside it keep it.
        @Override
        public void close() {
            if (previous == null) {
                ACTIVE.remove();
            } else {
                ACTIVE.set(previous);
            }
        }
    }

    /// Enters a trace on this thread: from now on, the rewritten call sites draw from streams seeded with `seed`
    /// here and on every thread created from here.
    ///
    /// @param seed the trace's seed
    /// @return the scope, which [Scope#close()] leaves
    public static Scope enter(long seed) {
        var previous = ACTIVE.get();
        var source = new Source(seed);
        ACTIVE.set(source);
        return new Scope(previous, source);
    }

    /// {@return whether the rewrite of Parley's call sites is installed in this JVM, installing it the first time}
    ///
    /// The installation self-attaches the agent, which needs `-Djdk.attach.allowAttachSelf=true` and
    /// `-XX:+EnableDynamicAgentLoading` (the POM's `argLine`s and `tools/fuzz/fuzz.py` pass both). When it cannot be
    /// installed, traces still run, unseeded, and their results say so ([TraceResult#seeded()]).
    public static boolean install() {
        return TraceRandomAgent.install().installed();
    }

    /// {@return what the installation did}
    public static TraceRandomAgent.Status status() {
        return TraceRandomAgent.install();
    }

    /// Replaces `ThreadLocalRandom.current()` at a rewritten call site.
    ///
    /// @param site the call site, `class.method#n`
    /// @return the site's stream inside a trace, `ThreadLocalRandom.current()` outside one
    public static RandomGenerator current(String site) {
        var source = ACTIVE.get();
        return source == null ? ThreadLocalRandom.current() : source.stream(site);
    }

    /// Replaces `new SecureRandom()` at a rewritten call site.
    ///
    /// @param site the call site, `class.method#n`
    /// @return a generator that draws from the site's stream on a thread inside a trace, and from a real
    ///         [SecureRandom] on any other
    public static SecureRandom secure(String site) {
        return new TraceSecureRandom(site);
    }

    /// Wraps the generator a `SecureRandom.getInstance(...)` call site obtained.
    ///
    /// @param generator the generator the call returned
    /// @param site      the call site, `class.method#n`
    /// @return a generator that draws from the site's stream on a thread inside a trace, and from `generator` on any
    ///         other
    public static SecureRandom wrap(SecureRandom generator, String site) {
        return new TraceSecureRandom(site, generator);
    }

    /// Replaces `UUID.randomUUID()` at a rewritten call site.
    ///
    /// @param site the call site, `class.method#n`
    /// @return a version 4 UUID from the site's stream inside a trace (RFC 9562 section 5.4), `UUID.randomUUID()`
    ///         outside one
    /// @spec https://www.rfc-editor.org/rfc/rfc9562.html RFC 9562: Universally Unique IDentifiers (UUIDs)
    public static java.util.UUID uuid(String site) {
        var source = ACTIVE.get();
        if (source == null) {
            return java.util.UUID.randomUUID();
        }
        var stream = source.stream(site);
        var high = stream.nextLong() & ~0xF000L | 0x4000L;
        var low = stream.nextLong() & ~0xC000000000000000L | 0x8000000000000000L;
        return new java.util.UUID(high, low);
    }

    /// Replaces `new SplittableRandom()` at a rewritten call site.
    ///
    /// @param site the call site, `class.method#n`
    /// @return a generator seeded from the site's stream inside a trace, an unseeded one outside it
    public static SplittableRandom splittable(String site) {
        var source = ACTIVE.get();
        return source == null ? new SplittableRandom() : new SplittableRandom(source.stream(site).nextLong());
    }

    /// The SplitMix64 finalizer, the mixing of [com.github.auties00.parley.fuzz.FuzzInputs].
    static long mix(long value) {
        var z = value + 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    /// A [SecureRandom] that decides at every draw whether it draws from the trace.
    private static final class TraceSecureRandom extends SecureRandom {
        private static final Provider PROVIDER = new Provider("ParleyTrace", "1", "the seeded randomness of traces") {
        };

        TraceSecureRandom(String site) {
            super(new Spi(site, null), PROVIDER);
        }

        TraceSecureRandom(String site, SecureRandom real) {
            super(new Spi(site, real), PROVIDER);
        }
    }

    /// The draws of a [TraceSecureRandom].
    private static final class Spi extends SecureRandomSpi {
        private final String site;
        private volatile SecureRandom real;

        Spi(String site, SecureRandom real) {
            this.site = site;
            this.real = real;
        }

        private SecureRandom real() {
            var generator = real;
            if (generator == null) {
                synchronized (this) {
                    generator = real;
                    if (generator == null) {
                        real = generator = new SecureRandom();
                    }
                }
            }
            return generator;
        }

        @Override
        protected void engineSetSeed(byte[] seed) {
            if (ACTIVE.get() == null) {
                real().setSeed(seed);
            }
        }

        @Override
        protected void engineNextBytes(byte[] bytes) {
            var source = ACTIVE.get();
            if (source == null) {
                real().nextBytes(bytes);
            } else {
                source.stream(site).nextBytes(bytes, bytes.length);
            }
        }

        @Override
        protected byte[] engineGenerateSeed(int length) {
            var bytes = new byte[length];
            engineNextBytes(bytes);
            return bytes;
        }
    }
}
