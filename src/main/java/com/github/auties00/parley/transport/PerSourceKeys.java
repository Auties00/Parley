package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpPolicy;
import com.github.auties00.srtp.SrtpTransformer;

import java.lang.System.Logger.Level;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/// The inbound keys of an [SrtpTransport] keyed with [SrtpKeying.PerSource]: the srtp resolver its inbound
/// transformer consults, which asks the application's [SrtpKeyResolver] and turns its answer into an srtp master key
/// under the transport's policies, the record of the SSRCs it keyed, which a rekey moves to new keys, and the record of
/// the sources a rekey left unkeyed.
///
/// A source a rekey leaves unkeyed keeps its context in the transformer, and with it its rollover counter and replay
/// window, under a random key nobody holds, so its packets fail authentication; once the resolver keys it again the
/// context moves to that key and the stream goes on where it stopped. Removing the source from the transformer
/// instead would forget its replay window, so packets captured before the rekey would authenticate again under a key
/// the resolver hands back, and would restart its rollover counter from zero.
///
/// [#resolve(long)] runs under the transformer's admission lock, one call at a time, [#rekey] with every lock of the
/// transport held, so no packet is transformed meanwhile, [#retry(long, SrtpTransformer)] under the transport's
/// unprotection lock of the source, and [#refresh(long)] under the transport's key lock, which a rekey holds
/// throughout, so a refresh never lands between the rekey's reading of the unkeyed sources and its publishing of the
/// new ones; the fields they share are guarded by [#lock] for the reads of other threads.
final class PerSourceKeys implements com.github.auties00.srtp.SrtpKeyResolver {
    private static final System.Logger LOGGER = ContextLogger.of(PerSourceKeys.class);

    /// The random keys that take a source out of service.
    private static final SecureRandom RANDOM = new SecureRandom();

    /// How long after the resolver left a source unkeyed it is asked again at the source's next packet: the interval
    /// the srtp library waits before asking again for a source it never keyed.
    private static final long RETRY_NANOS = TimeUnit.MILLISECONDS.toNanos(SrtpTransformer.UNKEYED_RETRY_MILLIS);

    /// The empty list of SSRCs.
    private static final long[] NO_SOURCES = new long[0];

    /// The suite every resolved key must have.
    private final SrtpCryptoSuite suite;

    /// The key derivation rate every resolved key must have.
    private final long keyDerivationRate;

    /// The RTP policy of the derived contexts, the transport's inbound one.
    private final SrtpPolicy rtpPolicy;

    /// The RTCP policy of the derived contexts.
    private final SrtpPolicy rtcpPolicy;

    /// The most SSRCs keyed at once, so the record stays as bounded as the transformer's own state.
    private final int maxKeyedSources;

    /// Guards the fields below.
    private final Object lock = new Object();

    /// The application's resolver; replaced by a rekey.
    private SrtpKeyResolver resolver;

    /// A copy of this side's master key, which no resolved key may equal; replaced by a rekey and wiped on close.
    private SrtpMasterKey local;

    /// The SSRCs a key was resolved for since the last rekey found them without state.
    private SsrcSet keyed = new SsrcSet();

    /// The SSRCs a rekey left unkeyed whose contexts the transformer keeps under a random key, sorted; replaced whole
    /// under [#lock], read without it.
    private volatile long[] unkeyed = NO_SOURCES;

    /// When the resolver was last asked for each SSRC of [#unkeyed], at the same index, in [System#nanoTime()] units;
    /// guarded by [#lock].
    private long[] askedAt = NO_SOURCES;

    /// The last key handed to the transformer, wiped at the next resolution or on close: the transformer derives its
    /// session keys during the call and keeps no reference to it.
    private com.github.auties00.srtp.SrtpMasterKey handedOut;

    /// Whether [#close()] ran.
    private boolean closed;

    /// Creates the keys of one per-source part.
    ///
    /// @param part            the per-source part, whose local key is copied
    /// @param rtpPolicy       the RTP policy of the derived contexts
    /// @param rtcpPolicy      the RTCP policy of the derived contexts
    /// @param maxKeyedSources the most SSRCs keyed at once
    PerSourceKeys(SrtpKeying.PerSource part, SrtpPolicy rtpPolicy, SrtpPolicy rtcpPolicy, int maxKeyedSources) {
        this.suite = part.local().suite();
        this.keyDerivationRate = part.local().keyDerivationRate();
        this.rtpPolicy = rtpPolicy;
        this.rtcpPolicy = rtcpPolicy;
        this.maxKeyedSources = maxKeyedSources;
        this.resolver = part.remote();
        this.local = copyOf(part.local());
    }

    /// {@return a copy of `key` the caller wipes}
    static SrtpMasterKey copyOf(SrtpMasterKey key) {
        return new SrtpMasterKey(key.suite(), key.keyBytes(), key.saltBytes(), key.keyDerivationRate());
    }

    /// The thread inside the application's resolver, or `null`; written under [#lock], read only by the thread that
    /// may be that one.
    private Thread resolving;

    /// {@return whether the calling thread is inside the application's resolver}
    boolean resolvingOnCurrentThread() {
        return resolving == Thread.currentThread();
    }

    @Override
    public com.github.auties00.srtp.SrtpMasterKey resolve(long ssrc) {
        synchronized (lock) {
            if (closed) {
                return null;
            }
            if (!keyed.contains(ssrc) && keyed.size() >= maxKeyedSources) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "SSRC " + ssrc + " left unkeyed: " + maxKeyedSources
                            + " sources are keyed already");
                }
                return null;
            }
            var key = keyOf(resolver, local, ssrc);
            if (key == null) {
                return null;
            }
            // a source a rekey left unkeyed whose context the transformer evicted since
            var at = Arrays.binarySearch(unkeyed, ssrc);
            if (at >= 0) {
                removeUnkeyed(at);
            }
            keyed.add(ssrc);
            wipeHandedOut();
            handedOut = new com.github.auties00.srtp.SrtpMasterKey(key.keyBytes(), key.saltBytes(), rtpPolicy,
                    rtcpPolicy, keyDerivationRate);
            return handedOut;
        }
    }

    /// {@return the key `resolver` returns for `ssrc` if it may key the source beside the local key `local`,
    /// otherwise `null`}
    private SrtpMasterKey keyOf(SrtpKeyResolver resolver, SrtpMasterKey local, long ssrc) {
        SrtpMasterKey key;
        resolving = Thread.currentThread();
        try {
            key = resolver.keyFor(ssrc);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the key resolver failed for SSRC " + ssrc, exception);
            }
            return null;
        } finally {
            resolving = null;
        }
        if (key == null) {
            return null;
        }
        if (key.suite() != suite || key.keyDerivationRate() != keyDerivationRate) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the key resolver returned a key of " + key.suite() + " with key "
                        + "derivation rate " + key.keyDerivationRate() + " for SSRC " + ssrc + ", not one of "
                        + suite + " with rate " + keyDerivationRate + ": the source stays unkeyed");
            }
            return null;
        }
        if (key.sameMaterialAs(local)) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the key resolver returned this side's own key for SSRC " + ssrc
                        + ": the source stays unkeyed");
            }
            return null;
        }
        return key;
    }

    /// Moves every SSRC keyed so far to the key `part`'s resolver returns for it, with `grace` during which the
    /// replaced key is still tried, and makes `part` the source of every later answer; called with every lock of the
    /// transport held.
    ///
    /// An SSRC the transformer kept no state for is forgotten, together with any answer the transformer remembered
    /// for it, so its next packet asks the new resolver. An SSRC the new resolver leaves unkeyed, or answers with a
    /// key it may not use, is taken out of service: its context moves at once to a random key, so its packets are
    /// refused whatever key they carry, while its rollover counter and replay window stay, until
    /// [#retry(long, SrtpTransformer)] or a later rekey finds a key for it. A source a previous rekey left unkeyed is
    /// asked for again, and moves to the new resolver's key, if any, at once.
    ///
    /// @param part        the per-source part of the new keying, of this part's suite and key derivation rate
    /// @param transformer the inbound transformer this resolver keys
    /// @param grace       how long the replaced keys are still tried
    void rekey(SrtpKeying.PerSource part, SrtpTransformer transformer, Duration grace) {
        SsrcSet previous;
        long[] previousUnkeyed;
        SrtpKeyResolver next;
        SrtpMasterKey nextLocal;
        synchronized (lock) {
            local.wipe();
            local = copyOf(part.local());
            resolver = part.remote();
            previous = keyed;
            keyed = new SsrcSet();
            previousUnkeyed = unkeyed;
            next = resolver;
            nextLocal = local;
        }
        var previousKeyed = new long[previous.size()];
        var collected = new int[1];
        previous.forEach(ssrc -> previousKeyed[collected[0]++] = ssrc);
        var stillUnkeyed = new long[previousKeyed.length + previousUnkeyed.length];
        var count = 0;
        // the transformer is called without the lock, which resolve takes under the transformer's own: the transport
        // holds every lock that leads to resolve, so the two never run at once, and the order stays one-way regardless
        for (var ssrc : previousKeyed) {
            var key = keyOf(next, nextLocal, ssrc);
            if (key == null) {
                if (takeOutOfService(ssrc, transformer)) {
                    stillUnkeyed[count++] = ssrc;
                }
                continue;
            }
            moveTo(ssrc, key, transformer, grace);
        }
        for (var ssrc : previousUnkeyed) {
            var key = keyOf(next, nextLocal, ssrc);
            if (key == null) {
                stillUnkeyed[count++] = ssrc;
                continue;
            }
            // the replaced key is the random one, which nothing was sent under
            moveTo(ssrc, key, transformer, Duration.ZERO);
        }
        var sorted = Arrays.copyOf(stillUnkeyed, count);
        Arrays.sort(sorted);
        var asked = new long[count];
        Arrays.fill(asked, System.nanoTime());
        synchronized (lock) {
            askedAt = asked;
            unkeyed = count == 0 ? NO_SOURCES : sorted;
        }
    }

    /// {@return whether a rekey left some source unkeyed}; takes no lock and allocates nothing, for the packet path
    boolean hasUnkeyed() {
        return unkeyed.length != 0;
    }

    /// Asks the resolver again for `ssrc` if a rekey left it unkeyed and the last answer is at least the retry
    /// interval old, and moves its context to the key it returns, so the packet being received authenticates under
    /// it; called under the transport's unprotection lock of the source, before the packet is unprotected.
    ///
    /// @param ssrc        the SSRC of the packet
    /// @param transformer the inbound transformer this resolver keys
    void retry(long ssrc, SrtpTransformer transformer) {
        if (Arrays.binarySearch(unkeyed, ssrc) < 0) {
            return;
        }
        SrtpMasterKey key;
        synchronized (lock) {
            var at = Arrays.binarySearch(unkeyed, ssrc);
            if (closed || at < 0) {
                return;
            }
            var now = System.nanoTime();
            if (now - askedAt[at] < RETRY_NANOS) {
                return;
            }
            askedAt[at] = now;
            if (keyed.size() >= maxKeyedSources) {
                return;
            }
            key = keyOf(resolver, local, ssrc);
            if (key == null) {
                return;
            }
            removeUnkeyed(at);
        }
        moveTo(ssrc, key, transformer, Duration.ZERO);
    }

    /// Makes the next packet of `ssrc` ask the resolver again, if a rekey left the source unkeyed; called under the
    /// transport's key lock, so never while a rekey runs.
    ///
    /// @return whether a rekey had left the source unkeyed
    boolean refresh(long ssrc) {
        synchronized (lock) {
            var at = Arrays.binarySearch(unkeyed, ssrc);
            if (at < 0) {
                return false;
            }
            askedAt[at] = System.nanoTime() - RETRY_NANOS;
            return true;
        }
    }

    /// Moves the context of `ssrc` to `key`, and records the source as keyed if the transformer kept a context for it.
    private void moveTo(long ssrc, SrtpMasterKey key, SrtpTransformer transformer, Duration grace) {
        var moved = new com.github.auties00.srtp.SrtpMasterKey(key.keyBytes(), key.saltBytes(), rtpPolicy,
                rtcpPolicy, keyDerivationRate);
        try {
            if (transformer.rekeySource(ssrc, moved, grace)) {
                synchronized (lock) {
                    keyed.add(ssrc);
                }
            }
        } finally {
            moved.destroy();
        }
    }

    /// Moves the context of `ssrc` at once to a random key nobody holds, keeping its stream state.
    ///
    /// @return whether the transformer kept a context for the source
    private boolean takeOutOfService(long ssrc, SrtpTransformer transformer) {
        var keyBytes = new byte[suite.masterKeyLength()];
        var saltBytes = new byte[suite.masterSaltLength()];
        RANDOM.nextBytes(keyBytes);
        RANDOM.nextBytes(saltBytes);
        var random = new com.github.auties00.srtp.SrtpMasterKey(keyBytes, saltBytes, rtpPolicy, rtcpPolicy,
                keyDerivationRate);
        try {
            return transformer.rekeySource(ssrc, random, Duration.ZERO);
        } finally {
            random.destroy();
            Arrays.fill(keyBytes, (byte) 0);
            Arrays.fill(saltBytes, (byte) 0);
        }
    }

    /// Removes the SSRC at index `at` of [#unkeyed]; the caller holds [#lock].
    private void removeUnkeyed(int at) {
        var length = unkeyed.length;
        if (length == 1) {
            askedAt = NO_SOURCES;
            unkeyed = NO_SOURCES;
            return;
        }
        var ssrcs = new long[length - 1];
        var asked = new long[length - 1];
        System.arraycopy(unkeyed, 0, ssrcs, 0, at);
        System.arraycopy(unkeyed, at + 1, ssrcs, at, length - at - 1);
        System.arraycopy(askedAt, 0, asked, 0, at);
        System.arraycopy(askedAt, at + 1, asked, at, length - at - 1);
        askedAt = asked;
        unkeyed = ssrcs;
    }

    /// {@return the SSRCs keyed since the last rekey}; for tests
    int keyedSourceCount() {
        synchronized (lock) {
            return keyed.size();
        }
    }

    /// Wipes the copies of key material this object holds; later resolutions leave every source unkeyed.
    void close() {
        synchronized (lock) {
            closed = true;
            askedAt = NO_SOURCES;
            unkeyed = NO_SOURCES;
            local.wipe();
            wipeHandedOut();
        }
    }

    /// Wipes the key last handed to the transformer, if any; the caller holds [#lock].
    private void wipeHandedOut() {
        if (handedOut != null) {
            handedOut.destroy();
            handedOut = null;
        }
    }
}
