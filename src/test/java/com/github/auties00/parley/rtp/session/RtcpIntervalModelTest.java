package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.SplittableRandom;
import java.util.stream.Stream;

/// The RTCP transmission timing of an RTP session against a model of RFC 3550 section 6.3 and appendix A.7 and of
/// the AVPF rules of RFC 4585 section 3.5, over many seeds.
///
/// The model and the scheduler draw their randomization from two random sources of the same seed, one draw for each
/// calculated interval `T` and one for each dithered `T_rr_current_interval`, as the RFCs compute them, so the two
/// timelines agree draw for draw. The model keeps the RFC's variables (`tp`, `tn`, `pmembers`, `avg_rtcp_size`,
/// `initial`, `allow_early`, `t_rr_last`, `T_rr`) and applies each rule as the RFC states it: section 6.3.1 and A.7 for
/// `T` (5% of the session bandwidth, a quarter for senders, `e - 3/2`), 6.3.2 for the start, 6.3.3 for the size
/// average, 6.3.4 for reverse reconsideration, 6.3.6 for the timer expiry, 6.3.7 for a BYE, RFC 4585 3.5.2 step 6
/// after an early packet and 3.5.3 for `trr-int`. Two values come from Parley's documented configuration instead of
/// the RFCs: the minimum interval is [RtcpConfig#minimumInterval()] (the RFCs' `Tmin`), and the lower-layer
/// overhead counted in a packet size is 28 bytes (UDP over IPv4, RFC 3550 section 6.2's example).
///
/// Times are compared to the nanosecond, with the one difference listed in `model-differences.tsv`: the scheduler
/// and the model evaluate the A.7 formula in another order, so a time may differ by its rounding, at most
/// [#ROUNDING_NANOS] nanoseconds.
@Tag("harness")
@DisplayName("Model check: RTCP transmission interval")
class RtcpIntervalModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-rtcp-interval");

    /// The rounding of the A.7 formula's evaluation order (model-differences.tsv, row rtcp-rounding).
    static final long ROUNDING_NANOS = 2;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    private enum Family {
        /// RFC 3550 timing: growing membership, reconsideration, received sizes, BYEs.
        RFC3550_TIMER,
        /// Members leaving after a report was sent: reverse reconsideration (RFC 3550 section 6.3.4).
        REVERSE_RECONSIDERATION,
        /// Members leaving after a report was held back: `pmembers` follows every expiry (RFC 3550 section 6.3.6), so
        /// reverse reconsideration compares with the members counted then.
        PMEMBERS_AFTER_HOLD,
        /// The first report of a new session, at every bandwidth (RFC 3550 section 6.3.2).
        INITIAL_INTERVAL,
        /// AVPF early feedback (RFC 4585 section 3.5.2).
        AVPF_EARLY,
        /// The AVPF `trr-int` (RFC 4585 section 3.5.3).
        TRR_INT,
        /// The fixed policy: one report per period, no randomization, reconsideration or push-back.
        FIXED_POLICY,
        /// Bytes a regular report counted but did not send (RFC 3550 section 6.3.3 average over the bytes sent).
        UNSENT_BYTES
    }

    @TestFactory
    @DisplayName("matches the model of RFC 3550 section 6.3 and RFC 4585 section 3.5")
    Stream<DynamicTest> interval() {
        var tests = Stream.<DynamicTest>empty();
        for (var family : Family.values()) {
            var name = family.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
            CHECK.compares(name, "next regular report time tn", "RFC 3550 6.3.1, 6.3.2, 6.3.4, 6.3.6, A.7")
                    .compares(name, "reconsideration verdict", "RFC 3550 6.3.6")
                    .compares(name, "reverse reconsideration verdict", "RFC 3550 6.3.4")
                    .compares(name, "average RTCP size", "RFC 3550 6.3.3");
            if (family == Family.AVPF_EARLY) {
                CHECK.compares(name, "early verdict and tn after it", "RFC 4585 3.5.2 step 6");
            } else if (family == Family.TRR_INT) {
                CHECK.compares(name, "trr-int verdict", "RFC 4585 3.5.3");
            } else if (family == Family.RFC3550_TIMER) {
                CHECK.compares(name, "BYE interval", "RFC 3550 6.3.7");
            }
            tests = Stream.concat(tests, CHECK.family(name, 0x52544350L + family.ordinal(),
                    (seed, trace) -> new Run(family, new Random(seed), seed, trace).run()));
        }
        return tests;
    }

    /// One seed.
    private static final class Run {
        private final Family family;
        private final Random random;
        private final long seed;
        private final ModelTrace trace;
        private RtcpScheduler scheduler;
        private Model model;
        private int members = 2;
        private int senders;
        private boolean weSent;
        /// Whether a report was held back since the last one went out.
        private boolean heldSinceSend;

        Run(Family family, Random random, long seed, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.seed = seed;
            this.trace = trace;
        }

        void run() {
            var config = config();
            var initialSize = random.nextInt(20, 400);
            var start = random.nextLong(0, 1L << 50);
            trace.op("create " + config + " initial size " + initialSize + " at " + start);
            scheduler = new RtcpScheduler(config, new SplittableRandom(seed), start, initialSize);
            model = new Model(config, new SplittableRandom(seed), start, initialSize);
            compareTimes("first report time tn");
            if (family == Family.INITIAL_INTERVAL) {
                return;
            }
            var now = start;
            for (var step = 0; step < ModelCheck.operations(400); step++) {
                var tn = model.tn;
                var choice = random.nextInt(100);
                if (choice < 30 && tn - now > 2) {
                    now = random.nextLong(now, tn - 1);
                    var size = random.nextInt(20, 1500);
                    trace.op("received " + size + " at " + now);
                    scheduler.onReceived(size);
                    model.onReceived(size);
                    compareAverage();
                } else if (choice < 50 && tn - now > 2) {
                    now = random.nextLong(now, tn - 1);
                    membership(now);
                } else if (choice < 60 && tn - now > 2 && family == Family.AVPF_EARLY) {
                    now = random.nextLong(now, tn - 1);
                    trace.op("early at " + now + " members " + members + " senders " + senders + " weSent " + weSent);
                    trace.same("early allowed at " + now, model.tryEarly(now), scheduler.tryEarly(now, members,
                            senders, weSent));
                    compareTimes("tn after early feedback");
                } else if (choice < 64 && family == Family.RFC3550_TIMER) {
                    var byeMembers = random.nextInt(1, 200);
                    var byeSize = random.nextInt(8, 200);
                    trace.op("bye interval members " + byeMembers + " size " + byeSize);
                    var parley = scheduler.byeInterval(byeMembers, byeSize);
                    var expected = model.byeInterval(byeMembers, byeSize);
                    trace.holds(Math.abs(parley - expected) <= ROUNDING_NANOS, "BYE interval",
                            () -> "model " + expected + ", Parley " + parley);
                } else {
                    now = Math.max(now, tn);
                    expire(now);
                }
            }
        }

        private RtcpConfig config() {
            var minimum = Duration.ofMillis(random.nextInt(4) == 0 ? 5000 : random.nextInt(50, 6000));
            var bandwidth = switch (family) {
                // A bandwidth at which the first interval is the halved minimum, so these families start from the
                // same report time as RFC 3550 section 6.3.2; the initial-interval family covers every bandwidth
                case RFC3550_TIMER, REVERSE_RECONSIDERATION, PMEMBERS_AFTER_HOLD, AVPF_EARLY, TRR_INT, UNSENT_BYTES,
                        FIXED_POLICY -> random.nextLong(2_000_000L, 50_000_000L);
                case INITIAL_INTERVAL -> random.nextInt(3) == 0 ? random.nextLong(1_000, 64_000)
                        : random.nextLong(1_000, 4_000_000L);
            };
            var avpf = family == Family.AVPF_EARLY || family == Family.TRR_INT || random.nextInt(4) == 0;
            var trr = family == Family.TRR_INT ? Duration.ofMillis(random.nextInt(100, 8000)) : Duration.ZERO;
            var config = new RtcpConfig(avpf, false, false, minimum, trr, bandwidth);
            if (family == Family.FIXED_POLICY) {
                config = config.withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofMillis(random.nextInt(1,
                        10_000))));
            }
            return config;
        }

        private void membership(long now) {
            var previous = members;
            var leave = random.nextBoolean() && (family == Family.REVERSE_RECONSIDERATION && !heldSinceSend
                    || family == Family.PMEMBERS_AFTER_HOLD && heldSinceSend);
            members = Math.max(1, members + (leave ? -random.nextInt(1, 40) : random.nextInt(0, 40)));
            senders = random.nextInt(0, members + 1);
            weSent = senders > 0 && random.nextBoolean();
            trace.op("members " + previous + " -> " + members + " senders " + senders + " weSent " + weSent + " at "
                    + now);
            if (members < previous) {
                trace.same("reverse reconsideration at " + now, model.onMembership(now, members),
                        scheduler.onMembership(now, members));
                compareTimes("tn after reverse reconsideration");
            }
        }

        private void expire(long now) {
            trace.op("timer at " + now + " members " + members + " senders " + senders + " weSent " + weSent);
            var send = scheduler.reconsider(now, members, senders, weSent);
            trace.same("reconsideration at " + now, model.reconsider(now, members, senders, weSent), send);
            if (!send) {
                heldSinceSend = true;
                compareTimes("tn after a report held back");
                return;
            }
            heldSinceSend = false;
            var allowed = scheduler.trrAllows(now);
            trace.same("trr-int allows at " + now, model.trrAllows(now), allowed);
            var size = random.nextInt(40, 1200);
            scheduler.onRegular(now, size, allowed, members, senders, weSent);
            model.onRegular(now, size, allowed, members, senders, weSent);
            trace.op((allowed ? "regular sent " : "regular suppressed ") + size);
            compareTimes("tn after a regular report");
            compareAverage();
            if (allowed && family == Family.UNSENT_BYTES && random.nextBoolean()) {
                var received = random.nextInt(0, 4);
                for (var index = 0; index < received; index++) {
                    var other = random.nextInt(20, 1500);
                    scheduler.onReceived(other);
                    model.onReceived(other);
                }
                var unsent = random.nextInt(1, size + 1);
                trace.op("received " + received + " then unsent " + unsent + " of the report");
                scheduler.onRegularUnsent(scheduler.regularMark(), unsent);
                model.onRegularUnsent(unsent);
                var expected = model.average();
                var parley = scheduler.averageSize();
                trace.holds(Math.abs(expected - parley) <= 1e-9 * Math.abs(expected), "average after unsent bytes",
                        () -> "model " + expected + ", Parley " + parley);
            }
        }

        private void compareTimes(String property) {
            var expected = model.tn;
            var parley = scheduler.nextRegularNanos();
            trace.holds(Math.abs(expected - parley) <= ROUNDING_NANOS, property,
                    () -> "model " + expected + ", Parley " + parley);
        }

        private void compareAverage() {
            if (family == Family.UNSENT_BYTES) {
                // The scheduler corrects its running average, the model recomputes it: equal but for rounding
                var expected = model.average();
                var parley = scheduler.averageSize();
                trace.holds(Math.abs(expected - parley) <= 1e-9 * Math.abs(expected), "average RTCP size",
                        () -> "model " + expected + ", Parley " + parley);
            } else {
                trace.same("average RTCP size", model.average(), scheduler.averageSize());
            }
        }
    }

    /// The model, from RFC 3550 section 6.3, appendix A.7 and RFC 4585 section 3.5.
    private static final class Model {
        /// RFC 3550 section 6.2: RTCP takes 5% of the session bandwidth.
        private static final double RTCP_FRACTION = 0.05;
        /// RFC 3550 A.7: `RTCP_SENDER_BW_FRACTION = 0.25`.
        private static final double SENDER_FRACTION = 0.25;
        /// RFC 3550 section 6.3.1: "divided by e-3/2".
        private static final double COMPENSATION = Math.E - 1.5;
        /// RFC 3550 section 6.2: UDP over IPv4 adds 28 octets.
        private static final int OVERHEAD = 28;
        /// RtcpIntervalPolicy: an interval is at most one day.
        private static final double MAX_SECONDS = 86_400;

        private final RtcpConfig config;
        private final SplittableRandom random;
        private final boolean fixed;
        long tn;
        private long tp;
        private int pmembers = 1;
        private boolean initial = true;
        private boolean allowEarly = true;
        private long trrLast = Long.MIN_VALUE;
        /// `T_rr`: the last calculated interval, in nanoseconds.
        private long lastInterval;
        /// Every size the average took in, in order, the sent size of each regular report included.
        private final List<Integer> sizes = new ArrayList<>();
        private final int initialSize;
        /// The index in [#sizes] of the last regular report sent.
        private int regularIndex = -1;

        Model(RtcpConfig config, SplittableRandom random, long now, int initialSize) {
            this.config = config;
            this.random = random;
            this.fixed = config.intervalPolicy() instanceof FixedRtcpIntervalPolicy;
            this.initialSize = initialSize;
            this.tp = now;
            // RFC 3550 section 6.3.2: members 1, senders 0, we_sent false
            this.tn = now + interval(1, 0, false);
        }

        double average() {
            double average = initialSize + OVERHEAD;
            for (var size : sizes) {
                average = (1.0 / 16) * (size + OVERHEAD) + (15.0 / 16) * average;
            }
            return average;
        }

        /// The calculated interval `T` of A.7, in nanoseconds.
        private long interval(int members, int senders, boolean weSent) {
            if (fixed) {
                return ((FixedRtcpIntervalPolicy) config.intervalPolicy()).interval().toNanos();
            }
            var t = rfc3550(Math.max(members, 1), senders, weSent, average(), initial);
            lastInterval = Math.max(1, (long) Math.floor(Math.min(t, MAX_SECONDS) * 1e9));
            return lastInterval;
        }

        /// `rtcp_interval()` of RFC 3550 appendix A.7, with the configured minimum for `RTCP_MIN_TIME`.
        private double rfc3550(int members, int senders, boolean weSent, double averageSize, boolean initial) {
            var rtcpMinTime = config.minimumInterval().toNanos() / 1e9;
            if (initial) {
                rtcpMinTime /= 2;
            }
            var rtcpBw = config.sessionBandwidthBps() * RTCP_FRACTION / 8;
            double n = members;
            if (senders <= members * SENDER_FRACTION) {
                if (weSent) {
                    rtcpBw *= SENDER_FRACTION;
                    n = senders;
                } else {
                    rtcpBw *= 1 - SENDER_FRACTION;
                    n -= senders;
                }
            }
            var t = averageSize * n / rtcpBw;
            if (t < rtcpMinTime) {
                t = rtcpMinTime;
            }
            t = t * (random.nextDouble() + 0.5);
            return t / COMPENSATION;
        }

        void onReceived(int size) {
            sizes.add(size);
        }

        /// RFC 3550 section 6.3.6, the first two steps; the third (`pmembers`) and the transmission are
        /// [#onRegular].
        boolean reconsider(long now, int members, int senders, boolean weSent) {
            if (fixed) {
                return true;
            }
            var t = interval(members, senders, weSent);
            if (tp + t <= now) {
                return true;
            }
            tn = tp + t;
            pmembers = Math.max(members, 1);
            return false;
        }

        /// RFC 4585 section 3.5.3: whether `trr-int` lets the regular report out.
        boolean trrAllows(long now) {
            var trr = config.trrInterval().toNanos();
            if (trr == 0 || trrLast == Long.MIN_VALUE) {
                return true;
            }
            return trrLast + trr * (random.nextDouble() + 0.5) <= now;
        }

        /// The transmission (or suppression by `trr-int`) of RFC 3550 section 6.3.6 and RFC 4585 section 3.5.3.
        void onRegular(long now, int size, boolean sent, int members, int senders, boolean weSent) {
            // RFC 3550 section 6.3.6: "If an RTCP packet is transmitted, the value of initial is set to FALSE"; the
            // model clears it before drawing the next interval (model-differences.tsv, row rtcp-initial-order).
            // RFC 4585 section 3.5.3: tp and tn follow RFC 3550 for a report trr-int suppressed too
            if (sent) {
                sizes.add(size);
                regularIndex = sizes.size() - 1;
                trrLast = now;
            }
            initial = false;
            tp = now;
            tn = now + interval(members, senders, weSent);
            pmembers = Math.max(members, 1);
            allowEarly = true;
        }

        /// RFC 3550 section 6.3.4.
        boolean onMembership(long now, int members) {
            if (fixed || members >= pmembers) {
                return false;
            }
            var ratio = (double) members / pmembers;
            tn = now + (long) (ratio * (tn - now));
            tp = now - (long) (ratio * (now - tp));
            pmembers = members;
            return true;
        }

        /// RFC 4585 section 3.5.2 steps 4 and 6, with `T_dither_max` zero (the packet leaves at once).
        boolean tryEarly(long now) {
            if (!config.avpf() || !allowEarly) {
                return false;
            }
            allowEarly = false;
            if (!fixed) {
                var previous = tn;
                tn = tp + 2 * lastInterval;
                tp = previous;
            }
            return true;
        }

        /// RFC 3550 section 6.3.7.
        long byeInterval(int byeMembers, int byeSize) {
            var t = rfc3550(Math.max(byeMembers, 1), 0, false, byeSize + OVERHEAD, true);
            return (long) Math.floor(t * 1e9);
        }

        /// Takes `unsent` bytes out of the size the last regular report entered the average with.
        void onRegularUnsent(int unsent) {
            sizes.set(regularIndex, sizes.get(regularIndex) - unsent);
        }
    }
}
