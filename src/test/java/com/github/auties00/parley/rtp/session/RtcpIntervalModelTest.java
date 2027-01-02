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
import java.util.random.RandomGenerator;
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
/// after an early packet and 3.5.3 for `trr-int`. Every compound packet sent enters the size average, the early AVPF
/// packets too (RFC 3550 section 6.3.3: "each time a compound RTCP packet is sent or received"), and `allow_early`
/// is set again at every expiry at or after `tn`, whether the regular report then leaves or is held back (RFC 4585
/// section 3.5.2: "as soon as the newly calculated tn is reached, regardless whether R sends its next Regular RTCP
/// packet"). The lower-layer overhead counted in a packet size is 28 bytes (UDP over IPv4, RFC 3550 section 6.2's
/// example).
///
/// Both random sources count their draws, and the count is compared with every time: the RFC draws once per `T` and
/// once per dithered `T_rr_current_interval`, no more.
///
/// Three rules Parley is known to break are recognised by their exact symptom, and the seed goes on past them from
/// Parley's state ([ModelTrace#diverged(String)]), so the rest of the seed still checks every other rule: the push of
/// the next report after an early packet (RFC 4585 section 3.5.2 step 6; Parley keeps `tp`, draws a new `T` and
/// takes `max(tn, tp + 2T)`, or does not push before the first regular report), `allow_early` after a report held
/// back (Parley sets it only when a regular report leaves; the model takes Parley's refusal), and `pmembers` after a
/// report held back (RFC 3550 section 6.3.6; Parley keeps the members of the last report or reverse reconsideration,
/// which the check tracks beside the model to recognise the symptom). The seed still fails, at its end, with the
/// first of them.
///
/// Times are compared to the nanosecond. Where the model is not exact it names a row of `model-differences.tsv`,
/// which the owner has to approve before a seed relying on it passes: `rtcp-rounding` (the scheduler and the model
/// evaluate the A.7 formula in another order, so a time may differ by its rounding, at most [#ROUNDING_NANOS]
/// nanoseconds), `rtcp-unsent-average` (an average corrected for unsent bytes, within a relative 1e-9), and two
/// readings, counted only where the other reading would have expected another time: `rtcp-initial-order` (the
/// interval after the first report is drawn with `initial` cleared, the prose of section 6.3.6, where A.7's code
/// draws it first) and `rtcp-tmin` (the minimum is [RtcpConfig#minimumInterval()], halved before the first report,
/// where RFC 4585 section 3.4 d) lets AVPF use none after the first packet).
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
                CHECK.compares(name, "early verdict and tn after it", "RFC 4585 3.5.2 step 6")
                        .compares(name, "allow_early set at every expiry at or after tn", "RFC 4585 3.5.2")
                        .compares(name, "average RTCP size over early packets sent", "RFC 3550 6.3.3");
            } else if (family == Family.TRR_INT) {
                CHECK.compares(name, "trr-int verdict", "RFC 4585 3.5.3");
            } else if (family == Family.RFC3550_TIMER) {
                CHECK.compares(name, "BYE interval", "RFC 3550 6.3.7");
            }
            tests = Stream.concat(tests, CHECK.family(name, 0x52544350L + family.ordinal(),
                    // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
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
        /// The scheduler's random source, which counts its draws.
        private Counted parleyRandom;
        private Model model;
        /// The members a scheduler that keeps `pmembers` through a report held back would compare with: those of the
        /// last regular report or reverse reconsideration, to recognise that known divergence by its exact symptom.
        private int stalePmembers = 1;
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
            // seed: derived from the case's seed, which ModelCheck draws from FuzzInputs for its family
            parleyRandom = new Counted(new SplittableRandom(seed));
            scheduler = new RtcpScheduler(config, parleyRandom, start, initialSize);
            // seed: derived from the case's seed, which ModelCheck draws from FuzzInputs for its family
            model = new Model(config, new Counted(new SplittableRandom(seed)), start, initialSize);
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
                    early(now);
                } else if (choice < 64 && family == Family.RFC3550_TIMER) {
                    var byeMembers = random.nextInt(1, 200);
                    var byeSize = random.nextInt(8, 200);
                    trace.op("bye interval members " + byeMembers + " size " + byeSize);
                    var parley = scheduler.byeInterval(byeMembers, byeSize);
                    var expected = model.byeInterval(byeMembers, byeSize);
                    rounded("BYE interval", expected, parley);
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

        /// Tries early feedback at `now` (RFC 4585 section 3.5.2) on both.
        private void early(long now) {
            var expected = model.earlyAllowed();
            var armedByRegular = model.armedByRegular;
            var tnBefore = model.tn;
            var tpBefore = model.tp;
            var drawsBefore = parleyRandom.draws;
            var early = scheduler.tryEarly(now, members, senders, weSent);
            if (expected && !early && !armedByRegular) {
                // Known: Parley arms allow_early only when a regular report leaves, not at an expiry that held the
                // report back; the model takes the refusal
                trace.diverged("early allowed at " + now + ": model true, Parley false");
                model.disarm();
            } else {
                trace.same("early allowed at " + now, expected, early);
            }
            if (!early) {
                compareTimes("tn after early feedback");
                return;
            }
            model.tryEarly(now);
            // The early compound packet leaves and enters the average (RFC 3550 section 6.3.3); the average is
            // compared before the time, so a wrong average shows even where the time differs
            var size = random.nextInt(20, 400);
            trace.op("early sent " + size);
            scheduler.onFeedbackSent(size);
            model.onReceived(size);
            compareAverage();
            var parleyTn = scheduler.nextRegularNanos();
            var drawn = parleyRandom.draws - drawsBefore;
            if (model.tn != parleyTn || drawn != 0) {
                // Known: Parley keeps tp and pushes tn to max(tn, tp + 2T) with a newly drawn T, or leaves tn
                // before the first regular report; recognised only when Parley's time is exactly that
                var pushed = drawn == 1 ? model.intervalFor(members, senders, weSent, parleyRandom.last) : -1;
                var recognised = drawn == 0 && !model.regularSeen && parleyTn == tnBefore
                        || drawn == 1 && model.regularSeen
                        && Math.abs(parleyTn - Math.max(tnBefore, tpBefore + 2 * pushed)) <= ROUNDING_NANOS;
                if (recognised) {
                    trace.diverged(model.tn != parleyTn ? "tn after early feedback: model " + model.tn + ", Parley "
                            + parleyTn : "randomization draws of early feedback: model 0, Parley " + drawn);
                    model.tn = parleyTn;
                    model.tp = tpBefore;
                    if (drawn == 1) {
                        // The model takes the draw Parley took, so the two sources stay in step
                        model.random.nextLong();
                        model.lastInterval = pushed;
                    }
                    compareTimes("tn after early feedback");
                    return;
                }
            }
            compareTimes("tn after early feedback");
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
                var tnBefore = model.tn;
                var tpBefore = model.tp;
                var pmembersBefore = model.pmembers;
                var expected = model.onMembership(now, members);
                var parley = scheduler.onMembership(now, members);
                var parleyTn = scheduler.nextRegularNanos();
                if ((expected != parley || Math.abs(model.tn - parleyTn) > ROUNDING_NANOS)
                        && stalePmembers != pmembersBefore && !model.fixed) {
                    // Known: Parley keeps pmembers through a report held back; recognised only when its verdict and
                    // time are exactly those of RFC 3550 section 6.3.4 with the members of the last report or reverse
                    // reconsideration
                    var staleVerdict = members < stalePmembers;
                    var ratio = (double) members / stalePmembers;
                    var staleTn = staleVerdict ? now + (long) (ratio * (tnBefore - now)) : tnBefore;
                    var staleTp = staleVerdict ? now - (long) (ratio * (now - tpBefore)) : tpBefore;
                    if (parley == staleVerdict && parleyTn == staleTn) {
                        trace.diverged(expected != parley ? "reverse reconsideration at " + now + ": model " + expected
                                + ", Parley " + parley : "tn after reverse reconsideration: model " + model.tn
                                + ", Parley " + parleyTn);
                        model.tn = staleTn;
                        model.tp = staleTp;
                        if (parley) {
                            stalePmembers = members;
                        }
                        compareTimes("tn after reverse reconsideration");
                        return;
                    }
                }
                trace.same("reverse reconsideration at " + now, expected, parley);
                if (parley) {
                    stalePmembers = members;
                }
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
            stalePmembers = Math.max(members, 1);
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
                averaged("average after unsent bytes", model.average(), scheduler.averageSize());
            }
            for (var reading : model.takeReadings()) {
                trace.differs(reading);
            }
        }

        private void compareTimes(String property) {
            for (var reading : model.takeReadings()) {
                trace.differs(reading);
            }
            rounded(property, model.tn, scheduler.nextRegularNanos());
            trace.same("randomization draws (RFC 3550 A.7, RFC 4585 3.5.3: one per T and per T_rr)",
                    model.random.draws, parleyRandom.draws);
        }

        /// Compares two times exactly, or within the rounding of row rtcp-rounding.
        private void rounded(String property, long expected, long parley) {
            if (expected == parley) {
                return;
            }
            trace.holds(Math.abs(expected - parley) <= ROUNDING_NANOS, property,
                    () -> "model " + expected + ", Parley " + parley);
            trace.differs("rtcp-rounding");
        }

        /// Compares two averages exactly, or within the relative 1e-9 of row rtcp-unsent-average.
        private void averaged(String property, double expected, double parley) {
            if (expected == parley) {
                return;
            }
            trace.holds(Math.abs(expected - parley) <= 1e-9 * Math.abs(expected), property,
                    () -> "model " + expected + ", Parley " + parley);
            trace.differs("rtcp-unsent-average");
        }

        private void compareAverage() {
            if (family == Family.UNSENT_BYTES) {
                // The scheduler corrects its running average, the model recomputes it: equal but for rounding
                averaged("average RTCP size", model.average(), scheduler.averageSize());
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
        final Counted random;
        final boolean fixed;
        long tn;
        long tp;
        int pmembers = 1;
        private boolean initial = true;
        private boolean allowEarly = true;
        /// Whether `allow_early` was last set by a regular report leaving, rather than by an expiry that held the
        /// report back; the first report counts as armed.
        boolean armedByRegular = true;
        /// Whether a regular report left or was suppressed by `trr-int`.
        boolean regularSeen;
        private long trrLast = Long.MIN_VALUE;
        /// `T_rr`: the last calculated interval, in nanoseconds.
        long lastInterval;
        /// Every size the average took in, in order, the sent size of each regular report included.
        private final List<Integer> sizes = new ArrayList<>();
        private final int initialSize;
        /// The index in [#sizes] of the last regular report sent.
        private int regularIndex = -1;
        /// The readings of `model-differences.tsv` that decided a time since the last [#takeReadings()].
        private final List<String> readings = new ArrayList<>();

        Model(RtcpConfig config, Counted random, long now, int initialSize) {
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

        /// {@return the readings that decided a time since the last call, and forgets them}
        List<String> takeReadings() {
            var taken = List.copyOf(readings);
            readings.clear();
            return taken;
        }

        /// The calculated interval `T` of A.7, in nanoseconds.
        private long interval(int members, int senders, boolean weSent) {
            return interval(members, senders, weSent, false);
        }

        /// The calculated interval `T` of A.7, in nanoseconds; `cleared` when `initial` was cleared by the
        /// transmission it follows, which A.7's code would still see set.
        private long interval(int members, int senders, boolean weSent, boolean cleared) {
            if (fixed) {
                return ((FixedRtcpIntervalPolicy) config.intervalPolicy()).interval().toNanos();
            }
            var draw = random.nextDouble();
            var n = Math.max(members, 1);
            var t = rfc3550(n, senders, weSent, average(), initial, config.minimumInterval().toNanos() / 1e9, draw);
            lastInterval = nanos(t);
            if (cleared && nanos(rfc3550(n, senders, weSent, average(), true,
                    config.minimumInterval().toNanos() / 1e9, draw)) != lastInterval) {
                readings.add("rtcp-initial-order");
            }
            if (config.avpf() && !initial && nanos(rfc3550(n, senders, weSent, average(), false, 0, draw))
                    != lastInterval) {
                readings.add("rtcp-tmin");
            }
            return lastInterval;
        }

        private static long nanos(double seconds) {
            return Math.max(1, (long) Math.floor(Math.min(seconds, MAX_SECONDS) * 1e9));
        }

        /// `rtcp_interval()` of RFC 3550 appendix A.7, with the configured minimum for `RTCP_MIN_TIME`.
        private double rfc3550(int members, int senders, boolean weSent, double averageSize, boolean initial) {
            return rfc3550(members, senders, weSent, averageSize, initial, config.minimumInterval().toNanos() / 1e9,
                    random.nextDouble());
        }

        /// `rtcp_interval()` of RFC 3550 appendix A.7 with `minimum` seconds for `RTCP_MIN_TIME` and `draw` for the
        /// randomization.
        private double rfc3550(int members, int senders, boolean weSent, double averageSize, boolean initial,
                               double minimum, double draw) {
            var rtcpMinTime = minimum;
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
            t = t * (draw + 0.5);
            return t / COMPENSATION;
        }

        void onReceived(int size) {
            sizes.add(size);
        }

        /// RFC 3550 section 6.3.6, the first two steps; the third (`pmembers`) and the transmission are
        /// [#onRegular].
        boolean reconsider(long now, int members, int senders, boolean weSent) {
            // RFC 4585 section 3.5.2: allow_early is set "as soon as the newly calculated tn is reached, regardless
            // whether R sends its next Regular RTCP packet"; the timer expires at or after tn
            if (!allowEarly) {
                armedByRegular = false;
            }
            allowEarly = true;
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
            var wasInitial = initial;
            initial = false;
            regularSeen |= sent;
            tp = now;
            tn = now + interval(members, senders, weSent, wasInitial);
            pmembers = Math.max(members, 1);
            allowEarly = true;
            armedByRegular = true;
        }

        /// {@return whether an early packet may leave now (RFC 4585 section 3.5.2 step 4)}
        boolean earlyAllowed() {
            return config.avpf() && allowEarly;
        }

        /// Takes a refused early packet: `allow_early` is cleared as the scheduler holds it.
        void disarm() {
            allowEarly = false;
        }

        /// {@return the interval `T`, in nanoseconds, for the membership given and the raw draw `raw`, drawing
        /// nothing}
        long intervalFor(int members, int senders, boolean weSent, long raw) {
            return nanos(rfc3550(Math.max(members, 1), senders, weSent, average(), initial,
                    config.minimumInterval().toNanos() / 1e9, Counted.asDouble(raw)));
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
            armedByRegular = false;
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

    /// A random source that counts its draws and keeps the last one; every `nextDouble` is one `nextLong`, as
    /// [RandomGenerator#nextDouble()] and [SplittableRandom#nextDouble()] define it.
    private static final class Counted implements RandomGenerator {
        private final SplittableRandom source;
        /// The value of the last draw.
        long last;
        long draws;

        Counted(SplittableRandom source) {
            this.source = source;
        }

        @Override
        public long nextLong() {
            draws++;
            last = source.nextLong();
            return last;
        }

        /// {@return `raw` as the double [RandomGenerator#nextDouble()] makes of it}
        static double asDouble(long raw) {
            return (raw >>> 11) * 0x1.0p-53;
        }
    }
}
