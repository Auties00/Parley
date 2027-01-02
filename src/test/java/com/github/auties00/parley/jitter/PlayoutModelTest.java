package com.github.auties00.parley.jitter;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/// The audio playout buffer and the video frame assembler against models of their outcomes, over many seeds of a
/// network with loss, jitter, reordering and duplication, each on a manual clock polled every millisecond.
///
/// - **Audio.** With losses, bursts, delay spikes, duplicates, a packet limit and discontinuous transmission (DTX
///   packets every 400 ms, RFC 7587), the model judges the fate of every packet inserted from the buffer's documented
///   contract, at the insert and at each outcome, by the change of the counters it causes. The model keeps the frames
///   the buffer holds and the last slot an outcome handed out (a frame played, a slot concealed, a stretch of
///   silence; a concealment that only grows the delay hands out no slot). A packet whose slot was handed out is late
///   ([AudioPlayoutStatistics#packetsLate()]) and discarded, unless the buffer is empty and the slot was concealed
///   (the underrun the Delay section names), when it is kept and the timeline goes back to it. A packet whose slot
///   was not handed out and that is the newest yet, or newer than any restart of the schedule could have anchored at
///   (an insert into an empty buffer), is in time: it is held, never counted late, and the only packets discarded
///   with it are a duplicate of a held frame, the oldest frames beyond the packet limit (the limit's own count: never
///   while fewer than `maxPackets` are held) and, at the start of a talkspurt, the silence frames still buffered
///   before it. A frame played was held; the frames held below it were discarded at playout, and every discard
///   counted at an outcome is such a frame; a skip to shrink the delay removes exactly one frame, at most once per ten
///   frames played. Frames play in timestamp order, once; the counters follow their webrtc-stats definitions (as the
///   statistics record documents them) computed from the outcomes handed out: emitted and concealed samples, silent
///   samples, concealment events as runs of consecutive missing outcomes, the samples received, the delay from
///   arrival to playout summed per sample, to the microsecond the record keeps; the jitter is RFC 3550 appendix A.8's
///   estimate over every packet inserted, in whole timestamp units.
/// - **Video.** A VP8 stream with picture ids and no temporal layers, whose delta frames reference the previous
///   picture ([ReferenceFinder]'s table, as libwebrtc's VP8 reference finder does) over a network whose reordering
///   stays far below the minimum wait: the frames released are exactly, in decode order and once each, the complete
///   frames of each group of pictures up to the first one that is incomplete; each carries the payload of its packets
///   in sequence order. Some packets arrive twice: the copy close behind the first, or, for a frame that is released
///   whatever else is lost, up to 1.5 s later, after the frame left; with retransmissions on, the test answers the
///   first NACK of about half the lost packets with the packet, within half the wait budget, so the frames it
///   completes are released. A number is missing once a lower and a higher one arrived without it; it is NACKed at once,
///   again every round trip (the initial round trip of the configuration) up to the configured limit, and given up
///   once it waited the wait budget (three round trips within the configured bounds), each NACK at the first timer
///   run of its millisecond (an insert other than a duplicate, or a poll); none without retransmissions. A complete
///   frame that cannot be decoded is dropped once it waited the budget, and not while the frame it references is
///   complete and held (the Loss section: that frame's release or drop decides it), and a drop asks for a key frame,
///   at most one per configured interval, a request held back by the interval leaving once it passed; a frame dropped
///   after a newer
///   complete key frame arrived asks for none (the reading `video-keyframe-after-recovery` of `model-differences.tsv`).
///   The statistics follow the definitions of [VideoAssemblerStatistics]: packets received (every insert), discarded
///   (every copy of a number already inserted, whatever became of the first), recovered (a number first inserted
///   after its first NACK) and lost (the numbers given up); NACKs (one per number per request) and key frame
///   requests; frames received (complete), dropped (complete and undecodable), handed out, and key frames released.
///   Each insert is judged on its own: a copy is discarded, anything else is not. A copy of a packet of a frame
///   assembled and not handed out yet that the assembler takes as a new packet is a rule it is known to break: it is
///   recorded by that symptom ([ModelTrace#diverged(String)]) and the seed goes on, the total of discards taking
///   Parley's count.
@Tag("harness")
@DisplayName("Model check: jitter and playout buffers")
class PlayoutModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-playout");

    /// RFC 7587: Opus has a 48 kHz RTP clock; a 20 ms frame is 960 samples.
    private static final int OPUS_SAMPLES = 960;
    private static final long FRAME_NANOS = 20_000_000L;
    /// A 20 ms CELT fullband Opus TOC byte (RFC 6716 section 3.1, configuration 31).
    private static final byte TOC_20MS = (byte) 0xF8;
    /// VideoAssemblerConfig.defaults(): an initial round trip of 100 ms, at most 10 NACKs per packet and 500 ms
    /// between two key frame requests.
    private static final long INITIAL_RTT_NANOS = 100_000_000L;
    private static final int MAX_NACKS = 10;
    private static final long KEY_FRAME_INTERVAL_NANOS = 500_000_000L;
    /// VideoFrameAssembler: "the wait budget is three round-trip times, within the configured bounds".
    private static final int BUDGET_ROUND_TRIPS = 3;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    @TestFactory
    @DisplayName("matches the models of the audio playout buffer and the video frame assembler")
    Stream<DynamicTest> playout() {
        for (var family : List.of("audio-jitter", "audio-bursts", "audio-limit", "audio-dtx")) {
            CHECK.compares(family, "fate of each packet at its insert: late, held, or discarded and why",
                            "AudioPlayoutBuffer doc (Delay), AudioPlayoutStatistics doc")
                    .compares(family, "packet limit: discards only beyond maxPackets held, the oldest",
                            "AudioPlayoutConfig doc (maxPackets)")
                    .compares(family, "discards at playout: exactly the held frames passed; skips of one frame, "
                            + "at most one per ten", "AudioPlayoutBuffer doc (Delay)")
                    .compares(family, "each packet played once or counted discarded", "AudioPlayoutStatistics doc")
                    .compares(family, "frames played in timestamp order, once", "AudioPlayoutBuffer doc")
                    .compares(family, "emitted, concealed, silent, received samples; concealment events",
                            "webrtc-stats, AudioPlayoutStatistics doc")
                    .compares(family, "jitter", "RFC 3550 A.8")
                    .compares(family, "jitter buffer delay", "webrtc-stats jitterBufferDelay");
        }
        for (var family : List.of("video-nack", "video-no-nack")) {
            CHECK.compares(family, "frames released: decodable complete frames, decode order, once",
                    "VideoFrameAssembler doc, ReferenceFinder doc (VP8)")
                    .compares(family, "payload of each released frame", "RFC 7741")
                    .compares(family, "NACKs of each number: when, how often, until given up",
                            "VideoFrameAssembler doc (Loss), VideoAssemblerConfig doc, RFC 4585 6.2.1")
                    .compares(family, "key frame requests: when, at most one per interval",
                            "VideoFrameAssembler doc (Loss), RFC 4585 6.3.1")
                    .compares(family, "packets received, discarded (duplicates, late copies of released frames), "
                            + "recovered, lost", "VideoAssemblerStatistics doc")
                    .compares(family, "NACK count, key frame requests, frames received, dropped, handed out, key "
                            + "frames released", "VideoAssemblerStatistics doc, webrtc-stats");
        }
        var audio = Stream.of("audio-jitter", "audio-bursts", "audio-limit", "audio-dtx")
                .flatMap(family -> CHECK.family(family, 0x41554449L + family.hashCode(),
                        // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
                        (seed, trace) -> new AudioRun(family, new Random(seed), trace).run()));
        var video = Stream.of("video-nack", "video-no-nack")
                .flatMap(family -> CHECK.family(family, 0x56494445L + family.hashCode(),
                        // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
                        (seed, trace) -> new VideoRun(family, new Random(seed), trace).run()));
        return Stream.concat(audio, video);
    }

    /// A packet on its way, delivered at `arrival`.
    private record Arrival(long arrival, int order, RtpPacket packet, int frame) {
    }

    /// One audio seed.
    private static final class AudioRun {
        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private final AtomicLong now = new AtomicLong(1_000_000_000L);
        /// The frames the model holds: frame index -> arrival of the copy held.
        private final TreeMap<Integer, Long> held = new TreeMap<>();
        /// The DTX frames, which the buffer treats as silence.
        private final Set<Integer> silence = new HashSet<>();
        /// The last slot an outcome handed out, as a frame index, or `Integer.MIN_VALUE` before any.
        private int covered = Integer.MIN_VALUE;
        /// The newest frame index inserted, or `Integer.MIN_VALUE`.
        private int newestInserted = Integer.MIN_VALUE;
        /// The newest frame index a restart of the schedule could have anchored at: one inserted into an empty
        /// buffer.
        private int possibleAnchor = Integer.MIN_VALUE;
        /// The last frame played, or `Integer.MIN_VALUE`.
        private int lastPlayed = Integer.MIN_VALUE;
        /// The discards counted at outcomes, and the held frames the outcomes passed without playing them.
        private long outcomeDiscards;
        private long passed;
        private long skips;
        private long framesPlayed;
        private long firstTimestamp;
        private AudioPlayoutStatistics last;

        AudioRun(String family, Random random, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.trace = trace;
        }

        void run() {
            var config = AudioPlayoutConfig.defaults().withClock(now::get);
            var minimum = Duration.ofMillis(random.nextInt(0, 80));
            config = config.withDelayRange(minimum, minimum.plusMillis(random.nextInt(100, 1500)));
            var maximumDelay = config.maximumDelay().toNanos();
            if (family.equals("audio-limit")) {
                config = config.withMaxPackets(1 + random.nextInt(12));
            }
            var limit = config.maxPackets();
            trace.op("create " + config);
            var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), config);
            var frames = ModelCheck.operations(400 + random.nextInt(600));
            var firstSequence = random.nextInt(0x10000);
            firstTimestamp = random.nextLong(0, 1L << 32);
            var start = now.get();
            var loss = random.nextDouble() * 0.08;
            var jitter = random.nextLong(0, 60_000_000L);
            var arrivals = new ArrayList<Arrival>();
            // The frames sent, in order: the sequence number of the n-th is the first one plus n
            var sequenceOf = new ArrayList<Integer>();
            var order = 0;
            var burst = 0;
            var dtx = false;
            var talkspurt = true;
            for (var frame = 0; frame < frames; frame++) {
                if (family.equals("audio-dtx") && random.nextInt(dtx ? 30 : 60) == 0) {
                    dtx = !dtx;
                    talkspurt = !dtx;
                }
                // RFC 7587 section 3.1.3 and RFC 6716: during DTX the encoder sends a one- or two-byte packet now
                // and then (here every 400 ms) and nothing in between
                if (dtx && frame % 20 != 0) {
                    continue;
                }
                if (family.equals("audio-bursts") && burst == 0 && random.nextInt(60) == 0) {
                    burst = random.nextInt(1, 15);
                }
                if (burst > 0) {
                    burst--;
                    continue;
                }
                if (random.nextDouble() < loss) {
                    continue;
                }
                var payload = ByteBuffer.wrap(dtx ? new byte[]{TOC_20MS, (byte) frame}
                        : new byte[]{TOC_20MS, (byte) (frame >>> 8), (byte) frame, 7});
                if (dtx) {
                    silence.add(frame);
                }
                var marker = frame == 0 || talkspurt && !dtx && family.equals("audio-dtx");
                talkspurt = false;
                sequenceOf.add(frame);
                var packet = TestPackets.packet(111, marker, (firstSequence + sequenceOf.size() - 1) & 0xFFFF,
                        (firstTimestamp + (long) frame * OPUS_SAMPLES) & 0xFFFFFFFFL, payload);
                // A spike plus the jitter stays within half the maximum delay: a packet later than that, sent in
                // sequence after the newest one, is a discontinuity of the timeline (AudioPlayoutBuffer,
                // Discontinuities), which these families do not model
                var spike = family.equals("audio-bursts") && random.nextInt(80) == 0
                        ? random.nextLong(0, Math.max(1, Math.min(400_000_000L, maximumDelay / 2 - jitter))) : 0;
                var sent = start + frame * FRAME_NANOS;
                arrivals.add(new Arrival(sent + random.nextLong(0, jitter + 1) + spike, order++, packet, frame));
                if (random.nextInt(50) == 0) {
                    // A second copy, delayed at most as much as the spike allows the first
                    arrivals.add(new Arrival(sent + random.nextLong(0, jitter + Math.max(1, Math.min(200_000_000L,
                            maximumDelay / 2 - jitter))), order++, packet, frame));
                }
            }
            arrivals.sort((a, b) -> a.arrival != b.arrival ? Long.compare(a.arrival, b.arrival)
                    : Integer.compare(a.order, b.order));
            var inserted = 0L;
            var unique = new HashSet<Integer>();
            var jitterModel = new Rfc3550Jitter(48_000);
            var outcomes = new ArrayList<AudioPlayout>();
            var played = new ArrayList<Integer>();
            var next = 0;
            last = buffer.statistics();
            var end = start + (long) frames * FRAME_NANOS + 3_000_000_000L;
            for (var t = start; t <= end; t += 1_000_000L) {
                now.set(t);
                while (next < arrivals.size() && arrivals.get(next).arrival <= t) {
                    var arrival = arrivals.get(next++);
                    trace.op("insert frame " + arrival.frame + " at " + t);
                    buffer.insert(arrival.packet, t);
                    inserted++;
                    unique.add(arrival.frame);
                    jitterModel.onPacket(arrival.packet.timestamp(), t);
                    judgeInsert(arrival, t, limit, buffer.statistics());
                }
                java.util.Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    var playout = outcome.get();
                    outcomes.add(playout);
                    var statistics = buffer.statistics();
                    var index = judgeOutcome(playout, t, statistics);
                    if (playout instanceof AudioPlayout.Frame(var _, var duration)) {
                        trace.holds(played.isEmpty() || index > played.getLast(),
                                "frames play in timestamp order, once",
                                () -> "frame " + index + " after " + played.getLast());
                        trace.same("duration of a 20 ms frame", Duration.ofNanos(FRAME_NANOS), duration);
                        played.add(index);
                    }
                    last = statistics;
                }
            }
            trace.op("end");
            trace.same("buffered frames at the end", false, buffer.hasBufferedFrames());
            // What the model still holds was passed by the last outcomes, which counted its discards
            passed += held.size();
            held.clear();
            var statistics = buffer.statistics();
            trace.same("discards at playout are the held frames passed", passed, outcomeDiscards);
            trace.same("packets received", inserted, statistics.packetsReceived());
            trace.same("packets played plus discarded", inserted, played.size() + statistics.packetsDiscarded());
            var emitted = 0L;
            var concealed = 0L;
            var silent = 0L;
            var events = 0L;
            var previousMissing = false;
            for (var each : outcomes) {
                var samples = each.duration().toNanos() * 48_000 / 1_000_000_000L;
                switch (each) {
                    case AudioPlayout.Missing _ -> {
                        concealed += samples;
                        if (!previousMissing) {
                            events++;
                        }
                    }
                    case AudioPlayout.Silence _ -> {
                        concealed += samples;
                        silent += samples;
                    }
                    case AudioPlayout.Frame _ -> emitted += samples;
                }
                previousMissing = each instanceof AudioPlayout.Missing;
            }
            trace.same("emitted samples", emitted, statistics.jitterBufferEmittedCount());
            trace.same("concealed samples", concealed, statistics.concealedSamples());
            trace.same("silent concealed samples", silent, statistics.silentConcealedSamples());
            trace.same("concealment events", events, statistics.concealmentEvents());
            trace.same("total samples received", emitted + concealed, statistics.totalSamplesReceived());
            var removed = statistics.removedSamplesForAcceleration();
            trace.same("samples removed for acceleration: one frame per skip", skips * OPUS_SAMPLES, removed);
            var decelerated = statistics.insertedSamplesForDeceleration();
            var missingSamples = concealed - silent;
            trace.holds(decelerated <= missingSamples, "samples inserted for deceleration are concealed ones",
                    () -> decelerated + " of " + missingSamples);
            var jitterUnits = jitterModel.units();
            var expectedJitter = jitterModel.nanos(jitterUnits);
            var parleyJitter = statistics.jitter().toNanos();
            if (expectedJitter != parleyJitter) {
                trace.holds(Math.abs(expectedJitter - parleyJitter) <= jitterModel.nanos(1) + 1,
                        "jitter (RFC 3550 A.8), within one timestamp unit", () -> "model " + expectedJitter
                                + " ns, Parley " + parleyJitter + " ns");
                trace.differs("audio-jitter-unit");
            }
            trace.same("jitter buffer delay summed per sample, to the microsecond",
                    Duration.of(delayMicros, java.time.temporal.ChronoUnit.MICROS),
                    statistics.jitterBufferDelay());
            buffer.close();
        }

        /// The delay summed over the emitted samples, in microseconds.
        private long delayMicros;

        /// Judges one insert of frame `arrival.frame` at `t` by the counters it changed.
        private void judgeInsert(Arrival arrival, long t, int limit, AudioPlayoutStatistics statistics) {
            var k = arrival.frame;
            var discarded = statistics.packetsDiscarded() - last.packetsDiscarded();
            var late = statistics.packetsLate() - last.packetsLate();
            last = statistics;
            var fresh = k > newestInserted;
            var wasEmpty = held.isEmpty();
            if (held.containsKey(k)) {
                trace.same("a duplicate of held frame " + k + " is discarded", 1L, discarded);
                trace.same("a duplicate of held frame " + k + " is not late", 0L, late);
            } else if (covered != Integer.MIN_VALUE && k <= covered) {
                trace.same("frame " + k + ", whose slot " + covered + " passed, is late", 1L, late);
                if (discarded == 0) {
                    trace.holds(wasEmpty && k > lastPlayed, "a late frame is kept only across an underrun",
                            () -> "frame " + k + ", held " + held.keySet() + ", last played " + lastPlayed);
                    held.put(k, t);
                    covered = k - 1;
                } else {
                    trace.same("late frame " + k + " discarded once", 1L, discarded);
                }
            } else if (fresh || k > possibleAnchor) {
                trace.same("frame " + k + ", in time, is not late", 0L, late);
                trace.same("discards of in-time frame " + k + " (limit " + limit + ", held " + held.size() + ")",
                        accept(k, t, arrival.packet.marker(), limit), discarded);
            } else if (late == 0) {
                // Below an anchor a restart may have taken, yet in time: held as any other
                trace.same("discards of frame " + k + " (limit " + limit + ", held " + held.size() + ")",
                        accept(k, t, arrival.packet.marker(), limit), discarded);
            } else if (discarded == 0) {
                trace.holds(wasEmpty, "a late frame is kept only across an underrun",
                        () -> "frame " + k + ", held " + held.keySet());
                held.put(k, t);
                covered = k - 1;
            } else {
                trace.same("late frame " + k + " discarded once", 1L, discarded);
            }
            if (fresh) {
                newestInserted = k;
            }
            if (wasEmpty || arrival.packet.marker()) {
                possibleAnchor = Math.max(possibleAnchor, k);
            }
        }

        /// Holds frame `k`; {@return the discards the documented rules make with it: the silence frames still
        /// buffered when it starts a talkspurt, then the oldest beyond the packet limit}
        private long accept(int k, long t, boolean marker, int limit) {
            var discards = 0L;
            if (marker && !held.isEmpty() && held.lastKey() < k && silence.containsAll(held.keySet())) {
                // The start of a talkspurt drops the silence frames still waiting for their instants
                discards += held.size();
                held.clear();
            }
            held.put(k, t);
            while (held.size() > limit) {
                held.pollFirstEntry();
                discards++;
            }
            return discards;
        }

        /// Judges one outcome; {@return the frame index it played, or `-1`}
        private int judgeOutcome(AudioPlayout playout, long t, AudioPlayoutStatistics statistics) {
            outcomeDiscards += statistics.packetsDiscarded() - last.packetsDiscarded();
            var removed = statistics.removedSamplesForAcceleration() - last.removedSamplesForAcceleration();
            var decelerated = statistics.insertedSamplesForDeceleration() - last.insertedSamplesForDeceleration();
            trace.holds(removed == 0 || removed == OPUS_SAMPLES, "a skip removes one 20 ms frame",
                    () -> removed + " samples at once");
            if (removed > 0) {
                skips++;
            }
            switch (playout) {
                case AudioPlayout.Frame(var frame, var duration) -> {
                    var data = frame.data().duplicate();
                    var index = data.remaining() == 2 ? heldDtx(data.get(data.position() + 1) & 0xFF)
                            : (data.get(data.position() + 1) & 0xFF) << 8 | data.get(data.position() + 2) & 0xFF;
                    trace.op("played frame " + index + " at " + t);
                    trace.holds(held.containsKey(index), "a played frame was held", () -> "frame " + index
                            + ", held " + held.keySet());
                    pass(index - 1);
                    var arrival = held.remove(index);
                    delayMicros += (t - arrival) / 1_000 * (duration.toNanos() * 48_000 / 1_000_000_000L);
                    covered = index;
                    lastPlayed = index;
                    framesPlayed++;
                    trace.same("discards at playout are the held frames passed, at frame " + index, passed,
                            outcomeDiscards);
                    trace.holds(skips <= framesPlayed / 10 + 1, "a skip at most once per ten frames",
                            () -> skips + " skips over " + framesPlayed + " frames");
                    return index;
                }
                case AudioPlayout.Missing missing -> {
                    var index = (int) (((missing.rtpTimestamp() - firstTimestamp) & 0xFFFFFFFFL) / OPUS_SAMPLES);
                    trace.op("missing slot " + index + (decelerated > 0 ? " (to grow the delay)" : "") + " at " + t);
                    if (decelerated == 0) {
                        covered = index;
                        pass(index);
                    }
                    return -1;
                }
                case AudioPlayout.Silence quiet -> {
                    var slots = (int) (quiet.duration().toNanos() / FRAME_NANOS);
                    trace.op("silence of " + slots + " slots at " + t);
                    covered = covered == Integer.MIN_VALUE ? covered : covered + slots;
                    pass(covered);
                    return -1;
                }
            }
        }

        /// Counts the held frames at or below slot `slot` as passed, which the buffer discards.
        private void pass(int slot) {
            while (!held.isEmpty() && held.firstKey() <= slot) {
                held.pollFirstEntry();
                passed++;
            }
        }

        /// {@return the held DTX frame whose two-byte payload has `low` as its second byte: the oldest}
        private int heldDtx(int low) {
            for (var frame : held.keySet()) {
                if (silence.contains(frame) && (frame & 0xFF) == low) {
                    return frame;
                }
            }
            return -1;
        }
    }

    /// RFC 3550 appendix A.8, in timestamp units: `J += (|D| - J) / 16` over every packet received.
    private static final class Rfc3550Jitter {
        private final int rate;
        private double jitter;
        private boolean first = true;
        private double previousTransit;

        Rfc3550Jitter(int rate) {
            this.rate = rate;
        }

        void onPacket(long timestamp, long arrivalNanos) {
            // A.8: the arrival in timestamp units minus the timestamp; the RTP timestamps of the run unwrap by staying
            // below 2^32 + frames
            var transit = (double) arrivalNanos * rate / 1_000_000_000.0 - unwrap(timestamp);
            if (!first) {
                jitter += (Math.abs(transit - previousTransit) - jitter) / 16;
            }
            first = false;
            previousTransit = transit;
        }

        private long base = -1;
        private long last;

        private long unwrap(long timestamp) {
            if (base < 0) {
                base = 0;
                last = timestamp;
                return timestamp;
            }
            var value = last + (int) (timestamp - (last & 0xFFFFFFFFL));
            last = value;
            return value;
        }

        /// {@return the estimate in whole timestamp units}
        long units() {
            return (long) jitter;
        }

        /// {@return `units` timestamp units in nanoseconds, rounded down}
        long nanos(long units) {
            return units / rate * 1_000_000_000L + units % rate * 1_000_000_000L / rate;
        }
    }

    /// One video seed.
    private static final class VideoRun {
        /// One event of the run, in order: an insert of a packet number (`duplicate` when that number arrived
        /// already), or a poll.
        private record Event(long tick, long number, boolean duplicate) {
            static final long POLL = Long.MIN_VALUE;
        }

        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private final AtomicLong now = new AtomicLong(5_000_000_000L);
        /// The sequence numbers received, unwrapped, at the time of each feedback call.
        private final Set<Long> received = new HashSet<>();
        /// The NACKs Parley sent: number -> the ticks it was NACKed at.
        private final Map<Long, List<Long>> nacked = Collections.synchronizedMap(new TreeMap<>());
        /// The ticks Parley asked for a key frame at.
        private final List<Long> keyFrameRequests = Collections.synchronizedList(new ArrayList<>());
        /// The NACKs of numbers already received, which the sink notes rather than throw inside the assembler.
        private final List<Long> nackedReceived = Collections.synchronizedList(new ArrayList<>());
        /// The packets on their way, by arrival, then order.
        private final java.util.PriorityQueue<Arrival> arrivals = new java.util.PriorityQueue<>(
                (a, b) -> a.arrival != b.arrival ? Long.compare(a.arrival, b.arrival)
                        : Integer.compare(a.order, b.order));
        /// Every packet of the stream, lost or not, by unwrapped number.
        private final Map<Long, Arrival> packetOf = new HashMap<>();
        /// The numbers whose first transmission was lost.
        private final Set<Long> lostOriginals = new HashSet<>();
        /// The numbers retransmitted.
        private final Set<Long> retransmitted = new HashSet<>();
        private int order;
        private long budget;
        private long firstSequence;

        VideoRun(String family, Random random, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.trace = trace;
        }

        /// {@return a 16-bit number unwrapped near the stream's first one}
        private long unwrap(int sequence) {
            var offset = (sequence - (int) (firstSequence & 0xFFFF)) & 0xFFFF;
            return firstSequence + offset;
        }

        void run() {
            var nack = family.equals("video-nack");
            var minimumWait = Duration.ofMillis(random.nextInt(60, 300));
            var config = VideoAssemblerConfig.defaults().withClock(now::get).withRetransmissions(nack)
                    .withWaitRange(minimumWait, minimumWait.plusMillis(random.nextInt(0, 700)));
            trace.op("create " + config);
            trace.same("initial round trip (VideoAssemblerConfig.defaults)", Duration.ofNanos(INITIAL_RTT_NANOS),
                    config.initialRtt());
            trace.same("NACKs per packet (VideoAssemblerConfig.defaults)", MAX_NACKS,
                    config.maxRetransmissionRequests());
            trace.same("key frame request interval (VideoAssemblerConfig.defaults)",
                    Duration.ofNanos(KEY_FRAME_INTERVAL_NANOS), config.keyFrameRequestInterval());
            budget = Math.min(Math.max(BUDGET_ROUND_TRIPS * INITIAL_RTT_NANOS, config.minimumWait().toNanos()),
                    config.maximumWait().toNanos());
            var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, new FeedbackSink() {
                @Override
                public void requestKeyFrame() {
                    keyFrameRequests.add(now.get());
                }

                @Override
                public void requestRetransmission(List<Integer> sequences) {
                    for (var sequence : sequences) {
                        var number = unwrap(sequence);
                        if (received.contains(number)) {
                            nackedReceived.add(number);
                        }
                        var first = !nacked.containsKey(number);
                        nacked.computeIfAbsent(number, _ -> new ArrayList<>()).add(now.get());
                        // The sender answers the first NACK of about half the lost packets, within half the wait
                        // budget, so the packet arrives before it is given up and before the frames behind it stop
                        // waiting for it
                        var packet = packetOf.get(number);
                        if (first && packet != null && lostOriginals.contains(number) && random.nextBoolean()) {
                            var at = now.get() + random.nextLong(1_000_000L, Math.max(1_000_001L, budget / 2));
                            retransmitted.add(number);
                            arrivals.add(new Arrival(at, order++, packet.packet, packet.frame));
                        }
                    }
                }

                @Override
                public void keyFrameReceived(int firstSequence) {
                }
            });
            var frames = ModelCheck.operations(150 + random.nextInt(250));
            var gop = 1 + random.nextInt(40);
            firstSequence = 65_536L + random.nextInt(0x10000);
            var sequence = firstSequence;
            var pictureId = random.nextInt(0x8000);
            var timestamp = random.nextLong(0, 1L << 32);
            var loss = random.nextDouble() * 0.06;
            var start = now.get();
            var frameNumbers = new ArrayList<List<Long>>();
            var frameData = new ArrayList<byte[]>();
            var delivered = new HashSet<Long>();
            for (var frame = 0; frame < frames; frame++) {
                var key = frame % gop == 0;
                var id = (pictureId + frame) & 0x7FFF;
                var packets = 1 + random.nextInt(4);
                var numbers = new ArrayList<Long>();
                var data = new ByteArrayOutputStream();
                for (var index = 0; index < packets; index++) {
                    var body = new ByteArrayOutputStream();
                    // RFC 7741 section 4.2: X, S on the first packet, PID 0; I with a 15-bit picture id (M set)
                    body.write(index == 0 ? 0x90 : 0x80);
                    body.write(0x80);
                    body.write(0x80 | id >>> 8);
                    body.write(id & 0xFF);
                    var payloadStart = body.size();
                    if (index == 0) {
                        // RFC 6386 section 9.1: the low bit of the frame tag is 0 for a key frame
                        body.write(key ? 0x10 : 0x11);
                    }
                    var filler = 1 + random.nextInt(40);
                    for (var b = 0; b < filler; b++) {
                        body.write((frame * 31 + index * 7 + b) & 0xFF);
                    }
                    var bytes = body.toByteArray();
                    data.write(bytes, payloadStart, bytes.length - payloadStart);
                    var number = sequence++;
                    numbers.add(number);
                    var packet = TestPackets.packet(96, index == packets - 1, (int) (number & 0xFFFF),
                            (timestamp + frame * 3000L) & 0xFFFFFFFFL, ByteBuffer.wrap(bytes));
                    var sent = start + frame * 33_000_000L;
                    packetOf.put(number, new Arrival(sent, -1, packet, frame));
                    if (random.nextDouble() < loss) {
                        lostOriginals.add(number);
                        continue;
                    }
                    delivered.add(number);
                    arrivals.add(new Arrival(sent + random.nextLong(0, 5_000_000L), order++, packet, frame));
                    if (random.nextInt(60) == 0) {
                        arrivals.add(new Arrival(sent + random.nextLong(0, 5_000_000L), order++, packet, frame));
                    }
                }
                frameNumbers.add(numbers);
                frameData.add(data.toByteArray());
            }
            // Late copies, up to 1.5 s after the packet was sent, of packets of frames released whatever else is
            // lost: every frame from the last key frame up to them complete without a retransmission
            var chainComplete = false;
            for (var frame = 0; frame < frames; frame++) {
                var complete = delivered.containsAll(frameNumbers.get(frame));
                chainComplete = frame % gop == 0 ? complete : chainComplete && complete;
                if (!chainComplete) {
                    continue;
                }
                for (var number : frameNumbers.get(frame)) {
                    if (random.nextInt(40) == 0) {
                        var sent = start + frame * 33_000_000L;
                        arrivals.add(new Arrival(sent + random.nextLong(5_000_000L, 1_500_000_000L), order++,
                                packetOf.get(number).packet, frame));
                    }
                }
            }
            var released = new ArrayList<Integer>();
            var releasedFrames = new HashSet<Integer>();
            // The copies Parley took as new packets, a known divergence
            var uncounted = 0L;
            var events = new ArrayList<Event>();
            var inserts = 0L;
            var end = start + frames * 33_000_000L + 5_000_000_000L;
            for (var t = start; t <= end; t += 1_000_000L) {
                now.set(t);
                while (!arrivals.isEmpty() && arrivals.peek().arrival <= t) {
                    var arrival = arrivals.poll();
                    var number = unwrap(arrival.packet.sequence());
                    trace.op("insert " + number + " of frame " + arrival.frame + " at " + t);
                    var copy = received.contains(number);
                    events.add(new Event(t, number, copy));
                    inserts++;
                    var discardedBefore = assembler.statistics().packetsDiscarded();
                    assembler.insert(arrival.packet, t);
                    received.add(number);
                    // VideoAssemblerStatistics: a duplicate is discarded, whatever became of the first copy
                    var discarded = assembler.statistics().packetsDiscarded() - discardedBefore;
                    var frameReleased = releasedFrames.contains(arrival.frame);
                    var assembled = copy && !frameReleased
                            && received.containsAll(frameNumbers.get(arrival.frame));
                    var state = !copy ? "" : frameReleased ? " (a copy, its frame released)"
                            : assembled ? " (a copy, its frame assembled and not handed out)"
                            : " (a copy, its frame not assembled)";
                    var property = "packets discarded by the insert of " + number + " of frame " + arrival.frame
                            + state;
                    if (assembled && discarded == 0) {
                        // Known: a copy of a packet of a frame assembled and held (for its references, or its wait)
                        // is taken as a new packet; the model takes Parley's count
                        trace.diverged(property + ": model 1, Parley 0");
                        uncounted++;
                    } else {
                        trace.same(property, copy ? 1L : 0L, discarded);
                    }
                    if (retransmitted.contains(number)) {
                        delivered.add(number);
                    }
                }
                java.util.Optional<EncodedFrame> frame;
                do {
                    events.add(new Event(t, Event.POLL, false));
                    frame = assembler.poll();
                    if (frame.isPresent()) {
                        var data = frame.get().data().duplicate();
                        var bytes = new byte[data.remaining()];
                        data.get(bytes);
                        var index = frameIndexOf(frameData, bytes, released);
                        trace.op("released frame " + index + " at " + t);
                        released.add(index);
                        releasedFrames.add(index);
                    }
                } while (frame.isPresent());
            }
            // The model: each group of pictures up to its first incomplete frame
            var expected = new ArrayList<Integer>();
            var decodable = new boolean[frames];
            var chain = false;
            for (var frame = 0; frame < frames; frame++) {
                var complete = delivered.containsAll(frameNumbers.get(frame));
                if (frame % gop == 0) {
                    chain = complete;
                } else {
                    chain = chain && complete;
                }
                decodable[frame] = chain;
                if (chain) {
                    expected.add(frame);
                }
            }
            trace.same("frames released", expected, released);
            var model = simulate(events, frameNumbers, decodable, gop, budget, nack);
            trace.same("NACKs of numbers already received", List.of(), List.copyOf(nackedReceived));
            trace.same("NACKs of each number (ticks)", model.nacks, new TreeMap<>(nacked));
            trace.same("key frame requests (ticks; the model's for the drops of frames " + model.askedBy + ")",
                    model.keyFrames, List.copyOf(keyFrameRequests));
            for (var decision = 0; decision < model.recoveries; decision++) {
                trace.differs("video-keyframe-after-recovery");
            }
            var statistics = assembler.statistics();
            var complete = 0L;
            var keyReleased = 0L;
            for (var frame = 0; frame < frames; frame++) {
                if (delivered.containsAll(frameNumbers.get(frame))) {
                    complete++;
                }
            }
            for (var frame : expected) {
                if (frame % gop == 0) {
                    keyReleased++;
                }
            }
            var nackCount = 0L;
            for (var ticks : model.nacks.values()) {
                nackCount += ticks.size();
            }
            trace.same("packets received", inserts, statistics.packetsReceived());
            trace.same("packets discarded (copies of numbers already inserted)", inserts - received.size() - uncounted,
                    statistics.packetsDiscarded());
            trace.same("packets recovered (first inserted after their first NACK)", model.recovered,
                    statistics.packetsRecovered());
            trace.same("packets lost (given up)", model.givenUp, statistics.packetsLost());
            trace.same("NACK count", nackCount, statistics.nackCount());
            trace.same("key frame requests", (long) model.keyFrames.size(), statistics.keyFrameRequests());
            trace.same("frames received (complete)", complete, statistics.framesReceived());
            trace.same("frames dropped (complete, undecodable)", complete - expected.size(),
                    statistics.framesDropped());
            trace.same("frames handed out", (long) expected.size(), statistics.jitterBufferEmittedCount());
            trace.same("key frames released", keyReleased, statistics.keyFramesReleased());
            assembler.close();
        }

        /// What the model expects of the feedback: the NACK ticks of each number, the key frame request ticks, the
        /// drops the reading `video-keyframe-after-recovery` decided, the numbers first inserted after their first
        /// NACK, and the numbers given up.
        private record Feedback(TreeMap<Long, List<Long>> nacks, List<Long> keyFrames, List<List<Integer>> askedBy,
                                int recoveries, long recovered, long givenUp) {
        }

        /// Replays the events through the documented timers of the assembler.
        private static Feedback simulate(List<Event> events, List<List<Long>> frameNumbers, boolean[] decodable,
                                         int gop, long budget, boolean nack) {
            var frameOf = new HashMap<Long, Integer>();
            for (var frame = 0; frame < frameNumbers.size(); frame++) {
                for (var number : frameNumbers.get(frame)) {
                    frameOf.put(number, frame);
                }
            }
            var arrivedOf = new int[frameNumbers.size()];
            var completed = new long[frameNumbers.size()];
            java.util.Arrays.fill(completed, Long.MIN_VALUE);
            var expired = new boolean[frameNumbers.size()];
            var received = new HashSet<Long>();
            // Missing number -> {since, last request, requests}
            var missing = new TreeMap<Long, long[]>();
            var nacks = new TreeMap<Long, List<Long>>();
            var keyFrames = new ArrayList<Long>();
            var lowest = Long.MAX_VALUE;
            var highest = Long.MIN_VALUE;
            var needed = false;
            var lastRequest = Long.MIN_VALUE;
            var askedBy = new ArrayList<List<Integer>>();
            var asking = new ArrayList<Integer>();
            var recoveries = 0;
            var recoveredPackets = 0L;
            var givenUp = 0L;
            for (var event : events) {
                var tick = event.tick;
                if (event.number != Event.POLL) {
                    if (event.duplicate) {
                        // A duplicate is dropped before the timers run
                        continue;
                    }
                    var number = event.number;
                    received.add(number);
                    missing.remove(number);
                    if (nacks.containsKey(number)) {
                        recoveredPackets++;
                    }
                    if (highest != Long.MIN_VALUE) {
                        for (var gap = highest + 1; gap < number; gap++) {
                            if (!received.contains(gap)) {
                                missing.put(gap, new long[]{tick, Long.MIN_VALUE, 0});
                            }
                        }
                        for (var gap = number + 1; gap < lowest; gap++) {
                            if (!received.contains(gap)) {
                                missing.put(gap, new long[]{tick, Long.MIN_VALUE, 0});
                            }
                        }
                    }
                    lowest = Math.min(lowest, number);
                    highest = Math.max(highest, number);
                    var frame = frameOf.get(number);
                    if (++arrivedOf[frame] == frameNumbers.get(frame).size()) {
                        completed[frame] = tick;
                    }
                }
                // The timers: NACKs and give-ups, then the frames that waited their budget out
                for (var iterator = missing.entrySet().iterator(); iterator.hasNext(); ) {
                    var entry = iterator.next();
                    var state = entry.getValue();
                    if (tick - state[0] > budget
                            || state[2] >= MAX_NACKS && tick - state[1] > INITIAL_RTT_NANOS) {
                        iterator.remove();
                        givenUp++;
                        continue;
                    }
                    if (nack && state[2] < MAX_NACKS
                            && (state[1] == Long.MIN_VALUE || tick - state[1] >= INITIAL_RTT_NANOS)) {
                        state[1] = tick;
                        state[2]++;
                        nacks.computeIfAbsent(entry.getKey(), _ -> new ArrayList<>()).add(tick);
                    }
                }
                for (var frame = 0; frame < frameNumbers.size(); frame++) {
                    if (decodable[frame] || expired[frame] || completed[frame] == Long.MIN_VALUE) {
                        continue;
                    }
                    // VideoFrameAssembler (Loss): a frame whose reference (the previous picture of a delta frame)
                    // is complete and held is not dropped while it is, the reference's release or drop deciding
                    // it; any other complete frame that cannot be decoded is dropped once it waited the budget
                    var reference = frame % gop == 0 ? -1 : frame - 1;
                    var heldByReference = reference >= 0 && completed[reference] != Long.MIN_VALUE
                            && !expired[reference] && !decodable[reference];
                    if (heldByReference || tick - completed[frame] <= budget) {
                        continue;
                    }
                    expired[frame] = true;
                    var recovered = false;
                    for (var newer = frame + 1; newer < frameNumbers.size(); newer++) {
                        if (newer % gop == 0 && completed[newer] != Long.MIN_VALUE) {
                            recovered = true;
                            break;
                        }
                    }
                    if (recovered) {
                        recoveries++;
                    } else {
                        needed = true;
                        asking.add(frame);
                    }
                }
                if (needed && (lastRequest == Long.MIN_VALUE || tick - lastRequest >= KEY_FRAME_INTERVAL_NANOS)) {
                    needed = false;
                    lastRequest = tick;
                    keyFrames.add(tick);
                    askedBy.add(List.copyOf(asking));
                    asking.clear();
                }
            }
            return new Feedback(nacks, keyFrames, askedBy, recoveries, recoveredPackets, givenUp);
        }

        /// {@return the index of the frame whose payload is `bytes`, or `-1` (a payload no frame had)}
        private static int frameIndexOf(List<byte[]> frameData, byte[] bytes, List<Integer> released) {
            var from = released.isEmpty() ? 0 : released.getLast() + 1;
            for (var index = from; index < frameData.size(); index++) {
                if (java.util.Arrays.equals(frameData.get(index), bytes)) {
                    return index;
                }
            }
            for (var index = 0; index < frameData.size(); index++) {
                if (java.util.Arrays.equals(frameData.get(index), bytes)) {
                    return index;
                }
            }
            return -1;
        }
    }
}
