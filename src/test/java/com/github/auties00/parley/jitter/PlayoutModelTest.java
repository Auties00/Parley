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
///   packets every 400 ms, RFC 7587), the model accounts for every packet inserted: it is played once as a frame, or
///   counted discarded ([AudioPlayoutStatistics#packetsDiscarded()]: late, duplicate, beyond the limit, skipped to
///   shrink the delay), and nothing else; frames play in timestamp order; the counters follow their webrtc-stats
///   definitions (as the statistics record documents them) computed from the outcomes handed out: emitted and concealed
///   samples, silent samples, concealment events as runs of consecutive missing outcomes, the samples received, the
///   delay from arrival to playout summed per sample; the jitter is RFC 3550 appendix A.8's estimate over every packet
///   inserted.
/// - **Video.** A VP8 stream with picture ids and no temporal layers, whose delta frames reference the previous
///   picture ([ReferenceFinder]'s table, as libwebrtc's VP8 reference finder does) over a network whose reordering
///   stays far below the minimum wait: the frames released are exactly, in decode order and once each, the complete
///   frames of each group of pictures up to the first one that is incomplete; each carries the payload of its packets
///   in sequence order; every NACK names a number not received yet, and every number lost between the oldest and the
///   newest received one is NACKed while retransmissions are on, and none when they are off.
@Tag("harness")
@DisplayName("Model check: jitter and playout buffers")
class PlayoutModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-playout");

    /// RFC 7587: Opus has a 48 kHz RTP clock; a 20 ms frame is 960 samples.
    private static final int OPUS_SAMPLES = 960;
    private static final long FRAME_NANOS = 20_000_000L;
    /// A 20 ms CELT fullband Opus TOC byte (RFC 6716 section 3.1, configuration 31).
    private static final byte TOC_20MS = (byte) 0xF8;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    @TestFactory
    @DisplayName("matches the models of the audio playout buffer and the video frame assembler")
    Stream<DynamicTest> playout() {
        for (var family : List.of("audio-jitter", "audio-bursts", "audio-limit", "audio-dtx")) {
            CHECK.compares(family, "each packet played once or counted discarded", "AudioPlayoutStatistics doc")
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
                    .compares(family, "NACKed numbers: missing, and every loss between the oldest and newest received",
                            "VideoFrameAssembler doc, RFC 4585 6.2.1");
        }
        var audio = Stream.of("audio-jitter", "audio-bursts", "audio-limit", "audio-dtx")
                .flatMap(family -> CHECK.family(family, 0x41554449L + family.hashCode(),
                        (seed, trace) -> new AudioRun(family, new Random(seed), trace).run()));
        var video = Stream.of("video-nack", "video-no-nack")
                .flatMap(family -> CHECK.family(family, 0x56494445L + family.hashCode(),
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
            trace.op("create " + config);
            var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), config);
            var frames = ModelCheck.operations(400 + random.nextInt(600));
            var firstSequence = random.nextInt(0x10000);
            var firstTimestamp = random.nextLong(0, 1L << 32);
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
                var marker = frame == 0 || talkspurt && !dtx && family.equals("audio-dtx");
                talkspurt = false;
                sequenceOf.add(frame);
                var packet = TestPackets.packet(111, marker, (firstSequence + sequenceOf.size() - 1) & 0xFFFF,
                        (firstTimestamp + (long) frame * OPUS_SAMPLES) & 0xFFFFFFFFL, payload);
                // A spike stays within half the maximum delay: a packet late by more than it is a discontinuity of
                // the timeline (AudioPlayoutBuffer, Discontinuities), which these families do not model
                var spike = family.equals("audio-bursts") && random.nextInt(80) == 0
                        ? random.nextLong(0, Math.min(400_000_000L, maximumDelay / 2)) : 0;
                var sent = start + frame * FRAME_NANOS;
                arrivals.add(new Arrival(sent + random.nextLong(0, jitter + 1) + spike, order++, packet, frame));
                if (random.nextInt(50) == 0) {
                    arrivals.add(new Arrival(sent + random.nextLong(0, jitter + Math.min(200_000_000L, maximumDelay / 2)), order++, packet, frame));
                }
            }
            arrivals.sort((a, b) -> a.arrival != b.arrival ? Long.compare(a.arrival, b.arrival)
                    : Integer.compare(a.order, b.order));
            var inserted = 0L;
            var arrivalOf = new HashMap<Integer, Long>();
            var unique = new HashSet<Integer>();
            var jitterModel = new Rfc3550Jitter(48_000);
            var outcomes = new ArrayList<AudioPlayout>();
            var played = new ArrayList<Integer>();
            var delaySum = 0L;
            var next = 0;
            var end = start + (long) frames * FRAME_NANOS + 3_000_000_000L;
            for (var t = start; t <= end; t += 1_000_000L) {
                now.set(t);
                while (next < arrivals.size() && arrivals.get(next).arrival <= t) {
                    var arrival = arrivals.get(next++);
                    trace.op("insert frame " + arrival.frame + " at " + t);
                    buffer.insert(arrival.packet, t);
                    inserted++;
                    unique.add(arrival.frame);
                    arrivalOf.putIfAbsent(arrival.frame, t);
                    jitterModel.onPacket(arrival.packet.timestamp(), t);
                }
                java.util.Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    var playout = outcome.get();
                    outcomes.add(playout);
                    if (playout instanceof AudioPlayout.Frame(var frame, var duration)) {
                        var data = frame.data().duplicate();
                        var last = played.isEmpty() ? -1 : played.getLast();
                        var index = data.remaining() == 2 ? dtxFrame(arrivalOf, data.get(data.position() + 1) & 0xFF,
                                last)
                                : (data.get(data.position() + 1) & 0xFF) << 8 | data.get(data.position() + 2) & 0xFF;
                        trace.op("played frame " + index + " at " + t);
                        trace.holds(arrivalOf.containsKey(index), "a played frame was inserted", () -> "frame "
                                + index);
                        trace.holds(played.isEmpty() || index > played.getLast(),
                                "frames play in timestamp order, once",
                                () -> "frame " + index + " after " + played.getLast());
                        trace.same("duration of a 20 ms frame", Duration.ofNanos(FRAME_NANOS), duration);
                        played.add(index);
                        delaySum += (t - arrivalOf.get(index)) * (duration.toNanos() * 48_000 / 1_000_000_000L);
                    }
                }
            }
            trace.op("end");
            trace.same("buffered frames at the end", false, buffer.hasBufferedFrames());
            var statistics = buffer.statistics();
            trace.same("packets received", inserted, statistics.packetsReceived());
            trace.same("packets played plus discarded", inserted, played.size() + statistics.packetsDiscarded());
            var emitted = 0L;
            var concealed = 0L;
            var silent = 0L;
            var events = 0L;
            var previousMissing = false;
            for (var outcome : outcomes) {
                var samples = outcome.duration().toNanos() * 48_000 / 1_000_000_000L;
                switch (outcome) {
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
                previousMissing = outcome instanceof AudioPlayout.Missing;
            }
            trace.same("emitted samples", emitted, statistics.jitterBufferEmittedCount());
            trace.same("concealed samples", concealed, statistics.concealedSamples());
            trace.same("silent concealed samples", silent, statistics.silentConcealedSamples());
            trace.same("concealment events", events, statistics.concealmentEvents());
            trace.same("total samples received", emitted + concealed, statistics.totalSamplesReceived());
            var removed = statistics.removedSamplesForAcceleration();
            trace.holds(removed % OPUS_SAMPLES == 0 && removed <= (long) (unique.size() - played.size()) * OPUS_SAMPLES,
                    "samples removed for acceleration are whole frames that were not played",
                    () -> removed + " samples, " + (unique.size() - played.size()) + " frames not played");
            var decelerated = statistics.insertedSamplesForDeceleration();
            var missingSamples = concealed - silent;
            trace.holds(decelerated <= missingSamples, "samples inserted for deceleration are concealed ones",
                    () -> decelerated + " of " + missingSamples);
            var jitterUnits = jitterModel.units();
            var expectedJitter = Duration.ofNanos(jitterUnits * 1_000_000_000L / 48_000);
            trace.holds(Math.abs(expectedJitter.toNanos() - statistics.jitter().toNanos()) <= 1_000_000_000L / 48_000,
                    "jitter (RFC 3550 A.8), within one timestamp unit", () -> "model " + expectedJitter + ", Parley "
                            + statistics.jitter());
            // Each frame's delay is measured at the millisecond its outcome was polled, so it may run up to one poll
            // step past the instant the buffer handed the frame out at
            var delay = statistics.jitterBufferDelay().toNanos();
            var tolerance = emitted * 1_000_000L;
            var expectedDelay = delaySum;
            trace.holds(delay <= expectedDelay + emitted * 1_000L && delay >= expectedDelay - tolerance,
                    "jitter buffer delay summed per sample", () -> "model " + expectedDelay + " (-" + tolerance
                            + "), Parley " + delay);
            buffer.close();
        }
    }

    /// {@return the DTX frame a two-byte payload whose second byte is `low` names: the first inserted after `last`}
    private static int dtxFrame(Map<Integer, Long> inserted, int low, int last) {
        var candidate = -1;
        for (var frame : inserted.keySet()) {
            if (frame > last && (frame & 0xFF) == low && (candidate < 0 || frame < candidate)) {
                candidate = frame;
            }
        }
        return candidate;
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
            // A.8: arrival in timestamp units; the RTP timestamps of the run unwrap by staying below 2^32 + frames
            var transit = arrivalNanos / 1e9 * rate - unwrap(timestamp);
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

        long units() {
            return (long) jitter;
        }
    }

    /// One video seed.
    private static final class VideoRun {
        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private final AtomicLong now = new AtomicLong(5_000_000_000L);
        /// The sequence numbers received, unwrapped, at the time of each feedback call.
        private final Set<Long> received = new HashSet<>();
        private final List<Long> nacked = Collections.synchronizedList(new ArrayList<>());
        private final AtomicLong keyFrameRequests = new AtomicLong();
        private long firstSequence;
        private ModelTrace failures;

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
            failures = trace;
            var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, new FeedbackSink() {
                @Override
                public void requestKeyFrame() {
                    keyFrameRequests.incrementAndGet();
                }

                @Override
                public void requestRetransmission(List<Integer> sequences) {
                    for (var sequence : sequences) {
                        var number = unwrap(sequence);
                        failures.holds(!received.contains(number), "a NACK names a number not received",
                                () -> "NACK of " + number);
                        nacked.add(number);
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
            var arrivals = new ArrayList<Arrival>();
            var frameNumbers = new ArrayList<List<Long>>();
            var frameData = new ArrayList<byte[]>();
            var delivered = new HashSet<Long>();
            var order = 0;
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
                    if (random.nextDouble() < loss) {
                        continue;
                    }
                    delivered.add(number);
                    var sent = start + frame * 33_000_000L;
                    arrivals.add(new Arrival(sent + random.nextLong(0, 5_000_000L), order++, packet, frame));
                    if (random.nextInt(60) == 0) {
                        arrivals.add(new Arrival(sent + random.nextLong(0, 5_000_000L), order++, packet, frame));
                    }
                }
                frameNumbers.add(numbers);
                frameData.add(data.toByteArray());
            }
            arrivals.sort((a, b) -> a.arrival != b.arrival ? Long.compare(a.arrival, b.arrival)
                    : Integer.compare(a.order, b.order));
            var released = new ArrayList<Integer>();
            var next = 0;
            var end = start + frames * 33_000_000L + 5_000_000_000L;
            for (var t = start; t <= end; t += 1_000_000L) {
                now.set(t);
                while (next < arrivals.size() && arrivals.get(next).arrival <= t) {
                    var arrival = arrivals.get(next++);
                    trace.op("insert " + unwrap(arrival.packet.sequence()) + " of frame " + arrival.frame + " at " + t);
                    assembler.insert(arrival.packet, t);
                    received.add(unwrap(arrival.packet.sequence()));
                }
                java.util.Optional<EncodedFrame> frame;
                while ((frame = assembler.poll()).isPresent()) {
                    var data = frame.get().data().duplicate();
                    var bytes = new byte[data.remaining()];
                    data.get(bytes);
                    var index = frameIndexOf(frameData, bytes, released);
                    trace.op("released frame " + index + " at " + t);
                    released.add(index);
                }
            }
            // The model: each group of pictures up to its first incomplete frame
            var expected = new ArrayList<Integer>();
            var chain = false;
            for (var frame = 0; frame < frames; frame++) {
                var complete = delivered.containsAll(frameNumbers.get(frame));
                if (frame % gop == 0) {
                    chain = complete;
                } else {
                    chain = chain && complete;
                }
                if (chain) {
                    expected.add(frame);
                }
            }
            trace.same("frames released", expected, released);
            // A number is skipped once a later one arrived and an earlier one did: one before every packet received
            // is no gap the assembler can see
            var newest = delivered.stream().mapToLong(Long::longValue).max().orElse(firstSequence);
            var oldest = delivered.stream().mapToLong(Long::longValue).min().orElse(firstSequence);
            var lost = new TreeMap<Long, Boolean>();
            for (var numbers : frameNumbers) {
                for (var number : numbers) {
                    if (!delivered.contains(number) && number < newest && number > oldest) {
                        lost.put(number, true);
                    }
                }
            }
            var asked = new HashSet<>(nacked);
            if (nack) {
                var missed = lost.keySet().stream().filter(number -> !asked.contains(number)).toList();
                trace.same("losses below the newest number never NACKed", List.of(), missed);
            } else {
                trace.same("NACKs without retransmissions", List.of(), List.copyOf(nacked));
            }
            assembler.close();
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
