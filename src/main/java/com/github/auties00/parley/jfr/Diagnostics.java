package com.github.auties00.parley.jfr;

import com.github.auties00.parley.diagnostics.LogContext;

import jdk.jfr.Event;
import jdk.jfr.FlightRecorder;
import jdk.jfr.FlightRecorderListener;
import jdk.jfr.Recording;
import jdk.jfr.RecordingState;

import java.lang.ref.WeakReference;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/// Commits Parley's JFR events: the only entry point the components use, so the event classes stay private to this
/// package.
///
/// Every method returns at once when its event is not enabled in any running recording, before it formats a value;
/// a caller whose arguments cost something to compute asks the matching `...Enabled()` method first. The periodic
/// events read counters the components keep anyway, on the recorder's own thread, only while a recording enables
/// them: a component registers its counters once, and the registration holds the component weakly, so one that is
/// never closed is still collected. A periodic event counts what happened since the previous period, or since the
/// recording started for the first one.
///
/// The events, by name:
///
/// | Event | Kind | Raised when |
/// |---|---|---|
/// | `parley.PeerConnectionState` | instant | a connection, signaling, ICE connection or ICE gathering state changes |
/// | `parley.IceTransportState` | instant | an ICE agent's state changes |
/// | `parley.IceCandidatePairState` | instant | a candidate pair changes state |
/// | `parley.IceSelectedPair` | instant | an agent selects a pair |
/// | `parley.IceConsentExpired` | instant | consent on a pair expires |
/// | `parley.TurnAllocation` | duration | a TURN allocation is created, refreshed, or fails |
/// | `parley.DtlsHandshake` | duration | a DTLS handshake ends, connected or failed |
/// | `parley.SrtpErrors` | periodic, 1 s | a transport refused SRTP or SRTCP packets during the period |
/// | `parley.RtcpFeedback` | periodic, 1 s | a stream sent or received NACK, PLI or FIR messages during the period |
/// | `parley.CongestionEstimate` | instant, at most 10/s | the congestion controller changes its target |
/// | `parley.AudioPlayout` | periodic, 1 s | an audio buffer had late or discarded packets or underruns |
/// | `parley.VideoAssembly` | periodic, 1 s | a video assembler lost packets, dropped frames or froze |
/// | `parley.SctpAssociation` | instant | the SCTP association connects or closes |
/// | `parley.SctpAssociationError` | instant, at most 10/s | the association reports a non-fatal error |
/// | `parley.DataChannel` | instant | a data channel opens, starts closing, closes or reports an error |
///
/// Unless otherwise noted, passing `null` to a method of this class throws [NullPointerException].
public final class Diagnostics {
    private Diagnostics() {
    }

    /// {@return whether `event` would be committed now}
    private static boolean on(Event event) {
        return event.isEnabled();
    }

    /// Records a change of one of a peer connection's state machines.
    ///
    /// @param context the connection's context
    /// @param machine `connection`, `signaling`, `iceConnection` or `iceGathering`
    /// @param state   the new state
    public static void peerConnectionState(LogContext context, String machine, Enum<?> state) {
        var event = new Events.PeerConnectionState();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.machine = machine;
        event.state = state.name();
        event.commit();
    }

    /// Records a change of an ICE agent's state.
    ///
    /// @param context  the agent's context
    /// @param previous the previous state
    /// @param state    the new state
    public static void iceTransportState(LogContext context, Enum<?> previous, Enum<?> state) {
        var event = new Events.IceTransportState();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.previousState = previous.name();
        event.state = state.name();
        event.commit();
    }

    /// {@return whether [#iceCandidatePairState] records anything now}
    public static boolean iceCandidatePairStateEnabled() {
        return on(new Events.IceCandidatePairState());
    }

    /// Records a state change of a candidate pair.
    ///
    /// @param context   the agent's context
    /// @param local     the local candidate, as [#candidate] describes it
    /// @param remote    the remote candidate, as [#candidate] describes it
    /// @param previous  the previous state, or `null` for a pair just formed
    /// @param state     the new state
    /// @param nominated whether the pair is nominated
    public static void iceCandidatePairState(LogContext context, String local, String remote, Enum<?> previous,
                                             Enum<?> state, boolean nominated) {
        var event = new Events.IceCandidatePairState();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.localCandidate = local;
        event.remoteCandidate = remote;
        event.previousState = previous == null ? null : previous.name();
        event.state = state.name();
        event.nominated = nominated;
        event.commit();
    }

    /// {@return whether [#iceSelectedPair] records anything now}
    public static boolean iceSelectedPairEnabled() {
        return on(new Events.IceSelectedPair());
    }

    /// Records the selection of a candidate pair.
    ///
    /// @param context          the agent's context
    /// @param local            the local candidate, as [#candidate] describes it
    /// @param remote           the remote candidate, as [#candidate] describes it
    /// @param nominated        whether the pair is nominated
    /// @param roundTripTime    the last round-trip time measured on the pair, or `null` for none
    /// @param selectionChanges how many times the agent changed its selected pair
    public static void iceSelectedPair(LogContext context, String local, String remote, boolean nominated,
                                       Duration roundTripTime, long selectionChanges) {
        var event = new Events.IceSelectedPair();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.localCandidate = local;
        event.remoteCandidate = remote;
        event.nominated = nominated;
        event.roundTripTime = roundTripTime == null ? 0 : roundTripTime.toNanos();
        event.selectionChanges = selectionChanges;
        event.commit();
    }

    /// {@return whether [#iceConsentExpired] records anything now}
    public static boolean iceConsentExpiredEnabled() {
        return on(new Events.IceConsentExpired());
    }

    /// Records the expiry of consent on a pair.
    ///
    /// @param context      the agent's context
    /// @param local        the local candidate, as [#candidate] describes it
    /// @param remote       the remote candidate, as [#candidate] describes it
    /// @param silenceNanos how long the pair went without a consent response, in nanoseconds
    public static void iceConsentExpired(LogContext context, String local, String remote, long silenceNanos) {
        var event = new Events.IceConsentExpired();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.localCandidate = local;
        event.remoteCandidate = remote;
        event.silence = silenceNanos;
        event.commit();
    }

    /// {@return a candidate as the ICE events describe it: type, protocol and transport address}
    ///
    /// @param type     the candidate type, as SDP writes it
    /// @param protocol the transport protocol
    /// @param address  the address
    /// @param port     the port
    public static String candidate(String type, String protocol, String address, int port) {
        return type + " " + protocol + " " + (address.indexOf(':') >= 0 ? "[" + address + "]" : address) + ":" + port;
    }

    /// Starts recording a TURN allocation transaction.
    ///
    /// @param context   the client's context
    /// @param server    the server URI
    /// @param operation `ALLOCATE` or `REFRESH`
    /// @return the trace to end with the outcome; a trace that records nothing when the event is not enabled
    public static TurnTrace turnAllocation(LogContext context, String server, String operation) {
        var event = new Events.TurnAllocation();
        if (!event.isEnabled()) {
            return TurnTrace.DISABLED;
        }
        event.begin();
        event.context(context);
        event.server = server;
        event.operation = operation;
        return new TurnTrace(event);
    }

    /// Starts recording a DTLS handshake.
    ///
    /// @param context the transport's context
    /// @param role    the handshake role
    /// @return the trace to end with the outcome; a trace that records nothing when the event is not enabled
    public static DtlsTrace dtlsHandshake(LogContext context, Enum<?> role) {
        var event = new Events.DtlsHandshake();
        if (!event.isEnabled()) {
            return DtlsTrace.DISABLED;
        }
        event.begin();
        event.context(context);
        event.role = role.name();
        return new DtlsTrace(event);
    }

    /// Records a change of the congestion controller's target.
    ///
    /// @param context             the controller's context
    /// @param targetBitrate       the target, in bits per second
    /// @param stableTargetBitrate the stable target, in bits per second
    /// @param lossRatio           the loss ratio, from 0 to 1
    /// @param roundTripTime       the round-trip time
    public static void congestionEstimate(LogContext context, long targetBitrate, long stableTargetBitrate,
                                          double lossRatio, Duration roundTripTime) {
        var event = new Events.CongestionEstimate();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.targetBitrate = targetBitrate;
        event.stableTargetBitrate = stableTargetBitrate;
        event.lossRatio = lossRatio;
        event.roundTripTime = roundTripTime.toNanos();
        event.commit();
    }

    /// Records a state change of an SCTP association.
    ///
    /// @param context the association's context
    /// @param state   the new state
    /// @param reason  why the association closed, or `null` for a normal change
    public static void sctpAssociation(LogContext context, Enum<?> state, String reason) {
        var event = new Events.SctpAssociation();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.state = state.name();
        event.reason = reason;
        event.commit();
    }

    /// Records a non-fatal error of an SCTP association.
    ///
    /// @param context the association's context
    /// @param kind    the kind of error
    /// @param message the error's description, or `null`
    public static void sctpAssociationError(LogContext context, Object kind, String message) {
        var event = new Events.SctpAssociationError();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.kind = String.valueOf(kind);
        event.message = message;
        event.commit();
    }

    /// Records a state change or error of a data channel.
    ///
    /// @param context  the association's context
    /// @param label    the channel's label
    /// @param protocol the channel's subprotocol
    /// @param streamId the SCTP stream id, `-1` before one is assigned
    /// @param kind     `OPEN`, `CLOSING`, `CLOSED` or `ERROR`
    /// @param error    the error of an `ERROR` event, or `null`
    public static void dataChannel(LogContext context, String label, String protocol, int streamId, String kind,
                                   Throwable error) {
        var event = new Events.DataChannel();
        if (!event.shouldCommit()) {
            return;
        }
        event.context(context);
        event.label = label;
        event.protocol = protocol;
        event.streamId = streamId;
        event.event = kind;
        event.error = error == null ? null : error.getClass().getSimpleName() + ": " + error.getMessage();
        event.commit();
    }

    /// Registers the SRTP failure counters of a transport for `parley.SrtpErrors`.
    ///
    /// @param owner   the transport, held weakly
    /// @param context the transport's context
    /// @param reader  fills its array with the cumulative authentication failures, replayed, malformed and unkeyed
    ///                packets, in that order; it must not hold `owner` strongly
    /// @param <T>     the type of the owner
    /// @return the registration, to close with the owner
    public static <T> Registration srtpErrors(T owner, LogContext context, CounterReader<? super T> reader) {
        return Periodic.SRTP.register(new CounterSource<>(owner, context, reader, 4, (source, delta) -> {
            var event = new Events.SrtpErrors();
            event.context(source);
            event.authenticationFailures = delta[0];
            event.replayedPackets = delta[1];
            event.malformedPackets = delta[2];
            event.unkeyedPackets = delta[3];
            event.commit();
        }));
    }

    /// Registers the playout counters of an audio buffer for `parley.AudioPlayout`.
    ///
    /// @param owner   the buffer, held weakly
    /// @param context the buffer's context
    /// @param reader  fills its array with the cumulative late packets, discarded packets, concealment events and
    ///                concealed samples, in that order; it must not hold `owner` strongly
    /// @param <T>     the type of the owner
    /// @return the registration, to close with the owner
    public static <T> Registration audioPlayout(T owner, LogContext context, CounterReader<? super T> reader) {
        return Periodic.AUDIO.register(new CounterSource<>(owner, context, reader, 4, (source, delta) -> {
            var event = new Events.AudioPlayout();
            event.context(source);
            event.packetsLate = delta[0];
            event.packetsDiscarded = delta[1];
            event.concealmentEvents = delta[2];
            event.concealedSamples = delta[3];
            event.commit();
        }));
    }

    /// Registers the assembly counters of a video assembler for `parley.VideoAssembly`.
    ///
    /// @param owner   the assembler, held weakly
    /// @param context the assembler's context
    /// @param reader  fills its array with the cumulative lost packets, discarded packets, dropped frames, freezes
    ///                and key frame requests, in that order; it must not hold `owner` strongly
    /// @param <T>     the type of the owner
    /// @return the registration, to close with the owner
    public static <T> Registration videoAssembly(T owner, LogContext context, CounterReader<? super T> reader) {
        return Periodic.VIDEO.register(new CounterSource<>(owner, context, reader, 5, (source, delta) -> {
            var event = new Events.VideoAssembly();
            event.context(source);
            event.packetsLost = delta[0];
            event.packetsDiscarded = delta[1];
            event.framesDropped = delta[2];
            event.freezes = delta[3];
            event.keyFrameRequests = delta[4];
            event.commit();
        }));
    }

    /// Registers the RTCP feedback counters of an RTP session's streams for `parley.RtcpFeedback`.
    ///
    /// @param owner   the session, held weakly
    /// @param context the session's context
    /// @param reader  returns the cumulative counters of every current stream; it must not hold `owner` strongly
    /// @param <T>     the type of the owner
    /// @return the registration, to close with the owner
    public static <T> Registration rtcpFeedback(T owner, LogContext context,
                                                Function<? super T, List<StreamFeedback>> reader) {
        return Periodic.FEEDBACK.register(new FeedbackSource<>(owner, context, reader));
    }

    /// Reads a component's cumulative counters into an array.
    ///
    /// @param <T> the type of the component
    @FunctionalInterface
    public interface CounterReader<T> {
        /// Fills `counters` with the cumulative counters of `owner`.
        ///
        /// @param owner    the component
        /// @param counters the array to fill, as long as the registration documents
        void read(T owner, long[] counters);
    }

    /// The cumulative RTCP feedback counters of one stream.
    ///
    /// @param ssrc     the stream's synchronization source
    /// @param mid      the stream's media section, or `null`
    /// @param received `true` for a stream this side sends, whose feedback it receives; `false` for a stream it
    ///                 receives, whose feedback it sends
    /// @param nacks    the NACK messages
    /// @param plis     the PLI messages
    /// @param firs     the FIR messages
    public record StreamFeedback(long ssrc, String mid, boolean received, long nacks, long plis, long firs) {
    }

    /// The registration of a component's counters, which ends when closed.
    public static final class Registration implements AutoCloseable {
        /// The registration of nothing.
        static final Registration NONE = new Registration(null, null);

        /// The set the source is in, or `null`.
        private final Periodic periodic;
        /// The registered source, or `null`.
        private final Source<?> source;

        private Registration(Periodic periodic, Source<?> source) {
            this.periodic = periodic;
            this.source = source;
        }

        /// Ends the registration: the component's counters are read a last time, so what moved since the last
        /// period is still reported, and are not read again. Idempotent.
        @Override
        public void close() {
            if (periodic != null && periodic.sources.remove(source)) {
                try {
                    source.sample();
                } catch (RuntimeException exception) {
                    // A reader that fails on close only loses the counts of the last period.
                }
            }
        }
    }

    /// The trace of a TURN allocation transaction, which records one `parley.TurnAllocation` event when it ends.
    public static final class TurnTrace {
        /// A trace that records nothing.
        static final TurnTrace DISABLED = new TurnTrace(null);

        /// The event, or `null` when disabled.
        private final Events.TurnAllocation event;

        private TurnTrace(Events.TurnAllocation event) {
            this.event = event;
        }

        /// Ends the trace with a success.
        ///
        /// @param lifetime the lifetime the server granted
        /// @param relayed  the relayed address, or `null` for a refresh
        public void succeeded(Duration lifetime, Object relayed) {
            if (event == null) {
                return;
            }
            event.end();
            if (event.shouldCommit()) {
                event.outcome = "SUCCEEDED";
                event.lifetime = lifetime.toSeconds();
                event.relayedAddress = relayed == null ? null : relayed.toString();
                event.commit();
            }
        }

        /// Ends the trace with a failure.
        ///
        /// @param errorCode the STUN error code, or `0` when the server sent none
        /// @param failure   why the operation failed
        public void failed(int errorCode, Throwable failure) {
            if (event == null) {
                return;
            }
            event.end();
            if (event.shouldCommit()) {
                event.outcome = "FAILED";
                event.errorCode = errorCode;
                event.failure = failure.getClass().getSimpleName() + ": " + failure.getMessage();
                event.commit();
            }
        }

        /// Ends the trace with the expiry of the allocation: refreshes stopped working before the lifetime ran out.
        ///
        /// @param failure why, or `null` when the server reported the allocation gone
        public void expired(Throwable failure) {
            if (event == null) {
                return;
            }
            event.end();
            if (event.shouldCommit()) {
                event.operation = "EXPIRED";
                event.outcome = "FAILED";
                event.failure = failure == null ? null
                        : failure.getClass().getSimpleName() + ": " + failure.getMessage();
                event.commit();
            }
        }
    }

    /// The trace of a DTLS handshake, which records one `parley.DtlsHandshake` event when it ends.
    public static final class DtlsTrace {
        /// A trace that records nothing.
        static final DtlsTrace DISABLED = new DtlsTrace(null);

        /// The event, or `null` when disabled.
        private final Events.DtlsHandshake event;

        private DtlsTrace(Events.DtlsHandshake event) {
            this.event = event;
        }

        /// Ends the trace with an established connection.
        ///
        /// @param version     the negotiated version
        /// @param cipherSuite the negotiated cipher suite
        /// @param srtpProfile the negotiated SRTP profile, or `null` for none
        public void connected(Object version, Object cipherSuite, Object srtpProfile) {
            if (event == null) {
                return;
            }
            event.end();
            if (event.shouldCommit()) {
                event.outcome = "CONNECTED";
                event.version = String.valueOf(version);
                event.cipherSuite = String.valueOf(cipherSuite);
                event.srtpProfile = srtpProfile == null ? null : srtpProfile.toString();
                event.commit();
            }
        }

        /// Ends the trace with a failure.
        ///
        /// @param version     the negotiated version, or `null` when none was
        /// @param alert       the alert that ended the handshake, or `null`
        /// @param remoteAlert whether the peer sent the alert
        /// @param failure     why the handshake failed
        public void failed(Object version, Object alert, boolean remoteAlert, Throwable failure) {
            if (event == null) {
                return;
            }
            event.end();
            if (event.shouldCommit()) {
                event.outcome = "FAILED";
                event.version = version == null ? null : version.toString();
                event.alert = alert == null ? null : alert.toString();
                event.remoteAlert = remoteAlert;
                event.failure = failure.getMessage();
                event.commit();
            }
        }
    }

    /// A component whose counters a periodic event reads.
    ///
    /// The recorder's periodic thread samples it, and a thread starting a recording takes its baseline; both hold
    /// the source's monitor.
    private abstract static class Source<T> {
        /// The component.
        private final WeakReference<T> owner;
        /// The component's context.
        final LogContext context;

        Source(T owner, LogContext context) {
            this.owner = new WeakReference<>(Objects.requireNonNull(owner, "owner cannot be null"));
            this.context = Objects.requireNonNull(context, "context cannot be null");
        }

        /// Reads the component and commits its events; returns `false` once the component was collected.
        final synchronized boolean sample() {
            var target = owner.get();
            if (target == null) {
                return false;
            }
            sample(target);
            return true;
        }

        /// Takes the component's counters as the baseline of the next period, committing nothing; returns `false`
        /// once the component was collected.
        final synchronized boolean rebaseline() {
            var target = owner.get();
            if (target == null) {
                return false;
            }
            rebaseline(target);
            return true;
        }

        /// {@return whether the component was collected}
        final boolean collected() {
            return owner.refersTo(null);
        }

        /// Reads `target` and commits its events.
        abstract void sample(T target);

        /// Reads `target` into the baseline.
        abstract void rebaseline(T target);
    }

    /// A component whose counters are an array, committed as one event when any moved since the last period.
    private static final class CounterSource<T> extends Source<T> {
        /// The reader of the counters.
        private final CounterReader<? super T> reader;
        /// The commit of one period's differences.
        private final Committer committer;
        /// The counters of the last period.
        private final long[] last;
        /// The counters of this period.
        private final long[] current;
        /// The differences.
        private final long[] delta;

        CounterSource(T owner, LogContext context, CounterReader<? super T> reader, int size, Committer committer) {
            super(owner, context);
            this.reader = Objects.requireNonNull(reader, "reader cannot be null");
            this.committer = committer;
            this.last = new long[size];
            this.current = new long[size];
            this.delta = new long[size];
        }

        @Override
        void sample(T target) {
            reader.read(target, current);
            var moved = false;
            for (var index = 0; index < current.length; index++) {
                delta[index] = Math.max(0, current[index] - last[index]);
                moved |= delta[index] != 0;
                last[index] = current[index];
            }
            if (moved) {
                committer.commit(context, delta);
            }
        }

        @Override
        void rebaseline(T target) {
            reader.read(target, last);
        }
    }

    /// Commits the differences of one period.
    @FunctionalInterface
    private interface Committer {
        /// Commits `delta`, the differences of one period, under `context`.
        void commit(LogContext context, long[] delta);
    }

    /// An RTP session whose streams' feedback counters are committed one event per stream that moved.
    private static final class FeedbackSource<T> extends Source<T> {
        /// The reader of the streams.
        private final Function<? super T, List<StreamFeedback>> reader;
        /// The counters of the last period, by direction and source.
        private Map<Long, StreamFeedback> last = new HashMap<>();

        FeedbackSource(T owner, LogContext context, Function<? super T, List<StreamFeedback>> reader) {
            super(owner, context);
            this.reader = Objects.requireNonNull(reader, "reader cannot be null");
        }

        @Override
        void sample(T target) {
            var next = read(target);
            for (var entry : next.entrySet()) {
                var stream = entry.getValue();
                var previous = last.get(entry.getKey());
                var nacks = stream.nacks() - (previous == null ? 0 : previous.nacks());
                var plis = stream.plis() - (previous == null ? 0 : previous.plis());
                var firs = stream.firs() - (previous == null ? 0 : previous.firs());
                if (nacks <= 0 && plis <= 0 && firs <= 0) {
                    continue;
                }
                var event = new Events.RtcpFeedback();
                event.context(stream.mid() == null ? context : context.withMid(stream.mid()));
                event.ssrc = stream.ssrc() & 0xFFFFFFFFL;
                event.direction = stream.received() ? "received" : "sent";
                event.nacks = Math.max(0, nacks);
                event.plis = Math.max(0, plis);
                event.firs = Math.max(0, firs);
                event.commit();
            }
            last = next;
        }

        @Override
        void rebaseline(T target) {
            last = read(target);
        }

        /// {@return the counters of `target`'s streams, keyed by direction and source}
        private Map<Long, StreamFeedback> read(T target) {
            var result = new HashMap<Long, StreamFeedback>();
            for (var stream : reader.apply(target)) {
                result.put((stream.received() ? 1L << 32 : 0) | (stream.ssrc() & 0xFFFFFFFFL), stream);
            }
            return result;
        }
    }

    /// The components a periodic event reads, with the hook the recorder calls once per period.
    ///
    /// When a recording starts while no other runs, every component's counters become the baseline, so the first
    /// period a recording holds counts only what happened in it, not what happened before it started. When one
    /// starts while others run, every component is sampled instead, so the running recordings keep the counts of
    /// their current period; the new recording can then also receive those counts.
    private static final class Periodic {
        /// The transports of `parley.SrtpErrors`.
        static final Periodic SRTP = new Periodic(Events.SrtpErrors.class);
        /// The sessions of `parley.RtcpFeedback`.
        static final Periodic FEEDBACK = new Periodic(Events.RtcpFeedback.class);
        /// The buffers of `parley.AudioPlayout`.
        static final Periodic AUDIO = new Periodic(Events.AudioPlayout.class);
        /// The assemblers of `parley.VideoAssembly`.
        static final Periodic VIDEO = new Periodic(Events.VideoAssembly.class);
        /// How many registrations pass between two sweeps of the collected components.
        private static final int SWEEP_INTERVAL = 64;

        static {
            try {
                FlightRecorder.addListener(new FlightRecorderListener() {
                    @Override
                    public void recordingStateChanged(Recording recording) {
                        if (recording.getState() == RecordingState.RUNNING) {
                            var running = runningRecordings();
                            for (var periodic : List.of(SRTP, FEEDBACK, AUDIO, VIDEO)) {
                                switch (periodic.startedSinceBaseline(running)) {
                                    case NONE -> {
                                    }
                                    case ALONE -> periodic.rebaseline();
                                    case BESIDE_OTHERS -> periodic.sample();
                                }
                            }
                        }
                    }
                });
            } catch (RuntimeException | LinkageError exception) {
                // Without the listener the first period of a recording also counts what came before it.
            }
        }

        /// The registered components.
        final Set<Source<?>> sources = ConcurrentHashMap.newKeySet();
        /// The registrations made, which schedule the sweeps.
        private final AtomicLong registrations = new AtomicLong();
        /// Whether the recorder accepted the hook.
        private final boolean hooked;
        /// The ids of the running recordings the sources were last rebaselined for; guarded by `this`.
        private Set<Long> baselineRecordings = Set.of();

        Periodic(Class<? extends Event> type) {
            var accepted = true;
            try {
                FlightRecorder.addPeriodicEvent(type, this::run);
            } catch (RuntimeException | LinkageError exception) {
                accepted = false;
            }
            this.hooked = accepted;
            if (accepted && FlightRecorder.isInitialized()) {
                // A recording already running holds the sources from their registration: the first run samples them.
                baselineRecordings = runningRecordings();
            }
        }

        /// Registers a source, unless the recorder is unavailable; every [#SWEEP_INTERVAL] registrations, first
        /// drops the components that were collected without being closed, which the hook only drops while a
        /// recording runs.
        Registration register(Source<?> source) {
            if (!hooked) {
                return Registration.NONE;
            }
            if (registrations.incrementAndGet() % SWEEP_INTERVAL == 0) {
                sources.removeIf(Source::collected);
            }
            sources.add(source);
            return new Registration(this, source);
        }

        /// Reads every registered source, dropping the collected ones and those whose reader failed.
        ///
        /// The recorder can run this hook for a recording that just started before it tells the listeners of the
        /// start, so the first run after a start of a recording while no other runs takes the baselines instead,
        /// whichever of the two comes first.
        private void run() {
            if (startedSinceBaseline(runningRecordings()) == Start.ALONE) {
                rebaseline();
                return;
            }
            sample();
        }

        /// Reads every registered source and commits its events, dropping the collected ones and those whose
        /// reader failed.
        private void sample() {
            for (var source : sources) {
                boolean alive;
                try {
                    alive = source.sample();
                } catch (RuntimeException exception) {
                    alive = false;
                }
                if (!alive) {
                    sources.remove(source);
                }
            }
        }

        /// Records `running` as the recordings the baselines are taken for; returns whether one of them started
        /// since the last baseline, and whether a recording already running then still runs.
        private synchronized Start startedSinceBaseline(Set<Long> running) {
            var previous = baselineRecordings;
            baselineRecordings = running;
            if (previous.containsAll(running)) {
                return Start.NONE;
            }
            for (var id : previous) {
                if (running.contains(id)) {
                    return Start.BESIDE_OTHERS;
                }
            }
            return Start.ALONE;
        }

        /// How the running recordings changed since the last baseline.
        private enum Start {
            /// No recording started.
            NONE,
            /// A recording started and none of the recordings running before it still runs.
            ALONE,
            /// A recording started while one running before it still runs.
            BESIDE_OTHERS
        }

        /// {@return the ids of the running recordings, empty when the recorder cannot list them}
        private static Set<Long> runningRecordings() {
            try {
                var recordings = FlightRecorder.getFlightRecorder().getRecordings();
                var running = new HashSet<Long>(recordings.size() * 2);
                for (var recording : recordings) {
                    if (recording.getState() == RecordingState.RUNNING) {
                        running.add(recording.getId());
                    }
                }
                return running;
            } catch (RuntimeException exception) {
                return Set.of();
            }
        }

        /// Takes every registered source's counters as its baseline.
        private void rebaseline() {
            for (var source : sources) {
                boolean alive;
                try {
                    alive = source.rebaseline();
                } catch (RuntimeException exception) {
                    alive = false;
                }
                if (!alive) {
                    sources.remove(source);
                }
            }
        }
    }
}
