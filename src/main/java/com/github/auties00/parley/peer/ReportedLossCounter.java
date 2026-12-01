package com.github.auties00.parley.peer;

import com.github.auties00.parley.cc.ReportedLoss;
import com.github.auties00.parley.rtp.SequenceUnwrapper;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;

import java.util.HashMap;
import java.util.Map;

/// Counts, for each SSRC this side sends, the losses the RFC 8888 feedback of the peer reports: the sequence numbers a
/// report said were not received, once each however many overlapping reports repeat them, and those among them a
/// later report said were received.
///
/// Each SSRC keeps the state of its last [#WINDOW] sequence numbers, so a report about an older one is ignored, and at
/// most [#MAX_SSRCS] SSRCs are counted, so a peer cannot grow the state by reporting invented ones. Safe for use from
/// any thread.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
final class ReportedLossCounter {
    /// The sequence numbers whose state each SSRC keeps: the window of the generator's reports, so a report repeating
    /// a number it already covered still finds it.
    static final int WINDOW = 1 << 14;
    /// The most SSRCs counted at once.
    static final int MAX_SSRCS = 1024;

    /// A sequence number no report covered.
    private static final byte UNKNOWN = 0;
    /// A sequence number a report said was not received.
    private static final byte LOST = 1;
    /// A sequence number a report said was received.
    private static final byte RECEIVED = 2;

    /// Guards every field.
    private final Object lock = new Object();
    /// The state of each SSRC; guarded by [#lock].
    private final Map<Long, Source> sources = new HashMap<>();

    /// The report state of one SSRC.
    private static final class Source {
        /// The unwrapper of the reported sequence numbers.
        final SequenceUnwrapper unwrapper = SequenceUnwrapper.forSequenceNumbers();
        /// What the reports said of each sequence number of the window, by unwrapped number modulo [#WINDOW].
        final byte[] states = new byte[WINDOW];
        /// The highest unwrapped sequence number reported, or [Long#MIN_VALUE] before any.
        long highest = Long.MIN_VALUE;
        /// The sequence numbers first reported not received.
        long lost;
        /// The sequence numbers among [#lost] a later report said were received.
        long recovered;

        /// Records what a report says of one sequence number.
        void record(long sequence, boolean received) {
            if (highest == Long.MIN_VALUE || sequence > highest) {
                var from = highest == Long.MIN_VALUE ? sequence : Math.max(highest + 1, sequence - WINDOW + 1);
                for (var cleared = from; cleared <= sequence; cleared++) {
                    states[(int) (cleared & (WINDOW - 1))] = UNKNOWN;
                }
                highest = sequence;
            } else if (highest - sequence >= WINDOW) {
                return;
            }
            var slot = (int) (sequence & (WINDOW - 1));
            var state = states[slot];
            if (received) {
                if (state == LOST) {
                    recovered++;
                }
                states[slot] = RECEIVED;
            } else if (state == UNKNOWN) {
                lost++;
                states[slot] = LOST;
            }
        }
    }

    /// Records the reports of one feedback message about the SSRCs `sent` accepts, the ones this side sends.
    void onFeedback(CongestionControlFeedback feedback, java.util.function.LongPredicate sent) {
        synchronized (lock) {
            for (var report : feedback.reports()) {
                if (!sent.test(report.ssrc())) {
                    continue;
                }
                var source = sources.get(report.ssrc());
                if (source == null) {
                    if (sources.size() >= MAX_SSRCS) {
                        continue;
                    }
                    source = new Source();
                    sources.put(report.ssrc(), source);
                }
                var metrics = report.metrics();
                for (var index = 0; index < metrics.size(); index++) {
                    var sequence = source.unwrapper.unwrap((report.beginSequence() + index) & 0xFFFF);
                    source.record(sequence, metrics.get(index).received());
                }
            }
        }
    }

    /// {@return the losses the peer's feedback reported for `ssrc`, zero before any report about it}
    ReportedLoss reportedLoss(long ssrc) {
        synchronized (lock) {
            var source = sources.get(ssrc);
            return source == null ? new ReportedLoss(0, 0)
                    : new ReportedLoss(source.lost, Math.min(source.recovered, source.lost));
        }
    }
}
