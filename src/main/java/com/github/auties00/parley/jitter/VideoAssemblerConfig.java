package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;

/// The settings of a [VideoFrameAssembler].
///
/// @param clock                     the clock that times waits and arrivals; arrivals passed to the assembler must
///                                  come from it
/// @param retransmissions           whether to ask for lost packets with NACKs (the stream negotiated `nack`)
/// @param initialRtt                the round-trip time assumed until [VideoFrameAssembler#updateRtt(Duration)] tells
///                                  the measured one, positive, at most one day
/// @param minimumWait               the shortest time a frame waits for missing packets before the assembler gives
///                                  them up, at least zero
/// @param maximumWait               the longest such wait, at least `minimumWait`, at most one day; the wait is
///                                  three round-trip times within these bounds
/// @param keyFrameRequestInterval   the shortest time between two key frame requests, positive, at most one day
/// @param maxRetransmissionRequests the most NACKs sent for one packet, positive
/// @param maxPackets                the most packets held at once; beyond it, beyond that many times
///                                  [#BYTES_PER_PACKET] bytes, or beyond a span of 16384 sequence numbers, the
///                                  oldest are dropped and a key frame is requested; also the most complete frames
///                                  held waiting for release, and of released frames (or that many times
///                                  [#BYTES_PER_PACKET] bytes of them, or the bytes of a 50 Mbit/s stream held for
///                                  as long as the newest frame is, up to 4 s, when more) held waiting for their
///                                  hand-out time, beyond which the oldest are dropped the same way; positive
/// @param depacketizer              the header extensions the assembler's depacketizer reads
/// @param maximumPlayoutDelay       the longest a frame is held back for the minimum of a `playout-delay` header
///                                  extension the peer sends, which may ask for up to 40.95 s; at least zero, at most
///                                  one day
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/playout-delay/README.md WebRTC: Playout Delay
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
public record VideoAssemblerConfig(MonotonicClock clock, boolean retransmissions, Duration initialRtt,
                                   Duration minimumWait, Duration maximumWait, Duration keyFrameRequestInterval,
                                   int maxRetransmissionRequests, int maxPackets, DepacketizerConfig depacketizer,
                                   Duration maximumPlayoutDelay) {
    /// The bytes held per packet of `maxPackets` on average: 1500, an Ethernet MTU, which no packet sent over a
    /// path exceeds, so a peer that sends larger packets cannot make the assembler hold more than `maxPackets`
    /// packets of that size.
    public static final int BYTES_PER_PACKET = 1500;

    /// Creates settings.
    ///
    /// @param clock                     the clock
    /// @param retransmissions           whether to send NACKs
    /// @param initialRtt                the assumed round-trip time
    /// @param minimumWait               the shortest wait for missing packets
    /// @param maximumWait               the longest wait for missing packets
    /// @param keyFrameRequestInterval   the spacing of key frame requests
    /// @param maxRetransmissionRequests the NACK limit per packet
    /// @param maxPackets                the packet limit
    /// @param depacketizer              the depacketizer settings
    /// @param maximumPlayoutDelay       the cap on the peer's playout delay
    /// @throws IllegalArgumentException if a value is outside its range
    public VideoAssemblerConfig {
        Objects.requireNonNull(clock, "clock cannot be null");
        Objects.requireNonNull(initialRtt, "initialRtt cannot be null");
        Objects.requireNonNull(minimumWait, "minimumWait cannot be null");
        Objects.requireNonNull(maximumWait, "maximumWait cannot be null");
        Objects.requireNonNull(keyFrameRequestInterval, "keyFrameRequestInterval cannot be null");
        Objects.requireNonNull(depacketizer, "depacketizer cannot be null");
        Objects.requireNonNull(maximumPlayoutDelay, "maximumPlayoutDelay cannot be null");
        if (!initialRtt.isPositive() || minimumWait.isNegative() || maximumWait.compareTo(minimumWait) < 0
                || !keyFrameRequestInterval.isPositive() || maxRetransmissionRequests <= 0 || maxPackets <= 0
                || maximumPlayoutDelay.isNegative()) {
            throw new IllegalArgumentException("invalid video assembler settings");
        }
        Timeouts.checkSetting(initialRtt, "initialRtt");
        Timeouts.checkSetting(maximumWait, "maximumWait");
        Timeouts.checkSetting(keyFrameRequestInterval, "keyFrameRequestInterval");
        Timeouts.checkSetting(maximumPlayoutDelay, "maximumPlayoutDelay");
    }

    /// {@return the settings of a typical call: the system clock, NACKs on, a 100 ms initial round trip, waits of
    /// 20..500 ms, key frame requests at most every 500 ms, ten NACKs per packet, at most 2048 packets, and a peer's
    /// playout delay honoured up to 4 s, the most an application may ask for as its `jitterBufferTarget`}
    ///
    /// @spec https://www.w3.org/TR/webrtc-extensions/#dom-rtcrtpreceiver-jitterbuffertarget W3C WebRTC Extensions: jitterBufferTarget
    public static VideoAssemblerConfig defaults() {
        return new VideoAssemblerConfig(MonotonicClock.system(), true, Duration.ofMillis(100), Duration.ofMillis(20),
                Duration.ofMillis(500), Duration.ofMillis(500), 10, 2048, DepacketizerConfig.none(),
                Duration.ofSeconds(4));
    }

    /// {@return a copy with another clock}
    ///
    /// @param newClock the clock
    public VideoAssemblerConfig withClock(MonotonicClock newClock) {
        return new VideoAssemblerConfig(newClock, retransmissions, initialRtt, minimumWait, maximumWait,
                keyFrameRequestInterval, maxRetransmissionRequests, maxPackets, depacketizer, maximumPlayoutDelay);
    }

    /// {@return a copy measuring time on the clock of `runtime` when the clock is still [MonotonicClock#system()]}
    ///
    /// A clock set with [#withClock(MonotonicClock)], before or after this call, wins over the runtime's.
    ///
    /// @param runtime the runtime
    public VideoAssemblerConfig withRuntime(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return clock == MonotonicClock.system() ? withClock(runtime.clock()) : this;
    }

    /// {@return a copy with NACKs turned on or off}
    ///
    /// @param enabled whether to send NACKs
    public VideoAssemblerConfig withRetransmissions(boolean enabled) {
        return new VideoAssemblerConfig(clock, enabled, initialRtt, minimumWait, maximumWait,
                keyFrameRequestInterval, maxRetransmissionRequests, maxPackets, depacketizer, maximumPlayoutDelay);
    }

    /// {@return a copy with another wait range for missing packets}
    ///
    /// @param minimum the shortest wait
    /// @param maximum the longest wait
    /// @throws IllegalArgumentException if the range is invalid
    public VideoAssemblerConfig withWaitRange(Duration minimum, Duration maximum) {
        return new VideoAssemblerConfig(clock, retransmissions, initialRtt, minimum, maximum,
                keyFrameRequestInterval, maxRetransmissionRequests, maxPackets, depacketizer, maximumPlayoutDelay);
    }

    /// {@return a copy with other depacketizer settings}
    ///
    /// @param config the depacketizer settings
    public VideoAssemblerConfig withDepacketizer(DepacketizerConfig config) {
        return new VideoAssemblerConfig(clock, retransmissions, initialRtt, minimumWait, maximumWait,
                keyFrameRequestInterval, maxRetransmissionRequests, maxPackets, config, maximumPlayoutDelay);
    }

    /// {@return a copy with another cap on the playout delay the peer asks for}
    ///
    /// @param maximum the longest a frame is held back for the peer's `playout-delay` minimum, at least zero
    /// @throws IllegalArgumentException if `maximum` is negative
    public VideoAssemblerConfig withMaximumPlayoutDelay(Duration maximum) {
        return new VideoAssemblerConfig(clock, retransmissions, initialRtt, minimumWait, maximumWait,
                keyFrameRequestInterval, maxRetransmissionRequests, maxPackets, depacketizer, maximum);
    }
}
