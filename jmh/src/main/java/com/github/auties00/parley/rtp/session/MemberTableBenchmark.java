package com.github.auties00.parley.rtp.session;

import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/// The member table lookup every received RTP packet makes, with `ssrcs` remote SSRCs interleaving packet by packet,
/// as audio and video (or media and its RTX or FEC stream) do on one BUNDLE transport. With `-prof gc` the allocation
/// per operation must stay zero: the least-recently-heard order the table keeps must not make garbage.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class MemberTableBenchmark {
    @Param({"1", "2", "4", "16"})
    public int ssrcs;

    private MemberTable members;
    private long[] keys;
    private int next;
    private long now = 1_000_000_000L;

    @Setup
    public void setup() {
        members = new MemberTable(5_000_000_000L);
        keys = new long[ssrcs];
        for (var i = 0; i < ssrcs; i++) {
            keys[i] = 0x11223344L + i * 0x01000193L;
            members.heard(keys[i], now);
        }
    }

    /// Records one packet heard from the next SSRC in turn.
    @Benchmark
    public long heard() {
        var key = keys[next];
        next = next + 1 == keys.length ? 0 : next + 1;
        return members.heard(key, ++now).lastHeardNanos;
    }
}
