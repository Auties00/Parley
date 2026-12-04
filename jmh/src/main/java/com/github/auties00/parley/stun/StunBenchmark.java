package com.github.auties00.parley.stun;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// An ICE connectivity check: encoding with `MESSAGE-INTEGRITY` and `FINGERPRINT` (CRC-32), decoding (which checks
/// the fingerprint) and verifying the integrity.
///
/// `keys` is the number of distinct passwords the operations cycle through, as a mux or a server serving that many
/// sessions does: signing and verifying should cost the same with one key or a thousand.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class StunBenchmark {
    @Param({"1", "32", "1000"})
    public int keys;

    private StunMessage request;
    private StunKey[] keyring;
    private ByteBuffer encoded;
    private ByteBuffer destination;
    private StunMessage[] decoded;
    private int next;

    @Setup
    public void setup() throws StunFormatException {
        request = StunMessage.request(StunMethod.BINDING, List.of(
                new StunAttribute.Username("abcd:efgh"),
                new StunAttribute.Priority(1853824767),
                new StunAttribute.IceControlling(0x0123456789ABCDEFL),
                new StunAttribute.UseCandidate()));
        keyring = new StunKey[keys];
        decoded = new StunMessage[keys];
        for (var index = 0; index < keys; index++) {
            keyring[index] = StunKey.shortTerm("x9cml/YzichV2+XlhiMu8g8P" + index);
            decoded[index] = StunMessage.decode(request.encode(keyring[index], StunIntegrity.HMAC_SHA1, true));
        }
        encoded = request.encode(keyring[0], StunIntegrity.HMAC_SHA1, true);
        destination = ByteBuffer.allocate(256);
    }

    /// {@return the index of the next key of the cycle}
    private int nextIndex() {
        var index = next;
        next = index + 1 == keys ? 0 : index + 1;
        return index;
    }

    /// Encodes the check with integrity and fingerprint into a reused buffer.
    @Benchmark
    public int encode() {
        destination.clear();
        return request.encodeTo(destination, keyring[nextIndex()], StunIntegrity.HMAC_SHA1, true);
    }

    /// Decodes the check, verifying its fingerprint.
    @Benchmark
    public StunMessage decode() throws StunFormatException {
        return StunMessage.decode(encoded);
    }

    /// Verifies the integrity of a decoded check.
    @Benchmark
    public boolean verifyIntegrity() {
        var index = nextIndex();
        return decoded[index].verifyIntegrity(keyring[index]);
    }
}
