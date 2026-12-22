package com.github.auties00.parley.sframe;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/// SFrame on one 1,200-byte frame, in place, under each cipher suite of RFC 9605: `encrypt` seals it, `decrypt` opens
/// a ciphertext after copying it back from a pristine copy (on a context without replay protection, so the same
/// ciphertext opens every time; the copy costs about as much as a 1,200-byte `arraycopy`), and `roundTrip` seals and
/// opens a fresh frame under the replay window, the path of a receiver. Run with `-prof gc`: the AES-CTR and HMAC
/// suites allocate nothing per frame, the AES-GCM suites only what the platform's GCM engine allocates at each
/// initialization.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SFrameBenchmark {
    /// The frame size, a video packet's worth.
    private static final int FRAME = 1200;

    /// The key identifier every context uses.
    private static final long KEY_ID = 1;

    @Param({"AES_128_CTR_HMAC_SHA256_80", "AES_128_CTR_HMAC_SHA256_64", "AES_128_CTR_HMAC_SHA256_32",
            "AES_128_GCM_SHA256_128", "AES_256_GCM_SHA512_128"})
    public String suite;

    private SFrameContext sender;
    private SFrameContext roundTripSender;
    private SFrameContext receiver;
    private SFrameContext openOnly;
    private ByteBuffer frame;
    private ByteBuffer roundTripFrame;
    private int headroom;
    private byte[] pristine;
    private byte[] incomingArray;
    private ByteBuffer incoming;

    @Setup
    public void setup() {
        var cipherSuite = SFrameCipherSuite.Standard.valueOf(suite);
        var key = SFrameBaseKey.of("a benchmark key of 32 bytes ....".getBytes(StandardCharsets.US_ASCII));
        sender = SFrameContext.of(cipherSuite);
        sender.addEncryptionKey(KEY_ID, key);
        roundTripSender = SFrameContext.of(cipherSuite);
        roundTripSender.addEncryptionKey(KEY_ID, key);
        receiver = SFrameContext.of(cipherSuite);
        receiver.addDecryptionKey(KEY_ID, key);
        // decryption alone, the same frame every time: no replay window, which the short-tag suites need explicitly
        openOnly = SFrameContext.builder(cipherSuite).disableReplayProtectionWithShortTag().build();
        openOnly.addDecryptionKey(KEY_ID, key);
        headroom = sender.headroom();
        frame = ByteBuffer.allocate(headroom + FRAME + sender.tailroom());
        roundTripFrame = ByteBuffer.allocate(headroom + FRAME + sender.tailroom());
        for (var index = 0; index < FRAME; index++) {
            frame.put(headroom + index, (byte) (index * 7));
            roundTripFrame.put(headroom + index, (byte) (index * 7));
        }
        var sealer = SFrameContext.of(cipherSuite);
        sealer.addEncryptionKey(KEY_ID, key);
        var scratch = ByteBuffer.allocate(frame.capacity());
        var range = sealer.encrypt(KEY_ID, scratch, headroom, FRAME);
        pristine = new byte[(int) range];
        scratch.get((int) (range >>> 32), pristine);
        incomingArray = new byte[pristine.length];
        incoming = ByteBuffer.wrap(incomingArray);
    }

    @Benchmark
    public long encrypt() {
        return sender.encrypt(KEY_ID, frame, headroom, FRAME);
    }

    @Benchmark
    public long decrypt() {
        System.arraycopy(pristine, 0, incomingArray, 0, pristine.length);
        return openOnly.decrypt(incoming, 0, pristine.length);
    }

    @Benchmark
    public long roundTrip() {
        var sealed = roundTripSender.encrypt(KEY_ID, roundTripFrame, headroom, FRAME);
        return receiver.decrypt(roundTripFrame, (int) (sealed >>> 32), (int) sealed);
    }
}
