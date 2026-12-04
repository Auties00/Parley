package com.github.auties00.parley.dtls;

import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// DTLS application data records of 1,000 bytes (an SCTP data chunk): sealing and opening, in DTLS 1.2 and in DTLS
/// 1.3 with each AEAD, whose record number mask (computed for every DTLS 1.3 record sent and received) is also
/// measured alone, and the drop of a record received twice (a network duplicate or a replay).
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DtlsRecordBenchmark {
    /// The record format.
    @Param({"DTLS_1_2", "DTLS_1_3"})
    public DtlsVersion version;

    /// The AEAD, by its constant name (the enum is not public).
    @Param({"AES_128_GCM", "CHACHA20_POLY1305"})
    public String suite;

    private Aead aead;
    private RecordLayer writer;
    private RecordLayer reader;
    private Dtls13RecordCipher maskCipher;
    private byte[] payload;
    private byte[] sample;
    private byte[] replayed;
    private long epoch;

    @Setup
    public void setup() {
        aead = Aead.valueOf(suite);
        writer = new RecordLayer();
        reader = new RecordLayer();
        writer.setVersion(version);
        reader.setVersion(version);
        var random = new Random(1);
        var key = new byte[aead.keyLength()];
        random.nextBytes(key);
        if (version == DtlsVersion.DTLS_1_2) {
            epoch = 1;
            var iv = new byte[Dtls12RecordCipher.fixedIvLength(aead)];
            writer.installWrite(epoch, new Dtls12RecordCipher(aead, key, iv));
            reader.installRead(epoch, new Dtls12RecordCipher(aead, key, iv));
        } else {
            epoch = 3;
            var iv = new byte[Aead.NONCE_LENGTH];
            var sn = new byte[aead.keyLength()];
            random.nextBytes(sn);
            writer.installWrite(epoch, new Dtls13RecordCipher(aead, key, iv, sn));
            reader.installRead(epoch, new Dtls13RecordCipher(aead, key, iv, sn));
        }
        maskCipher = new Dtls13RecordCipher(aead, key, new byte[Aead.NONCE_LENGTH], key);
        payload = new byte[1000];
        random.nextBytes(payload);
        sample = new byte[Dtls13RecordCipher.MASK_SAMPLE];
        random.nextBytes(sample);
        try {
            replayed = writer.encode(RecordLayer.APPLICATION_DATA, epoch, payload, 0xFEFD).bytes();
            reader.decode(replayed, _ -> {});
        } catch (IOException exception) {
            throw new IllegalStateException(exception);
        }
    }

    /// Seals one record.
    @Benchmark
    public byte[] encrypt() throws DtlsException {
        return writer.encode(RecordLayer.APPLICATION_DATA, epoch, payload, 0xFEFD).bytes();
    }

    /// Seals one record and opens it.
    @Benchmark
    public void encryptDecrypt(Blackhole blackhole) throws IOException {
        var sealed = writer.encode(RecordLayer.APPLICATION_DATA, epoch, payload, 0xFEFD).bytes();
        reader.decode(sealed, blackhole::consume);
    }

    /// Drops a record already received, which the replay window rejects before any AEAD open.
    @Benchmark
    public void replay(Blackhole blackhole) throws IOException {
        reader.decode(replayed, blackhole::consume);
    }

    /// Computes the DTLS 1.3 record number mask of one ciphertext sample, whatever the record format.
    @Benchmark
    public int mask() throws DtlsException {
        sample[0]++;
        return maskCipher.mask(sample, 0);
    }
}
