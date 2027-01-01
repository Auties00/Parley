package com.github.auties00.parley.dtls;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.dtls.DtlsFuzzHandshake.Sender;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;

import static com.github.auties00.parley.dtls.HandshakeMessage.CERTIFICATE;
import static com.github.auties00.parley.dtls.HandshakeMessage.CERTIFICATE_REQUEST;
import static com.github.auties00.parley.dtls.HandshakeMessage.CERTIFICATE_VERIFY;
import static com.github.auties00.parley.dtls.HandshakeMessage.CLIENT_HELLO;
import static com.github.auties00.parley.dtls.HandshakeMessage.CLIENT_KEY_EXCHANGE;
import static com.github.auties00.parley.dtls.HandshakeMessage.ENCRYPTED_EXTENSIONS;
import static com.github.auties00.parley.dtls.HandshakeMessage.FINISHED;
import static com.github.auties00.parley.dtls.HandshakeMessage.HELLO_VERIFY_REQUEST;
import static com.github.auties00.parley.dtls.HandshakeMessage.SERVER_HELLO;
import static com.github.auties00.parley.dtls.HandshakeMessage.SERVER_HELLO_DONE;
import static com.github.auties00.parley.dtls.HandshakeMessage.SERVER_KEY_EXCHANGE;

/// The fuzz targets of the DTLS 1.2 and 1.3 receive path: the record layer, the reassembly of handshake fragments,
/// and the reader of each handshake message, in the side that receives it (`tools/fuzz/README.md`).
///
/// A handshake message target runs a whole handshake between a Parley client and a Parley server with one message
/// changed by the input ([DtlsFuzzHandshake]); its valid seed changes nothing, so the handshake completes.
class DtlsFuzzTargets {
    private static final DtlsVersion V12 = DtlsVersion.DTLS_1_2;
    private static final DtlsVersion V13 = DtlsVersion.DTLS_1_3;

    @FuzzTest
    void clientHello12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ClientHello", V12, Sender.CLIENT, CLIENT_HELLO, false, true, data);
    }

    @FuzzTest
    void helloVerifyRequest12(byte[] data) throws Exception {
        // RFC 6347 section 4.2.6: the HelloVerifyRequest and the ClientHello it answers are not in the transcript
        DtlsFuzzHandshake.run(Fuzz.start(), "HelloVerifyRequest", V12, Sender.SERVER, HELLO_VERIFY_REQUEST, true, false,
                data);
    }

    @FuzzTest
    void serverHello12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ServerHello", V12, Sender.SERVER, SERVER_HELLO, false, true, data);
    }

    @FuzzTest
    void serverCertificate12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Certificate", V12, Sender.SERVER, CERTIFICATE, false, true, data);
    }

    @FuzzTest
    void serverKeyExchange12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ServerKeyExchange", V12, Sender.SERVER, SERVER_KEY_EXCHANGE, false, true,
                data);
    }

    @FuzzTest
    void certificateRequest12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "CertificateRequest", V12, Sender.SERVER, CERTIFICATE_REQUEST, false, true,
                data);
    }

    @FuzzTest
    void serverHelloDone12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ServerHelloDone", V12, Sender.SERVER, SERVER_HELLO_DONE, false, true, data);
    }

    @FuzzTest
    void clientCertificate12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Certificate", V12, Sender.CLIENT, CERTIFICATE, false, true, data);
    }

    @FuzzTest
    void clientKeyExchange12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ClientKeyExchange", V12, Sender.CLIENT, CLIENT_KEY_EXCHANGE, false, true,
                data);
    }

    @FuzzTest
    void certificateVerify12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "CertificateVerify", V12, Sender.CLIENT, CERTIFICATE_VERIFY, false, true,
                data);
    }

    @FuzzTest
    void clientFinished12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Finished", V12, Sender.CLIENT, FINISHED, false, true, data);
    }

    @FuzzTest
    void serverFinished12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Finished", V12, Sender.SERVER, FINISHED, false, true, data);
    }

    @FuzzTest
    void clientHello13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ClientHello", V13, Sender.CLIENT, CLIENT_HELLO, false, true, data);
    }

    @FuzzTest
    void serverHello13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ServerHello", V13, Sender.SERVER, SERVER_HELLO, false, true, data);
    }

    @FuzzTest
    void encryptedExtensions13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "EncryptedExtensions", V13, Sender.SERVER, ENCRYPTED_EXTENSIONS, false, true,
                data);
    }

    @FuzzTest
    void certificateRequest13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "CertificateRequest", V13, Sender.SERVER, CERTIFICATE_REQUEST, false, true,
                data);
    }

    @FuzzTest
    void serverCertificate13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Certificate", V13, Sender.SERVER, CERTIFICATE, false, true, data);
    }

    @FuzzTest
    void serverCertificateVerify13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "CertificateVerify", V13, Sender.SERVER, CERTIFICATE_VERIFY, false, true,
                data);
    }

    @FuzzTest
    void serverFinished13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Finished", V13, Sender.SERVER, FINISHED, false, true, data);
    }

    @FuzzTest
    void clientCertificate13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Certificate", V13, Sender.CLIENT, CERTIFICATE, false, true, data);
    }

    @FuzzTest
    void clientCertificateVerify13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "CertificateVerify", V13, Sender.CLIENT, CERTIFICATE_VERIFY, false, true,
                data);
    }

    /// The DTLS 1.3 `HelloRetryRequest` (a `ServerHello` with the special random of RFC 8446 section 4.1.3) of a
    /// server that asks for a cookie (RFC 9147 section 5.1), as the client parses it.
    @FuzzTest
    void helloRetryRequest13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "HelloRetryRequest", V13, Sender.SERVER, SERVER_HELLO, 1, true, true, data);
    }

    /// The second DTLS 1.2 `ClientHello`, which echoes the cookie of the `HelloVerifyRequest` (RFC 6347 section
    /// 4.2.1), as the server compares it.
    @FuzzTest
    void clientHelloWithCookie12(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ClientHello", V12, Sender.CLIENT, CLIENT_HELLO, 2, true, true, data);
    }

    /// The second DTLS 1.3 `ClientHello`, which carries the cookie of the `HelloRetryRequest` (RFC 9147 section 5.1),
    /// as the server opens it.
    @FuzzTest
    void clientHelloWithCookie13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "ClientHello", V13, Sender.CLIENT, CLIENT_HELLO, 2, true, true, data);
    }

    @FuzzTest
    void clientFinished13(byte[] data) throws Exception {
        DtlsFuzzHandshake.run(Fuzz.start(), "Finished", V13, Sender.CLIENT, FINISHED, false, true, data);
    }

    /// Datagrams separated by the packet marker, decoded by one record layer of the version the first byte chooses,
    /// which holds the read keys of [DtlsFuzzRecords]: DTLS 1.2 plaintext epoch 0 and AES-128-GCM epoch 1, or DTLS 1.3
    /// epochs 2 and 3. Decoding drops what it cannot authenticate and never throws; an authenticated record of an
    /// encrypted epoch is delivered at most once (RFC 6347 section 4.1.2.6, RFC 9147 section 4.5.1).
    @FuzzTest
    void records(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var dtls13 = input.u8() % 2 == 1;
        var layer = DtlsFuzzRecords.reader(dtls13);
        var delivered = new HashSet<List<Long>>();
        for (var datagram : input.packets()) {
            var records = new ArrayList<RecordLayer.Record>();
            layer.decode(datagram, records::add);
            if (records.isEmpty()) {
                run.reject("records: none authenticated");
                continue;
            }
            run.accept();
            for (var record : records) {
                if (record.epoch() > 0) {
                    run.require(delivered.add(List.of(record.epoch(), record.sequence())), () -> "delivered record "
                            + record.sequence() + " of epoch " + record.epoch() + " twice (replay protection)");
                    run.output(dtls13 ? "Record13" : "Record12");
                } else {
                    run.output("Plaintext");
                }
                record.payload().remaining();
            }
        }
    }

    /// Records the peer of an established association sends, to a Parley connection of the version and role the first
    /// byte chooses (bit 0: DTLS 1.3, bit 1: the server receives): each packet of the input is a record of the kind
    /// its first byte names ([DtlsFuzzConnection.Kind]: an alert, a post-handshake message, application data, an
    /// `ACK`, a `ChangeCipherSpec`) holding the rest as its plaintext, sealed under the peer's real write keys, or
    /// a raw datagram. Nothing the receive path throws may escape it, and an association it ends must not end with an
    /// `internal_error` alert of its own (RFC 5246 section 7.2.2: no peer bytes cause one); one the peer sends ends it
    /// like any fatal alert.
    @FuzzTest
    void established(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var flags = input.u8();
        var version = (flags & 1) == 0 ? V12 : V13;
        try (var pair = DtlsFuzzConnection.establish(version)) {
            var victim = (flags & 2) == 0 ? pair.client : pair.server;
            var peer = victim == pair.client ? pair.server : pair.client;
            for (var packet : input.packets()) {
                if (victim.state() != DtlsState.CONNECTED) {
                    break;
                }
                var datagram = pair.datagram(peer, packet);
                DtlsFuzzConnection.receive(victim, datagram);
            }
            var failure = victim.failure();
            if (failure.isPresent()) {
                Fuzz.check("DtlsFuzzTargets.established", failure.get());
                run.reject("established: the association failed with " + failure.get());
                return;
            }
            if (victim.state() != DtlsState.CONNECTED) {
                run.reject("established: the association ended in " + victim.state());
                return;
            }
            run.accept();
            run.output(version == V13 ? "Established13" : "Established12");
        }
    }

    /// Handshake fragments separated by the packet marker, each the 12-byte header of RFC 6347 section 4.2.2 and its
    /// bytes, offered in epoch 0 to one reassembler; the first byte of the input relaxes it (bit 0), as once the
    /// peer is verified. Every released message must be next_receive_seq (RFC 6347 section 4.2.2), or before the
    /// peer is verified a hello within the window a client's retried hellos take, have the length its fragments
    /// declare, and hold at each offset a byte some offered fragment of it holds there: a message is released only
    /// once it is complete.
    @FuzzTest
    void reassembler(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var reassembler = new HandshakeReassembler();
        var relaxed = (input.u8() & 1) == 1;
        if (relaxed) {
            reassembler.relax();
        }
        var offered = new HashMap<Integer, List<int[]>>();
        var bytes = new HashMap<Integer, List<byte[]>>();
        // next_receive_seq of RFC 6347 section 4.2.2, kept here apart from the reassembler's own
        var next = 0;
        for (var fragment : input.packets()) {
            if (fragment.length < HandshakeMessage.DTLS_HEADER_LENGTH) {
                run.reject("fragment: shorter than the header");
                continue;
            }
            var type = fragment[0] & 0xFF;
            var length = u24(fragment, 1);
            var seq = (fragment[4] & 0xFF) << 8 | fragment[5] & 0xFF;
            var offset = u24(fragment, 6);
            var fragmentLength = u24(fragment, 9);
            if (HandshakeMessage.DTLS_HEADER_LENGTH + fragmentLength > fragment.length) {
                run.reject("fragment: longer than its record");
                continue;
            }
            var body = Arrays.copyOfRange(fragment, HandshakeMessage.DTLS_HEADER_LENGTH,
                    HandshakeMessage.DTLS_HEADER_LENGTH + fragmentLength);
            var result = run.value("offer", DtlsException.class,
                    () -> reassembler.offer(type, length, seq, offset, body, 0));
            if (result.isEmpty()) {
                continue;
            }
            offered.computeIfAbsent(seq, k -> new ArrayList<>()).add(new int[]{type, length, offset});
            bytes.computeIfAbsent(seq, k -> new ArrayList<>()).add(body);
            for (var received = reassembler.poll(); received.isPresent(); received = reassembler.poll()) {
                var message = received.get().message();
                var expected = next;
                var released = message.messageSeq();
                if (relaxed || !isHello(message.type())) {
                    // once the peer is verified, and for any message but a hello before, a message is released only
                    // when it is next_receive_seq: never one past a message still missing
                    run.require(released == expected, () -> "released message " + released + " while " + expected
                            + " is the next expected (RFC 6347 section 4.2.2)");
                } else {
                    // before the peer is verified, a hello may take any of the next HELLO_WINDOW numbers: each hello a
                    // client sends after a HelloVerifyRequest or a HelloRetryRequest takes the next one (RFC 6347
                    // section 4.2.2, RFC 9147 section 5.2); the reassembler's documented window is 8 such hellos
                    run.require(released >= expected && released < expected + 8, () -> "released hello " + released
                            + " outside the 8 numbers from " + expected + " a hello may take");
                }
                next = released + 1;
                checkBytes(run, message, offered.get(message.messageSeq()), bytes.get(message.messageSeq()));
                run.output("Reassembled");
            }
        }
        reassembler.bufferedBytes();
        reassembler.retainedBytes();
    }

    /// {@return whether a handshake type is a hello: `ClientHello` (1), `ServerHello` (2) or `HelloVerifyRequest` (3),
    /// RFC 6347 section 4.3.2}
    private static boolean isHello(int type) {
        return type == 1 || type == 2 || type == 3;
    }

    /// Requires that every byte of a released message is the byte some offered fragment of it holds at that offset.
    private static void checkBytes(com.github.auties00.parley.fuzz.FuzzRun run, HandshakeMessage message,
                                   List<int[]> headers, List<byte[]> bodies) {
        run.require(headers != null, () -> "released message " + message.messageSeq() + ", which no fragment offered");
        var body = message.body();
        var lengthMatches = false;
        for (var header : headers) {
            lengthMatches |= header[0] == message.type() && header[1] == body.length;
        }
        var matches = lengthMatches;
        run.require(matches, () -> "released a message of type " + message.type() + " and " + body.length
                + " bytes, which no fragment declared");
        for (var i = 0; i < body.length; i++) {
            var found = false;
            for (var f = 0; f < headers.size() && !found; f++) {
                var header = headers.get(f);
                var fragment = bodies.get(f);
                var at = i - header[2];
                found = header[0] == message.type() && header[1] == body.length && at >= 0 && at < fragment.length
                        && fragment[at] == body[i];
            }
            var index = i;
            run.require(found, () -> "byte " + index + " of released message " + message.messageSeq()
                    + " is in no fragment offered for it");
        }
    }

    private static int u24(byte[] data, int at) {
        return (data[at] & 0xFF) << 16 | (data[at + 1] & 0xFF) << 8 | data[at + 2] & 0xFF;
    }


    /// The handshake message targets and the output kind of each, for the seeds.
    private static final java.util.Map<String, String> MESSAGES = java.util.Map.ofEntries(
            java.util.Map.entry("clientHello12", "ClientHello"),
            java.util.Map.entry("helloRetryRequest13", "HelloRetryRequest"),
            java.util.Map.entry("clientHelloWithCookie12", "ClientHello"),
            java.util.Map.entry("clientHelloWithCookie13", "ClientHello"),
            java.util.Map.entry("helloVerifyRequest12", "HelloVerifyRequest"),
            java.util.Map.entry("serverHello12", "ServerHello"),
            java.util.Map.entry("serverCertificate12", "Certificate"),
            java.util.Map.entry("serverKeyExchange12", "ServerKeyExchange"),
            java.util.Map.entry("certificateRequest12", "CertificateRequest"),
            java.util.Map.entry("serverHelloDone12", "ServerHelloDone"),
            java.util.Map.entry("clientCertificate12", "Certificate"),
            java.util.Map.entry("clientKeyExchange12", "ClientKeyExchange"),
            java.util.Map.entry("certificateVerify12", "CertificateVerify"),
            java.util.Map.entry("clientFinished12", "Finished"),
            java.util.Map.entry("serverFinished12", "Finished"),
            java.util.Map.entry("clientHello13", "ClientHello"),
            java.util.Map.entry("serverHello13", "ServerHello"),
            java.util.Map.entry("encryptedExtensions13", "EncryptedExtensions"),
            java.util.Map.entry("certificateRequest13", "CertificateRequest"),
            java.util.Map.entry("serverCertificate13", "Certificate"),
            java.util.Map.entry("serverCertificateVerify13", "CertificateVerify"),
            java.util.Map.entry("serverFinished13", "Finished"),
            java.util.Map.entry("clientCertificate13", "Certificate"),
            java.util.Map.entry("clientCertificateVerify13", "CertificateVerify"),
            java.util.Map.entry("clientFinished13", "Finished"));

    /// {@return the seeds: for each handshake message target the genuine handshake (no edit), one changed byte, a
    /// truncation and an empty body; records of both versions sealed with the target's keys; and fragments of one
    /// message whole and in two halves}
    static FuzzSeeds seeds() throws Exception {
        var seeds = new FuzzSeeds();
        for (var entry : MESSAGES.entrySet()) {
            var method = entry.getKey();
            seeds.add(method, "valid-" + entry.getValue() + "-genuine.bin", FuzzSeeds.u8(0));
            // edit mode, operation 4 (overwrite) at offset 0x0010 of one byte 0xFF
            seeds.add(method, "edit-overwrite-byte.bin", FuzzSeeds.hex("00 04 0010 01 ff"));
            // edit mode, operation 3 (truncate) at offset 0x0004
            seeds.add(method, "edit-truncate.bin", FuzzSeeds.hex("00 03 0004 00"));
            // edit mode, operation 1 (insert) of two bytes at offset 0
            seeds.add(method, "edit-insert.bin", FuzzSeeds.hex("00 01 0000 02 abcd"));
            seeds.add(method, "raw-empty.bin", FuzzSeeds.u8(1));
        }
        var payload = FuzzSeeds.utf8("application data of the record seed");
        var writer12 = DtlsFuzzRecords.writer(false);
        var plaintext = writer12.encode(RecordLayer.HANDSHAKE, 0, FuzzSeeds.hex("0e000000000000000000000000"), 0xFEFD).bytes();
        var sealed12 = writer12.encode(RecordLayer.APPLICATION_DATA, 1, payload, 0xFEFD).bytes();
        var sealed12b = writer12.encode(RecordLayer.APPLICATION_DATA, 1, payload, 0xFEFD).bytes();
        seeds.add("records", "valid-Plaintext-12.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), plaintext));
        seeds.add("records", "valid-Record12.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), sealed12,
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER, sealed12b));
        seeds.add("records", "record12-twice.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), sealed12,
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER, sealed12));
        var writer13 = DtlsFuzzRecords.writer(true);
        var sealed13 = writer13.encode(RecordLayer.HANDSHAKE, 2, payload, 0xFEFD).bytes();
        var sealed13b = writer13.encode(RecordLayer.APPLICATION_DATA, 3, payload, 0xFEFD).bytes();
        seeds.add("records", "valid-Record13.bin", FuzzSeeds.concat(FuzzSeeds.u8(1), sealed13,
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER, sealed13b));
        seeds.add("records", "record13-in-one-datagram.bin", FuzzSeeds.concat(FuzzSeeds.u8(1), sealed13, sealed13b));
        // established associations: application data (kind 2), then a warning alert of an unknown description (kind
        // 0, RFC 5246 section 7.2), in DTLS 1.2 to the client and in DTLS 1.3 to the server, plus a KeyUpdate
        // (handshake kind 1: type 24, length 1, message_seq 5, offset 0, fragment 1, update_not_requested, RFC 8446
        // section 4.6.3) and an ACK of nothing (kind 3, an empty record_numbers vector, RFC 9147 section 7)
        var application = FuzzSeeds.concat(FuzzSeeds.u8(2), FuzzSeeds.utf8("application data"));
        seeds.add("established", "valid-Established12.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), application));
        seeds.add("established", "valid-Established13.bin", FuzzSeeds.concat(FuzzSeeds.u8(3), application));
        seeds.add("established", "alert-warning-12.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.hex("00 01 ff")));
        seeds.add("established", "key-update-13.bin", FuzzSeeds.concat(FuzzSeeds.u8(1),
                FuzzSeeds.hex("01 18 000001 0005 000000 000001 00")));
        seeds.add("established", "ack-empty-13.bin", FuzzSeeds.concat(FuzzSeeds.u8(1), FuzzSeeds.hex("03 0000")));
        seeds.add("established", "raw-garbage-12.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.hex("05 17fefd0000")));
        // a ClientHello-typed message of ten bytes, message_seq 0, whole and in two fragments
        var whole = FuzzSeeds.hex("01 00000a 0000 000000 00000a 00010203040506070809");
        var first = FuzzSeeds.hex("01 00000a 0000 000000 000004 00010203");
        var second = FuzzSeeds.hex("01 00000a 0000 000004 000006 040506070809");
        seeds.add("reassembler", "valid-Reassembled-whole.bin", FuzzSeeds.concat(FuzzSeeds.u8(0), whole));
        seeds.add("reassembler", "valid-Reassembled-two-fragments.bin", FuzzSeeds.concat(FuzzSeeds.u8(1), first,
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER, second));
        seeds.add("reassembler", "overlapping-disagreeing.bin", FuzzSeeds.concat(FuzzSeeds.u8(1), first,
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER,
                FuzzSeeds.hex("01 00000a 0000 000002 000004 ffffffff"),
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER, second));
        return seeds;
    }
}
