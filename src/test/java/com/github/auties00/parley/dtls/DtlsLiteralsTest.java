package com.github.auties00.parley.dtls;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

/// The literals of RFC 5246, RFC 6347, RFC 9147, RFC 5764 and RFC 7714 a DTLS-SRTP handshake must put on the wire and
/// hand to SRTP: the record content types and versions, the DTLS 1.3 unified header, the `use_srtp` extension of the
/// ClientHello with its profile ids and empty MKI, and the master key and salt lengths of each profile.
///
/// Records and handshake messages are read from the datagrams the client end of a [MemoryLink] sent, with a reader of
/// this class written from RFC 6347 section 4.1, RFC 9147 section 4 and RFC 5246 section 7.4.1.2, never through
/// Parley's record layer.
@DisplayName("DTLS literals")
@Timeout(120)
class DtlsLiteralsTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(DtlsLiteralsTest.class, Probes.of()
                .value("dtls12.content-types", () -> session(DtlsVersion.DTLS_1_2, null).contentTypes())
                .value("dtls12.record-version", () -> session(DtlsVersion.DTLS_1_2, null).versionsAfterHello())
                .value("dtls13.legacy-record-version", () -> session(DtlsVersion.DTLS_1_3, null).versionsAfterHello())
                .value("dtls13.ciphertext-fixed-bits", () -> session(DtlsVersion.DTLS_1_3, null).unifiedHeaderBits())
                .value("dtls.client-hello.type", () -> session(DtlsVersion.DTLS_1_2, null).clientHello()[0] & 0xFF)
                .value("dtls.use-srtp.present", () -> session(DtlsVersion.DTLS_1_2, null).useSrtp() == null ? 0 : 1)
                .value("dtls.use-srtp.profiles", () -> profiles(session(DtlsVersion.DTLS_1_2, null).useSrtp()))
                .value("dtls.use-srtp.mki-length", () -> mkiLength(session(DtlsVersion.DTLS_1_2, null).useSrtp()))
                .value("dtls.version.1-2", () -> DtlsVersion.DTLS_1_2.wireValue())
                .value("dtls.version.1-3", () -> DtlsVersion.DTLS_1_3.wireValue())
                .value("srtp.aes-cm-80.key-bits", () -> keyBits(SrtpProfile.AES128_CM_HMAC_SHA1_80))
                .value("srtp.aes-cm-80.salt-bits", () -> saltBits(SrtpProfile.AES128_CM_HMAC_SHA1_80))
                .value("srtp.aes-cm-32.key-bits", () -> keyBits(SrtpProfile.AES128_CM_HMAC_SHA1_32))
                .value("srtp.aes-cm-32.salt-bits", () -> saltBits(SrtpProfile.AES128_CM_HMAC_SHA1_32))
                .value("srtp.gcm-128.key-bits", () -> keyBits(SrtpProfile.AEAD_AES_128_GCM))
                .value("srtp.gcm-128.salt-bits", () -> saltBits(SrtpProfile.AEAD_AES_128_GCM))
                .value("srtp.gcm-256.key-bits", () -> keyBits(SrtpProfile.AEAD_AES_256_GCM))
                .value("srtp.gcm-256.salt-bits", () -> saltBits(SrtpProfile.AEAD_AES_256_GCM)));
    }

    /// A record the client sent: its content type, version (`-1` for a DTLS 1.3 ciphertext record), epoch, first
    /// byte and body.
    private record Record(int type, int version, int epoch, int firstByte, byte[] body) {
    }

    /// What the client end of one handshake sent, then one application datagram.
    private record Session(List<Record> records, DtlsSrtpKeys keys) {
        Set<Integer> contentTypes() {
            var types = new TreeSet<Integer>();
            for (var record : records) {
                if (record.version() >= 0) {
                    types.add(record.type());
                }
            }
            return types;
        }

        /// {@return the versions of the plaintext-header records other than the first ClientHello}
        Set<Integer> versionsAfterHello() {
            var versions = new TreeSet<Integer>();
            for (var index = 1; index < records.size(); index++) {
                if (records.get(index).version() >= 0) {
                    versions.add(records.get(index).version());
                }
            }
            return versions;
        }

        /// {@return the top three bits of every DTLS 1.3 ciphertext record}
        Set<Integer> unifiedHeaderBits() {
            var bits = new TreeSet<Integer>();
            for (var record : records) {
                if (record.version() < 0) {
                    bits.add(record.firstByte() >>> 5);
                }
            }
            return bits;
        }

        /// {@return the first handshake message of the first record}
        byte[] clientHello() {
            var first = records.getFirst();
            if (first.type() != 22) {
                throw new AssertionError("the first record is of type " + first.type());
            }
            return first.body();
        }

        /// {@return the data of the `use_srtp` extension (type 14) of the ClientHello, or `null`}
        byte[] useSrtp() {
            var hello = ByteBuffer.wrap(clientHello());
            // DTLS handshake header: type, length (3), message_seq (2), fragment_offset (3), fragment_length (3)
            var offset = 12;
            offset += 2 + 32;
            offset += 1 + (hello.get(offset) & 0xFF);
            offset += 1 + (hello.get(offset) & 0xFF);
            offset += 2 + (hello.getShort(offset) & 0xFFFF);
            offset += 1 + (hello.get(offset) & 0xFF);
            var end = offset + 2 + (hello.getShort(offset) & 0xFFFF);
            offset += 2;
            while (offset + 4 <= end) {
                var type = hello.getShort(offset) & 0xFFFF;
                var length = hello.getShort(offset + 2) & 0xFFFF;
                if (type == 14) {
                    var data = new byte[length];
                    hello.get(offset + 4, data);
                    return data;
                }
                offset += 4 + length;
            }
            return null;
        }
    }

    private static List<Integer> profiles(byte[] useSrtp) {
        var data = ByteBuffer.wrap(useSrtp);
        var length = data.getShort(0) & 0xFFFF;
        var profiles = new ArrayList<Integer>();
        for (var offset = 2; offset < 2 + length; offset += 2) {
            profiles.add(data.getShort(offset) & 0xFFFF);
        }
        return profiles;
    }

    private static int mkiLength(byte[] useSrtp) {
        var length = ByteBuffer.wrap(useSrtp).getShort(0) & 0xFFFF;
        return useSrtp[2 + length] & 0xFF;
    }

    /// {@return the records of one handshake in `version`, restricted to `profile` when not `null`, plus one
    /// application datagram, as the client sent them}
    private static Session session(DtlsVersion version, SrtpProfile profile) throws Exception {
        var client = DtlsConfig.of(CLIENT).withVersions(Set.of(version));
        var server = DtlsConfig.of(SERVER).withVersions(Set.of(version));
        if (profile != null) {
            client = client.withSrtpProfiles(List.of(profile));
            server = server.withSrtpProfiles(List.of(profile));
        }
        var link = new MemoryLink();
        try (var pair = DtlsTransportTest.connect(link, client, server)) {
            pair.client().applicationData().send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
            var records = new ArrayList<Record>();
            synchronized (link.left.sent) {
                for (var datagram : link.left.sent) {
                    records.addAll(records(datagram));
                }
            }
            return new Session(records, pair.clientKeys());
        }
    }

    /// {@return the records of a datagram: a 13-byte DTLS 1.2 header (type, version, epoch, 48-bit sequence,
    /// length) for a plaintext-header record, or the DTLS 1.3 unified header (`001CSLEE`, an optional connection id,
    /// an 8 or 16-bit sequence and an optional 16-bit length) for a ciphertext record}
    private static List<Record> records(byte[] datagram) {
        var buffer = ByteBuffer.wrap(datagram);
        var records = new ArrayList<Record>();
        var offset = 0;
        while (offset < datagram.length) {
            var first = datagram[offset] & 0xFF;
            if ((first & 0xE0) == 0x20) {
                if ((first & 0x10) != 0) {
                    throw new AssertionError("a connection id was used, which no side negotiated");
                }
                var header = 1 + ((first & 0x08) != 0 ? 2 : 1);
                int length;
                if ((first & 0x04) != 0) {
                    length = buffer.getShort(offset + header) & 0xFFFF;
                    header += 2;
                } else {
                    length = datagram.length - offset - header;
                }
                var body = new byte[length];
                buffer.get(offset + header, body);
                records.add(new Record(-1, -1, first & 0x03, first, body));
                offset += header + length;
            } else {
                var version = buffer.getShort(offset + 1) & 0xFFFF;
                var epoch = buffer.getShort(offset + 3) & 0xFFFF;
                var length = buffer.getShort(offset + 11) & 0xFFFF;
                var body = new byte[length];
                buffer.get(offset + 13, body);
                records.add(new Record(first, version, epoch, first, body));
                offset += 13 + length;
            }
        }
        return records;
    }

    private static int keyBits(SrtpProfile profile) throws Exception {
        var keys = session(DtlsVersion.DTLS_1_2, profile).keys();
        if (keys.profile() != profile) {
            throw new AssertionError("negotiated " + keys.profile());
        }
        return keys.localKey().length * 8;
    }

    private static int saltBits(SrtpProfile profile) throws Exception {
        return session(DtlsVersion.DTLS_1_2, profile).keys().localSalt().length * 8;
    }
}
