package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.transport.SrtpTransport;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.fail;

/// The checks every DTLS matrix case shares: the SRTP keys Parley hands out against the peer's
/// `EXTRACTOR-dtls_srtp` export, and SRTP packets both ways over the DTLS transport's media path, protected and
/// unprotected by [ReferenceSrtp] keyed from the peer's export.
final class DtlsMatrixChecks {
    private DtlsMatrixChecks() {
    }

    private static final HexFormat HEX = HexFormat.of();

    /// Checks the profile and the four keys of Parley's handshake against the material the peer exported.
    ///
    /// @param keys          what Parley's handshake returned
    /// @param parleyRole    Parley's role
    /// @param profile       the profile the peer reports
    /// @param peerExported  the peer's `EXTRACTOR-dtls_srtp` output of [DtlsMatrixVocabulary.Profile#materialLength()]
    ///                      octets
    static void keys(DtlsSrtpKeys keys, DtlsRole parleyRole, DtlsMatrixVocabulary.Profile profile,
                     byte[] peerExported) {
        assertNotNull(keys, "Parley's handshake returned no SRTP keys");
        assertEquals(profile.code(), keys.profile().id(), "the profile Parley negotiated, as code point");
        var material = DtlsMatrixVocabulary.SrtpMaterial.of(profile, peerExported);
        var client = parleyRole == DtlsRole.CLIENT;
        assertArrayEquals(hex(client ? material.clientKey() : material.serverKey()), hex(keys.localKey()),
                "the key Parley sends with (RFC 5764 section 4.2)");
        assertArrayEquals(hex(client ? material.clientSalt() : material.serverSalt()), hex(keys.localSalt()),
                "the salt Parley sends with");
        assertArrayEquals(hex(client ? material.serverKey() : material.clientKey()), hex(keys.remoteKey()),
                "the key Parley receives with");
        assertArrayEquals(hex(client ? material.serverSalt() : material.clientSalt()), hex(keys.remoteSalt()),
                "the salt Parley receives with");
    }

    /// The packets of one exchange: a stream that crosses `2^16` with every header shape, compound RTCP and a
    /// reduced-size RTCP packet.
    static List<SrtpMatrixTest.Packet> packets(long ssrc, long seed) {
        // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
        var random = new Random(seed);
        return new SrtpMatrixTest.Streams(seed).start(ssrc, 65533, 0).rtp(ssrc, 6)
                .rtcp(MatrixPackets.compound(ssrc, random)).rtp(ssrc, 2)
                .rtcp(MatrixPackets.reducedSize(ssrc, ssrc ^ 1, 7)).rtcp(MatrixPackets.compound(ssrc, random))
                .build("dtls").packets();
    }

    /// The peer's half of a media exchange.
    interface PeerMedia {
        /// Sends a datagram to Parley.
        void send(byte[] datagram) throws Exception;

        /// {@return the next datagram Parley sent, or `null` after `millis` milliseconds}
        byte[] receive(int millis) throws Exception;
    }

    /// Sends the packets of [#packets] both ways: each one Parley protects must be the reference's protection
    /// under the key Parley's role writes with, and each one the reference protects under the peer's key must come
    /// out of Parley plain.
    static void media(SrtpTransport srtp, PeerMedia peer, DtlsRole parleyRole, DtlsMatrixVocabulary.Profile profile,
                      byte[] peerExported, long seed) throws Exception {
        var material = DtlsMatrixVocabulary.SrtpMaterial.of(profile, peerExported);
        var client = parleyRole == DtlsRole.CLIENT;
        var parleyWrites = new ReferenceSrtp.Context(profile.suite(), client ? material.clientKey()
                : material.serverKey(), client ? material.clientSalt() : material.serverSalt(), 0,
                ReferenceSrtp.Options.DEFAULT);
        var peerWrites = new ReferenceSrtp.Context(profile.suite(), client ? material.serverKey()
                : material.clientKey(), client ? material.serverSalt() : material.clientSalt(), 0,
                ReferenceSrtp.Options.DEFAULT);
        var number = 0;
        for (var packet : packets(0x5CA1AB1EL, seed)) {
            if (packet.rtcp()) {
                srtp.sendRtcp(ByteBuffer.wrap(packet.plain().clone()));
            } else {
                srtp.sendRtp(ByteBuffer.wrap(packet.plain().clone()));
            }
            var wire = peer.receive(5000);
            assertNotNull(wire, "Parley sent no datagram for packet " + number);
            if (packet.rtcp()) {
                var index = parleyWrites.rtcpIndexOf(wire);
                assertArrayEquals(hex(parleyWrites.protectRtcp(packet.plain(), index)), hex(wire),
                        "SRTCP packet " + number + " under index " + index);
                assertArrayEquals(packet.plain(), parleyWrites.unprotectRtcp(wire), "packet " + number);
            } else {
                assertArrayEquals(hex(parleyWrites.protectRtp(packet.plain(), packet.roc())), hex(wire),
                        "SRTP packet " + number);
            }
            number++;
        }
        var rtp = new MatrixPackets.Collector();
        var rtcp = new MatrixPackets.Collector();
        srtp.setRtpReceiver(rtp);
        srtp.setRtcpReceiver(rtcp);
        var expectedRtp = new ArrayList<byte[]>();
        var expectedRtcp = new ArrayList<byte[]>();
        var rtcpIndex = 0L;
        for (var packet : packets(0x0DDBA11L, seed + 1)) {
            if (packet.rtcp()) {
                peer.send(peerWrites.protectRtcp(packet.plain(), rtcpIndex++));
                expectedRtcp.add(packet.plain());
            } else {
                peer.send(peerWrites.protectRtp(packet.plain(), packet.roc()));
                expectedRtp.add(packet.plain());
            }
        }
        var deadline = System.nanoTime() + 5_000_000_000L;
        while ((rtp.packets.size() < expectedRtp.size() || rtcp.packets.size() < expectedRtcp.size())
                && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        same("RTP", expectedRtp, rtp.packets);
        same("RTCP", expectedRtcp, rtcp.packets);
    }

    private static void same(String kind, List<byte[]> expected, List<byte[]> delivered) {
        if (expected.size() != delivered.size()) {
            fail(kind + ": Parley delivered " + delivered.size() + " of the " + expected.size()
                    + " packets the peer protected");
        }
        for (var packet = 0; packet < expected.size(); packet++) {
            assertArrayEquals(hex(expected.get(packet)), hex(delivered.get(packet)), kind + " packet " + packet);
        }
    }

    /// {@return the bytes as hexadecimal characters, so a mismatch prints readably}
    static char[] hex(byte[] bytes) {
        return HEX.formatHex(bytes).toCharArray();
    }
}
