package com.github.auties00.parley.ice;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;

import java.nio.ByteBuffer;

/// The fuzz targets of the ICE candidate reader, which reads every remote candidate, trickled or in a description,
/// and of the reader of the shared UDP port, which reads every datagram from any remote before authentication
/// (`tools/fuzz/README.md`).
class IceFuzzTargets {
    /// Parses one candidate, as UTF-8 text. The reader documents [IllegalArgumentException] for a malformed one and
    /// no checked exception, which the owner decided on 2026-12-30 is a product bug (a parser of untrusted text
    /// refuses through its documented checked exception), so every refusal escapes as a finding, listed with the
    /// known bugs until the reader has such an exception. A candidate that parses must hold the component id range of
    /// RFC 8445 section 5.1.2.1 (1 to 256), a port of RFC 8839 section 5.1 and its transport.
    @FuzzTest
    void candidate(byte[] data) throws Exception {
        var run = Fuzz.start();
        var text = FuzzBytes.of(data).text();
        var candidate = IceCandidate.parse(text);
        run.accept();
        run.require(candidate.component() >= 1 && candidate.component() <= 256, () -> "component "
                + candidate.component() + " (RFC 8445 section 5.1.2.1: 1 to 256)");
        run.require(candidate.port() >= 0 && candidate.port() <= 65535, () -> "port " + candidate.port());
        candidate.toString();
        run.output("IceCandidate");
    }

    /// The STUN attribute types the mux reader stops at: what follows `MESSAGE-INTEGRITY`, `MESSAGE-INTEGRITY-SHA256`
    /// or `FINGERPRINT` is not authenticated (RFC 8489 sections 14.5 to 14.7).
    private static final java.util.Set<Integer> AUTHENTICATION = java.util.Set.of(0x0008, 0x001C, 0x8028);

    /// Reads one datagram as the shared UDP port of [IceUdpMux] reads every datagram from any remote, before any
    /// authentication: whether it is a STUN message, the local username fragment of a request, and its transaction
    /// id. The first byte puts the datagram at that position (0 to 3) of its buffer, since the reader works from the
    /// buffer's position. Each answer is held to an independent reading: a STUN message by the first byte of RFC 7983
    /// section 7 (0 to 3), a header of 20 bytes and a length that is a multiple of 4 and fits the datagram
    /// (RFC 8489 section 5); the local fragment by the first `USERNAME` attribute (RFC 8489 section 14.3), the part
    /// before its colon (RFC 8445 section 7.2.2), and when [StunMessage#decode(ByteBuffer)] accepts the datagram, by its
    /// `USERNAME` too; the transaction id by the 96 bits after the magic cookie (RFC 8489 section 5).
    @FuzzTest
    void mux(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var position = input.choice(4);
        var datagram = input.rest();
        var buffer = ByteBuffer.allocate(position + datagram.length);
        buffer.position(position);
        buffer.put(datagram);
        buffer.position(position);
        var stun = IceUdpMux.isStunHeader(buffer);
        run.require(buffer.position() == position, () -> "isStunHeader moved the buffer");
        var expectedStun = datagram.length >= 20 && (datagram[0] & 0xFF) <= 3
                && ((datagram[2] & 0xFF) << 8 | datagram[3] & 0xFF) % 4 == 0
                && 20 + ((datagram[2] & 0xFF) << 8 | datagram[3] & 0xFF) <= datagram.length;
        run.require(stun == expectedStun, () -> "isStunHeader " + stun + ", RFC 7983 section 7 and RFC 8489 section 5"
                + " read " + expectedStun);
        if (!stun) {
            run.reject("mux: not a STUN header");
            return;
        }
        run.accept();
        var key = transactionKey(buffer);
        var expectedKey = new java.math.BigInteger(1, java.util.Arrays.copyOfRange(datagram, 8, 20));
        run.require(key.equals(expectedKey), () -> "transaction id " + key.toString(16) + ", RFC 8489 section 5 reads "
                + expectedKey.toString(16));
        var ufrag = IceUdpMux.localUfrag(buffer);
        run.require(buffer.position() == position, () -> "localUfrag moved the buffer");
        var expectedUfrag = localUfrag(datagram);
        run.require(java.util.Objects.equals(ufrag, expectedUfrag), () -> "local ufrag " + ufrag
                + ", RFC 8489 section 14.3 and RFC 8445 section 7.2.2 read " + expectedUfrag);
        var decoded = run.value("decode", StunFormatException.class,
                () -> StunMessage.decode(ByteBuffer.wrap(datagram, 0, 20 + ((datagram[2] & 0xFF) << 8
                        | datagram[3] & 0xFF)).slice()));
        if (decoded.isPresent() && usernameBeforeAuthentication(datagram)) {
            var username = decoded.get().attribute(StunAttribute.Username.class).map(StunAttribute.Username::value);
            var colon = username.map(value -> value.indexOf(':')).orElse(-1);
            var fromDecode = colon < 0 ? null : username.get().substring(0, colon);
            run.require(java.util.Objects.equals(ufrag, fromDecode), () -> "local ufrag " + ufrag
                    + ", the USERNAME StunMessage decodes gives " + fromDecode);
        }
        run.output("Mux");
    }

    /// {@return the transaction id [IceUdpMux] keys a datagram by, as an unsigned 96-bit number}
    private static java.math.BigInteger transactionKey(ByteBuffer datagram) throws ReflectiveOperationException {
        var type = Class.forName("com.github.auties00.parley.ice.IceUdpMux$TransactionKey");
        var of = type.getDeclaredMethod("of", ByteBuffer.class);
        of.setAccessible(true);
        var key = of.invoke(null, datagram);
        var high = type.getDeclaredMethod("high");
        var low = type.getDeclaredMethod("low");
        high.setAccessible(true);
        low.setAccessible(true);
        var value = java.math.BigInteger.valueOf((long) high.invoke(key)).and(java.math.BigInteger.ONE.shiftLeft(64)
                .subtract(java.math.BigInteger.ONE)).shiftLeft(32);
        return value.or(java.math.BigInteger.valueOf((int) low.invoke(key) & 0xFFFF_FFFFL));
    }

    /// {@return the attributes of a STUN message in order, each as `{type, value offset, value length}`, up to the
    /// first that does not fit (RFC 8489 section 14: a 16-bit type, a 16-bit length, the value padded to 4 bytes)}
    private static java.util.List<int[]> attributes(byte[] datagram) {
        var end = Math.min(datagram.length, 20 + ((datagram[2] & 0xFF) << 8 | datagram[3] & 0xFF));
        var found = new java.util.ArrayList<int[]>();
        var at = 20;
        while (at + 4 <= end) {
            var type = (datagram[at] & 0xFF) << 8 | datagram[at + 1] & 0xFF;
            var length = (datagram[at + 2] & 0xFF) << 8 | datagram[at + 3] & 0xFF;
            if (at + 4 + length > end) {
                break;
            }
            found.add(new int[]{type, at + 4, length});
            at += 4 + (length + 3 & ~3);
        }
        return found;
    }

    /// {@return the part before the colon of the first `USERNAME` attribute, or `null` when the first one has no colon,
    /// there is none, or an attribute before it does not fit}
    private static String localUfrag(byte[] datagram) {
        for (var attribute : attributes(datagram)) {
            if (attribute[0] == 0x0006) {
                for (var index = attribute[1]; index < attribute[1] + attribute[2]; index++) {
                    if (datagram[index] == ':') {
                        return new String(datagram, attribute[1], index - attribute[1],
                                java.nio.charset.StandardCharsets.UTF_8);
                    }
                }
                return null;
            }
        }
        return null;
    }

    /// {@return whether the first `USERNAME` attribute comes before every attribute that ends the authenticated part}
    private static boolean usernameBeforeAuthentication(byte[] datagram) {
        for (var attribute : attributes(datagram)) {
            if (attribute[0] == 0x0006) {
                return true;
            }
            if (AUTHENTICATION.contains(attribute[0])) {
                return false;
            }
        }
        return true;
    }

    /// {@return the seeds: candidates of the grammar of RFC 8839 section 5.1, host, server reflexive with its related
    /// address, and TCP with its type (RFC 6544 section 4.5)}
    static FuzzSeeds seeds() {
        return new FuzzSeeds()
                .add("candidate", "valid-IceCandidate-host.txt",
                        FuzzSeeds.utf8("candidate:1 1 UDP 2130706431 192.0.2.1 54321 typ host"))
                .add("candidate", "valid-IceCandidate-srflx.txt",
                        FuzzSeeds.utf8("candidate:2 1 UDP 1694498815 198.51.100.7 61665 typ srflx raddr 192.0.2.1 rport 54321"))
                .add("candidate", "valid-IceCandidate-tcp.txt",
                        FuzzSeeds.utf8("a=candidate:3 1 TCP 1518280447 192.0.2.1 9 typ host tcptype active generation 0"))
                .add("candidate", "seven-tokens.txt", FuzzSeeds.utf8("candidate:1 1 UDP 1 192.0.2.1 1 host"))
                // a Binding request (RFC 8489 section 5) with USERNAME "abcd:efgh" (RFC 8445 section 7.2.2), at
                // position 0 and at position 3 of its buffer
                .add("mux", "valid-Mux-binding.bin", FuzzSeeds.hex("00 0001 0010 2112a442 0102030405060708090a0b0c"
                        + " 0006 0009 616263643a65666768 000000"))
                .add("mux", "valid-Mux-offset.bin", FuzzSeeds.hex("03 0001 0010 2112a442 0102030405060708090a0b0c"
                        + " 0006 0009 616263643a65666768 000000"))
                // a USERNAME that overruns the message, and a datagram whose first byte is DTLS's (RFC 7983)
                .add("mux", "username-overrun.bin", FuzzSeeds.hex("00 0001 0008 2112a442 0102030405060708090a0b0c"
                        + " 0006 0010 61626364"))
                .add("mux", "dtls-first-byte.bin", FuzzSeeds.hex("00 16fefd 0000000000000000 0000 0000"));
    }
}
