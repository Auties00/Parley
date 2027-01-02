package com.github.auties00.parley.harness.trace.ice;

import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceViolation;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The ICE wire monitor and its codec, tested on datagrams written by hand: the RFC 5769 vectors decode and verify,
/// a clean exchange breaks no rule, and each rule fires on the one planted break it judges and names it.
@DisplayName("trace harness: ICE wire monitor")
class IceWireMonitorTest {
    // RFC 5769 section 2.1, 2.2 and 2.3; the password of all three
    private static final String SAMPLE_REQUEST = "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e2074657374"
            + "20636c69656e74002400046e0001ff80290008932ff9b151263b36000600096576746a3a68367659202020000800149aea"
            + "a70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf";
    private static final String SAMPLE_IPV4_RESPONSE = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b746573742076"
            + "6563746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96";
    private static final String SAMPLE_IPV6_RESPONSE = "010100482112a442b7e7a701bc34d686fa87dfae8022000b746573742076"
            + "6563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c97c8292c2"
            + "75bfe3ed4180280004c8fb0b4c";
    private static final String SAMPLE_PASSWORD = "VOkJxbRl1RmTxUk/WvJxBt";

    private static final InetSocketAddress A = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 5000);
    private static final InetSocketAddress B = new InetSocketAddress(InetAddress.ofLiteral("198.51.100.9"), 7000);
    private static final InetAddress SERVER = InetAddress.ofLiteral("203.0.113.1");
    private static final InetSocketAddress TURN = new InetSocketAddress(SERVER, TraceTurnServer.PORT);
    private static final String UFRAG_A = "aaaa";
    private static final String UFRAG_B = "bbbb";
    private static final String PASSWORD_A = "password-of-a-0123456789";
    private static final String PASSWORD_B = "password-of-b-0123456789";
    private static final String TIE_A = "00000000000000aa";
    private static final String TIE_B = "00000000000000bb";

    @Nested
    @DisplayName("codec")
    class Codec {
        @Test
        @DisplayName("decodes the RFC 5769 sample request and verifies its integrity and fingerprint")
        void sampleRequest() throws Exception {
            var message = StunWire.decode(HexFormat.of().parseHex(SAMPLE_REQUEST));
            assertEquals(StunWire.REQUEST, message.messageClass());
            assertEquals(StunWire.BINDING, message.method());
            assertEquals("evtj:h6vY", message.text(StunWire.USERNAME).orElseThrow());
            assertEquals(0x6E0001FFL, message.u32(StunWire.PRIORITY).orElseThrow());
            assertEquals("932ff9b151263b36", message.tieBreaker(StunWire.ICE_CONTROLLED).orElseThrow());
            assertTrue(StunWire.integrityValid(message, StunWire.shortTermKey(SAMPLE_PASSWORD)).orElseThrow());
            assertTrue(StunWire.fingerprintValid(message).orElseThrow());
        }

        @Test
        @DisplayName("decodes the RFC 5769 IPv4 and IPv6 responses' XOR-MAPPED-ADDRESS")
        void sampleResponses() throws Exception {
            var ipv4 = StunWire.decode(HexFormat.of().parseHex(SAMPLE_IPV4_RESPONSE));
            assertEquals(new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 32853),
                    ipv4.xorAddress(StunWire.XOR_MAPPED_ADDRESS).orElseThrow());
            assertTrue(StunWire.integrityValid(ipv4, StunWire.shortTermKey(SAMPLE_PASSWORD)).orElseThrow());
            assertTrue(StunWire.fingerprintValid(ipv4).orElseThrow());
            var ipv6 = StunWire.decode(HexFormat.of().parseHex(SAMPLE_IPV6_RESPONSE));
            assertEquals(new InetSocketAddress(InetAddress.ofLiteral("2001:db8:1234:5678:11:2233:4455:6677"), 32853),
                    ipv6.xorAddress(StunWire.XOR_MAPPED_ADDRESS).orElseThrow());
            assertTrue(StunWire.integrityValid(ipv6, StunWire.shortTermKey(SAMPLE_PASSWORD)).orElseThrow());
        }

        @Test
        @DisplayName("encodes the RFC 5769 IPv4 XOR-MAPPED-ADDRESS byte for byte, and what it writes verifies")
        void writes() throws Exception {
            var vector = StunWire.decode(HexFormat.of().parseHex(SAMPLE_IPV4_RESPONSE));
            var attribute = vector.first(StunWire.XOR_MAPPED_ADDRESS).orElseThrow().value();
            assertEquals(HexFormat.of().formatHex(attribute), HexFormat.of().formatHex(StunWire.encodeXorAddress(
                    new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 32853), vector.transactionId())));
            var key = StunWire.shortTermKey(SAMPLE_PASSWORD);
            var written = StunWire.decode(new StunWire.Writer(StunWire.SUCCESS, StunWire.BINDING,
                    vector.transactionId()).add(StunWire.XOR_MAPPED_ADDRESS, attribute).encode(key));
            assertTrue(StunWire.integrityValid(written, key).orElseThrow());
            assertTrue(StunWire.fingerprintValid(written).orElseThrow());
        }

        @Test
        @DisplayName("refuses a length that is no multiple of four and an attribute after FINGERPRINT")
        void refuses() {
            var vector = HexFormat.of().parseHex(SAMPLE_IPV4_RESPONSE);
            var odd = vector.clone();
            odd[3] = 0x3d;
            assertThrows(StunWire.Malformed.class, () -> StunWire.decode(odd));
            var trailing = java.util.Arrays.copyOf(vector, vector.length + 8);
            trailing[3] = 0x44;
            trailing[vector.length + 1] = 0x22;
            assertThrows(StunWire.Malformed.class, () -> StunWire.decode(trailing));
        }
    }

    /// A monitor over two agents at `A` and `B`, with a manual clock.
    private static final class Harness {
        private long nanos;
        private final IceWireMonitor monitor;

        Harness() {
            this(true);
        }

        Harness(boolean lossless) {
            var sides = Map.of(A.getAddress(), Side.A, B.getAddress(), Side.B);
            monitor = new IceWireMonitor(() -> nanos, address -> sides.get(address.getAddress()), SERVER,
                    TraceTurnServer.USERNAME, TraceTurnServer.REALM, lossless);
            monitor.credentials(Side.A, UFRAG_A, PASSWORD_A);
            monitor.credentials(Side.B, UFRAG_B, PASSWORD_B);
            monitor.turnPassword(Side.A, TraceTurnServer.PASSWORD);
            monitor.turnPassword(Side.B, TraceTurnServer.PASSWORD);
        }

        void at(long millis) {
            nanos = millis * 1_000_000L;
        }

        void both(InetSocketAddress from, InetSocketAddress to, byte[] bytes) {
            var sent = new MemoryNetworkStack.Sent(from, to, bytes);
            monitor.sent(sent);
            monitor.delivered(sent);
        }

        void sentOnly(InetSocketAddress from, InetSocketAddress to, byte[] bytes) {
            monitor.sent(new MemoryNetworkStack.Sent(from, to, bytes));
        }

        void finish() {
            monitor.finish(nanos);
        }

        /// Fails unless the monitor broke exactly `rule` first.
        void expect(IceWireMonitor.Rule rule) {
            finish();
            var violation = assertThrows(TraceViolation.class, monitor::check);
            assertEquals(rule.id(), violation.check(), violation.getMessage());
        }

        void clean() {
            finish();
            assertDoesNotThrow(monitor::check);
        }
    }

    private static byte[] tx(int seed) {
        var id = new byte[12];
        for (var i = 0; i < 12; i++) {
            id[i] = (byte) (seed * 7 + i);
        }
        return id;
    }

    /// A check from A to B as controlling, or from B to A as controlled.
    private static byte[] check(Side from, int transaction, String role, String tieBreaker, boolean useCandidate) {
        return check(from, transaction, role, tieBreaker, useCandidate, 0x6E0001FFL);
    }

    /// A check with the given PRIORITY.
    private static byte[] check(Side from, int transaction, String role, String tieBreaker, boolean useCandidate,
                                long priority) {
        var username = from == Side.A ? UFRAG_B + ":" + UFRAG_A : UFRAG_A + ":" + UFRAG_B;
        var key = StunWire.shortTermKey(from == Side.A ? PASSWORD_B : PASSWORD_A);
        var writer = new StunWire.Writer(StunWire.REQUEST, StunWire.BINDING, tx(transaction))
                .text(StunWire.USERNAME, username).u32(StunWire.PRIORITY, priority)
                .add(role.equals("controlling") ? StunWire.ICE_CONTROLLING : StunWire.ICE_CONTROLLED,
                        HexFormat.of().parseHex(tieBreaker));
        if (useCandidate) {
            writer.add(StunWire.USE_CANDIDATE, new byte[0]);
        }
        return writer.encode(key);
    }

    private static byte[] check(Side from, int transaction) {
        return from == Side.A ? check(from, transaction, "controlling", TIE_A, false)
                : check(from, transaction, "controlled", TIE_B, false);
    }

    /// The success to a check of `requester`, sent to `mapped`.
    private static byte[] success(Side requester, int transaction, InetSocketAddress mapped) {
        var key = StunWire.shortTermKey(requester == Side.A ? PASSWORD_B : PASSWORD_A);
        return new StunWire.Writer(StunWire.SUCCESS, StunWire.BINDING, tx(transaction))
                .xor(StunWire.XOR_MAPPED_ADDRESS, mapped).encode(key);
    }

    private static byte[] roleConflict(Side requester, int transaction) {
        var key = StunWire.shortTermKey(requester == Side.A ? PASSWORD_B : PASSWORD_A);
        return new StunWire.Writer(StunWire.ERROR, StunWire.BINDING, tx(transaction)).error(487, "Role Conflict")
                .encode(key);
    }

    private static byte[] media() {
        return new byte[]{(byte) 0x80, 0x60, 1, 2, 3};
    }

    /// Connects A to B: a check and its success, then data from A.
    private static void connect(Harness harness) {
        harness.at(0);
        harness.both(A, B, check(Side.A, 1));
        harness.both(B, A, success(Side.A, 1, A));
        harness.at(10);
        harness.both(A, B, media());
    }

    @Nested
    @DisplayName("ICE rules")
    class Ice {
        @Test
        @DisplayName("break nothing on a check, its success, data and randomized consent checks")
        void clean() {
            var harness = new Harness();
            connect(harness);
            long[] gaps = {4_100, 5_700, 4_600, 5_300, 4_900, 5_900, 4_200, 5_100, 4_400, 5_500};
            var time = 3_000L;
            for (var i = 0; i < gaps.length; i++) {
                time += gaps[i];
                harness.at(time);
                harness.both(A, B, check(Side.A, 100 + i));
                harness.both(B, A, success(Side.A, 100 + i, A));
                harness.both(A, B, media());
            }
            harness.clean();
            var counts = harness.monitor.counts();
            assertTrue(counts.get(IceWireMonitor.Rule.CONSENT_INTERVAL)[0] > 0);
            assertTrue(counts.get(IceWireMonitor.Rule.CONSENT_RANDOMIZED)[0] > 0);
            assertTrue(counts.get(IceWireMonitor.Rule.CONSENT_DATA)[0] > 0);
            assertTrue(counts.get(IceWireMonitor.Rule.CHECK_AUTH)[0] > 0);
            assertTrue(counts.get(IceWireMonitor.Rule.RESPONSE_AUTH)[0] > 0);
        }

        @Test
        @DisplayName("consent.data: data before any response reached the sender")
        void dataBeforeConsent() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1));
            harness.both(A, B, media());
            harness.expect(IceWireMonitor.Rule.CONSENT_DATA);
        }

        @Test
        @DisplayName("consent.data: data 31 s after the last response, and a response sent but lost earns nothing")
        void dataAfterExpiry() {
            var harness = new Harness();
            connect(harness);
            harness.at(20_000);
            harness.both(A, B, check(Side.A, 2));
            harness.sentOnly(B, A, success(Side.A, 2, A));
            harness.at(30_011);
            harness.both(A, B, media());
            harness.expect(IceWireMonitor.Rule.CONSENT_DATA);
        }

        @Test
        @DisplayName("ice.retransmission: a check sent again after 300 ms")
        void fastRetransmission() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1));
            harness.at(300);
            harness.both(A, B, check(Side.A, 1));
            harness.expect(IceWireMonitor.Rule.RETRANSMISSION);
        }

        @Test
        @DisplayName("ice.retransmission: the third transmission 600 ms after the second, not doubling")
        void noDoubling() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1));
            harness.at(500);
            harness.both(A, B, check(Side.A, 1));
            harness.at(1_100);
            harness.both(A, B, check(Side.A, 1));
            harness.expect(IceWireMonitor.Rule.RETRANSMISSION);
        }

        @Test
        @DisplayName("ice.pacing: two new checks 10 ms apart")
        void pacing() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1));
            harness.at(10);
            harness.both(A, B, check(Side.A, 2));
            harness.expect(IceWireMonitor.Rule.PACING);
        }

        @Test
        @DisplayName("ice.check-auth: a check without FINGERPRINT, and one signed with the sender's own password")
        void checkAuth() {
            var harness = new Harness();
            var bare = new StunWire.Writer(StunWire.REQUEST, StunWire.BINDING, tx(1))
                    .text(StunWire.USERNAME, UFRAG_B + ":" + UFRAG_A).u32(StunWire.PRIORITY, 1)
                    .add(StunWire.ICE_CONTROLLING, HexFormat.of().parseHex(TIE_A))
                    .encode(StunWire.shortTermKey(PASSWORD_B), false);
            harness.both(A, B, bare);
            harness.expect(IceWireMonitor.Rule.CHECK_AUTH);
            var other = new Harness();
            var ownKey = new StunWire.Writer(StunWire.REQUEST, StunWire.BINDING, tx(1))
                    .text(StunWire.USERNAME, UFRAG_B + ":" + UFRAG_A).u32(StunWire.PRIORITY, 1)
                    .add(StunWire.ICE_CONTROLLING, HexFormat.of().parseHex(TIE_A))
                    .encode(StunWire.shortTermKey(PASSWORD_A));
            other.both(A, B, ownKey);
            other.expect(IceWireMonitor.Rule.CHECK_AUTH);
        }

        @Test
        @DisplayName("ice.response-auth: a success whose XOR-MAPPED-ADDRESS is not where it is sent")
        void mappedAddress() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1));
            harness.both(B, A, success(Side.A, 1, new InetSocketAddress(A.getAddress(), 5001)));
            harness.expect(IceWireMonitor.Rule.RESPONSE_AUTH);
        }

        @Test
        @DisplayName("ice.symmetric: a success sent from another port than the check reached")
        void symmetric() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1));
            harness.both(new InetSocketAddress(B.getAddress(), 7001), A, success(Side.A, 1, A));
            harness.expect(IceWireMonitor.Rule.SYMMETRIC);
        }

        @Test
        @DisplayName("ice.bad-port: a check to port 5060")
        void badPort() {
            var harness = new Harness();
            harness.both(A, new InetSocketAddress(B.getAddress(), 5060), check(Side.A, 1));
            harness.expect(IceWireMonitor.Rule.BAD_PORT);
        }

        @Test
        @DisplayName("consent.interval: consent checks 3.5 s apart")
        void shortInterval() {
            var harness = new Harness();
            connect(harness);
            var time = 3_000L;
            for (var i = 0; i < 4; i++) {
                time += 3_500;
                harness.at(time);
                harness.both(A, B, check(Side.A, 100 + i));
                harness.both(B, A, success(Side.A, 100 + i, A));
                harness.both(A, B, media());
            }
            harness.expect(IceWireMonitor.Rule.CONSENT_INTERVAL);
        }

        @Test
        @DisplayName("consent.randomized: ten consent checks exactly 5 s apart, as an unrandomized timer sends them")
        void unrandomized() {
            var harness = new Harness();
            connect(harness);
            var time = 3_000L;
            for (var i = 0; i < 10; i++) {
                time += 5_000;
                harness.at(time);
                harness.both(A, B, check(Side.A, 100 + i));
                harness.both(B, A, success(Side.A, 100 + i, A));
                harness.both(A, B, media());
            }
            harness.expect(IceWireMonitor.Rule.CONSENT_RANDOMIZED);
        }

        @Test
        @DisplayName("consent.randomized: ten consent checks 4.25 s apart, a timer fixed inside the 4 to 6 s range")
        void fixedOffCentre() {
            var harness = new Harness();
            connect(harness);
            var time = 3_000L;
            for (var i = 0; i < 10; i++) {
                time += 4_250;
                harness.at(time);
                harness.both(A, B, check(Side.A, 100 + i));
                harness.both(B, A, success(Side.A, 100 + i, A));
                harness.both(A, B, media());
            }
            harness.expect(IceWireMonitor.Rule.CONSENT_RANDOMIZED);
            assertEquals(0, harness.monitor.counts().get(IceWireMonitor.Rule.CONSENT_INTERVAL)[1]);
        }

        @Test
        @DisplayName("consent.randomized holds for 200 runs of eight intervals drawn uniformly from 4 to 6 s")
        void uniformDraws() {
            // seed: the wire monitor's own unit test: fixed uniform draws check the rule's reading, not Parley
            var random = new java.util.SplittableRandom(0x5EED);
            for (var run = 0; run < 200; run++) {
                var harness = new Harness();
                connect(harness);
                var time = 3_000L;
                for (var i = 0; i < 9; i++) {
                    time += 4_000 + random.nextInt(2_001);
                    harness.at(time);
                    harness.both(A, B, check(Side.A, 100 + i));
                    harness.both(B, A, success(Side.A, 100 + i, A));
                    harness.both(A, B, media());
                }
                harness.clean();
            }
        }

        @Test
        @DisplayName("counts each copy of a datagram the network delivered toward a side, and nothing it only sent")
        void dataCopies() {
            var harness = new Harness();
            connect(harness);
            var datagram = new byte[]{(byte) 0x80, 0x60, 9, 9, 9};
            harness.both(B, A, datagram);
            harness.monitor.delivered(new MemoryNetworkStack.Sent(B, A, datagram));
            harness.sentOnly(B, A, new byte[]{(byte) 0x80, 0x60, 8, 8, 8});
            var delivered = harness.monitor.dataDelivered(Side.A);
            assertEquals(1, delivered.size(), String.valueOf(delivered));
            assertEquals(2, delivered.get(java.nio.ByteBuffer.wrap(datagram)).size());
            assertEquals(1, harness.monitor.dataDelivered(Side.B).size());
        }

        @Test
        @DisplayName("consent.interval is not judged on a lossy path or next to a disturbance")
        void unjudged() {
            var lossy = new Harness(false);
            connect(lossy);
            var time = 3_000L;
            for (var i = 0; i < 4; i++) {
                time += 3_500;
                lossy.at(time);
                lossy.both(A, B, check(Side.A, 100 + i));
                lossy.both(B, A, success(Side.A, 100 + i, A));
            }
            lossy.clean();
            var disturbed = new Harness();
            connect(disturbed);
            disturbed.at(5_000);
            disturbed.monitor.disturbance("restart");
            disturbed.at(6_000);
            disturbed.both(A, B, check(Side.A, 100));
            disturbed.both(B, A, success(Side.A, 100, A));
            disturbed.at(7_000);
            disturbed.both(A, B, check(Side.A, 101));
            disturbed.both(B, A, success(Side.A, 101, A));
            disturbed.clean();
        }

        @Test
        @DisplayName("consent.once: a consent request sent twice")
        void consentOnce() {
            var harness = new Harness();
            connect(harness);
            harness.at(5_000);
            harness.both(A, B, check(Side.A, 100));
            harness.at(5_500);
            harness.both(A, B, check(Side.A, 100));
            harness.expect(IceWireMonitor.Rule.CONSENT_ONCE);
        }

        @Test
        @DisplayName("consent.lost-credentials: the same credentials on a pair after its consent expired in use")
        void lostCredentials() {
            var harness = new Harness(false);
            connect(harness);
            for (var time = 1_000L; time <= 30_000; time += 1_000) {
                harness.at(time);
                harness.both(A, B, media());
            }
            harness.at(31_000);
            harness.both(A, B, check(Side.A, 200));
            harness.expect(IceWireMonitor.Rule.CONSENT_LOST);
        }

        @Test
        @DisplayName("ice.role-conflict: a 487 from the controlling agent with the smaller tie-breaker")
        void wrongConflict() {
            var harness = new Harness();
            harness.both(B, A, check(Side.B, 9, "controlling", "0000000000000001", false));
            harness.at(50);
            harness.both(A, B, check(Side.A, 1, "controlling", "00000000000000ff", false));
            // B's tie-breaker is the smaller: RFC 8445 7.3.1.1 makes B switch, not answer 487
            harness.both(B, A, roleConflict(Side.A, 1));
            harness.expect(IceWireMonitor.Rule.ROLE_CONFLICT);
        }

        @Test
        @DisplayName("ice.role-conflict holds and ice.role-switch fires when the 487 is right but A keeps its role")
        void noSwitch() {
            var harness = new Harness();
            harness.both(B, A, check(Side.B, 9, "controlling", "00000000000000ff", false));
            harness.at(50);
            harness.both(A, B, check(Side.A, 1, "controlling", "0000000000000001", false));
            harness.both(B, A, roleConflict(Side.A, 1));
            harness.at(100);
            harness.both(A, B, check(Side.A, 2, "controlling", "0000000000000002", false));
            harness.expect(IceWireMonitor.Rule.ROLE_SWITCH);
            assertEquals(0, harness.monitor.counts().get(IceWireMonitor.Rule.ROLE_CONFLICT)[1]);
        }

        @Test
        @DisplayName("ice.role-switch holds when A switches role and tie-breaker after a right 487")
        void switches() {
            var harness = new Harness();
            harness.both(B, A, check(Side.B, 9, "controlling", "00000000000000ff", false));
            harness.at(50);
            harness.both(A, B, check(Side.A, 1, "controlling", "0000000000000001", false));
            harness.both(B, A, roleConflict(Side.A, 1));
            harness.at(100);
            harness.both(A, B, check(Side.A, 2, "controlled", "0000000000000003", false));
            harness.clean();
            assertEquals(1, harness.monitor.counts().get(IceWireMonitor.Rule.ROLE_SWITCH)[0]);
        }

        /// RFC 8445 5.1.2.1: priority = 2^24 * type preference + 2^8 * local preference + (256 - component).
        private static long priority(int typePreference, int localPreference, int component) {
            return (long) typePreference << 24 | (long) localPreference << 8 | 256 - component;
        }

        @Test
        @DisplayName("ice.check-priority holds for the peer-reflexive priority of the local candidate the check "
                + "leaves from")
        void rightPriority() {
            var harness = new Harness();
            harness.monitor.localCandidate(Side.A, "host", A, priority(126, 65_535, 1));
            harness.monitor.localCandidate(Side.A, "srflx", A, priority(100, 65_535, 1));
            harness.both(A, B, check(Side.A, 1, "controlling", TIE_A, false, priority(110, 65_535, 1)));
            harness.clean();
            assertEquals(1, harness.monitor.counts().get(IceWireMonitor.Rule.CHECK_PRIORITY)[0]);
        }

        @Test
        @DisplayName("ice.check-priority: a check carrying its host candidate's own priority")
        void hostPriority() {
            var harness = new Harness();
            harness.monitor.localCandidate(Side.A, "host", A, priority(126, 65_535, 1));
            harness.both(A, B, check(Side.A, 1, "controlling", TIE_A, false, priority(126, 65_535, 1)));
            harness.expect(IceWireMonitor.Rule.CHECK_PRIORITY);
        }

        @Test
        @DisplayName("ice.check-priority: another local preference, a type preference below the server-reflexive "
                + "one, and one that changes between checks")
        void wrongPriorities() {
            var otherLocal = new Harness();
            otherLocal.monitor.localCandidate(Side.A, "host", A, priority(126, 65_535, 1));
            otherLocal.both(A, B, check(Side.A, 1, "controlling", TIE_A, false, priority(110, 1_000, 1)));
            otherLocal.expect(IceWireMonitor.Rule.CHECK_PRIORITY);
            var belowReflexive = new Harness();
            belowReflexive.monitor.localCandidate(Side.A, "host", A, priority(126, 65_535, 1));
            belowReflexive.monitor.localCandidate(Side.A, "srflx", A, priority(100, 65_535, 1));
            belowReflexive.both(A, B, check(Side.A, 1, "controlling", TIE_A, false, priority(90, 65_535, 1)));
            belowReflexive.expect(IceWireMonitor.Rule.CHECK_PRIORITY);
            var changing = new Harness();
            changing.monitor.localCandidate(Side.A, "host", A, priority(126, 65_535, 1));
            changing.both(A, B, check(Side.A, 1, "controlling", TIE_A, false, priority(110, 65_535, 1)));
            changing.at(100);
            changing.both(A, B, check(Side.A, 2, "controlling", TIE_A, false, priority(111, 65_535, 1)));
            changing.expect(IceWireMonitor.Rule.CHECK_PRIORITY);
        }

        @Test
        @DisplayName("ice.check-priority judges nothing from an address with no local candidate it knows")
        void unknownBase() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1, "controlling", TIE_A, false, priority(126, 65_535, 1)));
            harness.clean();
            assertEquals(0, harness.monitor.counts().get(IceWireMonitor.Rule.CHECK_PRIORITY)[0]);
        }

        @Test
        @DisplayName("ice.role-applied: the first check after the application set controlled still claims "
                + "controlling")
        void roleNotApplied() {
            var harness = new Harness();
            harness.both(A, B, check(Side.A, 1, "controlling", TIE_A, false));
            harness.at(1_000);
            harness.monitor.roleSet(Side.A, "controlled");
            harness.at(1_050);
            harness.both(A, B, check(Side.A, 2, "controlling", TIE_A, false));
            harness.expect(IceWireMonitor.Rule.ROLE_APPLIED);
        }

        @Test
        @DisplayName("ice.role-applied holds for the new role, skips a check of the same instant, and judges "
                + "nothing after a 487")
        void roleApplied() {
            var harness = new Harness();
            harness.monitor.roleSet(Side.A, "controlled");
            harness.both(A, B, check(Side.A, 1, "controlling", TIE_A, false));
            harness.at(50);
            harness.both(A, B, check(Side.A, 2, "controlled", TIE_A, false));
            harness.clean();
            assertEquals(1, harness.monitor.counts().get(IceWireMonitor.Rule.ROLE_APPLIED)[0]);
            var conflict = new Harness();
            conflict.monitor.roleSet(Side.A, "controlling");
            conflict.at(50);
            conflict.both(A, B, check(Side.A, 1, "controlling", "0000000000000001", false));
            conflict.monitor.roleSet(Side.A, "controlling");
            conflict.at(60);
            conflict.both(B, A, roleConflict(Side.A, 1));
            conflict.at(100);
            conflict.both(A, B, check(Side.A, 2, "controlled", "0000000000000003", false));
            conflict.finish();
            assertEquals(1, conflict.monitor.counts().get(IceWireMonitor.Rule.ROLE_APPLIED)[0]);
            assertEquals(0, conflict.monitor.counts().get(IceWireMonitor.Rule.ROLE_APPLIED)[1]);
        }

        @Test
        @DisplayName("consent.spread: 25 consent intervals randomized over 0.95 to 1.05 times 5 s")
        void narrowJitter() {
            // seed: the wire monitor's own unit test: fixed uniform draws check the rule's reading, not Parley
            var random = new java.util.SplittableRandom(0x5EED);
            var harness = new Harness();
            connect(harness);
            var time = 3_000L;
            for (var i = 0; i < 26; i++) {
                time += 4_750 + random.nextInt(501);
                harness.at(time);
                harness.both(A, B, check(Side.A, 100 + i));
                harness.both(B, A, success(Side.A, 100 + i, A));
                harness.both(A, B, media());
            }
            harness.expect(IceWireMonitor.Rule.CONSENT_SPREAD);
            assertEquals(0, harness.monitor.counts().get(IceWireMonitor.Rule.CONSENT_RANDOMIZED)[1]);
        }

        @Test
        @DisplayName("consent.spread holds for 200 runs of 20 intervals drawn uniformly from 4 to 6 s")
        void uniformSpread() {
            // seed: the wire monitor's own unit test: fixed uniform draws check the rule's reading, not Parley
            var random = new java.util.SplittableRandom(0x5EED);
            for (var run = 0; run < 200; run++) {
                var harness = new Harness();
                connect(harness);
                var time = 3_000L;
                for (var i = 0; i < 21; i++) {
                    time += 4_000 + random.nextInt(2_001);
                    harness.at(time);
                    harness.both(A, B, check(Side.A, 100 + i));
                    harness.both(B, A, success(Side.A, 100 + i, A));
                    harness.both(A, B, media());
                }
                harness.clean();
                assertEquals(1, harness.monitor.counts().get(IceWireMonitor.Rule.CONSENT_SPREAD)[0]);
            }
        }

        @Test
        @DisplayName("counts the application datagrams a side put on the wire, not the STUN, and tells the last "
                + "consent and the last check")
        void wireAccounts() {
            var harness = new Harness();
            connect(harness);
            harness.sentOnly(A, B, media());
            assertEquals(2, harness.monitor.dataOnWire(Side.A, media()));
            assertEquals(0, harness.monitor.dataOnWire(Side.B, media()));
            assertEquals(java.util.OptionalLong.of(0), harness.monitor.lastConsent(Side.A, null, B));
            assertEquals(java.util.OptionalLong.empty(), harness.monitor.lastConsent(Side.A, null, A));
            assertEquals(java.util.OptionalLong.empty(), harness.monitor.lastConsent(Side.B, null, A));
            var last = harness.monitor.lastCheck(Side.A).orElseThrow();
            assertEquals(UFRAG_B + ":" + UFRAG_A, last.username());
            assertEquals(B, last.target());
            assertEquals("controlling", last.role());
            assertEquals(TIE_A, last.tieBreaker());
            assertTrue(harness.monitor.lastCheck(Side.B).isEmpty());
            // a check to an address of no side, an attacker's candidate, is not one an impostor may copy
            harness.at(100);
            harness.both(A, new InetSocketAddress(InetAddress.ofLiteral("203.0.113.66"), 20_000),
                    check(Side.A, 2));
            assertEquals(B, harness.monitor.lastCheck(Side.A).orElseThrow().target());
        }

        @Test
        @DisplayName("ice.close-quiet: a datagram after close returned")
        void closeQuiet() {
            var harness = new Harness();
            connect(harness);
            harness.monitor.closed(Side.A);
            harness.at(100);
            harness.both(A, B, media());
            harness.expect(IceWireMonitor.Rule.CLOSE_QUIET);
        }

        @Test
        @DisplayName("stun.decodes: a STUN datagram whose length is no multiple of four")
        void malformed() {
            var harness = new Harness();
            var bytes = check(Side.A, 1);
            bytes[3] = (byte) (bytes[3] - 1);
            harness.both(A, B, bytes);
            harness.expect(IceWireMonitor.Rule.STUN_DECODES);
        }
    }

    @Nested
    @DisplayName("the attacker")
    class Attacker {
        @Test
        @DisplayName("answers a check with a success of its transaction, from the checked address, signed under no "
                + "agent's password and naming its own address; counts data")
        void forges() throws Exception {
            var network = new MemoryNetworkStack.Network();
            var attackerAddress = new InetSocketAddress(InetAddress.ofLiteral("203.0.113.66"), 20_000);
            var mapped = new InetSocketAddress(InetAddress.ofLiteral("203.0.113.67"), 31_337);
            var stack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                    attackerAddress.getAddress(), 24, false, false, false)));
            var client = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0", A.getAddress(),
                    24, false, false, false))).bindUdp(A);
            try (var forger = new TraceForger(stack, attackerAddress, mapped)) {
                client.send(java.nio.ByteBuffer.wrap(check(Side.A, 1)), attackerAddress);
                var buffer = java.nio.ByteBuffer.allocate(2048);
                var from = client.receive(buffer);
                buffer.flip();
                var bytes = new byte[buffer.remaining()];
                buffer.get(bytes);
                assertEquals(attackerAddress, from);
                var answer = StunWire.decode(bytes);
                assertEquals(StunWire.SUCCESS, answer.messageClass());
                assertEquals(StunWire.decode(check(Side.A, 1)).transaction(), answer.transaction());
                assertEquals(java.util.Optional.of(mapped), answer.xorAddress(StunWire.XOR_MAPPED_ADDRESS));
                assertEquals(java.util.Optional.of(false), StunWire.integrityValid(answer,
                        StunWire.shortTermKey(PASSWORD_B)));
                assertEquals(java.util.Optional.of(true), StunWire.integrityValid(answer,
                        StunWire.shortTermKey(TraceForger.WRONG_PASSWORD)));
                assertEquals(java.util.Optional.of(true), StunWire.fingerprintValid(answer));
                client.send(java.nio.ByteBuffer.wrap(media()), attackerAddress);
                for (var wait = 0; wait < 200 && forger.data() == 0; wait++) {
                    Thread.sleep(5);
                }
                assertEquals(1, forger.forged());
                assertEquals(1, forger.data());
            } finally {
                client.close();
            }
        }
    }

    @Nested
    @DisplayName("the impostor")
    class Impostor {
        @Test
        @DisplayName("sends a check as the peer, with its USERNAME, role and USE-CANDIDATE, signed under no agent's "
                + "password, and counts what comes back")
        void impersonates() throws Exception {
            var network = new MemoryNetworkStack.Network();
            var impostorAddress = new InetSocketAddress(InetAddress.ofLiteral("203.0.113.66"), 30_000);
            var stack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                    impostorAddress.getAddress(), 24, false, false, false)));
            var victim = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0", A.getAddress(),
                    24, false, false, false))).bindUdp(A);
            try (var impostor = new TraceRequestForger(stack, impostorAddress)) {
                impostor.forge(A, UFRAG_A + ":" + UFRAG_B, "controlling", TIE_B, 1);
                var buffer = java.nio.ByteBuffer.allocate(2048);
                var from = victim.receive(buffer);
                buffer.flip();
                var bytes = new byte[buffer.remaining()];
                buffer.get(bytes);
                assertEquals(impostorAddress, from);
                var request = StunWire.decode(bytes);
                assertEquals(StunWire.REQUEST, request.messageClass());
                assertEquals(java.util.Optional.of(UFRAG_A + ":" + UFRAG_B), request.text(StunWire.USERNAME));
                assertTrue(request.has(StunWire.USE_CANDIDATE));
                assertEquals(java.util.Optional.of(TIE_B), request.tieBreaker(StunWire.ICE_CONTROLLING));
                assertEquals(java.util.Optional.of(false), StunWire.integrityValid(request,
                        StunWire.shortTermKey(PASSWORD_A)));
                assertEquals(java.util.Optional.of(true), StunWire.fingerprintValid(request));
                // a 401 is a refusal, a success and a 487 are not, a check to it is a triggered check
                victim.send(java.nio.ByteBuffer.wrap(new StunWire.Writer(StunWire.ERROR, StunWire.BINDING,
                        request.transactionId()).error(401, "Unauthenticated").encode(null)), impostorAddress);
                victim.send(java.nio.ByteBuffer.wrap(new StunWire.Writer(StunWire.SUCCESS, StunWire.BINDING,
                        request.transactionId()).xor(StunWire.XOR_MAPPED_ADDRESS, impostorAddress)
                        .encode(StunWire.shortTermKey(PASSWORD_A))), impostorAddress);
                victim.send(java.nio.ByteBuffer.wrap(new StunWire.Writer(StunWire.ERROR, StunWire.BINDING,
                        request.transactionId()).error(487, "Role Conflict").encode(null)), impostorAddress);
                victim.send(java.nio.ByteBuffer.wrap(check(Side.A, 5)), impostorAddress);
                victim.send(java.nio.ByteBuffer.wrap(media()), impostorAddress);
                for (var wait = 0; wait < 200 && impostor.data() == 0; wait++) {
                    Thread.sleep(5);
                }
                assertEquals(1, impostor.sent());
                assertEquals(1, impostor.refusals());
                assertEquals(1, impostor.successes());
                assertEquals(List.of(487), impostor.otherErrors());
                assertEquals(1, impostor.requests());
                assertEquals(1, impostor.data());
            } finally {
                victim.close();
            }
        }
    }

    @Nested
    @DisplayName("TURN rules")
    class Turn {
        private static final InetSocketAddress RELAYED = new InetSocketAddress(SERVER, 40_001);
        private final byte[] key = StunWire.longTermKey(TraceTurnServer.USERNAME, TraceTurnServer.REALM,
                TraceTurnServer.PASSWORD);

        private byte[] request(int method, int transaction, String nonce, java.util.function.Consumer<StunWire.Writer>
                attributes, byte[] signingKey) {
            var writer = new StunWire.Writer(StunWire.REQUEST, method, tx(transaction));
            attributes.accept(writer);
            writer.text(StunWire.USERNAME, TraceTurnServer.USERNAME).text(StunWire.REALM, TraceTurnServer.REALM)
                    .text(StunWire.NONCE, nonce);
            return writer.encode(signingKey);
        }

        private byte[] challenge(int method, int transaction, int code, String nonce) {
            return new StunWire.Writer(StunWire.ERROR, method, tx(transaction)).error(code, "x")
                    .text(StunWire.REALM, TraceTurnServer.REALM).text(StunWire.NONCE, nonce).encode(null);
        }

        private byte[] successOf(int method, int transaction, java.util.function.Consumer<StunWire.Writer> attributes) {
            var writer = new StunWire.Writer(StunWire.SUCCESS, method, tx(transaction));
            attributes.accept(writer);
            return writer.encode(key);
        }

        /// A allocates: an unauthenticated Allocate, its 401, the authenticated one and its success.
        private Harness allocated() {
            var harness = new Harness();
            harness.both(A, TURN, new StunWire.Writer(StunWire.REQUEST, StunWire.ALLOCATE, tx(50))
                    .u32(StunWire.REQUESTED_TRANSPORT, 17L << 24).encode(null, false));
            harness.both(TURN, A, challenge(StunWire.ALLOCATE, 50, 401, "n1"));
            harness.at(10);
            harness.both(A, TURN, request(StunWire.ALLOCATE, 51, "n1",
                    writer -> writer.u32(StunWire.REQUESTED_TRANSPORT, 17L << 24), key));
            harness.both(TURN, A, successOf(StunWire.ALLOCATE, 51, writer -> writer
                    .xor(StunWire.XOR_RELAYED_ADDRESS, RELAYED).xor(StunWire.XOR_MAPPED_ADDRESS, A)
                    .u32(StunWire.LIFETIME, 600)));
            return harness;
        }

        private void permit(Harness harness, int transaction) {
            harness.both(A, TURN, request(StunWire.CREATE_PERMISSION, transaction, "n1",
                    writer -> writer.xor(StunWire.XOR_PEER_ADDRESS, B), key));
            harness.both(TURN, A, successOf(StunWire.CREATE_PERMISSION, transaction, _ -> {
            }));
        }

        private byte[] sendIndication(byte[] payload) {
            return new StunWire.Writer(StunWire.INDICATION, StunWire.SEND, tx(77))
                    .xor(StunWire.XOR_PEER_ADDRESS, B).add(StunWire.DATA_ATTRIBUTE, payload).encode(null, false);
        }

        @Test
        @DisplayName("break nothing on an allocation, a permission, a Send indication and a deleting Refresh")
        void clean() {
            var harness = allocated();
            harness.at(20);
            permit(harness, 52);
            harness.at(30);
            harness.both(A, TURN, sendIndication(check(Side.A, 1)));
            harness.at(40);
            harness.both(A, TURN, request(StunWire.REFRESH, 53, "n1", writer -> writer.u32(StunWire.LIFETIME, 0),
                    key));
            harness.monitor.closed(Side.A);
            harness.clean();
            assertTrue(harness.monitor.counts().get(IceWireMonitor.Rule.TURN_PERMISSION)[0] > 0);
            assertTrue(harness.monitor.counts().get(IceWireMonitor.Rule.TURN_AUTH)[0] > 0);
            assertEquals(1, harness.monitor.counts().get(IceWireMonitor.Rule.TURN_DEALLOCATE)[0]);
        }

        @Test
        @DisplayName("counts the datagram a Data indication and a ChannelData relay toward a side as what they carry")
        void relayedDataCopies() {
            var harness = allocated();
            var first = new byte[]{(byte) 0x80, 0x60, 1, 1};
            var second = new byte[]{(byte) 0x80, 0x60, 2, 2};
            harness.both(TURN, A, new StunWire.Writer(StunWire.INDICATION, StunWire.DATA, tx(78))
                    .xor(StunWire.XOR_PEER_ADDRESS, B).add(StunWire.DATA_ATTRIBUTE, first).encode(null, false));
            harness.both(TURN, A, StunWire.channelData(0x4001, second));
            var delivered = harness.monitor.dataDelivered(Side.A);
            assertEquals(1, delivered.get(java.nio.ByteBuffer.wrap(first)).size(), String.valueOf(delivered));
            assertEquals(1, delivered.get(java.nio.ByteBuffer.wrap(second)).size(), String.valueOf(delivered));
            assertEquals(2, delivered.size());
        }

        @Test
        @DisplayName("counts what a Send indication and a ChannelData to the server carry as data A put on the wire")
        void relayedDataOnWire() {
            var harness = allocated();
            var first = new byte[]{(byte) 0x80, 0x60, 1, 1};
            var second = new byte[]{(byte) 0x80, 0x60, 2, 2};
            harness.sentOnly(A, TURN, sendIndication(first));
            harness.sentOnly(A, TURN, StunWire.channelData(0x4001, second));
            harness.sentOnly(A, TURN, sendIndication(check(Side.A, 1)));
            assertEquals(1, harness.monitor.dataOnWire(Side.A, first));
            assertEquals(1, harness.monitor.dataOnWire(Side.A, second));
        }

        @Test
        @DisplayName("turn.permission: a Send indication to a peer no permission was granted for")
        void noPermission() {
            var harness = allocated();
            harness.at(30);
            harness.both(A, TURN, sendIndication(check(Side.A, 1)));
            harness.expect(IceWireMonitor.Rule.TURN_PERMISSION);
        }

        @Test
        @DisplayName("turn.permission: a Send indication 301 s after the permission's only grant")
        void expiredPermission() {
            var harness = allocated();
            harness.monitor.refreshesOnClock();
            harness.at(20);
            permit(harness, 52);
            harness.at(20 + 301_000);
            harness.both(A, TURN, sendIndication(media()));
            harness.expect(IceWireMonitor.Rule.TURN_PERMISSION);
        }

        @Test
        @DisplayName("judges no expiry while the refreshes do not run on the trace's clock")
        void expiryUnjudgedOnVirtualTime() {
            var harness = allocated();
            harness.at(20);
            permit(harness, 52);
            harness.at(10 + 601_000);
            harness.both(A, TURN, sendIndication(check(Side.A, 1)));
            harness.clean();
            assertEquals(0, harness.monitor.counts().get(IceWireMonitor.Rule.TURN_LIFETIME)[0]);
        }

        @Test
        @DisplayName("turn.channel: ChannelData on a channel no ChannelBind bound")
        void unboundChannel() {
            var harness = allocated();
            harness.at(20);
            permit(harness, 52);
            harness.both(A, TURN, StunWire.channelData(0x4001, media()));
            harness.expect(IceWireMonitor.Rule.TURN_CHANNEL);
        }

        @Test
        @DisplayName("turn.allocation-lifetime: a CreatePermission 601 s after a 600 s allocation without a refresh")
        void expiredAllocation() {
            var harness = allocated();
            harness.monitor.refreshesOnClock();
            harness.at(10 + 601_000);
            permit(harness, 52);
            harness.expect(IceWireMonitor.Rule.TURN_LIFETIME);
        }

        @Test
        @DisplayName("turn.close-deallocates: close returns with a live allocation and no Refresh of LIFETIME 0")
        void noDeallocation() {
            var harness = allocated();
            harness.at(40);
            harness.monitor.closed(Side.A);
            harness.expect(IceWireMonitor.Rule.TURN_DEALLOCATE);
        }

        @Test
        @DisplayName("turn.401-unchanged: an authenticated Allocate refused 401, sent again with the same credentials")
        void unchangedRetry() {
            var harness = new Harness();
            harness.both(A, TURN, new StunWire.Writer(StunWire.REQUEST, StunWire.ALLOCATE, tx(50))
                    .u32(StunWire.REQUESTED_TRANSPORT, 17L << 24).encode(null, false));
            harness.both(TURN, A, challenge(StunWire.ALLOCATE, 50, 401, "n1"));
            harness.at(10);
            harness.both(A, TURN, request(StunWire.ALLOCATE, 51, "n1",
                    writer -> writer.u32(StunWire.REQUESTED_TRANSPORT, 17L << 24), key));
            harness.both(TURN, A, challenge(StunWire.ALLOCATE, 51, 401, "n2"));
            harness.at(100);
            harness.both(A, TURN, request(StunWire.ALLOCATE, 52, "n2",
                    writer -> writer.u32(StunWire.REQUESTED_TRANSPORT, 17L << 24), key));
            harness.expect(IceWireMonitor.Rule.TURN_401);
        }

        @Test
        @DisplayName("turn.438-retry: a new request with the nonce a 438 declared stale")
        void staleReused() {
            var harness = allocated();
            harness.at(20);
            harness.both(A, TURN, request(StunWire.CREATE_PERMISSION, 52, "n1",
                    writer -> writer.xor(StunWire.XOR_PEER_ADDRESS, B), key));
            harness.both(TURN, A, challenge(StunWire.CREATE_PERMISSION, 52, 438, "n2"));
            harness.at(30);
            harness.both(A, TURN, request(StunWire.CREATE_PERMISSION, 53, "n1",
                    writer -> writer.xor(StunWire.XOR_PEER_ADDRESS, B), key));
            harness.expect(IceWireMonitor.Rule.TURN_438);
        }

        @Test
        @DisplayName("turn.438-retry: no retry with the new nonce within 5 s of the 438")
        void noRetry() {
            var harness = allocated();
            harness.at(20);
            harness.both(A, TURN, request(StunWire.CREATE_PERMISSION, 52, "n1",
                    writer -> writer.xor(StunWire.XOR_PEER_ADDRESS, B), key));
            harness.both(TURN, A, challenge(StunWire.CREATE_PERMISSION, 52, 438, "n2"));
            harness.at(6_000);
            harness.expect(IceWireMonitor.Rule.TURN_438);
        }

        @Test
        @DisplayName("turn.auth: an authenticated request with a nonce the server never issued")
        void unknownNonce() {
            var harness = new Harness();
            harness.both(A, TURN, request(StunWire.ALLOCATE, 51, "made-up",
                    writer -> writer.u32(StunWire.REQUESTED_TRANSPORT, 17L << 24), key));
            harness.expect(IceWireMonitor.Rule.TURN_AUTH);
        }

        @Test
        @DisplayName("the relayed check judges like a direct one: a Send-carried check to a bad port")
        void relayedBadPort() {
            var harness = allocated();
            harness.at(20);
            permit(harness, 52);
            harness.at(30);
            var indication = new StunWire.Writer(StunWire.INDICATION, StunWire.SEND, tx(77))
                    .xor(StunWire.XOR_PEER_ADDRESS, new InetSocketAddress(B.getAddress(), 5061))
                    .add(StunWire.DATA_ATTRIBUTE, check(Side.A, 1)).encode(null, false);
            harness.both(A, TURN, indication);
            harness.expect(IceWireMonitor.Rule.BAD_PORT);
        }
    }
}
