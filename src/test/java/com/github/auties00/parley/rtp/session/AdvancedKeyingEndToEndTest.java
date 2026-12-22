package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.sframe.SFrameBaseKey;
import com.github.auties00.parley.sframe.SFrameCipherSuite;
import com.github.auties00.parley.sframe.SFrameContext;
import com.github.auties00.parley.sframe.SFrameTransform;
import com.github.auties00.parley.transport.SrtpKeyResolver;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpPacketHook;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpIndexListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Composes the keying features of one release end to end: a DTLS association whose keying material exporter derives,
/// for two key epochs, both the end-to-end SFrame keys and one SRTP master key per sending source; media between two
/// [RtpSession]s over [SrtpTransport]s keyed per source, each with a packet hook appending an authenticated-elsewhere
/// trailer, SFrame sealing every payload inside SRTP; and a rekey of both layers while media flows, with the replaced
/// SRTP keys accepted during the grace only and the packet index continuing across it.
@DisplayName("Advanced keying end to end")
class AdvancedKeyingEndToEndTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    // RFC 5705 section 4 reserves the EXPERIMENTAL prefix for labels outside its registry
    private static final String SFRAME_LABEL = "EXPERIMENTAL-parley-sframe-base-key";
    private static final String SOURCE_LABEL = "EXPERIMENTAL-parley-srtp-source-key";
    private static final SrtpCryptoSuite SRTP_SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
    private static final int SRTP_TAG = 10;
    private static final SFrameCipherSuite SFRAME_SUITE = SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128;
    private static final long MEDIA_SSRC = 1111;
    private static final long UNKEYED_SSRC = 3333;
    private static final long LEFT_SSRC = 10;
    private static final long RIGHT_SSRC = 20;
    private static final int PAYLOAD_TYPE = 111;
    private static final int PAYLOAD_LENGTH = 100;
    private static final int TRAILER = 8;
    private static final int MAGIC = 0x50524C59;
    private static final Duration GRACE = Duration.ofSeconds(3);

    /// A hook whose trailer is `MAGIC` and the protected length, standing in for a hop-by-hop integrity tag a relay
    /// checks.
    private static final class LengthTrailer implements SrtpPacketHook {
        final AtomicInteger stripped = new AtomicInteger();
        final AtomicInteger refused = new AtomicInteger();

        @Override
        public int extraTailroom() {
            return TRAILER;
        }

        @Override
        public int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            buffer.putLong(offset + length, (long) MAGIC << 32 | length);
            return length + TRAILER;
        }

        @Override
        public int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            var trailer = length >= TRAILER ? buffer.getLong(offset + length - TRAILER) : 0;
            if ((int) (trailer >>> 32) != MAGIC || (int) trailer != length - TRAILER) {
                refused.incrementAndGet();
                return -1;
            }
            stripped.incrementAndGet();
            return length - TRAILER;
        }
    }

    /// The keys one side derives from its end of the DTLS association, for one epoch.
    ///
    /// @param sframe  the SFrame base key both sides share
    /// @param sources the SRTP master key of each sending source
    private record Epoch(SFrameBaseKey sframe, Map<Long, SrtpMasterKey> sources) {
    }

    /// A resolver over the keys of one epoch that keys only the expected sources and counts its consults.
    private static final class CountingResolver implements SrtpKeyResolver {
        final Map<Long, SrtpMasterKey> keys;
        final Map<Long, AtomicInteger> consults = new ConcurrentHashMap<>();

        CountingResolver(Map<Long, SrtpMasterKey> keys) {
            this.keys = keys;
        }

        @Override
        public SrtpMasterKey keyFor(long ssrc) {
            consults.computeIfAbsent(ssrc, _ -> new AtomicInteger()).incrementAndGet();
            return keys.get(ssrc);
        }

        int consults(long ssrc) {
            var count = consults.get(ssrc);
            return count == null ? 0 : count.get();
        }
    }

    /// Records the index of every RTP packet of the media source the transport authenticated.
    private static final class IndexRecorder implements SrtpIndexListener {
        final List<Long> received = new CopyOnWriteArrayList<>();

        @Override
        public void onRtp(long ssrc, long index, boolean outbound) {
            if (ssrc == MEDIA_SSRC && !outbound) {
                received.add(index);
            }
        }
    }

    private static byte[] context(int epoch, long ssrc) {
        return ByteBuffer.allocate(5).put((byte) epoch).putInt((int) ssrc).array();
    }

    private static Epoch epoch(DtlsTransport dtls, int epoch, long... ssrcs) {
        var sframeMaterial = dtls.exportKeyingMaterial(SFRAME_LABEL, new byte[]{(byte) epoch}, 32);
        var sframe = SFrameBaseKey.of(sframeMaterial);
        Arrays.fill(sframeMaterial, (byte) 0);
        var sources = new ConcurrentHashMap<Long, SrtpMasterKey>();
        var keyLength = SRTP_SUITE.masterKeyLength();
        var saltLength = SRTP_SUITE.masterSaltLength();
        for (var ssrc : ssrcs) {
            var material = dtls.exportKeyingMaterial(SOURCE_LABEL, context(epoch, ssrc), keyLength + saltLength);
            var key = Arrays.copyOfRange(material, 0, keyLength);
            var salt = Arrays.copyOfRange(material, keyLength, keyLength + saltLength);
            sources.put(ssrc, SrtpMasterKey.of(SRTP_SUITE, key, salt));
            Arrays.fill(material, (byte) 0);
            Arrays.fill(key, (byte) 0);
            Arrays.fill(salt, (byte) 0);
        }
        return new Epoch(sframe, Map.copyOf(sources));
    }

    private static DtlsSrtpKeys handshake(DtlsTransport client, DtlsTransport server) throws Exception {
        var serverError = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
            } catch (Throwable throwable) {
                serverError.set(throwable);
            }
        });
        try {
            return client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
        } finally {
            thread.join(TIMEOUT.toMillis());
            if (serverError.get() != null) {
                throw new AssertionError("the server failed", serverError.get());
            }
        }
    }

    private static byte[] payload(int index) {
        var out = new byte[PAYLOAD_LENGTH];
        out[0] = (byte) (index >> 8);
        out[1] = (byte) index;
        for (var position = 2; position < out.length; position++) {
            out[position] = (byte) (index * 31 + position);
        }
        return out;
    }

    private static void send(RtpSendStream stream, int index) throws Exception {
        stream.send(List.of(new PacketizedPayload(ByteBuffer.wrap(payload(index)), true, Map.of())), 960L * index,
                OutgoingPacketScheduler.Priority.AUDIO);
    }

    private static long ssrcOf(byte[] datagram) {
        return ByteBuffer.wrap(datagram).getInt(8) & 0xFFFFFFFFL;
    }

    private static int sequenceOf(byte[] datagram) {
        return ByteBuffer.wrap(datagram).getShort(2) & 0xFFFF;
    }

    private static int rtpHeaderLength(byte[] datagram) {
        var length = 12 + 4 * (datagram[0] & 0x0F);
        if ((datagram[0] & 0x10) != 0) {
            length += 4 + 4 * (ByteBuffer.wrap(datagram).getShort(length + 2) & 0xFFFF);
        }
        return length;
    }

    /// Waits for the payloads of `indexes`, in any order, and checks each.
    private static void expect(LinkedBlockingQueue<RtpPacket> received, Set<Integer> indexes) throws Exception {
        var missing = new TreeSet<>(indexes);
        while (!missing.isEmpty()) {
            var packet = received.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            assertNotNull(packet, "waiting for " + missing);
            var bytes = new byte[packet.payloadLength()];
            packet.payload().duplicate().get(bytes);
            var index = (bytes[0] & 0xFF) << 8 | (bytes[1] & 0xFF);
            assertTrue(missing.remove(index), "unexpected or repeated payload " + index);
            assertArrayEquals(payload(index), bytes, "payload " + index);
        }
    }

    private static Set<Integer> range(int from, int to) {
        var out = new TreeSet<Integer>();
        for (var index = from; index < to; index++) {
            out.add(index);
        }
        return out;
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(DtlsVersion.class)
    @DisplayName("keys SFrame and per-source SRTP from a DTLS export, carries media through hooked sessions, and "
            + "rekeys both layers while media flows")
    void compose(DtlsVersion version) throws Exception {
        // The DTLS association only keys the media; its own SRTP keys are not used
        Epoch leftFirst;
        Epoch leftSecond;
        Epoch rightFirst;
        Epoch rightSecond;
        var labels = Set.of(SFRAME_LABEL, SOURCE_LABEL);
        try (var dtlsLink = new MemoryLink();
             var client = DtlsTransport.over(dtlsLink.left,
                     DtlsConfig.of(CLIENT).withVersions(Set.of(version)).withExporterLabels(labels));
             var server = DtlsTransport.over(dtlsLink.right,
                     DtlsConfig.of(SERVER).withVersions(Set.of(version)).withExporterLabels(labels))) {
            assertNotNull(handshake(client, server));
            leftFirst = epoch(client, 1, MEDIA_SSRC, LEFT_SSRC, RIGHT_SSRC);
            leftSecond = epoch(client, 2, MEDIA_SSRC, LEFT_SSRC, RIGHT_SSRC);
            rightFirst = epoch(server, 1, MEDIA_SSRC, LEFT_SSRC, RIGHT_SSRC);
            rightSecond = epoch(server, 2, MEDIA_SSRC, LEFT_SSRC, RIGHT_SSRC);
            assertEquals(leftFirst.sframe(), rightFirst.sframe(), "both ends export the same SFrame key");
            assertEquals(leftFirst.sources(), rightFirst.sources(), "both ends export the same source keys");
            assertFalse(leftFirst.sframe().equals(leftSecond.sframe()), "each epoch has its own SFrame key");
            assertFalse(leftFirst.sources().get(MEDIA_SSRC).equals(leftFirst.sources().get(RIGHT_SSRC)),
                    "each source has its own SRTP key");
            client.close();
            assertThrows(IllegalStateException.class, () -> client.exportKeyingMaterial(SFRAME_LABEL, null, 32),
                    "a closed association exports nothing");
        }

        var leftHook = new LengthTrailer();
        var rightHook = new LengthTrailer();
        var rightIndexes = new IndexRecorder();
        // The left side sends the media stream; it keys only the right side's RTCP source
        var leftResolverFirst = new CountingResolver(Map.of(RIGHT_SSRC, leftFirst.sources().get(RIGHT_SSRC)));
        var leftResolverSecond = new CountingResolver(Map.of(RIGHT_SSRC, leftSecond.sources().get(RIGHT_SSRC)));
        var rightResolverFirst = new CountingResolver(Map.of(MEDIA_SSRC, rightFirst.sources().get(MEDIA_SSRC),
                LEFT_SSRC, rightFirst.sources().get(LEFT_SSRC)));
        var rightResolverSecond = new CountingResolver(Map.of(MEDIA_SSRC, rightSecond.sources().get(MEDIA_SSRC),
                LEFT_SSRC, rightSecond.sources().get(LEFT_SSRC)));
        var senderContext = SFrameContext.of(SFRAME_SUITE);
        var receiverContext = SFrameContext.of(SFRAME_SUITE);
        senderContext.addEncryptionKey(1, leftFirst.sframe());
        receiverContext.addDecryptionKey(1, rightFirst.sframe());

        try (var media = new MemoryLink()) {
            var left = SrtpTransport.keyed(media.left,
                    SrtpKeying.perSource(leftFirst.sources().get(MEDIA_SSRC), leftResolverFirst),
                    SrtpOptions.DEFAULT.withPacketHook(leftHook));
            var right = SrtpTransport.keyed(media.right,
                    SrtpKeying.perSource(rightFirst.sources().get(RIGHT_SSRC), rightResolverFirst),
                    SrtpOptions.DEFAULT.withPacketHook(rightHook).withIndexListener(rightIndexes));
            var leftSession = RtpSession.builder(left).manualTimers().localSsrc(LEFT_SSRC).cname("left").build();
            var rightSession = RtpSession.builder(right).manualTimers().localSsrc(RIGHT_SSRC).cname("right").build();
            try {
                try (var spare = new MemoryLink()) {
                    var unhooked = SrtpTransport.keyed(spare.left,
                            SrtpKeying.perSource(leftFirst.sources().get(MEDIA_SSRC), leftResolverFirst),
                            SrtpOptions.DEFAULT);
                    assertEquals(unhooked.protectionOverhead() + TRAILER, left.protectionOverhead(),
                            "the hook's tailroom is protection overhead");
                    unhooked.close();
                }
                assertTrue(leftSession.tailroom() >= left.protectionOverhead());
                var stream = leftSession.createSendStream(
                        SendStreamConfig.builder("a", MEDIA_SSRC, PAYLOAD_TYPE, 48_000).build());
                var sealing = SFrameTransform.encrypting(senderContext, 1);
                stream.setPacketTransform(sealing);
                var unkeyed = leftSession.createSendStream(
                        SendStreamConfig.builder("b", UNKEYED_SSRC, PAYLOAD_TYPE, 48_000).build());
                var receive = rightSession.createReceiveStream(
                        ReceiveStreamConfig.builder(PAYLOAD_TYPE, 48_000).ssrc(MEDIA_SSRC).build());
                var received = new LinkedBlockingQueue<RtpPacket>();
                receive.setPacketReceiver(packet -> received.add(packet.copy()));
                receive.setPacketTransform(SFrameTransform.decrypting(receiverContext));

                // Epoch 1
                for (var index = 0; index < 20; index++) {
                    send(stream, index);
                }
                expect(received, range(0, 20));
                assertEquals(1, rightResolverFirst.consults(MEDIA_SSRC), "one consult for the source");

                // A source the resolver does not key is refused, and never reaches the session
                var failuresBefore = right.statistics().authenticationFailures();
                for (var index = 0; index < 3; index++) {
                    send(unkeyed, 500 + index);
                }
                // Two packets of epoch 1 are held back on the wire, to arrive late
                var withheld = new LinkedBlockingQueue<byte[]>();
                media.left.dropFilter = datagram -> {
                    if (ssrcOf(datagram) == MEDIA_SSRC) {
                        withheld.add(datagram);
                        return true;
                    }
                    return false;
                };
                send(stream, 20);
                send(stream, 21);
                var lateInGrace = withheld.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
                var lateAfterGrace = withheld.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
                assertNotNull(lateInGrace);
                assertNotNull(lateAfterGrace);
                media.left.dropFilter = null;
                send(stream, 22);
                expect(received, Set.of(22));
                assertEquals(failuresBefore + 3, right.statistics().authenticationFailures(),
                        "every packet of the unkeyed source failed authentication");
                assertTrue(rightResolverFirst.consults(UNKEYED_SSRC) >= 1);

                // Epoch 2: the receiver switches first, accepting the sender's replaced key for the grace
                var graceStart = System.nanoTime();
                right.rekey(SrtpKeying.perSource(rightSecond.sources().get(RIGHT_SSRC), rightResolverSecond), GRACE);
                receiverContext.addDecryptionKey(2, rightSecond.sframe());
                assertEquals(1, rightResolverSecond.consults(MEDIA_SSRC), "the rekey moved the keyed source");
                for (var index = 23; index < 28; index++) {
                    send(stream, index);
                }
                expect(received, range(23, 28));
                media.left.inject(lateInGrace);
                expect(received, Set.of(20));

                // Then the sender switches both layers
                left.rekey(SrtpKeying.perSource(leftSecond.sources().get(MEDIA_SSRC), leftResolverSecond), GRACE);
                senderContext.addEncryptionKey(2, leftSecond.sframe());
                sealing.setKeyId(2);
                assertTrue(senderContext.removeKey(1));
                assertTrue(receiverContext.retireKey(1, GRACE));
                for (var index = 28; index < 48; index++) {
                    send(stream, index);
                }
                expect(received, range(28, 48));
                assertEquals(1, rightResolverSecond.consults(MEDIA_SSRC), "no consult per packet after the rekey");

                // A packet under the replaced SRTP key is refused once the grace is over
                var remaining = GRACE.toNanos() + TimeUnit.MILLISECONDS.toNanos(300) - (System.nanoTime() - graceStart);
                if (remaining > 0) {
                    TimeUnit.NANOSECONDS.sleep(remaining);
                }
                var failuresBeforeLate = right.statistics().authenticationFailures();
                media.left.inject(lateAfterGrace);
                send(stream, 48);
                expect(received, Set.of(48));
                assertNull(received.poll(200, TimeUnit.MILLISECONDS), "the late packet never reaches the session");
                assertEquals(failuresBeforeLate + 1, right.statistics().authenticationFailures());

                // The SFrame layer opened every delivered payload, under both keys
                assertEquals(48, receiverContext.statistics().decrypted());
                assertEquals(0, receiverContext.statistics().authenticationFailures());
                assertEquals(0, receive.transformDrops());

                // The packet index ran on across the rekey: every index the sender used was accepted, except the late
                // packet's
                var lateSequence = sequenceOf(lateAfterGrace);
                var sentIndexes = new TreeSet<Long>();
                var lastIndex = left.rtpIndex(MEDIA_SSRC, true);
                for (var index = lastIndex - 48; index <= lastIndex; index++) {
                    if ((index & 0xFFFF) != lateSequence) {
                        sentIndexes.add(index);
                    }
                }
                assertEquals(sentIndexes, new TreeSet<>(rightIndexes.received));
                assertEquals(lastIndex, right.rtpIndex(MEDIA_SSRC, false));

                // Every datagram carried the trailer after an SRTP tag, around an SFrame ciphertext
                var mediaDatagrams = new ArrayList<byte[]>();
                for (var datagram : media.left.sent) {
                    assertEquals(MAGIC, ByteBuffer.wrap(datagram).getInt(datagram.length - TRAILER));
                    if (ssrcOf(datagram) == MEDIA_SSRC) {
                        mediaDatagrams.add(datagram);
                    }
                }
                assertEquals(49, mediaDatagrams.size());
                for (var datagram : mediaDatagrams) {
                    var sealed = datagram.length - rtpHeaderLength(datagram) - SRTP_TAG - TRAILER;
                    var sframeHeader = sealed - PAYLOAD_LENGTH - SFRAME_SUITE.tagLength();
                    assertTrue(sframeHeader >= 1 && sframeHeader <= 2, "an SFrame header of " + sframeHeader);
                }
                assertEquals(0, rightHook.refused.get());
                assertTrue(rightHook.stripped.get() >= 49 + 3);
                assertEquals(0, right.statistics().malformedPackets());
                assertEquals(0, leftHook.refused.get());
            } finally {
                leftSession.close();
                rightSession.close();
                left.close();
                right.close();
                senderContext.close();
                receiverContext.close();
            }
        }
    }
}
