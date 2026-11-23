package com.github.auties00.parley.dtls;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.DisplayName;

import java.nio.ByteBuffer;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// [DtlsTransport#close()] documents that it detaches from the lower transport. A transport whose association the
/// peer already ended (with `close_notify`, or with a fatal alert) must detach too when it is closed: an RTP packet
/// arriving on the lower transport afterwards must not reach the non-DTLS receiver any more.
@DisplayName("Closing a DTLS transport the peer already ended")
class CloseAfterPeerEndDetachesTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @ParameterizedTest
    @EnumSource(DtlsVersion.class)
    @DisplayName("detaches from the lower transport after the peer's close_notify")
    void afterCloseNotify(DtlsVersion version) throws Exception {
        var link = new MemoryLink();
        try (var pair = DtlsTransportTest.connect(link, DtlsConfig.of(CLIENT).withVersions(Set.of(version)),
                DtlsConfig.of(SERVER).withVersions(Set.of(version)))) {
            pair.server().close();
            awaitState(pair.client(), DtlsState.CLOSED);
            assertDetachedAfterClose(pair.client(), link);
        }
    }

    @ParameterizedTest
    @EnumSource(DtlsVersion.class)
    @DisplayName("detaches from the lower transport after the peer's fatal alert")
    void afterFatalAlert(DtlsVersion version) throws Exception {
        var link = new MemoryLink();
        try (var pair = DtlsTransportTest.connect(link, DtlsConfig.of(CLIENT).withVersions(Set.of(version)),
                DtlsConfig.of(SERVER).withVersions(Set.of(version)))) {
            var server = (DtlsConnection) pair.server();
            var epoch = version == DtlsVersion.DTLS_1_2 ? 1 : 3;
            var alert = server.records().encode(RecordLayer.ALERT, epoch,
                    new byte[]{2, (byte) DtlsAlert.INTERNAL_ERROR.code()}, DtlsVersion.DTLS_1_2.wireValue()).bytes();
            link.right.send(ByteBuffer.wrap(alert));
            awaitState(pair.client(), DtlsState.FAILED);
            assertDetachedAfterClose(pair.client(), link);
        }
    }

    private static void awaitState(DtlsTransport transport, DtlsState expected) throws InterruptedException {
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (transport.state() != expected && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertEquals(expected, transport.state());
    }

    private static void assertDetachedAfterClose(DtlsTransport transport, MemoryLink link) throws Exception {
        var media = new LinkedBlockingQueue<ByteBuffer>();
        transport.setNonDtlsReceiver((packet, _) -> media.add(packet));
        transport.close();
        var rtp = new byte[20];
        rtp[0] = (byte) 0x80;
        link.right.send(ByteBuffer.wrap(rtp));
        assertNull(media.poll(500, TimeUnit.MILLISECONDS),
                "an RTP packet reached the non-DTLS receiver of a closed transport: it never detached");
    }
}
