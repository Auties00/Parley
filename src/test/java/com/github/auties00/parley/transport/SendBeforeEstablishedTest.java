package com.github.auties00.parley.transport;

import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [MediaTransport#sendRtp(ByteBuffer)] and [MediaTransport#sendRtcp(ByteBuffer)] document a
/// [ClosedChannelException] "if the transport is not established or is closed". An ICE-mode establishment with SDES
/// keys (or none) publishes its keyed RTP layer before ICE connects, and the sends only check that a layer exists: while
/// the establishment waits for ICE they reach the agent and fail with an `IceException` ("no ICE candidate pair is
/// selected") instead, so a caller that tells "not yet" from a real failure by the exception type takes the wait for a
/// path failure.
@DisplayName("MediaTransport sends before an ICE-mode establishment completes")
@Timeout(60)
class SendBeforeEstablishedTest {
    @Test
    @DisplayName("refuses sends with ClosedChannelException while an SDES establishment waits for ICE")
    void sdesWaitingForIce() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 21);
        try (var transport = MediaTransport.builder().networkStack(new IceLoopbackStack()).build()) {
            // a peer that never answers: no candidates, so ICE never connects within the timeout
            var remote = new IceParameters("remoteufrag", "remotepassword0123456789", false);
            var establishing = Thread.ofVirtual().start(() -> {
                try {
                    transport.establishSdes(remote, List.of(), keys.first(suite), keys.second(suite),
                            Duration.ofSeconds(10));
                } catch (Exception expected) {
                    // the establishment times out once the test is done
                }
            });
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (transport.rtp().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertTrue(transport.rtp().isPresent(), "the establishment did not start");
            assertThrows(ClosedChannelException.class,
                    () -> transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 10))),
                    "an RTP send before the transport is established");
            assertThrows(ClosedChannelException.class,
                    () -> transport.sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(1))),
                    "an RTCP send before the transport is established");
            transport.close();
            establishing.join();
        }
    }
}
