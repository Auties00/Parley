package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A gateway relays a caller's audio through a [LocalForwardedTrack] and then switches the sender to audio it encodes
/// itself (a prompt, hold music) with `replaceTrack`, the stream going on with the same SSRC. The sender's timeline
/// promises that the frames of a new track continue from the last timestamp sent, advanced by the wall time elapsed
/// since, "instead of a jump back on the same SSRC, which a jitter buffer takes for a stream reset or for late frames",
/// and the forwarded track's packets are among those sent.
@DisplayName("RTP timestamps when an encoded track replaces a forwarded one")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReplacedForwardedTrackTimestampTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    /// {@return an Opus packet of the relayed source, 20 ms after the previous one}
    private static RtpPacket opus(int index) throws Exception {
        var payload = ByteBuffer.allocate(60);
        payload.put((byte) 0x78);
        payload.position(payload.capacity()).flip();
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(120)).payloadType(111).ssrc(5555)
                .sequence(100 + index).timestamp(10_000L + 960L * index).marker(index == 0).payload(payload)
                .finish());
    }

    @Test
    @DisplayName("continue from the relayed audio's last timestamp")
    void continuous() throws Exception {
        try (var gateway = peer(RemoteTrackMode.JITTER_BUFFERED); var callee = peer(RemoteTrackMode.RAW_PACKETS)) {
            var relay = LocalTrack.forwarded("relay", MediaKind.AUDIO);
            var sender = gateway.addTrack(relay, "relay");
            gateway.setLocalDescription(gateway.createOffer());
            assertTrue(gateway.awaitIceGatheringComplete(TIMEOUT));
            callee.setRemoteDescription(gateway.localDescription().orElseThrow());
            callee.setLocalDescription(callee.createAnswer());
            assertTrue(callee.awaitIceGatheringComplete(TIMEOUT));
            gateway.setRemoteDescription(callee.localDescription().orElseThrow());
            assertTrue(gateway.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var remote = callee.getTransceivers().getFirst().receiver().track();
            var received = new CopyOnWriteArrayList<RemoteTrack.Packet>();
            var stop = new AtomicBoolean();
            var reader = Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    while (!stop.get()) {
                        packets.next(Duration.ofMillis(100)).ifPresent(received::add);
                    }
                } catch (Exception ignored) {
                    // the track ended
                }
            });
            try {
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (!relay.isSending()) {
                    assertTrue(System.nanoTime() < deadline, "the gateway's sender never sent");
                    Thread.sleep(10);
                }
                for (var index = 0; index < 25; index++) {
                    relay.write(new RemoteTrack.Packet(opus(index), Optional.empty(), 0, Optional.of(Codec.opus()),
                            Map.of(), true));
                    Thread.sleep(20);
                }
                var prompt = LocalTrack.audio("prompt");
                sender.replaceTrack(prompt);
                for (var index = 0; index < 25; index++) {
                    prompt.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{0x78, 1, 2, 3}),
                            960L * index, true).withCodec(Codec.opus()));
                    Thread.sleep(20);
                }
                Thread.sleep(500);
            } finally {
                stop.set(true);
                reader.join();
            }
            var media = List.copyOf(received).stream().filter(RemoteTrack.Packet::media).toList();
            var relayed = media.stream().filter(packet -> packet.packet().payloadLength() == 60).toList();
            var prompted = media.stream().filter(packet -> packet.packet().payloadLength() == 4).toList();
            assertTrue(relayed.size() >= 20 && prompted.size() >= 20, "the callee received " + relayed.size()
                    + " relayed and " + prompted.size() + " prompt packets");
            var last = relayed.getLast().packet().timestamp();
            var first = prompted.getFirst().packet().timestamp();
            var step = (int) (first - last);
            // the switch takes a few tens of milliseconds: a step of 0 to 1 s at 48 kHz
            assertTrue(step > 0 && step <= 48_000, "the first encoded frame is sent at timestamp " + first
                    + ", " + step + " ticks after the last relayed packet at " + last + " on the same SSRC "
                    + relayed.getLast().packet().ssrc() + "/" + prompted.getFirst().packet().ssrc());
        }
    }
}
