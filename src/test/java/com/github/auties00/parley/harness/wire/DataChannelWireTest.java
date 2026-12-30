package com.github.auties00.parley.harness.wire;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.harness.trace.Delivery;
import com.github.auties00.parley.harness.trace.Impairment;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceContext;
import com.github.auties00.parley.media.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.auties00.parley.harness.wire.WireCheck.map;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The wire tap over a plaintext SCTP association between two Parley transports: every packet each side sends goes to
/// a pcap, the intended value of every DCEP message and user message goes to the sidecar from the API inputs that
/// made it, and tshark's SCTP and DCEP dissectors read the capture.
///
/// The expectations come from RFC 8832 section 5.1 (channel types, reliability parameter, label and protocol),
/// RFC 8831 sections 6.4 and 8 (priorities, PPIDs) and the [DcepRules]; the stream of each channel is the one its
/// `id()` reports, which the wire must agree with. The path delivers inside each send, so the frames are in the
/// order the receivers saw them, which the U-bit rule reads.
@DisplayName("wire tap: data channels over SCTP, read by tshark")
@Timeout(value = 3, unit = TimeUnit.MINUTES)
class DataChannelWireTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final InetSocketAddress CLIENT = new InetSocketAddress("10.0.0.1", 5000);
    private static final InetSocketAddress SERVER = new InetSocketAddress("10.0.0.2", 5000);

    /// The channel types of RFC 8832 section 5.1.
    private static int channelType(DataChannelInit init) {
        var base = init.maxRetransmits().isPresent() ? 0x01 : init.maxPacketLifeTime().isPresent() ? 0x02 : 0x00;
        return init.ordered() ? base : base | 0x80;
    }

    /// The reliability parameter of RFC 8832 section 5.1: retransmissions or milliseconds, zero when reliable.
    private static long reliability(DataChannelInit init) {
        if (init.maxRetransmits().isPresent()) {
            return init.maxRetransmits().getAsInt();
        }
        return init.maxPacketLifeTime().map(Duration::toMillis).orElse(0L);
    }

    /// The `DATA_CHANNEL_OPEN` priorities of RFC 8831 section 6.4 and the W3C priority control.
    private static int priority(Priority priority) {
        return switch (priority) {
            case VERY_LOW -> 128;
            case LOW -> 256;
            case MEDIUM -> 512;
            case HIGH -> 1024;
        };
    }

    private record Planned(Side opener, String label, DataChannelInit init) {
    }

    @Test
    @DisplayName("every DCEP message and user message carries what the API asked for, and the RFC rules hold")
    void channels() throws Exception {
        var tshark = Tshark.require();
        var planned = List.of(
                new Planned(Side.A, "a-reliable", DataChannelInit.reliable().withProtocol("chat")),
                new Planned(Side.A, "a-unordered", DataChannelInit.reliable().withOrdered(false)
                        .withPriority(Priority.MEDIUM)),
                new Planned(Side.A, "a-rexmit", DataChannelInit.reliable().withMaxRetransmits(3)
                        .withPriority(Priority.HIGH)),
                new Planned(Side.A, "a-timed-\u00fcn\u00efcode", DataChannelInit.reliable().withOrdered(false)
                        .withMaxPacketLifeTime(Duration.ofMillis(250)).withPriority(Priority.VERY_LOW)
                        .withProtocol("x-proto/1")),
                new Planned(Side.B, "b-reliable", DataChannelInit.reliable().withPriority(Priority.HIGH)),
                new Planned(Side.B, "b-unordered-rexmit", DataChannelInit.reliable().withOrdered(false)
                        .withMaxRetransmits(0)));
        var scenario = new Scenario(1, Delivery.INLINE, Impairment.NONE, Impairment.NONE, List.of());
        var start = System.nanoTime();
        try (var context = TraceContext.open(scenario);
             var capture = Capture.open(Capture.directory(), "datachannel")) {
            var pair = context.pair();
            pair.tap(Side.A, capture.sctpTap(CLIENT, SERVER, () -> System.nanoTime() - start));
            pair.tap(Side.B, capture.sctpTap(SERVER, CLIENT, () -> System.nanoTime() - start));
            var client = SctpTransport.overDatagrams(pair.a(), SctpConfig.defaults());
            var server = SctpTransport.overDatagrams(pair.b(), SctpConfig.defaults());
            try (client; server) {
                connect(client, server);
                var ordered = new LinkedHashMap<Long, Boolean>();
                for (var channel : planned) {
                    var opener = channel.opener() == Side.A ? client : server;
                    var acceptor = channel.opener() == Side.A ? server : client;
                    var from = channel.opener() == Side.A ? CLIENT : SERVER;
                    var to = channel.opener() == Side.A ? SERVER : CLIENT;
                    var opened = opener.createDataChannel(channel.label(), channel.init());
                    var accepted = acceptor.acceptDataChannel(TIMEOUT).orElseThrow(() -> new AssertionError(
                            "the peer never accepted " + channel.label()));
                    var id = opened.id().orElseThrow();
                    ordered.put((long) id, channel.init().ordered());
                    var init = channel.init();
                    var ascii = StandardCharsets.US_ASCII.newEncoder().canEncode(channel.label());
                    // tshark 4.2 reads the label as ASCII and writes each byte of a non-ASCII one as U+FFFD (a
                    // dissector gap), so such an OPEN is selected by its stream, and its UTF-8 length is compared
                    var where = ascii
                            ? map("ip.src", host(from), "rtcdc.message_type", "3", "rtcdc.label", channel.label())
                            : map("ip.src", host(from), "rtcdc.message_type", "3", "sctp.data_sid",
                            Integer.toString(id));
                    capture.intend(Intent.one("open " + channel.label(), "sctp.data", where,
                            map("sctp.data_payload_proto_id", "50",
                                    "sctp.data_sid", Integer.toString(id),
                                    "rtcdc.channel_type", Integer.toString(channelType(init)),
                                    "rtcdc.reliability_parameter", Long.toString(reliability(init)),
                                    "rtcdc.priority", Integer.toString(priority(init.priority())),
                                    "rtcdc.label_length", Integer.toString(utf8(channel.label()).length),
                                    "rtcdc.protocol", init.protocol(),
                                    "rtcdc.protocol_length", Integer.toString(utf8(init.protocol()).length)),
                            "RFC 8832 section 5.1, RFC 8831 section 6.4; the DataChannelInit and the channel's id"));
                    // the acceptor answers first, so the opener has received something on the channel before it sends
                    exchange(capture, accepted, opened, to, id, channel.label() + ":r");
                    exchange(capture, opened, accepted, from, id, channel.label() + ":t");
                    var binary = utf8(channel.label() + ":b");
                    opened.send(ByteBuffer.wrap(binary));
                    received(accepted);
                    capture.intend(Intent.one("binary " + channel.label(), "sctp.data",
                            map("ip.src", host(from), "data.data", WireCheck.hex(binary)),
                            map("sctp.data_payload_proto_id", "53", "sctp.data_sid", Integer.toString(id)),
                            "RFC 8831 section 8: a binary message is PPID 53"));
                    opened.send("");
                    received(accepted);
                    opened.send(ByteBuffer.allocate(0));
                    received(accepted);
                    capture.intend(Intent.count("empty string " + channel.label(), "sctp.data",
                            map("ip.src", host(from), "sctp.data_sid", Integer.toString(id),
                                    "sctp.data_payload_proto_id", "56"), 1, map("data.len", "1"),
                            "RFC 8831 sections 6.6 and 8: an empty string is PPID 56 with one byte"));
                    capture.intend(Intent.count("empty binary " + channel.label(), "sctp.data",
                            map("ip.src", host(from), "sctp.data_sid", Integer.toString(id),
                                    "sctp.data_payload_proto_id", "57"), 1, map("data.len", "1"),
                            "RFC 8831 sections 6.6 and 8: an empty binary message is PPID 57 with one byte"));
                }
                var negotiatedId = 10;
                var negotiated = DataChannelInit.reliable().withNegotiatedId(negotiatedId);
                var left = client.createDataChannel("negotiated", negotiated);
                var right = server.createDataChannel("negotiated", negotiated);
                left.awaitOpen(TIMEOUT);
                right.awaitOpen(TIMEOUT);
                exchange(capture, left, right, CLIENT, negotiatedId, "negotiated:t");
                capture.intend(Intent.count("negotiated sends no DCEP", "sctp.data",
                        map("sctp.data_sid", Integer.toString(negotiatedId), "sctp.data_payload_proto_id", "50"), 0,
                        map(), "RFC 8832 section 6: a channel negotiated out of band opens without DCEP"));
                capture.close();
                var report = WireCheck.check(capture, tshark, DcepRules.rules(host(CLIENT), host(SERVER), ordered),
                        Map.of(), List.of());
                System.out.println("wire check of " + capture.pcap() + ": " + report.frames() + " frames, "
                        + report.comparisons() + " comparisons, table " + report.table());
                assertTrue(report.comparisons() > 0, "nothing was compared");
                report.assertClean();
            }
        }
    }

    /// Sends a text message from one channel, waits until the other receives it, and states its intent.
    private static void exchange(Capture capture, DataChannel from, DataChannel to, InetSocketAddress sender, int id,
                                 String text) throws Exception {
        from.send(text);
        received(to);
        capture.intend(Intent.one("text " + text, "sctp.data",
                map("ip.src", host(sender), "data.data", WireCheck.hex(utf8(text))),
                map("sctp.data_payload_proto_id", "51", "sctp.data_sid", Integer.toString(id)),
                "RFC 8831 section 8: a non-empty string is PPID 51"));
    }

    private static void received(DataChannel channel) throws Exception {
        if (channel.receive(TIMEOUT).isEmpty()) {
            throw new AssertionError("a message did not arrive within " + TIMEOUT);
        }
    }

    private static void connect(SctpTransport client, SctpTransport server) throws Exception {
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("the server did not start", failure.get());
        }
    }

    private static String host(InetSocketAddress address) {
        return address.getAddress().getHostAddress();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

}
