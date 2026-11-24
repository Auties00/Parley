package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.session.FecConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Column FEC of an RFC 8627 row and column layout protects against bursts up to `L` packets long only while a column
/// spans fewer sequence numbers than the decoder keeps (`FecDecoder.MEDIA_WINDOW`): the layouts at that limit recover
/// a lost row, and the wider ones, whose column repair could recover nothing, are refused.
@DisplayName("FlexFEC column repair beyond the decoder window")
class FlexfecColumnSpanBeyondDecoderWindowTest {
    private static final long SSRC = 0x1234L;

    private static RtpPacket media(int sequence) throws RtpFormatException {
        var payload = new byte[50];
        for (var i = 0; i < payload.length; i++) {
            payload[i] = (byte) (sequence * 7 + i);
        }
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(256)).payloadType(96).ssrc(SSRC)
                .sequence(sequence & 0xFFFF).timestamp(sequence * 3000L).payload(ByteBuffer.wrap(payload))
                .finish()).copy();
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    @ParameterizedTest(name = "L={0} D={1}")
    @CsvSource({"255, 3", "73, 8", "16, 5"})
    @DisplayName("column repair packets of the widest accepted layouts recover a lost row (a burst of L packets)")
    void lostRowRecovered(int columns, int rows) throws Exception {
        var encoder = FecEncoder.rowColumn(SSRC, columns, rows, false);
        var decoder = new FecDecoder(FecFormat.FLEXFEC, SSRC);
        var base = 1000;
        // The third row, a burst exactly as long as a row, is lost; every column repair packet arrives
        var lostRow = 2;
        var originals = new HashMap<Integer, RtpPacket>();
        var lost = new TreeSet<Integer>();
        var recovered = new TreeSet<Integer>();
        for (var index = 0; index < columns * rows; index++) {
            var packet = media(base + index);
            originals.put(packet.sequence(), packet);
            encoder.add(packet);
            if (index / columns == lostRow) {
                lost.add(packet.sequence());
            } else {
                decoder.addMedia(packet);
            }
            for (var repair : encoder.flush()) {
                for (var rebuilt : decoder.addFec(repair)) {
                    recovered.add(rebuilt.sequence());
                    assertArrayEquals(bytes(originals.get(rebuilt.sequence()).buffer()), bytes(rebuilt.buffer()),
                            "packet " + rebuilt.sequence() + " rebuilt with other bytes");
                }
            }
        }
        assertEquals(lost, recovered, "L=" + columns + " D=" + rows + ": lost row not recovered (" + recovered.size()
                + " of " + lost.size() + ")");
    }

    @ParameterizedTest(name = "L={0} D={1}")
    @CsvSource({"128, 5", "100, 7", "64, 9", "255, 4", "255, 255", "8, 65"})
    @DisplayName("layouts whose columns span the decoder window or more are refused")
    void wideLayoutRefused(int columns, int rows) {
        assertThrows(IllegalArgumentException.class, () -> FecEncoder.rowColumn(SSRC, columns, rows, false));
        assertThrows(IllegalArgumentException.class, () -> new FecConfig.FlexfecScheme.RowColumn(columns, rows, false));
    }
}
