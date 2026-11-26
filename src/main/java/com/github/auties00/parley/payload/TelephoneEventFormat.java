package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;

import java.nio.ByteBuffer;
import java.util.BitSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// The `telephone-event` payload format of RFC 4733: DTMF digits and other telephony events, sent at the clock rate
/// of the audio codec they accompany.
///
/// A frame of this format is one payload: one or more [TelephoneEvent] blocks, the last one reporting the current
/// event. The packetizer sets the marker bit on the first packet of each event, recognised by a block that starts
/// later than the previous event: a block starts at the payload's RTP timestamp plus the durations of the blocks
/// before it, so a payload that packs the end of one event with the beginning of the next (RFC 4733 section 2.5.1.5)
/// carries the marker bit and the next event's later packets do not. Neither a retransmitted report (an earlier
/// timestamp) nor the first packet of a long event's next segment (a timestamp `0xFFFF` units after a segment that
/// reported the full `0xFFFF` units of the same event without the end flag) carries it, as RFC 4733 section 2.5.1.3
/// requires. [DtmfToneSequence] produces the frames of a tone string with the timing browsers use.
///
/// @param codec the codec, `audio/telephone-event`
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
public record TelephoneEventFormat(Codec codec) implements PayloadFormat {
    /// The longest duration one segment of an event reports, the largest value of the 16-bit duration field.
    private static final int MAX_SEGMENT = 0xFFFF;

    /// Creates the format.
    ///
    /// @param codec the codec
    /// @throws IllegalArgumentException if the codec is not `audio/telephone-event`
    public TelephoneEventFormat {
        Objects.requireNonNull(codec, "codec cannot be null");
        if (!codec.mimeType().equalsIgnoreCase("audio/telephone-event")) {
            throw new IllegalArgumentException("not audio/telephone-event: " + codec);
        }
    }

    /// {@return the event codes the codec declares, from its format parameter list such as `0-15,66`; the DTMF events
    /// `0-15` when the list is absent or malformed}
    ///
    /// The list is read from the parameter with the empty name, as [Codec#parseFormatParameters(String)] stores it,
    /// or from the name of the codec's only parameter when that parameter has an empty value, as
    /// [com.github.auties00.parley.sdp.SdpAttribute.Fmtp#parameterMap()] gives a bare value.
    public BitSet events() {
        var result = new BitSet(256);
        var list = codec.formatParameter("").or(() -> {
            var parameters = codec.formatParameters();
            if (parameters.size() != 1) {
                return Optional.<String>empty();
            }
            var only = parameters.entrySet().iterator().next();
            return only.getValue().isEmpty() ? Optional.of(only.getKey()) : Optional.<String>empty();
        });
        if (list.isEmpty()) {
            result.set(0, 16);
            return result;
        }
        try {
            for (var part : list.get().split(",")) {
                var range = part.strip();
                var dash = range.indexOf('-');
                var low = Integer.parseInt(dash < 0 ? range : range.substring(0, dash).strip());
                var high = dash < 0 ? low : Integer.parseInt(range.substring(dash + 1).strip());
                if (low < 0 || high > 255 || low > high) {
                    throw new NumberFormatException(range);
                }
                result.set(low, high + 1);
            }
        } catch (NumberFormatException exception) {
            result.clear();
            result.set(0, 16);
        }
        return result;
    }

    @Override
    public Packetizer packetizer(PacketizerConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        return new Packetizer() {
            /// The RTP timestamp of the current event's latest segment, or `-1` before the first frame.
            private long segmentTimestamp = -1;

            /// The event code of the current event.
            private int eventCode;

            /// Whether the latest segment reported the full `0xFFFF` units without the end flag, so the event's next
            /// segment may follow at `segmentTimestamp + 0xFFFF`.
            private boolean segmentFull;

            @Override
            public List<PacketizedPayload> packetize(EncodedFrame frame) {
                Payloads.checkKind(frame, MediaKind.AUDIO);
                var data = frame.data();
                if (!valid(data) || data.remaining() > config.maxPayloadSize()) {
                    throw new IllegalArgumentException("not a telephone-event payload of whole blocks");
                }
                var marker = false;
                var blockStart = frame.rtpTimestamp();
                for (var offset = data.position(); offset < data.limit(); offset += TelephoneEvent.SIZE) {
                    var code = data.get(offset) & 0xFF;
                    var end = (data.get(offset + 1) & 0x80) != 0;
                    var duration = (data.get(offset + 2) & 0xFF) << 8 | data.get(offset + 3) & 0xFF;
                    marker |= track(blockStart, code, end, !end && duration == MAX_SEGMENT);
                    blockStart = (blockStart + duration) & 0xFFFFFFFFL;
                }
                return List.of(PacketizedPayload.of(data, marker));
            }

            /// Updates the current event with one block of a payload.
            ///
            /// @param timestamp the RTP timestamp the block starts at: the payload's for its first block, plus the
            ///                  durations of the blocks before it in a payload that packs several events
            /// @param full whether the block reports the full `0xFFFF` units without the end flag
            /// @return whether the block begins a new event
            private boolean track(long timestamp, int code, boolean end, boolean full) {
                var advance = (int) (timestamp - segmentTimestamp);
                if (segmentTimestamp < 0
                        || advance > 0 && (advance != MAX_SEGMENT || code != eventCode || !segmentFull)) {
                    segmentTimestamp = timestamp;
                    eventCode = code;
                    segmentFull = full;
                    return true;
                }
                if (advance > 0) {
                    segmentTimestamp = timestamp;
                    segmentFull = full;
                } else if (advance == 0 && code == eventCode) {
                    segmentFull = !end && (segmentFull || full);
                }
                return false;
            }
        };
    }

    @Override
    public Depacketizer depacketizer(DepacketizerConfig config) {
        return new AudioDepacketizer(codec, TelephoneEventFormat::valid, Objects.requireNonNull(config, "config cannot be null"));
    }

    /// {@return `true`: every event block stands alone}
    ///
    /// @param payload the payload
    @Override
    public boolean isKeyFrame(ByteBuffer payload) {
        Objects.requireNonNull(payload, "payload cannot be null");
        return true;
    }

    /// {@return an empty optional: every packet of an event repeats the event's start timestamp, so a payload spans no
    /// timestamp range of its own}
    ///
    /// @param payload the payload
    @Override
    public OptionalInt timestampDuration(ByteBuffer payload) {
        Objects.requireNonNull(payload, "payload cannot be null");
        return OptionalInt.empty();
    }

    /// {@return whether a payload is a whole, non-zero number of event blocks}
    private static boolean valid(ByteBuffer payload) {
        return payload.hasRemaining() && payload.remaining() % TelephoneEvent.SIZE == 0;
    }
}
