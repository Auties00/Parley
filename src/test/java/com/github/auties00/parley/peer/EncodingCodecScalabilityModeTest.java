package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A spatial scalability mode is refused for an encoding that sends a codec without spatial layers, even when
/// another codec the sender may send has them: `setParameters` documents an `InvalidModificationException` for a mode
/// the webrtc-svc table does not define for the sender's codec.
@DisplayName("scalability mode checked against the encoding's codec")
class EncodingCodecScalabilityModeTest {
    @Test
    @DisplayName("setParameters refuses L3T3 on an encoding that sends VP8")
    void vp8Spatial() {
        try (var connection = PeerConnection.create()) {
            var sender = connection.addTrack(LocalTrack.video("cam"), "s");
            var parameters = sender.getParameters();
            var encoding = parameters.encodings().getFirst().withCodec(Codec.vp8()).withScalabilityMode("L3T3");
            assertThrows(InvalidModificationException.class,
                    () -> sender.setParameters(parameters.withEncodings(List.of(encoding))),
                    "VP8 has no spatial layers, yet L3T3 was accepted for an encoding that sends it");
        }
    }

    @Test
    @DisplayName("addTransceiver refuses L3T3 on an encoding that sends VP8")
    void vp8SpatialAddTransceiver() {
        try (var connection = PeerConnection.create()) {
            var init = TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.defaults().withCodec(Codec.vp8()).withScalabilityMode("L3T3")))
                    .build();
            assertThrows(OperationErrorException.class, () -> connection.addTransceiver(LocalTrack.video("cam"), init),
                    "VP8 has no spatial layers, yet L3T3 was accepted for an encoding that sends it");
        }
    }

    @Test
    @DisplayName("addTransceiver accepts L3T3 on an encoding that sends VP9")
    void vp9SpatialAddTransceiver() {
        try (var connection = PeerConnection.create()) {
            var init = TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.defaults().withCodec(Codec.vp9()).withScalabilityMode("L3T3")))
                    .build();
            assertDoesNotThrow(() -> connection.addTransceiver(LocalTrack.video("cam"), init));
        }
    }
}
