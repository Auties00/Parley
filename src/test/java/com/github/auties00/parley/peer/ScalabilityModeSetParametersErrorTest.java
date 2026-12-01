package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;

/// webrtc-svc section 4.2.2 adds its scalability mode checks to the conditions under which `setParameters` fails
/// with an `InvalidModificationError`: an encoding whose `codec` does not support its `scalabilityMode`, or whose
/// mode no send codec can satisfy. Only `addTransceiver` (section 4.2.1) fails with an `OperationError` for them.
///
/// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
@DisplayName("the error setParameters raises for an unsupported scalability mode")
class ScalabilityModeSetParametersErrorTest {
    @Test
    @DisplayName("a spatial mode on an encoding whose codec is VP8 is an InvalidModificationError")
    void codecWithoutSpatialLayers() {
        var peer = Peers.peer();
        try {
            var sender = peer.pc().addTransceiver(MediaKind.VIDEO).sender();
            var parameters = sender.getParameters();
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(parameters.withEncodings(
                    List.of(parameters.encodings().getFirst().withCodec(Codec.vp8()).withScalabilityMode("L2T2")))));
        } finally {
            peer.pc().close();
        }
    }

    @Test
    @DisplayName("a mode no codec supports is an InvalidModificationError")
    void unknownMode() {
        var peer = Peers.peer();
        try {
            var sender = peer.pc().addTransceiver(MediaKind.VIDEO).sender();
            var parameters = sender.getParameters();
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(parameters.withEncodings(
                    List.of(parameters.encodings().getFirst().withScalabilityMode("L4T4")))));
        } finally {
            peer.pc().close();
        }
    }
}
