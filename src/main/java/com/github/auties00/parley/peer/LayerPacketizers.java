package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.Packetizer;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/// The packetizers of a sender's layers, one per layer and payload type, created on the first frame of each.
///
/// Every frame a sender writes looks its packetizer up, so the lookup allocates nothing: the layers are fixed when the
/// pipeline is built, and a payload type is at most 127, whose `Integer` key the JDK caches.
///
/// # Threading
///
/// Safe for concurrent use; a packetizer itself is not, so its caller serializes the frames it packetizes.
final class LayerPacketizers {
    /// The packetizers by RTP stream id (`""` without simulcast), then payload type.
    private final Map<String, Map<Integer, Packetizer>> byLayer;
    /// Creates the packetizer of a codec.
    private final Function<Codec, Packetizer> factory;

    /// Creates the packetizers of `layers`, starting each layer with the packetizers `carried` holds for it.
    ///
    /// @param layers  the RTP stream ids of the layers
    /// @param factory creates the packetizer of a codec
    /// @param carried the packetizers a layer that continues a stream keeps, by RTP stream id, then payload type
    LayerPacketizers(Set<String> layers, Function<Codec, Packetizer> factory,
                     Map<String, Map<Integer, Packetizer>> carried) {
        var result = new HashMap<String, Map<Integer, Packetizer>>();
        layers.forEach(rid -> result.put(rid, new ConcurrentHashMap<>(carried.getOrDefault(rid, Map.of()))));
        this.byLayer = Map.copyOf(result);
        this.factory = factory;
    }

    /// {@return the packetizers created so far for the layer `rid`, by payload type, empty for an unknown layer}
    Map<Integer, Packetizer> layer(String rid) {
        return byLayer.getOrDefault(rid, Map.of());
    }

    /// {@return the packetizer of the layer `rid` for `codec` sent as `payloadType`, created on first use}
    ///
    /// @param rid the RTP stream id of one of the layers
    Packetizer packetizerOf(String rid, int payloadType, Codec codec) {
        var layer = byLayer.get(rid);
        var packetizer = layer.get(payloadType);
        return packetizer != null ? packetizer : layer.computeIfAbsent(payloadType, ignored -> factory.apply(codec));
    }
}
