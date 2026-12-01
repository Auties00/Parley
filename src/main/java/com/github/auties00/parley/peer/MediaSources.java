package com.github.auties00.parley.peer;

import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/// The media sources of a connection, the objects webrtc-stats reports as `media-source`: one for each local track
/// attached to a sender of the connection, whatever the negotiation state, from the attachment until the track is no
/// longer attached to any of them.
///
/// Each attachment is a new source: its id, `MS<track>_<n>`, counts the attachments of tracks with that id on the
/// connection, so no id is reused, and its counters start at the attachment. Safe for use from any thread.
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
final class MediaSources {
    /// One attachment of a track.
    ///
    /// @param id       the statistics id
    /// @param track    the track
    /// @param frames   the source frames the track had counted when it was attached, which the source leaves out
    /// @param energy   the total audio energy the track had measured when it was attached, in the unit of
    ///                 `totalAudioEnergy`
    /// @param duration the audio duration the track had measured when it was attached, in seconds
    /// @param attachedNanos when the track was attached, on the connection's clock
    record Source(String id, LocalTrack track, long frames, double energy, double duration, long attachedNanos) {
        /// {@return a source for `track` attached at `nowNanos`, counting from its current totals}
        static Source attach(String id, LocalTrack track, long nowNanos) {
            var statistics = track.sourceStatistics();
            return new Source(id, track, track.sourceFrames(), statistics.totalAudioEnergy().orElse(0),
                    statistics.totalSamplesDuration().orElse(0), nowNanos);
        }
    }

    /// Guards every field.
    private final Object lock = new Object();
    /// The source of each attached track; guarded by [#lock].
    private final Map<LocalTrack, Source> attached = new IdentityHashMap<>();
    /// The attachments so far of the tracks with each id; guarded by [#lock].
    private final Map<String, Long> attachments = new HashMap<>();

    /// Sets the tracks attached to the connection's senders: a track not attached before becomes a new source, and the
    /// source of a track no longer attached ends.
    ///
    /// @param nowNanos the reading of the connection's clock at which a new source is attached
    void update(Set<LocalTrack> tracks, long nowNanos) {
        synchronized (lock) {
            attached.keySet().removeIf(track -> !tracks.contains(track));
            for (var track : tracks) {
                if (!attached.containsKey(track)) {
                    var number = attachments.merge(track.id(), 1L, Long::sum);
                    attached.put(track, Source.attach("MS" + track.id() + "_" + number, track, nowNanos));
                }
            }
        }
    }

    /// {@return the sources of the tracks attached now, in no particular order}
    List<Source> sources() {
        synchronized (lock) {
            return List.copyOf(attached.values());
        }
    }

    /// {@return the id of the source of `track` among `sources`, or an empty optional when it is not attached}
    static Optional<String> idOf(List<Source> sources, LocalTrack track) {
        for (var source : sources) {
            if (source.track() == track) {
                return Optional.of(source.id());
            }
        }
        return Optional.empty();
    }
}
