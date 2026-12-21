package com.github.auties00.parley.rtp.session;

/// Chooses which earlier frames a RED packet repeats, and when to stop: by the loss the
/// peer reports, by the age of a frame, by its size, or by the room left in the packet.
///
/// For each packet, the stream offers the frames it remembers (at most the configuration's distance), newest first,
/// one call to [#select(int, long, int, int)] each, until the selector answers [Choice#STOP] or the frames run out.
/// A frame the selector repeats goes into the packet only if its block fits the room left and its timestamp offset
/// and length fit RED's header fields; the room the stream reports already accounts for the frame being sent and the
/// blocks taken before. The stream tells the selector of every receiver report about its media SSRC
/// ([#onReceptionReport(int, long)]), so a selector can scale redundancy to the loss: none on a clean path, more as
/// losses grow. A stream creates its selector from the [Factory] of its [RedConfig], so a selector keeps the state
/// of one stream.
///
/// {@snippet lang = java :
/// // Repeats the newest frame once the peer reports any loss, and two once it reports more than 5%
/// final class ByLoss implements RedundancySelector {
///     private int fractionLost;
///
///     public void onReceptionReport(int fractionLost, long rttNanos) {
///         this.fractionLost = fractionLost;
///     }
///
///     public Choice select(int age, long timestampOffset, int length, int room) {
///         var frames = fractionLost == 0 ? 0 : fractionLost <= 13 ? 1 : 2;
///         return age < frames ? Choice.REPEAT : Choice.STOP;
///     }
/// }
///
/// RedConfig red = new RedConfig(63, 2).withSelectorFactory(ByLoss::new);
/// }
///
/// # Threading
///
/// Both methods are called with the session's lock held: [#select(int, long, int, int)] on the thread that sends a
/// frame, [#onReceptionReport(int, long)] on the transport's RTCP reader thread. They must not block or call back
/// into the session. One selector is used by one stream.
///
/// @apiNote Experimental in 0.x.
/// @implSpec [#select(int, long, int, int)] runs for each frame offered to each packet, so it allocates nothing.
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
public interface RedundancySelector {
    /// What a packet does with the frame offered.
    enum Choice {
        /// Repeats the frame, room permitting, and goes on to the next older one.
        REPEAT,
        /// Leaves the frame out and goes on to the next older one.
        SKIP,
        /// Leaves the frame and every older one out.
        STOP
    }

    /// The selector of a [RedConfig] built without a factory: it repeats every frame remembered, newest first, while
    /// they fit, as browsers do. It keeps no state, so every stream shares it.
    RedundancySelector NEWEST_FIRST = new RedundancySelector() {
        @Override
        public Choice select(int age, long timestampOffset, int length, int room) {
            return Choice.REPEAT;
        }

        @Override
        public String toString() {
            return "RedundancySelector.NEWEST_FIRST";
        }
    };

    /// {@return what the packet does with the frame offered}
    ///
    /// @param age             the frame's place among those remembered, `0` for the newest
    /// @param timestampOffset how far the frame's RTP timestamp lies behind the packet's, in ticks of the stream's
    ///                        clock, positive
    /// @param length          the frame's length in bytes
    /// @param room            the bytes the packet still has for redundant blocks, each block taking four bytes of
    ///                        header besides its frame
    Choice select(int age, long timestampOffset, int length, int room);

    /// Learns a receiver report about the stream's media SSRC.
    ///
    /// @implSpec The default implementation does nothing.
    /// @param fractionLost the fraction of packets lost since the previous report, in units of `1/256`, `0..255`
    /// @param rttNanos     the round-trip time the report measured, in nanoseconds, or a negative value when it
    ///                     measured none
    default void onReceptionReport(int fractionLost, long rttNanos) {
    }

    /// Creates the selector of each RED stream ([RedConfig#selectorFactory()]).
    ///
    /// A send stream calls [#create()] when it is created, and again when a reconfiguration installs a
    /// [RedConfig] with another factory; one that keeps the factory keeps its selector, and what the selector
    /// learned. It is called with the session's lock held, so it must be quick and must not call back into the
    /// session.
    @FunctionalInterface
    interface Factory {
        /// The factory of a [RedConfig] built without one: it hands every stream [RedundancySelector#NEWEST_FIRST].
        Factory NEWEST_FIRST = new Factory() {
            @Override
            public RedundancySelector create() {
                return RedundancySelector.NEWEST_FIRST;
            }

            @Override
            public String toString() {
                return "RedundancySelector.Factory.NEWEST_FIRST";
            }
        };

        /// {@return the selector of one stream, a new one for every stream unless it keeps no state}
        RedundancySelector create();
    }
}
