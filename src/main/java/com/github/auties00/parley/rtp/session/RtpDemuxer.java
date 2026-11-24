package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.extension.RepairedRtpStreamId;
import com.github.auties00.parley.rtp.extension.RtpStreamId;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

/// Routes the RTP packets of a BUNDLE group to the stream each belongs to, as RFC 8843 section 9.2 and RFC 9429
/// section 5.2 prescribe.
///
/// For each packet, in order:
///
/// 1. A packet with a MID header extension goes to the route of that MID; when the MID has several routes
///    (simulcast), the RID or repaired RID header extension picks one, else the SSRC's earlier binding. The SSRC is
///    then bound to the route, replacing any earlier binding.
/// 2. Otherwise a packet whose SSRC is bound, or signaled by a route, goes to that route.
/// 3. Otherwise a packet whose payload type belongs to exactly one route goes there, and its SSRC is bound.
/// 4. Otherwise the packet is unmatched, reported with what it carried ([UnsignaledStream]).
///
/// A packet whose MID names no route is unmatched even when its SSRC is bound: the MID is authoritative. Learned
/// bindings are bounded ([#MAX_BINDINGS]), oldest first out.
///
/// In a session, the MID and RID items of an RTCP source description bind an SSRC too, but only one that has no
/// binding and that no route signals: the items carry nothing that orders them against the packets of the SSRC, so
/// they never replace what a packet or the signaling said.
///
/// The MID, RID and repaired RID are compared as bytes with the identifiers of the routes, encoded once, and the
/// bindings are kept by primitive SSRC, so routing a packet whose SSRC is already bound to the route its MID names
/// allocates nothing; the identifiers are decoded only for a packet no route claims.
///
/// The demuxer is generic so an SFU can route to its own targets. It is not thread-safe; the session confines it to
/// the transport's reader thread.
///
/// @param <T> the routing target
/// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.rfc-editor.org/rfc/rfc8852.html RFC 8852: RTP Stream Identifier Source Description (SDES)
public final class RtpDemuxer<T> {
    /// The most SSRC bindings learned from packets.
    public static final int MAX_BINDINGS = 4096;

    private final OptionalInt midId;
    private final OptionalInt ridId;
    private final OptionalInt repairedRidId;
    private final List<Route<T>> routes;
    /// The UTF-8 MID of each route, or `null` without one.
    private final byte[][] routeMids;
    /// The UTF-8 RID of each route, or `null` without one.
    private final byte[][] routeRids;
    /// The result of each route, built once.
    private final List<Result.Matched<T>> matched;
    /// The routes SSRCs are bound to, by index in [#routes], in the order they were bound.
    private final SsrcMap<Integer> bindings = new SsrcMap<>(false);

    /// One destination and the identifiers that lead to it.
    ///
    /// @param target       the destination
    /// @param mid          the MID of its m-section, if any
    /// @param rid          the RID of its encoding, if any; matched against both the RID and the repaired RID
    ///                     header extensions
    /// @param ssrcs        the SSRCs signaled for it (media, RTX, FEC)
    /// @param payloadTypes the payload types of its m-section (media, RTX, RED, FEC)
    /// @param <T>          the routing target
    public record Route<T>(T target, Optional<String> mid, Optional<String> rid, Set<Long> ssrcs,
                           Set<Integer> payloadTypes) {
        /// Checks the fields and copies the sets.
        public Route {
            Objects.requireNonNull(target, "target cannot be null");
            Objects.requireNonNull(mid, "mid cannot be null");
            Objects.requireNonNull(rid, "rid cannot be null");
            ssrcs = Set.copyOf(ssrcs);
            payloadTypes = Set.copyOf(payloadTypes);
        }
    }

    /// The outcome of routing one packet.
    ///
    /// @param <T> the routing target
    public sealed interface Result<T> {
        /// The packet belongs to a route.
        ///
        /// @param target the route's target
        /// @param <T>    the routing target
        record Matched<T>(T target) implements Result<T> {
            /// Checks the components.
            public Matched {
                Objects.requireNonNull(target, "target cannot be null");
            }
        }

        /// No route claims the packet.
        ///
        /// @param stream what the packet carried
        /// @param <T>    the routing target
        record Unmatched<T>(UnsignaledStream stream) implements Result<T> {
            /// Checks the components.
            public Unmatched {
                Objects.requireNonNull(stream, "stream cannot be null");
            }
        }
    }

    private RtpDemuxer(HeaderExtensionMap extensions, List<Route<T>> routes) {
        this.midId = extensions.idOf(HeaderExtensionUris.MID);
        this.ridId = extensions.idOf(HeaderExtensionUris.RTP_STREAM_ID);
        this.repairedRidId = extensions.idOf(HeaderExtensionUris.REPAIRED_RTP_STREAM_ID);
        this.routes = List.copyOf(routes);
        this.routeMids = new byte[this.routes.size()][];
        this.routeRids = new byte[this.routes.size()][];
        var results = new ArrayList<Result.Matched<T>>(this.routes.size());
        for (var index = 0; index < this.routes.size(); index++) {
            var route = this.routes.get(index);
            routeMids[index] = route.mid().map(value -> value.getBytes(StandardCharsets.UTF_8)).orElse(null);
            routeRids[index] = route.rid().map(value -> value.getBytes(StandardCharsets.UTF_8)).orElse(null);
            results.add(new Result.Matched<>(route.target()));
        }
        this.matched = List.copyOf(results);
    }

    /// Creates a demuxer.
    ///
    /// @param extensions the header extension ids of the BUNDLE group, which locate the MID, RID and repaired RID
    /// @param routes     the routes
    /// @param <T>        the routing target
    /// @return the demuxer, with no learned binding
    public static <T> RtpDemuxer<T> create(HeaderExtensionMap extensions, List<Route<T>> routes) {
        Objects.requireNonNull(extensions, "extensions cannot be null");
        Objects.requireNonNull(routes, "routes cannot be null");
        return new RtpDemuxer<>(extensions, routes);
    }

    /// {@return a demuxer with new routes that keeps the bindings whose target is still routed}
    ///
    /// @param extensions the header extension ids of the BUNDLE group
    /// @param routes     the new routes
    public RtpDemuxer<T> withRoutes(HeaderExtensionMap extensions, List<Route<T>> routes) {
        return withRoutes(extensions, routes, null, null);
    }

    /// {@return a demuxer with new routes that keeps the bindings whose target is still routed, the bindings of
    /// `previous` moving to `next`, the target that replaces it}
    ///
    /// @param previous a target the new routes no longer name, or `null` for none
    /// @param next     the target that takes over the bindings of `previous`, or `null` for none
    RtpDemuxer<T> withRoutes(HeaderExtensionMap extensions, List<Route<T>> routes, T previous, T next) {
        var successor = create(extensions, routes);
        bindings.forEachInOrder((ssrc, index) -> {
            var bound = this.routes.get(index).target();
            var target = previous != null && bound.equals(previous) ? next : bound;
            for (var candidate = 0; candidate < successor.routes.size(); candidate++) {
                if (successor.routes.get(candidate).target().equals(target)) {
                    successor.bindIndex(ssrc, candidate);
                    break;
                }
            }
        });
        return successor;
    }

    /// {@return the routes}
    public List<Route<T>> routes() {
        return routes;
    }

    /// Routes a packet, learning its SSRC binding when the packet identifies its route.
    ///
    /// @param packet the packet
    /// @return the target, or what the packet carried when no route claims it
    public Result<T> route(RtpPacket packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        var fast = routeByBytes(packet);
        if (fast >= 0) {
            return matched.get(fast);
        }
        var ssrc = packet.ssrc();
        var mid = identifier(packet, midId, "mid");
        var rid = identifier(packet, ridId, "rid");
        var repairedRid = identifier(packet, repairedRidId, "repaired rid");
        if (mid.isPresent()) {
            var candidates = new ArrayList<Route<T>>(2);
            for (var route : routes) {
                if (route.mid().equals(mid)) {
                    candidates.add(route);
                }
            }
            var chosen = pick(candidates, rid.or(() -> repairedRid), ssrc);
            if (chosen.isEmpty()) {
                return new Result.Unmatched<>(new UnsignaledStream(ssrc, packet.payloadType(), mid, rid, repairedRid));
            }
            return bindTo(ssrc, routes.indexOf(chosen.get()));
        }
        var bound = bindings.get(ssrc);
        if (bound != null) {
            return matched.get(bound);
        }
        for (var index = 0; index < routes.size(); index++) {
            if (routes.get(index).ssrcs().contains(ssrc)) {
                return bindTo(ssrc, index);
            }
        }
        if (rid.isPresent() || repairedRid.isPresent()) {
            var byRid = -1;
            var count = 0;
            for (var index = 0; index < routes.size(); index++) {
                var route = routes.get(index);
                if (route.rid().equals(rid) || route.rid().equals(repairedRid)) {
                    byRid = index;
                    count++;
                }
            }
            if (count == 1) {
                return bindTo(ssrc, byRid);
            }
        }
        var byType = -1;
        for (var index = 0; index < routes.size(); index++) {
            if (routes.get(index).payloadTypes().contains(packet.payloadType())) {
                if (byType >= 0) {
                    byType = -1;
                    break;
                }
                byType = index;
            }
        }
        if (byType >= 0) {
            return bindTo(ssrc, byType);
        }
        return new Result.Unmatched<>(new UnsignaledStream(ssrc, packet.payloadType(), mid, rid, repairedRid));
    }

    /// {@return the index of the route a packet whose MID matches a route's bytes goes to, binding its SSRC; `-1`
    /// when the packet has no MID, no route's MID equals it, or the routes it names need decoded identifiers to tell
    /// apart}
    ///
    /// This is the path of every packet of a stream that keeps sending its MID: it reads the identifiers in place and
    /// allocates nothing once the SSRC is bound. A packet whose identifiers name the route its SSRC is bound to costs
    /// one comparison whatever the number of routes; only another MID or RID scans them, so the MID still prevails
    /// over the binding.
    private int routeByBytes(RtpPacket packet) {
        if (midId.isEmpty()) {
            return -1;
        }
        var mid = midId.getAsInt();
        var midRange = packet.extensionRange(mid);
        if (midRange < 0) {
            return -1;
        }
        var rid = -1;
        var ridRange = -1L;
        if (ridId.isPresent()) {
            ridRange = packet.extensionRange(ridId.getAsInt());
            rid = ridId.getAsInt();
        }
        if (ridRange < 0 && repairedRidId.isPresent()) {
            ridRange = packet.extensionRange(repairedRidId.getAsInt());
            rid = repairedRidId.getAsInt();
        }
        var ssrc = packet.ssrc();
        var bound = bindings.peek(ssrc);
        if (bound != null) {
            int index = bound;
            if (routeMids[index] != null && sameIdentifier(packet, mid, midRange, routeMids[index]) && (ridRange < 0
                    || routeRids[index] != null && sameIdentifier(packet, rid, ridRange, routeRids[index]))) {
                return index;
            }
        }
        var first = -1;
        var candidates = 0;
        for (var index = 0; index < routes.size(); index++) {
            if (routeMids[index] != null && sameIdentifier(packet, mid, midRange, routeMids[index])) {
                if (first < 0) {
                    first = index;
                }
                candidates++;
            }
        }
        if (first < 0) {
            return -1;
        }
        int chosen;
        if (ridRange >= 0) {
            chosen = -1;
            for (var index = first; index < routes.size(); index++) {
                if (routeMids[index] != null && routeRids[index] != null
                        && sameIdentifier(packet, mid, midRange, routeMids[index])
                        && sameIdentifier(packet, rid, ridRange, routeRids[index])) {
                    chosen = index;
                    break;
                }
            }
        } else if (candidates == 1) {
            chosen = first;
        } else {
            chosen = -1;
        }
        if (chosen < 0) {
            return -1;
        }
        bindTo(ssrc, chosen);
        return chosen;
    }

    /// {@return whether an identifier element holds the UTF-8 bytes of `expected`, ignoring the trailing zero bytes
    /// some senders pad it with}
    ///
    /// The value is read in place, without a view of it.
    ///
    /// @param id    the element's id
    /// @param range the element's [RtpPacket#extensionRange(int)], not `-1`
    private static boolean sameIdentifier(RtpPacket packet, int id, long range, byte[] expected) {
        var length = (int) range;
        while (length > 0 && packet.extensionByte(id, length - 1) == 0) {
            length--;
        }
        if (length != expected.length) {
            return false;
        }
        for (var i = 0; i < length; i++) {
            if (packet.extensionByte(id, i) != (expected[i] & 0xFF)) {
                return false;
            }
        }
        return true;
    }

    /// Binds an SSRC to a route unless it already is.
    ///
    /// @return the route's result
    private Result<T> bindTo(long ssrc, int index) {
        var bound = bindings.peek(ssrc);
        if (bound == null || bound != index) {
            bindIndex(ssrc, index);
        }
        return matched.get(index);
    }

    private void bindIndex(long ssrc, int index) {
        bindings.put(ssrc, index);
        if (bindings.size() > MAX_BINDINGS) {
            bindings.removeEldest();
        }
    }

    private Optional<Route<T>> pick(List<Route<T>> candidates, Optional<String> rid, long ssrc) {
        if (candidates.isEmpty()) {
            return Optional.empty();
        }
        if (rid.isPresent()) {
            for (var route : candidates) {
                if (route.rid().equals(rid)) {
                    return Optional.of(route);
                }
            }
            return Optional.empty();
        }
        var bound = bindings.get(ssrc);
        if (bound != null && candidates.contains(routes.get(bound))) {
            return Optional.of(routes.get(bound));
        }
        for (var route : candidates) {
            if (route.ssrcs().contains(ssrc)) {
                return Optional.of(route);
            }
        }
        if (candidates.size() == 1) {
            return Optional.of(candidates.getFirst());
        }
        return Optional.empty();
    }

    /// Binds an SSRC to the route of a target, as when signaling announces it after the first packets.
    ///
    /// @param ssrc   the SSRC
    /// @param target the target, which must be routed
    /// @throws IllegalArgumentException if no route leads to `target`
    public void bind(long ssrc, T target) {
        for (var index = 0; index < routes.size(); index++) {
            if (routes.get(index).target().equals(target)) {
                bindTo(ssrc, index);
                return;
            }
        }
        throw new IllegalArgumentException("no route leads to " + target);
    }

    /// Binds an SSRC to the route the MID and RID items of its RTCP source description name, as a packet carrying
    /// them in header extensions would, unless the SSRC is already bound or signaled by a route.
    ///
    /// A MID picks its route, the RID choosing among several (simulcast); without a MID, the RID picks the one route
    /// it names. Nothing is bound when the identifiers name no route or do not tell the routes apart.
    ///
    /// @param ssrc the described SSRC
    /// @param mid  the value of the MID item, if the chunk has one
    /// @param rid  the value of the RtpStreamId item, else of the RepairedRtpStreamId item, if the chunk has one
    /// @return whether the SSRC was bound
    /// @spec https://www.rfc-editor.org/rfc/rfc8843.html#section-9.2 RFC 8843 section 9.2: Associating RTP/RTCP Streams with the Correct SDP Media Description
    /// @spec https://www.rfc-editor.org/rfc/rfc8852.html#section-3 RFC 8852 section 3: Usage of RtpStreamId and RepairedRtpStreamId in RTP and RTCP
    boolean bindDescribed(long ssrc, Optional<String> mid, Optional<String> rid) {
        if (bindings.peek(ssrc) != null || mid.isEmpty() && rid.isEmpty()) {
            return false;
        }
        var chosen = -1;
        var candidates = 0;
        for (var index = 0; index < routes.size(); index++) {
            var route = routes.get(index);
            if (route.ssrcs().contains(ssrc)) {
                return false;
            }
            if ((mid.isEmpty() || route.mid().equals(mid)) && (rid.isEmpty() || route.rid().equals(rid))) {
                chosen = index;
                candidates++;
            }
        }
        if (candidates != 1) {
            return false;
        }
        bindIndex(ssrc, chosen);
        return true;
    }

    /// Forgets the binding of an SSRC, as after a BYE.
    ///
    /// @param ssrc the SSRC
    public void unbind(long ssrc) {
        bindings.remove(ssrc);
    }

    /// {@return the target an SSRC is bound to}
    ///
    /// @param ssrc the SSRC
    public Optional<T> boundTarget(long ssrc) {
        var index = bindings.get(ssrc);
        return index == null ? Optional.empty() : Optional.of(routes.get(index).target());
    }

    private static Optional<String> identifier(RtpPacket packet, OptionalInt id, String name) {
        if (id.isEmpty()) {
            return Optional.empty();
        }
        var value = packet.extension(id.getAsInt());
        if (value.isEmpty()) {
            return Optional.empty();
        }
        try {
            ByteBuffer buffer = value.get();
            return Optional.of(switch (name) {
                case "mid" -> Mid.parse(buffer).value();
                case "rid" -> RtpStreamId.parse(buffer).value();
                default -> RepairedRtpStreamId.parse(buffer).value();
            });
        } catch (RtpFormatException exception) {
            return Optional.empty();
        }
    }
}
