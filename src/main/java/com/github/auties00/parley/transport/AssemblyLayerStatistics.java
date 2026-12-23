package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsTransportStatistics;
import com.github.auties00.parley.ice.IceTransportStatistics;

import java.util.Objects;

/// The statistics of one layer of a [TransportAssembly], as [TransportAssembly#statistics()] lists them, bottom-up.
///
/// The built-in layers report their own statistics records; a layer of the application's own reports a [Custom]
/// through the supplier it was [added][TransportAssembly#add(String,AutoCloseable,java.util.function.Supplier)]
/// with. A layer without statistics, such as a demultiplexer or an RTP session, is not listed.
public sealed interface AssemblyLayerStatistics {
    /// {@return the name the layer was registered under}
    String name();

    /// The statistics of an ICE agent.
    ///
    /// @param name       the name of the layer
    /// @param statistics the agent's statistics
    record Ice(String name, IceTransportStatistics statistics) implements AssemblyLayerStatistics {
        /// Checks the components.
        public Ice {
            Objects.requireNonNull(name, "name cannot be null");
            Objects.requireNonNull(statistics, "statistics cannot be null");
        }
    }

    /// The statistics of a DTLS transport.
    ///
    /// @param name       the name of the layer
    /// @param statistics the transport's statistics
    record Dtls(String name, DtlsTransportStatistics statistics) implements AssemblyLayerStatistics {
        /// Checks the components.
        public Dtls {
            Objects.requireNonNull(name, "name cannot be null");
            Objects.requireNonNull(statistics, "statistics cannot be null");
        }
    }

    /// The statistics of an RTP transport: SRTP, plain, or one of the application's own, built by the assembly or
    /// [added][TransportAssembly#add(String,AutoCloseable)] to it.
    ///
    /// @param name       the name of the layer
    /// @param statistics the transport's statistics
    record Rtp(String name, RtpTransportStatistics statistics) implements AssemblyLayerStatistics {
        /// Checks the components.
        public Rtp {
            Objects.requireNonNull(name, "name cannot be null");
            Objects.requireNonNull(statistics, "statistics cannot be null");
        }
    }

    /// The counters of a [MediaTransport] [added][TransportAssembly#add(String,AutoCloseable)] as one layer, such as
    /// one built over a path of the assembly with
    /// [MediaTransport.Builder#buildOver(com.github.auties00.parley.net.DatagramTransport)].
    ///
    /// @param name       the name of the layer
    /// @param statistics the transport's statistics
    record Media(String name, MediaTransportStatistics statistics) implements AssemblyLayerStatistics {
        /// Checks the components.
        public Media {
            Objects.requireNonNull(name, "name cannot be null");
            Objects.requireNonNull(statistics, "statistics cannot be null");
        }
    }

    /// The statistics of a layer of the application's own, such as a tunnel or a custom RTP transport, which the
    /// supplier given to [TransportAssembly#add(String,AutoCloseable,java.util.function.Supplier)] reads each time:
    ///
    /// {@snippet lang = java :
    /// record TunnelStatistics(String name, long framesSent) implements AssemblyLayerStatistics.Custom {
    /// }
    /// }
    non-sealed interface Custom extends AssemblyLayerStatistics {
    }
}
