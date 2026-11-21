package com.github.auties00.parley.diagnostics;

import jdk.jfr.Category;
import jdk.jfr.Description;
import jdk.jfr.Enabled;
import jdk.jfr.Event;
import jdk.jfr.Label;
import jdk.jfr.StackTrace;

/// The base of every Parley JFR event: the [LogContext] of the component that raised it.
///
/// Events record no stack trace by default; a recording can turn it on per event with the `stackTrace` setting.
@Category("Parley")
@Enabled
@StackTrace(false)
abstract class ContextEvent extends Event {
    @Label("Connection")
    @Description("The peer connection, pc-1 and so on, or none for a component used on its own")
    String connection;

    @Label("Transport")
    @Description("The transport within the connection, the identifier its statistics use")
    String transport;

    @Label("Component")
    @Description("The component that raised the event: ice, dtls, srtp, rtp, sctp, turn, cc and so on")
    String component;

    @Label("Media Section")
    @Description("The mid of the media section, when the event concerns one")
    String mid;

    /// Copies `context` into the context fields.
    final void context(LogContext context) {
        connection = context.connection().orElse(null);
        transport = context.transport().orElse(null);
        component = context.component().orElse(null);
        mid = context.mid().orElse(null);
    }
}
