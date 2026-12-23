package com.github.auties00.parley.diagnostics;

import jdk.jfr.Category;
import jdk.jfr.Description;
import jdk.jfr.Enabled;
import jdk.jfr.Event;
import jdk.jfr.Label;
import jdk.jfr.StackTrace;

/// The base of every Parley JFR event: it records the [LogContext] of the component that raised it, so a recording
/// tells which connection, transport, component and media section each event belongs to.
///
/// An application that plugs its own code into a stack (a congestion controller, an RTP transport, a scheduler)
/// extends it to record events of its own with the same context, in the `Parley` category unless it names another:
///
/// {@snippet lang = java :
/// @jdk.jfr.Name("myapp.PathSwitch")
/// @jdk.jfr.Label("Path Switch")
/// static final class PathSwitchEvent extends ContextEvent {
///     @jdk.jfr.Label("Path")
///     String path;
/// }
///
/// static void pathSwitched(String path) {
///     var event = new PathSwitchEvent();
///     if (event.shouldCommit()) {
///         event.context(LogContext.current());
///         event.path = path;
///         event.commit();
///     }
/// }
/// }
///
/// Events record no stack trace by default; a recording can turn it on per event with the `stackTrace` setting.
@Category("Parley")
@Enabled
@StackTrace(false)
public abstract class ContextEvent extends Event {
    /// The peer connection, `pc-1` and so on, or `null` for a component used on its own.
    @Label("Connection")
    @Description("The peer connection, pc-1 and so on, or none for a component used on its own")
    protected String connection;

    /// The transport within the connection, the identifier its statistics use, or `null`.
    @Label("Transport")
    @Description("The transport within the connection, the identifier its statistics use")
    protected String transport;

    /// The component that raised the event, or `null`.
    @Label("Component")
    @Description("The component that raised the event: ice, dtls, srtp, rtp, sctp, turn, cc and so on")
    protected String component;

    /// The media section the event concerns, or `null`.
    @Label("Media Section")
    @Description("The mid of the media section, when the event concerns one")
    protected String mid;

    /// Creates an event with no context.
    protected ContextEvent() {
    }

    /// Copies `context` into the context fields, which a subclass does before it commits the event.
    ///
    /// @param context the context of the work that raises the event, typically [LogContext#current()]
    public final void context(LogContext context) {
        connection = context.connection().orElse(null);
        transport = context.transport().orElse(null);
        component = context.component().orElse(null);
        mid = context.mid().orElse(null);
    }
}
