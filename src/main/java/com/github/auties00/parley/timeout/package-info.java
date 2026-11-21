/// Provides [Timeouts], the conversion of the `Duration` timeouts of Parley's blocking calls to nanoseconds and
/// deadlines, so every waiting call treats negative and unbounded timeouts alike.
///
/// The package is not exported: the public waiting calls of the other packages use it and document its rule.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.timeout;
