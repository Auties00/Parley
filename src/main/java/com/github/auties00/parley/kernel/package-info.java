/// Provides the byte kernels the packet paths of Parley run, for code of the application's own that works on the
/// same bytes: the XOR of a custom forward error correction scheme ([com.github.auties00.parley.rtp.session.FecScheme])
/// and the search for the start codes of a custom payload format.
///
/// [ByteKernels] runs the incubating Vector API when the application resolves `jdk.incubator.vector`
/// (`--add-modules jdk.incubator.vector`) on a platform whose vectors are wider than 64 bits and the
/// {@systemProperty parley.vector} system property is not `false`, and scalar code with identical results
/// otherwise; an application compiles and runs against it without the incubating module.
///
/// Unless otherwise noted, passing `null` to a method of a type in this package throws [NullPointerException].
package com.github.auties00.parley.kernel;
