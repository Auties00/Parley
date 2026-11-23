package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// The media path and the application data view of a DTLS transport are [com.github.auties00.parley.net.DatagramTransport]s,
/// whose `close()` promises that no receiver call starts after it returns, even for a delivering thread that read the
/// receiver before the close. The test runs the transport from a class loader that splices a pause
/// ([DtlsViewReceiverPauseHook]) right before those receiver calls, as a thread descheduled there would be, and closes
/// the view meanwhile; nothing else changes.
@DisplayName("DTLS views starting a receiver call after close")
@Timeout(60)
class DtlsViewReceiverStartedAfterCloseTest {
    private static final String PREFIX = "com.github.auties00.parley.";
    private static final String HOOK = DtlsViewReceiverPauseHook.class.getName();
    private static final Set<String> SPLICED = Set.of("onLowerPacket", "drainApplicationData");

    /// Loads every Parley class itself (child first), splicing the hook before the receiver calls of the views.
    private static final class InstrumentingLoader extends ClassLoader {
        InstrumentingLoader(ClassLoader parent) {
            super(parent);
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.startsWith(PREFIX) || name.equals(HOOK)) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                var loaded = findLoadedClass(name);
                if (loaded == null) {
                    var resource = getParent().getResource(name.replace('.', '/') + ".class");
                    if (resource == null) {
                        throw new ClassNotFoundException(name);
                    }
                    byte[] bytes;
                    try (var in = resource.openStream()) {
                        bytes = in.readAllBytes();
                    } catch (IOException exception) {
                        throw new UncheckedIOException(exception);
                    }
                    if (name.equals(PREFIX + "dtls.DtlsConnection")) {
                        bytes = splice(bytes);
                    }
                    loaded = defineClass(name, bytes, 0, bytes.length);
                }
                if (resolve) {
                    resolveClass(loaded);
                }
                return loaded;
            }
        }

        private static byte[] splice(byte[] bytes) {
            var file = ClassFile.of();
            var hook = ClassDesc.of(HOOK);
            return file.transformClass(file.parse(bytes), ClassTransform.transformingMethodBodies(
                    method -> SPLICED.contains(method.methodName().stringValue()),
                    (builder, element) -> {
                        if (element instanceof InvokeInstruction invoke
                                && invoke.owner().asInternalName().equals("com/github/auties00/parley/net/PacketReceiver")
                                && invoke.name().equalsString("receive")) {
                            builder.invokestatic(hook, "pause", MethodTypeDesc.of(ConstantDescs.CD_void));
                        }
                        builder.with(element);
                    }));
        }
    }

    /// {@return what the scenario method `name` returns, run in a fresh instrumenting loader}
    private static int run(String name) throws Exception {
        var loader = new InstrumentingLoader(DtlsViewReceiverStartedAfterCloseTest.class.getClassLoader());
        var scenario = loader.loadClass(DtlsViewReceiverAfterCloseScenario.class.getName());
        return (int) scenario.getMethod(name).invoke(null);
    }

    @Test
    @DisplayName("the media path starts no RTP receiver call after its close() returned")
    void mediaPath() throws Exception {
        var result = run("mediaPath");
        assertNotEquals(-1, result, "no RTP packet reached the paused delivery");
        assertEquals(0, result, "media path receiver calls that started after close() returned");
    }

    @Test
    @DisplayName("the application data view starts no receiver call after its close() returned")
    void applicationData() throws Exception {
        var result = run("applicationData");
        assertNotEquals(-1, result, "no application data reached the paused delivery");
        assertEquals(0, result, "application data receiver calls that started after close() returned");
    }
}
