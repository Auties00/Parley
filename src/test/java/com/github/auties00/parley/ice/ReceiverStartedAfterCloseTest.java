package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// `DatagramTransport.close()` promises that no receiver call starts after it returns, and the STUN receiver's contract
/// promises the same, so a delivery that passed the agent's closed check must keep `IceAgent.close()` waiting until
/// its receiver call is under way. The test runs the agent from a class loader that splices a pause
/// ([ReceiverAfterCloseDeliveryHook]) right before the calls of both receivers, as a reader thread descheduled there
/// would be, and closes the agent meanwhile; nothing else changes.
@DisplayName("IceAgent receiver started after close")
@Timeout(60)
class ReceiverStartedAfterCloseTest {
    private static final String PREFIX = "com.github.auties00.parley.";
    private static final String HOOK = ReceiverAfterCloseDeliveryHook.class.getName();

    /// Loads every Parley class itself (child first), splicing the hook into `IceAgent.onPacket`.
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
                    if (name.equals(PREFIX + "ice.IceAgent")) {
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
                    method -> method.methodName().equalsString("onPacket")
                            || method.methodName().equalsString("deliverStun"),
                    (builder, element) -> {
                        if (element instanceof InvokeInstruction invoke
                                && (invoke.owner().asInternalName().equals("com/github/auties00/parley/net/PacketReceiver")
                                || invoke.owner().asInternalName().equals("com/github/auties00/parley/stun/StunPacketReceiver"))
                                && invoke.name().equalsString("receive")) {
                            builder.invokestatic(hook, "pause", MethodTypeDesc.of(ConstantDescs.CD_void));
                        }
                        builder.with(element);
                    }));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @DisplayName("starts no receiver call after close() returned, even for a delivery paused right before its receiver call")
    void noReceiverCallAfterClose(boolean stun) throws Exception {
        ReceiverAfterCloseDeliveryHook.reset();
        var loader = new InstrumentingLoader(ReceiverStartedAfterCloseTest.class.getClassLoader());
        var scenario = loader.loadClass(ReceiverAfterCloseScenario.class.getName());
        var result = (int) scenario.getMethod("run", boolean.class).invoke(null, stun);
        assertNotEquals(-1, result, "nothing reached the paused delivery");
        assertEquals(0, result, (stun ? "STUN receiver" : "receiver") + " calls that started after close() returned");
    }
}
