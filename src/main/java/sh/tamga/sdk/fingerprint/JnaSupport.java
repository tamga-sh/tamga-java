package sh.tamga.sdk.fingerprint;

/**
 * Loads the JNA-backed readers without a compile-time or link-time reference to them, so a JVM
 * that has no JNA never resolves a JNA class.
 *
 * <p>Two things can go wrong and they are kept apart: JNA is not on the classpath at all (the
 * caller is told which coordinates to add), or it is there but its native part cannot start on
 * this machine (an {@code io-error}, because adding the jar again would not help).
 */
final class JnaSupport {

  /** What to add to a project that wants Windows or macOS hardware sources. */
  static final String HINT = "JNA is not on the classpath: add net.java.dev.jna:jna:5.19.1 and"
      + " net.java.dev.jna:jna-platform:5.19.1 to read this source on Windows and macOS.";

  static final String INIT_HINT = "JNA is on the classpath but could not initialise its native"
      + " support on this machine.";

  static final String WINDOWS_IMPL = "sh.tamga.sdk.fingerprint.JnaWindowsApi";
  static final String MAC_IMPL = "sh.tamga.sdk.fingerprint.JnaMacApi";

  private static final String PROBE_CORE = "com.sun.jna.Native";
  private static final String PROBE_WINDOWS = "com.sun.jna.platform.win32.Kernel32";
  private static final String PROBE_MAC = "com.sun.jna.platform.mac.IOKit";

  private JnaSupport() {
  }

  /** The outcome of one load attempt: an implementation, or why there is none. */
  static final class Loaded<T> {
    private final T api;
    private final String hint;

    private Loaded(T api, String hint) {
      this.api = api;
      this.hint = hint;
    }

    static <T> Loaded<T> of(T api) {
      return new Loaded<>(api, null);
    }

    static <T> Loaded<T> absent() {
      return new Loaded<>(null, HINT);
    }

    static <T> Loaded<T> failed() {
      return new Loaded<>(null, INIT_HINT);
    }

    /** The implementation, or {@code null} when {@link #hint()} says why there is none. */
    T api() {
      return api;
    }

    /** Why there is no implementation; {@code null} when there is one. */
    String hint() {
      return hint;
    }

    boolean isAbsent() {
      return api == null && HINT.equals(hint);
    }
  }

  /** One attempt for a source that exists but whose native support cannot run: {@code io-error}. */
  static ReadResult initFailure(Source source) {
    return ReadResult.ofFailure(new SourceFailure(source, Reason.IO_ERROR, null, INIT_HINT));
  }

  static Loaded<WindowsApi> windows() {
    return load(JnaSupport.class.getClassLoader(), PROBE_WINDOWS, WINDOWS_IMPL, WindowsApi.class);
  }

  static Loaded<MacApi> mac() {
    return load(JnaSupport.class.getClassLoader(), PROBE_MAC, MAC_IMPL, MacApi.class);
  }

  static <T> Loaded<T> load(ClassLoader loader, String platformProbe, String implementation,
      Class<T> type) {
    if (!present(loader, PROBE_CORE) || !present(loader, platformProbe)) {
      return Loaded.absent();
    }
    try {
      Class<?> implementationClass = Class.forName(implementation, true, loader);
      return Loaded.of(type.cast(implementationClass.getDeclaredConstructor().newInstance()));
    } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
      // The cause is dropped on purpose: a JNA load error can embed a library path, and nothing
      // here may carry a value read from the machine. The hint says what to look at.
      return Loaded.failed();
    }
  }

  private static boolean present(ClassLoader loader, String className) {
    try {
      Class.forName(className, false, loader);
      return true;
    } catch (ClassNotFoundException | LinkageError e) {
      return false;
    }
  }
}
