package sh.tamga.sdk.fingerprint;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * Android's only source is {@code Settings.Secure.ANDROID_ID}, which needs the application
 * {@code Context}. It is reached reflectively so this SDK needs no Android dependency; without a
 * context the source is {@code not-on-this-platform} with a hint saying how to supply one.
 */
final class AndroidReader implements PlatformReader {

  static final String HINT = "Android: pass the application Context to Detector.androidContext().";

  private static final String CONTEXT_CLASS = "android.content.Context";
  private static final String RESOLVER_CLASS = "android.content.ContentResolver";
  private static final String SECURE_CLASS = "android.provider.Settings$Secure";

  private final Object context;
  private final String contextClass;
  private final String resolverClass;
  private final String secureClass;

  AndroidReader(Object context) {
    this(context, CONTEXT_CLASS, RESOLVER_CLASS, SECURE_CLASS);
  }

  /** Class names are parameters so a test can stand in for the platform classes. */
  AndroidReader(Object context, String contextClass, String resolverClass, String secureClass) {
    this.context = context;
    this.contextClass = contextClass;
    this.resolverClass = resolverClass;
    this.secureClass = secureClass;
  }

  /**
   * The application context of {@code context}, which cannot leak an {@code Activity}, or
   * {@code context} itself when there is none to ask (not on Android, or the call fails).
   */
  static Object applicationContext(Object context) {
    return applicationContext(context, CONTEXT_CLASS);
  }

  static Object applicationContext(Object context, String contextClass) {
    if (context == null) {
      return null;
    }
    try {
      Object application = Class.forName(contextClass).getMethod("getApplicationContext")
          .invoke(context);
      return application != null ? application : context;
    } catch (ReflectiveOperationException | RuntimeException e) {
      return context;
    }
  }

  @Override
  public ReadResult read(Source source) {
    if (source != Source.OS_MACHINE_ID) {
      return ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
    }
    if (context == null) {
      return ReadResult.ofFailure(SourceFailure.notOnThisPlatform(source, HINT));
    }
    try {
      Object resolver = Class.forName(contextClass).getMethod("getContentResolver")
          .invoke(context);
      Class<?> resolverType = Class.forName(resolverClass);
      Method getString = Class.forName(secureClass).getMethod("getString", resolverType,
          String.class);
      Object id = getString.invoke(null, resolver, "android_id");
      if (!(id instanceof String)) {
        return ReadResult.of(source, Outcome.ofReason(Reason.MISSING));
      }
      byte[] raw = Normalise.asciiBytes((String) id);
      if (raw == null) {
        return ReadResult.of(source, Outcome.ofReason(Reason.MISSING));
      }
      try {
        return ReadResult.of(source, Outcome.gated(Normalise.machineId(raw)));
      } finally {
        Arrays.fill(raw, (byte) 0);
      }
    } catch (InvocationTargetException e) {
      return ReadResult.of(source, e.getCause() instanceof SecurityException
          ? Outcome.ofReason(Reason.PERMISSION_DENIED) : Outcome.ioError(null));
    } catch (ReflectiveOperationException | RuntimeException e) {
      return ReadResult.of(source, Outcome.ioError(null));
    }
  }
}
