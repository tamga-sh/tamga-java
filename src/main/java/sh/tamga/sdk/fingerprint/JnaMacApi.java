package sh.tamga.sdk.fingerprint;

import com.sun.jna.platform.mac.CoreFoundation;
import com.sun.jna.platform.mac.IOKit;
import com.sun.jna.platform.mac.IOKitUtil;
import java.util.Objects;

/**
 * The only file in this SDK that calls IOKit. Like {@link JnaWindowsApi} it is reached only
 * through {@link JnaSupport}'s reflective load.
 */
final class JnaMacApi implements MacApi {

  private static final String EXPERT_DEVICE = "IOPlatformExpertDevice";

  /**
   * Starts JNA's native support and binds IOKit, so a failure to do so surfaces here, where
   * {@code JnaSupport.load} turns it into an {@code io-error} with a hint, and not at the first
   * read.
   */
  JnaMacApi() {
    Objects.requireNonNull(IOKit.INSTANCE, "IOKit");
    Objects.requireNonNull(CoreFoundation.INSTANCE, "CoreFoundation");
  }

  @Override
  public String platformUuid() throws NativeFailure {
    return read("IOPlatformUUID");
  }

  @Override
  public String platformSerial() throws NativeFailure {
    return read("IOPlatformSerialNumber");
  }

  private static String read(String key) throws NativeFailure {
    // SAFETY: IOServiceMatching's dictionary is consumed by IOServiceGetMatchingService, so there
    // is nothing to release for it. The returned service is a +1 reference that is released in the
    // finally block on every path, and getStringProperty creates and releases its own CFString.
    IOKit.IOService service = IOKitUtil.getMatchingService(EXPERT_DEVICE);
    if (service == null) {
      return null;
    }
    try {
      return service.getStringProperty(key);
    } finally {
      service.release();
    }
  }
}
