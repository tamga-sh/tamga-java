package sh.tamga.sdk.fingerprint;

import java.util.Locale;

/** The operating-system families the detector has a rule for. */
enum Platform {
  WINDOWS,
  MACOS,
  LINUX,
  ANDROID,
  OTHER;

  /**
   * Whether a reader for this platform exists for the source. A source outside this list is
   * {@code not-on-this-platform} here and is never read.
   */
  boolean implementsSource(Source source) {
    switch (this) {
      case WINDOWS:
        return source != Source.PLATFORM_UUID;
      case MACOS:
        return source == Source.PLATFORM_UUID || source == Source.SMBIOS_SERIAL;
      case LINUX:
        return source != Source.PLATFORM_UUID;
      case ANDROID:
        return source == Source.OS_MACHINE_ID;
      default:
        return false;
    }
  }

  /** Detects the platform this JVM is running on. */
  static Platform current() {
    return detect(System.getProperty("os.name"), System.getProperty("java.vm.name"),
        System.getProperty("java.vendor"));
  }

  /**
   * Classifies by system properties. Android reports {@code os.name} as {@code Linux}, so it is
   * recognised first by its VM name (Dalvik, which ART keeps) or vendor; reading Linux sysfs
   * there would only fail.
   */
  static Platform detect(String osName, String vmName, String vendor) {
    String vm = vmName == null ? "" : vmName.toLowerCase(Locale.ROOT);
    String vend = vendor == null ? "" : vendor.toLowerCase(Locale.ROOT);
    if (vm.contains("dalvik") || vend.contains("android")) {
      return ANDROID;
    }
    String os = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
    if (os.startsWith("windows")) {
      return WINDOWS;
    }
    if (os.startsWith("mac") || os.startsWith("darwin")) {
      return MACOS;
    }
    if (os.startsWith("linux")) {
      return LINUX;
    }
    return OTHER;
  }
}
