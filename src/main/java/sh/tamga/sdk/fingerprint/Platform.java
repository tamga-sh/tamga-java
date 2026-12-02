package sh.tamga.sdk.fingerprint;

import java.util.Locale;

/** The operating-system families the detector has a rule for. */
enum Platform {
  WINDOWS,
  MACOS,
  LINUX,
  ANDROID,
  OTHER;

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
