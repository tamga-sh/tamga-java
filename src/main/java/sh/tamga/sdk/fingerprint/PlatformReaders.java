package sh.tamga.sdk.fingerprint;

import java.nio.file.FileSystems;
import java.util.regex.Pattern;

/** Chooses the reader for a platform. */
final class PlatformReaders {

  /** A drive letter and a colon; anything else in the environment variable is not trusted. */
  private static final Pattern DRIVE = Pattern.compile("[A-Za-z]:");

  private PlatformReaders() {
  }

  static PlatformReader forPlatform(Platform platform, Object androidContext) {
    switch (platform) {
      case WINDOWS:
        return new WindowsReader(JnaSupport.windows(), systemDrive());
      case MACOS:
        return new MacReader(JnaSupport.mac());
      case LINUX:
        return new LinuxReader(FileSystems.getDefault().getRootDirectories().iterator().next());
      case ANDROID:
        return new AndroidReader(androidContext);
      default:
        return source -> ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
    }
  }

  /** The system drive such as {@code C:}; {@code SystemDrive} is set on every Windows install. */
  private static String systemDrive() {
    return validDrive(System.getenv("SystemDrive"));
  }

  /** The drive when it is a letter and a colon, else {@code C:}. */
  static String validDrive(String drive) {
    return drive != null && DRIVE.matcher(drive).matches() ? drive : "C:";
  }
}
