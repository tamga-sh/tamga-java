package sh.tamga.sdk.fingerprint;

import java.nio.file.FileSystems;

/** Chooses the reader for a platform. */
final class PlatformReaders {

  private PlatformReaders() {
  }

  static PlatformReader forPlatform(Platform platform, Object androidContext) {
    switch (platform) {
      case WINDOWS:
        JnaSupport.Loaded<WindowsApi> windows = JnaSupport.windows();
        return new WindowsReader(windows.api(), windows.hint(), systemDrive());
      case MACOS:
        JnaSupport.Loaded<MacApi> mac = JnaSupport.mac();
        return new MacReader(mac.api(), mac.hint());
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
    String drive = System.getenv("SystemDrive");
    return drive == null || drive.isEmpty() ? "C:" : drive;
  }
}
