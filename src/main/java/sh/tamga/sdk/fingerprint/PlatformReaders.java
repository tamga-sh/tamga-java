package sh.tamga.sdk.fingerprint;

/** Chooses the reader for a platform. */
final class PlatformReaders {

  private PlatformReaders() {
  }

  static PlatformReader forPlatform(Platform platform, Object androidContext) {
    return source -> ReadResult.ofFailure(source, Reason.NOT_ON_THIS_PLATFORM);
  }
}
