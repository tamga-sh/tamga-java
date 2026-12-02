package sh.tamga.sdk.fingerprint;

/**
 * The retry and empty-result decisions around the Windows calls, as pure functions, so the branches
 * that a healthy CI runner never reaches (no adapters at all, a buffer that is too small) are unit
 * tested on every operating system.
 */
final class WindowsRetry {

  private static final int ERROR_SUCCESS = 0;
  private static final int ERROR_INSUFFICIENT_BUFFER = 122;
  private static final int ERROR_BUFFER_OVERFLOW = 111;
  private static final int ERROR_MORE_DATA = 234;
  private static final int ERROR_NO_DATA = 232;
  private static final int GROWTH_FACTOR = 4;

  private WindowsRetry() {
  }

  /** What to do with a {@code GetAdaptersAddresses} return code. */
  enum Step {
    /** The buffer holds the adapters. */
    DONE,
    /** The buffer was too small; the call reported the size it needs. Try again. */
    GROW,
    /** There is no adapter at all: nothing eligible, which is {@code missing}, not an I/O error. */
    EMPTY,
    /** Any other code is a failure. */
    FAIL
  }

  static Step adapters(int result) {
    switch (result) {
      case ERROR_SUCCESS:
        return Step.DONE;
      case ERROR_BUFFER_OVERFLOW:
        return Step.GROW;
      case ERROR_NO_DATA:
        return Step.EMPTY;
      default:
        return Step.FAIL;
    }
  }

  /**
   * The size to retry a {@code DeviceIoControl} with after it failed with {@code error} at
   * {@code size} bytes, or {@code -1} when the error is not "too small" or {@code max} is reached.
   */
  static int nextIoctlSize(int error, int size, int max) {
    boolean tooSmall = error == ERROR_MORE_DATA || error == ERROR_INSUFFICIENT_BUFFER;
    if (!tooSmall || size >= max) {
      return -1;
    }
    return (int) Math.min((long) size * GROWTH_FACTOR, max);
  }
}
