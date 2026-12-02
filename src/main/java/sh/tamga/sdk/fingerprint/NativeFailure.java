package sh.tamga.sdk.fingerprint;

/**
 * A native call failed. Carries the operating-system error code and nothing read from the machine,
 * so it can be logged and rethrown without leaking an identifier.
 */
final class NativeFailure extends Exception {

  private static final long serialVersionUID = 1L;

  /** {@code ERROR_ACCESS_DENIED} on Windows; the same number is never an errno on macOS. */
  static final int WINDOWS_ACCESS_DENIED = 5;

  private final int osErrorCode;
  private final boolean accessDenied;

  NativeFailure(int osErrorCode, boolean accessDenied) {
    super("native call failed with OS error " + osErrorCode);
    this.osErrorCode = osErrorCode;
    this.accessDenied = accessDenied;
  }

  int osErrorCode() {
    return osErrorCode;
  }

  boolean accessDenied() {
    return accessDenied;
  }

  /** Maps this failure to the one reason it stands for. */
  SourceFailure toFailure(Source source) {
    return accessDenied
        ? SourceFailure.of(source, Reason.PERMISSION_DENIED)
        : SourceFailure.ioError(source, osErrorCode);
  }
}
