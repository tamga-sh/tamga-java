package sh.tamga.sdk.fingerprint;

/**
 * A native call failed. Carries the operating-system error code and nothing read from the machine,
 * so it can be logged and rethrown without leaking an identifier.
 */
final class NativeFailure extends Exception {

  private static final long serialVersionUID = 1L;

  private static final int WINDOWS_FILE_NOT_FOUND = 2;
  private static final int WINDOWS_PATH_NOT_FOUND = 3;
  private static final int WINDOWS_ACCESS_DENIED = 5;

  private final int osErrorCode;
  private final boolean accessDenied;
  private final boolean notFound;

  private NativeFailure(int osErrorCode, boolean accessDenied, boolean notFound) {
    super("native call failed with OS error " + osErrorCode);
    this.osErrorCode = osErrorCode;
    this.accessDenied = accessDenied;
    this.notFound = notFound;
  }

  /** A Win32 error code, classified: access denied, not found, or any other error. */
  static NativeFailure windows(int code) {
    return new NativeFailure(code, code == WINDOWS_ACCESS_DENIED,
        code == WINDOWS_FILE_NOT_FOUND || code == WINDOWS_PATH_NOT_FOUND);
  }

  /** An error with no classification beyond its code. */
  static NativeFailure other(int code) {
    return new NativeFailure(code, false, false);
  }

  int osErrorCode() {
    return osErrorCode;
  }

  /** Maps this failure to the one reason it stands for. */
  Outcome toOutcome() {
    if (accessDenied) {
      return Outcome.ofReason(Reason.PERMISSION_DENIED);
    }
    if (notFound) {
      return Outcome.ofReason(Reason.MISSING);
    }
    return Outcome.ioError(osErrorCode);
  }
}
