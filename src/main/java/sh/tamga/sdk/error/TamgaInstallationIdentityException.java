package sh.tamga.sdk.error;

/** The stored installation identity cannot be read, written or used. */
public final class TamgaInstallationIdentityException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  /** Creates the exception. */
  public TamgaInstallationIdentityException(String message) {
    super(message);
  }

  /** Creates the exception with its cause. */
  public TamgaInstallationIdentityException(String message, Throwable cause) {
    super(message, cause);
  }
}
