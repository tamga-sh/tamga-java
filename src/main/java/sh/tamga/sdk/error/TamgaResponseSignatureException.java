package sh.tamga.sdk.error;

/**
 * A signed validation response failed verification, or was required to be signed and was not.
 *
 * <p>Raised instead of returning a verdict: a response that fails verification is never returned
 * and never cached, because an unverified {@code valid: true} is exactly what an on-path
 * attacker, or a stand-in server, would write.
 */
public abstract class TamgaResponseSignatureException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  TamgaResponseSignatureException(String message) {
    super(message);
  }

  /** Returns the cross-SDK error code, {@code RESPONSE_SIGNATURE_INVALID} or {@code _MISSING}. */
  public abstract String errorCode();

  /**
   * The response carried a {@code meta.signed} envelope and it did not verify: an envelope that is
   * not exactly the four expected strings, a malformed {@code signature_input}, a wrong nonce,
   * digest, path or key id, a bad signature, or a signed time too far from the body's own.
   */
  public static final class InvalidException extends TamgaResponseSignatureException {
    private static final long serialVersionUID = 1L;

    /**
     * Creates the error; {@code reason} says which check failed and contains no secret.
     */
    public InvalidException(String reason) {
      super("Response signature verification failed: " + reason + ".");
    }

    @Override
    public String errorCode() {
      return "RESPONSE_SIGNATURE_INVALID";
    }
  }

  /** The caller required a signed response and the server sent none. */
  public static final class MissingException extends TamgaResponseSignatureException {
    private static final long serialVersionUID = 1L;

    /**
     * Creates the error.
     */
    public MissingException() {
      super("The response carries no signature, and this client requires signed responses. The"
          + " server may predate response signing.");
    }

    @Override
    public String errorCode() {
      return "RESPONSE_SIGNATURE_MISSING";
    }
  }
}
