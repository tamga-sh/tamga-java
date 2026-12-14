package sh.tamga.sdk.offline;

import sh.tamga.sdk.error.TamgaCheckoutException;

/**
 * A failure of the offline activation flow itself -- as opposed to the {@link
 * TamgaCheckoutException} subclasses the pair verifier raises for the bundle's own files (a
 * suspended licence, a fingerprint mismatch, a file that is not valid yet), which this module lets
 * through unchanged.
 *
 * <p>{@link #code()} is the stable thing to match on. {@link #errorCode()} is the cross-SDK
 * spelling for the codes that have one; none of them ever travels on the wire.
 */
public final class OfflineException extends TamgaCheckoutException {

  private static final long serialVersionUID = 1L;

  /** Why an offline step failed. */
  public enum Code {
    /**
     * The bundle is not a genuine bundle for this build: format, {@code alg}, signature, signing
     * key and payload shape all land here, one error on purpose, so a forgery cannot learn which
     * check it failed.
     */
    BUNDLE_INVALID("OFFLINE_BUNDLE_INVALID"),
    /** Nothing is waiting for an answer: not requested, already imported, discarded or expired. */
    NO_PENDING_REQUEST("OFFLINE_NO_PENDING_REQUEST"),
    /** The bundle answers another request than the pending one. */
    NONCE_MISMATCH("OFFLINE_NONCE_MISMATCH"),
    /** A renewal that is not newer than the installed bundle, or is for another licence/machine. */
    BUNDLE_OUTDATED("OFFLINE_BUNDLE_OUTDATED"),
    /** The bundle was handed back through a deactivation receipt on this device. */
    BUNDLE_REVOKED("OFFLINE_BUNDLE_REVOKED"),
    /** A bundle is already installed; renew it or deactivate it first. */
    ALREADY_INSTALLED("OFFLINE_ALREADY_INSTALLED"),
    /** Too many deactivation receipts are waiting to be carried to the page. */
    RECEIPT_LIMIT("OFFLINE_RECEIPT_LIMIT"),
    /** The system clock is behind the highest time this device has seen. */
    CLOCK_ROLLBACK("CLOCK_ROLLBACK"),
    /** The sealed state record failed authentication, is malformed, or is not a regular file. */
    STATE_TAMPERED("STATE_TAMPERED"),
    /** Nothing is installed on this device. */
    STATE_MISSING("STATE_MISSING"),
    /** The request would not be accepted by the server or does not fit the QR-code budget. */
    INVALID_REQUEST(null),
    /** The state backend failed to read or write. */
    STATE_BACKEND(null),
    /** Something that cannot fail in practice did: the random source, the AEAD, key derivation. */
    INTERNAL(null);

    private final String wireName;

    Code(String wireName) {
      this.wireName = wireName;
    }

    /** The cross-SDK error name, or {@code null} for a code that has none. */
    public String errorCode() {
      return wireName;
    }
  }

  private final Code code;

  OfflineException(Code code, String message) {
    super(message);
    this.code = code;
  }

  OfflineException(Code code, String message, Throwable cause) {
    super(message, cause);
    this.code = code;
  }

  /** What failed. */
  public Code code() {
    return code;
  }

  @Override
  public String errorCode() {
    return code.errorCode();
  }

  /** The one fixed error for every failure up to and including the signature check. */
  static OfflineException bundleInvalid() {
    return new OfflineException(Code.BUNDLE_INVALID,
        "The offline bundle is not valid (OFFLINE_BUNDLE_INVALID).");
  }

  static OfflineException invalidRequest(String what) {
    return new OfflineException(Code.INVALID_REQUEST, "Invalid offline request: " + what + ".");
  }

  static OfflineException of(Code code) {
    switch (code) {
      case NO_PENDING_REQUEST:
        return new OfflineException(code, "No offline request is pending"
            + " (OFFLINE_NO_PENDING_REQUEST).");
      case NONCE_MISMATCH:
        return new OfflineException(code, "The bundle does not answer the pending request"
            + " (OFFLINE_NONCE_MISMATCH).");
      case BUNDLE_OUTDATED:
        return new OfflineException(code, "The bundle is not newer than the installed one"
            + " (OFFLINE_BUNDLE_OUTDATED).");
      case BUNDLE_REVOKED:
        return new OfflineException(code, "The bundle was deactivated on this device"
            + " (OFFLINE_BUNDLE_REVOKED).");
      case ALREADY_INSTALLED:
        return new OfflineException(code, "A bundle is already installed; renew it or deactivate"
            + " it first (OFFLINE_ALREADY_INSTALLED).");
      case RECEIPT_LIMIT:
        return new OfflineException(code, "Too many deactivation receipts are outstanding; clear"
            + " one first (OFFLINE_RECEIPT_LIMIT).");
      case STATE_TAMPERED:
        return new OfflineException(code, "The offline state record is corrupt or was modified"
            + " (STATE_TAMPERED).");
      case STATE_MISSING:
        return new OfflineException(code, "No offline activation is installed (STATE_MISSING).");
      default:
        throw new IllegalArgumentException("No fixed message for " + code);
    }
  }

  /** The system clock is behind the trusted high-water mark by more than the tolerance. */
  static OfflineException clockRollback(long systemNow, long highWater) {
    return new OfflineException(Code.CLOCK_ROLLBACK, "The system clock (" + systemNow
        + ") is behind the trusted high-water mark (" + highWater + ") (CLOCK_ROLLBACK).");
  }
}
