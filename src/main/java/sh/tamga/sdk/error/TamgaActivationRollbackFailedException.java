package sh.tamga.sdk.error;

import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.ValidationCode;
import sh.tamga.sdk.model.ValidationMeta;

/**
 * An activation was refused -- over a limit, or any other verdict short of {@code VALID} -- and the
 * attempt to delete the machine it had just registered failed too. Error code {@code
 * ACTIVATION_ROLLBACK_FAILED}.
 *
 * <p>Both failures are reachable and neither hides the other: {@link #code()} and {@link
 * #detail()} are the rejection, and {@link #rollbackFailure()} (also {@link #getCause()}) is why
 * the delete failed. {@link #machine()} is the row that may still hold a seat; remove it, or
 * retry the delete, before activating again.
 */
public final class TamgaActivationRollbackFailedException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final transient ValidationMeta validationMeta;
  private final transient Machine machine;

  /**
   * Creates the exception.
   *
   * @param validationMeta the verdict that refused the activation
   * @param machine the machine the activation registered and could not remove
   * @param rollbackFailure why deleting it failed
   */
  public TamgaActivationRollbackFailedException(ValidationMeta validationMeta, Machine machine,
      RuntimeException rollbackFailure) {
    super(message(validationMeta, machine, rollbackFailure), rollbackFailure);
    this.validationMeta = validationMeta;
    this.machine = machine;
  }

  private static String message(ValidationMeta meta, Machine machine,
      RuntimeException rollbackFailure) {
    String code = meta == null ? "unknown" : String.valueOf(meta.code());
    String detail = meta == null || meta.detail() == null ? "" : ": " + meta.detail();
    return "Machine activation refused (validation verdict " + code + detail + "), and the machine"
        + (machine == null || machine.id() == null ? "" : " " + machine.id())
        + " could NOT be removed (" + rollbackFailure.getClass().getSimpleName()
        + "); it may still hold a seat.";
  }

  /** Returns the cross-SDK error code, {@code ACTIVATION_ROLLBACK_FAILED}. */
  public String errorCode() {
    return "ACTIVATION_ROLLBACK_FAILED";
  }

  /** Returns the validation code that refused the activation. */
  public ValidationCode code() {
    return validationMeta == null || validationMeta.code() == null ? ValidationCode.UNKNOWN
        : validationMeta.code();
  }

  /** Returns the server's detail text for the verdict, or {@code null}. */
  public String detail() {
    return validationMeta == null ? null : validationMeta.detail();
  }

  /** Returns the verdict that refused the activation. */
  public ValidationMeta validationMeta() {
    return validationMeta;
  }

  /** Returns the machine that was registered and could not be removed. */
  public Machine machine() {
    return machine;
  }

  /** Returns why the delete failed. */
  public Throwable rollbackFailure() {
    return getCause();
  }
}
