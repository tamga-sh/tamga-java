package sh.tamga.sdk.error;

import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.ValidationCode;
import sh.tamga.sdk.model.ValidationMeta;

/**
 * An activation was refused because the license's validation verdict was not {@code VALID}: the
 * license is suspended or expired, belongs to another product or policy, lacks a required
 * entitlement, and so on. (An over-limit verdict has its own type,
 * {@link TamgaMachineOverLimitException}.)
 *
 * <p>The machine {@code activateMachine} had just registered is deleted before this is thrown, so
 * it holds no seat. If that delete itself failed, {@link #rollbackFailure()} carries the failure
 * and the row may still exist -- {@link #machine()} names it so the caller can remove it. Both
 * failures are reachable from this exception; neither hides the other.
 */
public final class TamgaActivationRejectedException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final transient ValidationMeta validationMeta;
  private final transient Machine machine;
  private final boolean rolledBack;

  /**
   * Creates the exception for a refused activation.
   *
   * @param validationMeta the verdict that refused it
   * @param machine the machine the activation registered
   * @param rolledBack whether the machine was deleted
   * @param rollbackFailure why the delete failed, or {@code null}
   */
  public TamgaActivationRejectedException(ValidationMeta validationMeta, Machine machine,
      boolean rolledBack, RuntimeException rollbackFailure) {
    super(message(validationMeta, rolledBack, rollbackFailure), rollbackFailure);
    this.validationMeta = validationMeta;
    this.machine = machine;
    this.rolledBack = rolledBack;
  }

  private static String message(ValidationMeta meta, boolean rolledBack,
      RuntimeException rollbackFailure) {
    String code = meta == null ? "unknown" : String.valueOf(meta.code());
    String detail = meta == null || meta.detail() == null ? "" : ": " + meta.detail();
    String tail;
    if (rollbackFailure != null) {
      tail = " The machine could NOT be removed and may still hold a seat ("
          + rollbackFailure.getClass().getSimpleName() + ").";
    } else if (rolledBack) {
      tail = " The machine was removed.";
    } else {
      tail = " The existing machine was left in place.";
    }
    return "Machine activation refused: validation verdict " + code + detail + "." + tail;
  }

  /** Returns the validation code, {@link ValidationCode#UNKNOWN} when there was no verdict. */
  public ValidationCode code() {
    return validationMeta == null || validationMeta.code() == null ? ValidationCode.UNKNOWN
        : validationMeta.code();
  }

  /** Returns the server's detail text for the verdict, or {@code null}. */
  public String detail() {
    return validationMeta == null ? null : validationMeta.detail();
  }

  /**
   * Returns the verdict that refused the activation.
   */
  public ValidationMeta validationMeta() {
    return validationMeta;
  }

  /** Returns the machine that was registered for this activation. */
  public Machine machine() {
    return machine;
  }

  /** Whether the machine was deleted. {@code false} for a reused machine or a failed delete. */
  public boolean rolledBack() {
    return rolledBack;
  }

  /** Returns why the rollback delete failed, or {@code null} when it did not fail or not run. */
  public Throwable rollbackFailure() {
    return getCause();
  }
}
