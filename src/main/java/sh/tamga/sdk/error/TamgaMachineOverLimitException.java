package sh.tamga.sdk.error;

import sh.tamga.sdk.model.ValidationMeta;

/**
 * Thrown by {@code TamgaClient.activateMachine} when the license turned out to be over a policy
 * limit. <b>Whether a machine row survives depends on the path</b> -- see {@link #rolledBack()}.
 *
 * <p>There are two, because the server enforces limits in two places:
 *
 * <ul>
 *   <li><b>At creation.</b> {@code POST /machines} checks the machine, core, memory and disk
 *       limits and rejects with {@code 422 MACHINE_LIMIT_EXCEEDED} and friends. Nothing was
 *       created, so nothing is rolled back and {@link #rolledBack()} is {@code false}. The
 *       rejected {@code TamgaApiException} is carried as the cause.
 *   <li><b>At validation.</b> The create-time check runs through the policy's overage strategy, so
 *       under {@code ALLOW_ACCESS} or {@code ALLOW_1_25X_OVERAGE} creation still succeeds and the
 *       limit only appears in the validate verdict. The machine is deleted before this is thrown
 *       and {@link #rolledBack()} is {@code true} -- unless the row was adopted through
 *       {@code ActivationOptions.reuseTakenFingerprint}, in which case it predates this call and
 *       is never deleted; see {@link #rolledBack()} for the exact split.
 * </ul>
 *
 * <p>Either way {@link #validationMeta()} names the limit, using the validation vocabulary
 * ({@code TOO_MANY_MACHINES}, {@code TOO_MANY_CORES}, {@code TOO_MUCH_MEMORY},
 * {@code TOO_MUCH_DISK}) so a caller does not have to handle two sets of names for one condition.
 */
public final class TamgaMachineOverLimitException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final transient ValidationMeta validationMeta;
  private final boolean rolledBack;

  /**
   * Creates the exception for the validate-time path: the machine was created and has already been
   * deleted.
   */
  public TamgaMachineOverLimitException(ValidationMeta validationMeta) {
    this(validationMeta, true, null);
  }

  /**
   * Creates the exception, stating whether a machine was created and rolled back.
   *
   * @param validationMeta the verdict, whose code identifies the limit
   * @param rolledBack {@code true} when a machine row was created and then deleted, {@code false}
   *     when the server refused to create one at all OR when the row was adopted through
   *     {@code ActivationOptions.reuseTakenFingerprint} and predates this call, so it is never
   *     deleted -- see {@link #rolledBack()}
   * @param cause the underlying API error for the create-time path, or {@code null}
   */
  public TamgaMachineOverLimitException(ValidationMeta validationMeta, boolean rolledBack,
      Throwable cause) {
    this(validationMeta, rolledBack, cause, null);
  }

  /**
   * Creates the exception for a rollback that may itself have failed.
   *
   * @param rollbackFailure why deleting the just-created machine failed, or {@code null}. It is
   *     added as a suppressed exception and reachable through {@link #rollbackFailure()}; the
   *     machine row may still exist.
   */
  public TamgaMachineOverLimitException(ValidationMeta validationMeta, boolean rolledBack,
      Throwable cause, RuntimeException rollbackFailure) {
    super(message(validationMeta, rolledBack, rollbackFailure), cause);
    this.validationMeta = validationMeta;
    this.rolledBack = rolledBack;
    if (rollbackFailure != null) {
      addSuppressed(rollbackFailure);
    }
  }

  private static String message(ValidationMeta validationMeta, boolean rolledBack,
      RuntimeException rollbackFailure) {
    String code = validationMeta == null ? "unknown" : String.valueOf(validationMeta.code());
    if (rollbackFailure != null) {
      return "Machine activation refused: over policy limit (" + code + "), and the machine could"
          + " NOT be removed (" + rollbackFailure.getClass().getSimpleName() + ")";
    }
    return (rolledBack ? "Machine activation rolled back: over policy limit ("
        : "Machine activation refused at creation: over policy limit (") + code + ")";
  }

  /** Returns the validation meta, whose code identifies which limit was exceeded. */
  public ValidationMeta validationMeta() {
    return validationMeta;
  }

  /**
   * Returns whether a machine row was created and then deleted ({@code true}), or not
   * ({@code false}).
   *
   * <p>{@code false} covers two cases: the server refused to create a row at all (create-time
   * {@code 422}), and a machine adopted through {@code ActivationOptions.reuseTakenFingerprint} --
   * which is <b>never</b> deleted, because it predates the call. In that second case the row still
   * exists; {@code validationMeta()} says which limit the license is over.
   */
  public boolean rolledBack() {
    return rolledBack;
  }

  /** Returns why the rollback delete failed, or {@code null} when it did not fail. */
  public Throwable rollbackFailure() {
    Throwable[] suppressed = getSuppressed();
    return suppressed.length == 0 ? null : suppressed[0];
  }
}
