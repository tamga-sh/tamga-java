package sh.tamga.sdk.model;

/**
 * The outcome of a successful machine activation: the created machine plus the validation verdict
 * that cleared it.
 *
 * <p>Only a {@code VALID} verdict clears an activation (and {@code HEARTBEAT_NOT_STARTED}, which a
 * machine registered a moment ago cannot avoid). Anything else does not produce one of these: an
 * over-limit verdict throws {@code TamgaMachineOverLimitException}, any other
 * {@code TamgaActivationRejectedException}, in both cases after deleting the machine.
 */
public final class ActivationResult {

  private final Machine machine;
  private final ValidationMeta meta;

  /** Creates a result pairing the activated machine with its validation meta. */
  public ActivationResult(Machine machine, ValidationMeta meta) {
    this.machine = machine;
    this.meta = meta;
  }

  /** Returns the newly registered machine. */
  public Machine machine() {
    return machine;
  }

  /** Returns the validation verdict that cleared the activation: {@code VALID}. */
  public ValidationMeta meta() {
    return meta;
  }
}
