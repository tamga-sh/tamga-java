package sh.tamga.sdk.model;

/** What the server made of the heartbeat sequence it was given. */
public enum HeartbeatSequenceStatus {
  /** A value this SDK does not know. */
  UNRECOGNIZED,
  /** The first sequence for this machine. */
  ENROLLED,
  /** The value was the current one. */
  OK,
  /** The value was the one before the last advance: a retry, or a second copy. */
  DUPLICATE,
  /** The value is older; the machine is at least suspected of being cloned. */
  REGRESSED,
  /** The value was never issued; the machine is at least suspected of being cloned. */
  UNKNOWN,
  /** No value was sent although the machine has one: the stored value was lost. */
  RESET;

  /** The status for a wire value, {@link #UNRECOGNIZED} for one added later. */
  public static HeartbeatSequenceStatus of(String wire) {
    for (HeartbeatSequenceStatus status : values()) {
      if (status != UNRECOGNIZED && status.name().equals(wire)) {
        return status;
      }
    }
    return UNRECOGNIZED;
  }
}
