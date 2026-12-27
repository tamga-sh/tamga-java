package sh.tamga.sdk.model;

/** The answer to a heartbeat that carried a sequence. */
public final class HeartbeatPing {

  private final Machine machine;
  private final HeartbeatSequenceStatus sequenceStatus;

  /** Creates a result. */
  public HeartbeatPing(Machine machine, HeartbeatSequenceStatus sequenceStatus) {
    this.machine = machine;
    this.sequenceStatus = sequenceStatus;
  }

  /** The machine after the ping. */
  public Machine machine() {
    return machine;
  }

  /**
   * The server's verdict on the sequence, or {@code null} when it sent none (a server that
   * predates sequences).
   */
  public HeartbeatSequenceStatus sequenceStatus() {
    return sequenceStatus;
  }
}
