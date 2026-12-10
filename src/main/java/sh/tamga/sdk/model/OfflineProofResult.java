package sh.tamga.sdk.model;

/**
 * The outcome of generating a machine offline proof: the machine resource plus the proof string.
 *
 * <p>The proof is verified offline with {@code sh.tamga.sdk.proof.OfflineProofV3}, against the
 * account's pinned ML-DSA-87 public key.
 */
public final class OfflineProofResult {

  private final Machine machine;
  private final String proof;

  /** Creates a result pairing the machine with its generated proof string. */
  public OfflineProofResult(Machine machine, String proof) {
    this.machine = machine;
    this.proof = proof;
  }

  /** Returns the machine the proof was generated for. */
  public Machine machine() {
    return machine;
  }

  /**
   * Returns the proof string ({@code v3.<payload>.<signature>}, ML-DSA-87), or {@code
   * null} when the server returned none. Unlike the removed {@code v1x0.} and {@code v2.} forms it
   * is bound to a time, the license and the account.
   */
  public String proof() {
    return proof;
  }
}
