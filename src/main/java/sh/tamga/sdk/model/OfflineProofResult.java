package sh.tamga.sdk.model;

/**
 * The outcome of generating a machine offline proof: the machine resource plus the proof string.
 *
 * <p>The proof is verified offline with {@code sh.tamga.sdk.proof.OfflineProof}, against the same
 * dataset that was submitted.
 */
public final class OfflineProofResult {

  private final Machine machine;
  private final String proof;
  private final String proofV2;

  /** Creates a result pairing the machine with its generated proof string. */
  public OfflineProofResult(Machine machine, String proof) {
    this(machine, proof, null);
  }

  /** Creates a result carrying both proof forms; {@code proofV2} is {@code null} on old servers. */
  public OfflineProofResult(Machine machine, String proof, String proofV2) {
    this.machine = machine;
    this.proof = proof;
    this.proofV2 = proofV2;
  }

  /** Returns the machine the proof was generated for. */
  public Machine machine() {
    return machine;
  }

  /** Returns the proof string, which begins with the {@code v1x0.} version prefix. */
  public String proof() {
    return proof;
  }

  /**
   * Returns the v2 proof ({@code v2.<payload>.<signature>}, Ed25519), or {@code null} when the
   * server predates it. Verify with {@code sh.tamga.sdk.proof.OfflineProofV2}. Prefer it: unlike
   * {@link #proof()} it is bound to a time, the license and the account.
   */
  public String proofV2() {
    return proofV2;
  }
}
