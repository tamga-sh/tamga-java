package sh.tamga.sdk.fingerprint;

import java.util.UUID;

/**
 * Entry point for detecting a machine fingerprint from its hardware.
 *
 * <pre>{@code
 * HardwareFingerprint fingerprint =
 *     HardwareFingerprints.detector(accountId).detect();
 * client.activateMachine(CreateMachineOptions.of(fingerprint, licenseId), null);
 * }</pre>
 *
 * <p>See {@link Detector} for the sources, the default order and pinning, and the README section
 * "Machine fingerprints" for when to use this instead of {@link sh.tamga.sdk.model.Fingerprint}.
 */
public final class HardwareFingerprints {

  private HardwareFingerprints() {
  }

  /**
   * Starts a detector namespaced by a Tamga account.
   *
   * <p>The namespace makes one machine produce the same fingerprint across all of one vendor's
   * products and different fingerprints across vendors, so a fingerprint cannot be used to track a
   * machine from one vendor to the next.
   *
   * @param accountId the Tamga account id
   * @return a detector that uses the default source order
   * @throws NullPointerException if {@code accountId} is null
   */
  public static Detector detector(UUID accountId) {
    if (accountId == null) {
      throw new NullPointerException("accountId");
    }
    return Detector.create(accountId.toString());
  }

  /**
   * Starts a detector namespaced by a Tamga account, from its textual id.
   *
   * <p>Only a lowercase hyphenated UUID is accepted. A slug is refused: one application using the
   * slug and another using the UUID would split one machine into two seats.
   *
   * @param accountId the Tamga account UUID, {@code 8-4-4-4-12} lowercase hex
   * @return a detector that uses the default source order
   * @throws InvalidNamespaceException if it is anything else
   */
  public static Detector detector(String accountId) {
    return Detector.create(accountId);
  }
}
