package sh.tamga.sdk.checkout;

import java.util.Collections;
import sh.tamga.sdk.error.TamgaCheckoutException;

/**
 * The recommended single entry point for verifying an offline checkout: a {@code .lic} file and
 * the {@code .machine} file issued for it.
 *
 * <p>Verifying the two independently proves each is authentic and nothing about whether they
 * belong together. This also requires that the machine file names the license file's license and
 * policy, that it was issued for this machine's fingerprint, and -- when {@code requireEncrypted}
 * is set -- that both files are encrypted.
 */
public final class OfflineCheckout {

  private OfflineCheckout() {
  }

  /**
   * Verifies both files against {@code signingKeys} and against each other.
   *
   * <p>The license file is checked with {@code options} exactly as {@link
   * LicenseFile#verifyWithClaims(SigningKeySet, String, LicenseVerifyOptions)} would. The machine
   * file inherits {@code requireEncrypted}, {@code requireExpiry} and the clock from it, and is
   * additionally required to carry the license's id and policy id.
   *
   * <p>Machine files signed with a scheme other than Ed25519 are refused: a key set holds only
   * Ed25519 keys. Verify those with {@link MachineFile#verifyWithClaims} and the license's scheme.
   *
   * @throws TamgaCheckoutException.LicenseMismatchException if the machine file belongs to another
   *     license, or does not say which
   * @throws TamgaCheckoutException.PolicyMismatchException if it was issued under another policy
   * @throws TamgaCheckoutException.FingerprintMismatchException if it was issued for another
   *     machine
   */
  public static VerifiedLicenseAndMachine verifyLicenseAndMachine(String licensePem,
      String machinePem, String licenseKey, String fingerprint, SigningKeySet signingKeys,
      LicenseVerifyOptions options) {
    LicenseVerifyOptions opts = options == null ? LicenseVerifyOptions.defaults() : options;
    if (fingerprint == null) {
      throw new TamgaCheckoutException("The machine fingerprint is required.");
    }
    VerifiedLicenseFile license =
        LicenseFile.parse(licensePem).verifyWithClaims(signingKeys, licenseKey, opts);

    MachineVerifyOptions machineOptions = MachineVerifyOptions.builder()
        .requireEncrypted(opts.requireEncrypted())
        .requireExpiry(opts.requireExpiry())
        .expectedLicenseId(license.license().id())
        .expectedPolicyIds(Collections.singleton(license.license().policyId()))
        .clock(opts::now)
        .build();
    VerifiedMachineFile machine = MachineFile.parse(machinePem)
        .verifyWithClaims(signingKeys, licenseKey, fingerprint, machineOptions);
    return new VerifiedLicenseAndMachine(license, machine);
  }

  /** As above with the default {@link LicenseVerifyOptions}. */
  public static VerifiedLicenseAndMachine verifyLicenseAndMachine(String licensePem,
      String machinePem, String licenseKey, String fingerprint, SigningKeySet signingKeys) {
    return verifyLicenseAndMachine(licensePem, machinePem, licenseKey, fingerprint, signingKeys,
        LicenseVerifyOptions.defaults());
  }
}
