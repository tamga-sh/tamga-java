package sh.tamga.sdk.checkout;

/** The result of {@link OfflineCheckout#verifyLicenseAndMachine}: both files, verified. */
public final class VerifiedLicenseAndMachine {

  private final VerifiedLicenseFile license;
  private final VerifiedMachineFile machine;

  VerifiedLicenseAndMachine(VerifiedLicenseFile license, VerifiedMachineFile machine) {
    this.license = license;
    this.machine = machine;
  }

  /** The verified license file. */
  public VerifiedLicenseFile license() {
    return license;
  }

  /** The verified machine file, known to belong to {@link #license()} and to this machine. */
  public VerifiedMachineFile machine() {
    return machine;
  }
}
