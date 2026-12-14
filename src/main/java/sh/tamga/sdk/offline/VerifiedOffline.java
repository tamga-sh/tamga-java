package sh.tamga.sdk.offline;

import sh.tamga.sdk.checkout.VerifiedLicenseFile;
import sh.tamga.sdk.checkout.VerifiedMachineFile;

/** A bundle that verified: the licence and machine files it carries and the bundle's own claims. */
public final class VerifiedOffline {

  private final VerifiedLicenseFile license;
  private final VerifiedMachineFile machine;
  private final BundleInfo bundle;
  private final long trustedNow;

  VerifiedOffline(VerifiedLicenseFile license, VerifiedMachineFile machine, BundleInfo bundle,
      long trustedNow) {
    this.license = license;
    this.machine = machine;
    this.bundle = bundle;
    this.trustedNow = trustedNow;
  }

  /** The verified licence file. */
  public VerifiedLicenseFile license() {
    return license;
  }

  /** The verified machine file. */
  public VerifiedMachineFile machine() {
    return machine;
  }

  /** The bundle's own claims. */
  public BundleInfo bundle() {
    return bundle;
  }

  /** The trusted time, Unix seconds, the files were checked at. */
  public long trustedNow() {
    return trustedNow;
  }

  @Override
  public String toString() {
    return "VerifiedOffline{bundle=" + bundle + ", trustedNow=" + trustedNow + "}";
  }
}
