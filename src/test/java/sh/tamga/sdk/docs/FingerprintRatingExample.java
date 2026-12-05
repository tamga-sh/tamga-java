package sh.tamga.sdk.docs;

// README-EXAMPLE-START
import java.util.Arrays;
import java.util.List;
import sh.tamga.sdk.TamgaClient;
import sh.tamga.sdk.model.FingerprintStrength;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.MachineListOptions;
import sh.tamga.sdk.model.Policy;

/** The README's fingerprint-rating example, kept compiling. */
public final class FingerprintRatingExample {

  private FingerprintRatingExample() {
  }

  /** Reads back how the server rated one machine; warn-only, so the machine still validates. */
  static String describe(TamgaClient client, String machineId) {
    Machine machine = client.getMachine(machineId);
    String rating = machine.fingerprintStrength().wireValue();
    if (machine.fingerprintBelowMinimum()) {
      // The policy asked for a stronger fingerprint than this machine has.
      rating += " (below the policy minimum)";
    }
    // fingerprintScheme() and fingerprintSource() are null when nothing was reported.
    return machine.fingerprintScheme() + " " + machine.fingerprintSource() + " " + rating;
  }

  /** The weakest fingerprint a policy accepts, or null when it sets no minimum. */
  static FingerprintStrength minimum(TamgaClient client, String licenseId) {
    Policy policy = client.getLicensePolicy(licenseId);
    return policy.fingerprintMinStrength();
  }

  /** The weak machines of one license, whatever their policy says. */
  static List<Machine> weakMachines(TamgaClient client, String licenseId) {
    return client.listMachines(MachineListOptions.defaults()
        .licenseId(licenseId)
        .fingerprintStrengths(Arrays.asList(
            FingerprintStrength.HARDWARE_WEAK,
            FingerprintStrength.OS_INSTALL,
            FingerprintStrength.CUSTOM,
            FingerprintStrength.UNREPORTED)))
        .items();
  }
}
// README-EXAMPLE-END
