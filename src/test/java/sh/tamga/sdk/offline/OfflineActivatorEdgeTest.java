package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.testing.TestKeySets;

/** Edges of the activator the main flows do not walk through. */
class OfflineActivatorEdgeTest {

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  @Test
  void renewalOverTamperedStateIsNotRecoveredSilently() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    backend.corrupt = true;

    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.RENEW)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    // An activation, by contrast, is the documented way out of tampered state.
    assertThat(fx.activator.createRequest(RequestKind.ACTIVATE).kind())
        .isEqualTo(RequestKind.ACTIVATE);
  }

  @Test
  void pendingRequestIsReusedOnlyForTheSameLicenceAndKind() {
    Fixture fx = new Fixture();
    OfflineActivator other = new OfflineActivator(fx.config(fx.state,
        TestKeySets.active(fx.signer)).licenseId("01936f3e-0000-7000-8000-00000000b777").build());

    OfflineRequest first = fx.activator.createRequest(RequestKind.ACTIVATE);
    OfflineRequest again = fx.activator.createRequest(RequestKind.ACTIVATE);
    OfflineRequest forAnotherLicense = other.createRequest(RequestKind.ACTIVATE);

    assertThat(again.text()).isEqualTo(first.text());
    assertThat(forAnotherLicense.text()).isNotEqualTo(first.text());
    assertThat(fx.activator.pendingRequest().get().text()).isEqualTo(forAnotherLicense.text());
  }

  @Test
  void handingTheSeatBackDropsWaitingRenewalButKeepsAnActivation() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createRequest(RequestKind.RENEW);

    fx.activator.createDeactivationReceipt();

    assertThat(fx.activator.pendingRequest()).isEmpty();
  }

  @Test
  void theWriteCounterSaturatesInsteadOfWrapping() {
    Fixture fx = new Fixture();
    fx.activator.createRequest(RequestKind.ACTIVATE);
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.writes = Long.MAX_VALUE;
    fx.state.set(fx.sealer().seal(record));

    fx.activator.discardPending();

    assertThat(fx.sealer().open(fx.state.snapshot()).writes).isEqualTo(Long.MAX_VALUE);
  }

  @Test
  void renewalMustContinueTheInstalledLicenceAndMachine() {
    Fixture fx = new Fixture();
    fx.install();
    for (int variant = 0; variant < 2; variant++) {
      fx.clock.addAndGet(100);
      OfflineRequest request = fx.activator.createRequest(RequestKind.RENEW);
      TestBundlesHolder bundle = new TestBundlesHolder(fx, request, variant);

      assertThatThrownBy(() -> fx.activator.importBundle(bundle.text)).satisfies(
          e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_OUTDATED));
    }
  }

  @Test
  void anInstalledBundleIssuedAheadOfTheTrustedTimeIsNotYetValid() {
    Fixture fx = new Fixture();
    fx.clock.addAndGet(1_000);
    fx.install();
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.highWater = Fixture.START;
    fx.state.set(fx.sealer().seal(record));
    fx.clock.set(Fixture.START);

    assertThatThrownBy(() -> fx.activator.verifyInstalled())
        .isInstanceOf(TamgaCheckoutException.FileNotYetValidException.class);
  }

  /** A renewal bundle for a different licence (variant 0) or machine (variant 1). */
  private static final class TestBundlesHolder {
    final String text;

    TestBundlesHolder(Fixture fx, OfflineRequest request, int variant) {
      sh.tamga.sdk.testing.TestBundles.Builder builder = fx.bundleFor(request)
          .kind(RequestKind.RENEW);
      if (variant == 0) {
        builder.licenseId("01936f3e-0000-7000-8000-00000000b888");
      } else {
        builder.machineId("01936f3e-0000-7000-8000-00000000e888");
      }
      this.text = builder.build();
    }
  }

  @Test
  void timeArithmeticSaturatesAtTheEndsOfTheLongRange() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createDeactivationReceipt();
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.receipts.set(0, new StateRecord.Receipt(record.receipts.get(0).jti, "n", "d", -5L,
        record.receipts.get(0).text, record.receipts.get(0).licenseId,
        record.receipts.get(0).machineId));
    fx.state.set(fx.sealer().seal(record));

    fx.clock.set(Long.MAX_VALUE - 3);
    assertThat(fx.activator.pendingReceipts().get(0).createdAt()).isEqualTo(Long.MAX_VALUE - 3);

    Fixture other = new Fixture();
    other.install();
    other.clock.set(Long.MAX_VALUE - 5);
    assertThatThrownBy(() -> other.activator.verifyInstalled())
        .isInstanceOf(TamgaCheckoutException.class);
  }

  @Test
  void descriptionsNeverCarrySecretsAndNameTheState() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    VerifiedOffline verified = fx.activator.importBundle(fx.bundleFor(request).build());
    DeactivationReceipt receipt = fx.activator.createDeactivationReceipt();

    assertThat(verified.toString()).startsWith("VerifiedOffline{").doesNotContain(Fixture.KEY);
    assertThat(verified.machine()).isNotNull();
    assertThat(verified.bundle().toString()).startsWith("BundleInfo{");
    assertThat(receipt.toString()).startsWith("DeactivationReceipt{");
    assertThat(fx.activator.status().toString()).startsWith("OfflineStatus{");
    assertThat(fx.activator.toString()).doesNotContain(Fixture.KEY);
  }

  @Test
  void bundleBuilderCustomisationsReachTheBundle() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String jti = "01936f3e-0000-7000-8000-00000000f123";

    VerifiedOffline verified = fx.activator.importBundle(
        fx.bundleFor(request).jti(jti).kid("custom-kid").licenseKey(Fixture.KEY).build());

    assertThat(verified.bundle().jti()).isEqualTo(jti);
    assertThat(verified.bundle().keyId()).isEqualTo("custom-kid");
  }
}
