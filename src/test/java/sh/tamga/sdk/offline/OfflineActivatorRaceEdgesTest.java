package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestKeySets;

/** What the activator does when the record changes between its lock-free look and its write. */
class OfflineActivatorRaceEdgesTest {

  private static final long EIGHT_DAYS = 8L * 24 * 60 * 60;

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  private static OfflineActivator second(Fixture fx, StateBackend backend) {
    return new OfflineActivator(fx.config(backend, TestKeySets.active(fx.signer)).build());
  }

  @Test
  void handingBackWhileAnotherProcessAlreadyDidReturnsItsReceipt() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    final OfflineActivator other = second(fx, backend);
    fx.install();
    final DeactivationReceipt[] theirs = new DeactivationReceipt[1];
    backend.beforeNextExclusive = () -> theirs[0] = other.createDeactivationReceipt();

    DeactivationReceipt mine = fx.activator.createDeactivationReceipt();

    assertThat(mine.jti()).isEqualTo(theirs[0].jti());
    assertThat(mine.request().text()).isEqualTo(theirs[0].request().text());
  }

  @Test
  void handingBackWhileTheRecordVanishedIsStateMissing() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    backend.beforeNextExclusive = () -> backend.inner.set(null);

    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
  }

  @Test
  void staleReceiptsAreShownFromMemoryWhenTheRecordVanishesBeforeThePersist() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    backend.beforeNextExclusive = () -> backend.inner.set(null);

    assertThat(fx.activator.pendingReceipts()).hasSize(1);
    assertThat(backend.inner.snapshot()).isNull();
  }

  @Test
  void tamperedRecordFoundWhilePersistingReceiptIsReported() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(EIGHT_DAYS);
    backend.beforeNextExclusive = () -> backend.inner.set(new byte[] {1, 2, 3});

    assertThatThrownBy(() -> fx.activator.pendingReceipts()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
  }

  @Test
  void highWaterMarkAnotherProcessAlreadyRaisedIsNotLowered() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    fx.activator.verifyInstalled();
    fx.clock.addAndGet(120);
    backend.beforeNextExclusive = () -> {
      StateRecord record = fx.sealer().open(backend.inner.snapshot());
      record.highWater = Fixture.START + 10_000;
      backend.inner.set(fx.sealer().seal(record));
    };

    assertThat(fx.activator.verifyInstalled().bundle().jti()).isNotEmpty();

    assertThat(fx.sealer().open(backend.inner.snapshot()).highWater)
        .isEqualTo(Fixture.START + 10_000);
  }

  @Test
  void backendErrorOtherThanTamperingIsNotMistakenForRecovery() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);
    backend.failLoad = true;

    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.ACTIVATE)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND));
  }

  @Test
  void pendingRenewalForAnotherMachineIsNotReused() {
    Fixture fx = new Fixture();
    fx.install();
    OfflineRequest first = fx.activator.createRequest(RequestKind.RENEW);
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.pending = new StateRecord.Pending(record.pending.kind, record.pending.nonce,
        record.pending.digest, record.pending.created, record.pending.text,
        record.pending.licenseId, "01936f3e-0000-7000-8000-00000000e999");
    fx.state.set(fx.sealer().seal(record));

    OfflineRequest second = fx.activator.createRequest(RequestKind.RENEW);

    assertThat(second.text()).isNotEqualTo(first.text());
  }

  @Test
  void handingBackKeepsPendingActivationItDoesNotConcern() {
    Fixture fx = new Fixture();
    fx.install();
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.pending = new StateRecord.Pending(RequestKind.ACTIVATE, "n", "d", Fixture.START, "t",
        null, null);
    fx.state.set(fx.sealer().seal(record));

    fx.activator.createDeactivationReceipt();

    assertThat(fx.sealer().open(fx.state.snapshot()).pending).isNotNull();
  }

  @Test
  void earlyExpiryStaysWhenTheIssueTimeIsSetAfterwards() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String bundle = TestBundles.builder(fx.signer).answering(request)
        .expiresAt(Fixture.START + 5_000).issuedAt(Fixture.START).build();

    assertThat(fx.activator.importBundle(bundle).bundle().expiresAt())
        .isEqualTo(Fixture.START + 5_000);
  }

  @Test
  void negativeTimeSaturatesInsteadOfWrapping() {
    Fixture fx = new Fixture();
    fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.clock.set(Long.MIN_VALUE + 10);

    assertThat(fx.activator.status().state()).isNotNull();
  }
}
