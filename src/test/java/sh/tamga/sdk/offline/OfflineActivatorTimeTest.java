package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaCheckoutException;

class OfflineActivatorTimeTest {

  private static final long DAY = 24L * 60 * 60;

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  @Test
  void clockBehindTheHighWaterMarkIsRollbackBeyondTheTolerance() {
    Fixture fx = new Fixture();
    fx.install();
    fx.clock.addAndGet(10_000);
    fx.activator.verifyInstalled();

    fx.clock.addAndGet(-300);
    assertThat(fx.activator.verifyInstalled().trustedNow()).isEqualTo(Fixture.START + 10_000);
    fx.clock.addAndGet(-1);

    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.CLOCK_ROLLBACK));
    assertThatThrownBy(() -> fx.activator.trustedNow()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.CLOCK_ROLLBACK));
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
  }

  @Test
  void trustedNowIsTheSystemClockWithoutStateAndTheMarkAfterwards() {
    Fixture fx = new Fixture();
    assertThat(fx.activator.trustedNow()).isEqualTo(Fixture.START);

    fx.install();
    fx.clock.addAndGet(5000);
    fx.activator.verifyInstalled();
    fx.clock.addAndGet(-100);

    assertThat(fx.activator.trustedNow()).isEqualTo(Fixture.START + 5000);
  }

  @Test
  void importingFreshBundleRecoversFromStuckRollback() {
    Fixture fx = new Fixture();
    fx.install();
    fx.clock.addAndGet(100_000);
    fx.activator.verifyInstalled();
    fx.clock.addAndGet(-90_000);
    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.CLOCK_ROLLBACK));

    OfflineRequest renewal = fx.activator.createRequest(RequestKind.RENEW);
    VerifiedOffline renewed = fx.activator.importBundle(fx.bundleFor(renewal).build());

    assertThat(renewed.trustedNow()).isEqualTo(Fixture.START + 10_000);
    assertThat(fx.activator.verifyInstalled().trustedNow()).isEqualTo(Fixture.START + 10_000);
  }

  @Test
  void theHighWaterMarkIsPersistedAtMostOncePerMinuteAndFailsClosed() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    int afterInstall = backend.stores;

    fx.clock.addAndGet(59);
    fx.activator.verifyInstalled();
    assertThat(backend.stores).isEqualTo(afterInstall);
    fx.clock.addAndGet(1);
    fx.activator.verifyInstalled();
    assertThat(backend.stores).isEqualTo(afterInstall + 1);

    fx.clock.addAndGet(60);
    backend.failStore = true;
    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND));
  }

  @Test
  void installedFilesStopVerifyingWhenTheyExpire() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(request).expiresAt(Fixture.START + 1000).build());

    // The files tolerate 60 seconds of clock skew past their exp.
    fx.clock.set(Fixture.START + 1060);
    fx.activator.verifyInstalled();
    fx.clock.set(Fixture.START + 1061);

    assertThatThrownBy(() -> fx.activator.verifyInstalled())
        .isInstanceOf(TamgaCheckoutException.class)
        .isNotInstanceOf(OfflineException.class);
  }

  @Test
  void bundleWithoutExpiryNeverExpires() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(request).expiresAt(null).build());

    fx.clock.addAndGet(50 * 365 * DAY);

    assertThat(fx.activator.verifyInstalled().bundle().expiresAt()).isNull();
    assertThat(fx.activator.status().expiry()).isEmpty();
  }

  @Test
  void pendingRequestMadeAheadOfTheClockIsNotLive() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    final String bundle = fx.bundleFor(request).issuedAt(Fixture.START - 1000).build();

    fx.clock.set(Fixture.START - 300);
    assertThat(fx.activator.pendingRequest()).isPresent();
    fx.clock.set(Fixture.START - 301);

    assertThat(fx.activator.pendingRequest()).isEmpty();
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.NONE);
    assertThatThrownBy(() -> fx.activator.importBundle(bundle)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.NO_PENDING_REQUEST));
    OfflineRequest replacement = fx.activator.createRequest(RequestKind.ACTIVATE);
    assertThat(replacement.nonce()).isNotEqualTo(request.nonce());
    assertThat(fx.activator.pendingRequest().get().nonce()).isEqualTo(replacement.nonce());
  }

  @Test
  void receiptShownAgainAfterWeekIsMadeFresh() {
    Fixture fx = new Fixture();
    fx.install();
    DeactivationReceipt first = fx.activator.createDeactivationReceipt();

    fx.clock.addAndGet(7 * DAY);
    DeactivationReceipt sameDay = fx.activator.createDeactivationReceipt();
    assertThat(sameDay.request().text()).isEqualTo(first.request().text());
    assertThat(sameDay.createdAt()).isEqualTo(Fixture.START);
    fx.clock.addAndGet(1);

    DeactivationReceipt fresh = fx.activator.createDeactivationReceipt();

    assertThat(fresh.jti()).isEqualTo(first.jti());
    assertThat(fresh.createdAt()).isEqualTo(fx.clock.get());
    assertThat(fresh.request().kind()).isEqualTo(RequestKind.DEACTIVATE);
    assertThat(fresh.request().nonce()).isNotEqualTo(first.request().nonce());
    assertThat(fresh.request().text()).isNotEqualTo(first.request().text());
    assertThat(fx.activator.pendingReceipts().get(0).request().text())
        .isEqualTo(fresh.request().text());
  }

  @Test
  void pendingReceiptsRemakesOnlyTheStaleOnes() {
    Fixture fx = new Fixture();
    fx.install();
    final DeactivationReceipt old = fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(6 * DAY);
    fx.installOnMachine(Fixture.machine(1));
    final DeactivationReceipt young = fx.activator.createDeactivationReceipt();
    fx.clock.addAndGet(2 * DAY);

    List<DeactivationReceipt> shown = fx.activator.pendingReceipts();

    assertThat(shown).hasSize(2);
    assertThat(shown.get(0).jti()).isEqualTo(old.jti());
    assertThat(shown.get(0).request().text()).isNotEqualTo(old.request().text());
    assertThat(shown.get(1).request().text()).isEqualTo(young.request().text());
  }

  @Test
  void pendingActivationIsNeverRemadeOnlyExpired() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    fx.clock.addAndGet(20 * DAY);

    assertThat(fx.activator.pendingRequest().get().text()).isEqualTo(request.text());
    assertThat(fx.activator.createRequest(RequestKind.ACTIVATE).text())
        .isEqualTo(request.text());
  }
}
