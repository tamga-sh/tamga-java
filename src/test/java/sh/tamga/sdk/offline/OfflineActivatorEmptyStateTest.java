package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import sh.tamga.sdk.testing.TestBundles;

/** A25: what an activator with no state, or with nothing installed, answers. */
class OfflineActivatorEmptyStateTest {

  private static void expect(Runnable action, OfflineException.Code code) {
    assertThatThrownBy(action::run).isInstanceOf(OfflineException.class)
        .extracting(e -> ((OfflineException) e).code()).isEqualTo(code);
  }

  @Test
  void importWithNoStateAnswersNoPendingRequestWhateverTheKind() {
    for (RequestKind kind : new RequestKind[] {RequestKind.ACTIVATE, RequestKind.RENEW}) {
      Fixture fx = new Fixture();
      String bundle = TestBundles.builder(fx.signer).kind(kind).issuedAt(Fixture.START).build();

      expect(() -> fx.activator.importBundle(bundle),
          OfflineException.Code.NO_PENDING_REQUEST);
    }
  }

  @Test
  void importWithStateButNoPendingRequestAnswersNoPendingRequestWhateverTheKind() {
    for (RequestKind kind : new RequestKind[] {RequestKind.ACTIVATE, RequestKind.RENEW}) {
      Fixture fx = new Fixture();
      fx.install();
      String bundle = TestBundles.builder(fx.signer).kind(kind).issuedAt(Fixture.START + 5)
          .build();

      expect(() -> fx.activator.importBundle(bundle),
          OfflineException.Code.NO_PENDING_REQUEST);
    }
  }

  @Test
  void renewWithNothingInstalledAnswersStateMissing() {
    Fixture fx = new Fixture();

    expect(() -> fx.activator.createRequest(RequestKind.RENEW),
        OfflineException.Code.STATE_MISSING);
    fx.activator.createRequest(RequestKind.ACTIVATE);
    expect(() -> fx.activator.createRequest(RequestKind.RENEW),
        OfflineException.Code.STATE_MISSING);
  }

  @Test
  void verifyInstalledWithNoRecordOrNothingInstalledAnswersStateMissing() {
    Fixture fx = new Fixture();

    expect(fx.activator::verifyInstalled, OfflineException.Code.STATE_MISSING);
    fx.activator.createRequest(RequestKind.ACTIVATE);
    expect(fx.activator::verifyInstalled, OfflineException.Code.STATE_MISSING);
  }

  @Test
  void callsThatCannotWriteNeverCreateTheStateDirectory(@org.junit.jupiter.api.io.TempDir
      java.nio.file.Path temp) {
    java.nio.file.Path stateDir = temp.resolve("not-yet");
    Fixture fx = new Fixture(FileStateBackend.inDirectory(stateDir), true);
    final String bundle = TestBundles.builder(fx.signer).issuedAt(Fixture.START).build();

    assertThat(fx.activator.pendingReceipts()).isEmpty();
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.NONE);
    fx.activator.discardPending();
    fx.activator.clearDeactivationReceipt("01936f3e-0000-7000-8000-00000000c001");
    expect(fx.activator::createDeactivationReceipt, OfflineException.Code.STATE_MISSING);
    expect(fx.activator::verifyInstalled, OfflineException.Code.STATE_MISSING);
    expect(() -> fx.activator.createRequest(RequestKind.RENEW),
        OfflineException.Code.STATE_MISSING);
    expect(() -> fx.activator.importBundle(bundle), OfflineException.Code.NO_PENDING_REQUEST);

    assertThat(stateDir).doesNotExist();
    fx.activator.createRequest(RequestKind.ACTIVATE);
    assertThat(stateDir).isDirectory();
  }
}
