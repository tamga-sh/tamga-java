package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * A deactivation receipt says "this device disabled itself". Importing an activate or renew bundle
 * for the same machine makes that false, so the receipt must leave the pending list in the same
 * locked write as the import (amendment A40).
 */
class OfflineActivatorReceiptVoidTest {

  private static final String OTHER_MACHINE = "01936f3e-0000-7000-8000-00000000e555";

  private static List<String> machinesOfReceipts(Fixture fx) {
    List<String> out = new java.util.ArrayList<>();
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    for (StateRecord.Receipt receipt : record.receipts) {
      out.add(receipt.machineId);
    }
    return out;
  }

  @Test
  void importingAnActivationForTheSameMachineRemovesItsPendingReceipt() {
    Fixture fx = new Fixture();
    fx.install();
    DeactivationReceipt r1 = fx.activator.createDeactivationReceipt();
    assertThat(fx.activator.pendingReceipts()).extracting(DeactivationReceipt::jti)
        .containsExactly(r1.jti());

    fx.activator.importBundle(fx.bundleFor(fx.activator.createRequest(RequestKind.ACTIVATE))
        .build());

    assertThat(fx.activator.pendingReceipts()).isEmpty();
    assertThat(fx.activator.receiptOutstanding()).isFalse();
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
  }

  @Test
  void receiptsOfOtherMachinesStayWhenAnActivationIsImported() {
    Fixture fx = new Fixture();
    OfflineRequest first = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(first).machineId(OTHER_MACHINE).build());
    final String otherJti = fx.activator.createDeactivationReceipt().jti();
    fx.clock.incrementAndGet();
    fx.install();
    fx.activator.createDeactivationReceipt();
    assertThat(fx.activator.pendingReceipts()).hasSize(2);

    fx.clock.incrementAndGet();
    fx.install();

    assertThat(fx.activator.pendingReceipts()).extracting(DeactivationReceipt::jti)
        .containsExactly(otherJti);
    assertThat(machinesOfReceipts(fx)).containsExactly(OTHER_MACHINE);
  }

  @Test
  void importingRenewalForTheSameMachineRemovesItsPendingReceipt() {
    Fixture fx = new Fixture();
    fx.install();
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.receipts.add(new StateRecord.Receipt("jti-old", "nonce", "digest", Fixture.START,
        "tor1.stub", record.installed.licenseId, record.installed.machineId));
    record.receipts.add(new StateRecord.Receipt("jti-other", "nonce", "digest", Fixture.START,
        "tor1.stub", record.installed.licenseId, OTHER_MACHINE));
    fx.state.set(fx.sealer().seal(record));
    fx.clock.addAndGet(100);

    fx.activator.importBundle(fx.bundleFor(fx.activator.createRequest(RequestKind.RENEW))
        .build());

    assertThat(machinesOfReceipts(fx)).containsExactly(OTHER_MACHINE);
  }

  @Test
  void refusedImportLeavesTheReceiptsAlone() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createDeactivationReceipt();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String wrongNonce = fx.bundleFor(request).requestNonce("0".repeat(32)).build();

    org.assertj.core.api.Assertions.assertThatThrownBy(
        () -> fx.activator.importBundle(wrongNonce)).isInstanceOf(OfflineException.class);

    assertThat(fx.activator.pendingReceipts()).hasSize(1);
  }
}
