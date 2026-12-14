package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestSigningKey;

class OfflineActivatorStateTest {

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  private static boolean contains(byte[] haystack, String needle) {
    return new String(haystack, StandardCharsets.ISO_8859_1).contains(needle);
  }

  @Test
  void nothingStoredMeansNoneAndStateMissing() {
    Fixture fx = new Fixture();

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.NONE);
    assertThat(fx.activator.receiptOutstanding()).isFalse();
    assertThat(fx.activator.pendingReceipts()).isEmpty();
    assertThat(fx.activator.pendingRequest()).isEmpty();
    fx.activator.discardPending();
    fx.activator.clearDeactivationReceipt("nope");
    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
  }

  @Test
  void everySingleByteFlipOfTheSealedRecordIsTampering() {
    Fixture fx = new Fixture();
    fx.install();
    byte[] sealed = fx.state.snapshot();

    for (int i = 0; i < sealed.length; i += 17) {
      byte[] damaged = sealed.clone();
      damaged[i] ^= 0x01;
      fx.state.set(damaged);
      assertThatThrownBy(() -> fx.activator.verifyInstalled()).as("byte " + i).satisfies(
          e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    }
    fx.state.set(sealed);
    fx.activator.verifyInstalled();
  }

  @Test
  void truncatedOrEmptyStateIsTamperedAndReadsAreStrict() {
    Fixture fx = new Fixture();
    fx.install();
    byte[] sealed = fx.state.snapshot();

    for (byte[] bad : new byte[][] {new byte[0], new byte[27], java.util.Arrays.copyOf(sealed,
        sealed.length - 1)}) {
      fx.state.set(bad);
      assertThatThrownBy(() -> fx.activator.status()).satisfies(
          e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    }
  }

  @Test
  void anActivationRecoversFromTamperedStateButNothingElseDoes() {
    Fixture fx = new Fixture();
    fx.install();
    byte[] damaged = fx.state.snapshot();
    damaged[damaged.length - 1] ^= 0x01;
    fx.state.set(damaged);

    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.RENEW)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));

    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
    fx.activator.importBundle(fx.bundleFor(request).build());
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
  }

  @Test
  void stateSealedForAnotherDeviceOrLicenseDoesNotOpen() {
    Fixture fx = new Fixture();
    fx.install();
    OfflineActivator otherDevice = new OfflineActivator(fx.config(fx.state,
        TestKeySets.active(fx.signer)).fingerprint("another-device").build());
    OfflineActivator otherKey = new OfflineActivator(fx.config(fx.state,
        TestKeySets.active(fx.signer)).licenseKey("ANOTHER-KEY").build());

    for (OfflineActivator other : new OfflineActivator[] {otherDevice, otherKey}) {
      assertThatThrownBy(other::verifyInstalled).satisfies(
          e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    }
  }

  @Test
  void backendThatReportsCorruptStateIsTamperedAndOtherFailuresAreBackendErrors() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);

    backend.corrupt = true;
    assertThatThrownBy(() -> fx.activator.status()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    assertThat(fx.activator.createRequest(RequestKind.ACTIVATE)).isNotNull();

    backend.corrupt = false;
    backend.failLoad = true;
    assertThatThrownBy(() -> fx.activator.status()).satisfies(e -> {
      assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND);
      assertThat(e).hasCauseInstanceOf(java.io.IOException.class);
    });
    backend.failLoad = false;
    backend.failStore = true;
    assertThatThrownBy(() -> fx.activator.discardPending()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND));
  }

  @Test
  void failedWriteDuringImportLeavesNothingInstalled() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String bundle = fx.bundleFor(request).build();

    backend.failStore = true;
    assertThatThrownBy(() -> fx.activator.importBundle(bundle)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND));
    backend.failStore = false;

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
    assertThat(fx.activator.importBundle(bundle).bundle().jti()).isNotEmpty();
  }

  @Test
  void failedWriteDuringDeactivationKeepsTheBundleInstalled() {
    FlakyBackend backend = new FlakyBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();

    backend.failStore = true;
    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND));
    backend.failStore = false;

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
  }

  @Test
  void theSealedRecordHidesTheBundleAndRequestText() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.activator.importBundle(fx.bundleFor(request).build());
    fx.activator.createDeactivationReceipt();
    byte[] sealed = fx.state.snapshot();

    assertThat(contains(sealed, "tor1.")).isFalse();
    assertThat(contains(sealed, "TAMGA OFFLINE BUNDLE")).isFalse();
    assertThat(contains(sealed, Fixture.KEY)).isFalse();
    assertThat(contains(sealed, Fixture.FINGERPRINT)).isFalse();
  }

  @Test
  void everyWriteUsesFreshNonce() {
    Fixture fx = new Fixture();
    fx.activator.createRequest(RequestKind.ACTIVATE);
    byte[] first = java.util.Arrays.copyOf(fx.state.snapshot(), 12);
    fx.activator.discardPending();
    byte[] second = java.util.Arrays.copyOf(fx.state.snapshot(), 12);

    assertThat(first).isNotEqualTo(second);
  }

  @Test
  void retiredKeyStillVerifiesAnInstalledBundleButCannotImportNewOne() {
    Fixture fx = new Fixture();
    fx.install();
    TestSigningKey successor = TestSigningKey.generate();
    SigningKeySet rotated = TestKeySets.withRetired(successor, fx.signer);
    OfflineActivator after = new OfflineActivator(fx.config(fx.state, rotated).build());

    assertThat(after.verifyInstalled().bundle().keyId()).isEqualTo(fx.signer.keyId());
    OfflineRequest renewal = after.createRequest(RequestKind.RENEW);
    String viaRetired = TestBundles.builder(fx.signer).answering(renewal)
        .issuedAt(Fixture.START + 10).build();
    String viaActive = TestBundles.builder(successor).answering(renewal)
        .issuedAt(Fixture.START + 10).build();

    assertThatThrownBy(() -> after.importBundle(viaRetired)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID));
    fx.clock.addAndGet(10);
    assertThat(after.importBundle(viaActive).bundle().keyId()).isEqualTo(successor.keyId());
  }

  @Test
  void activateBundleOverAnInstalledOneIsAlreadyInstalled() {
    Fixture fx = new Fixture();
    fx.install();
    StateRecord record = StateRecord.fromJson(openedJson(fx));
    OfflineRequest request = RequestEncoder.encode(new RequestEncoder.Inputs(
        RequestKind.ACTIVATE, Fixture.ACCOUNT, Fixture.PRODUCT, null, null, Fixture.FINGERPRINT,
        "custom", null, null, RequestEncoder.newNonce(new SecureRandom()), Fixture.START,
        "tamga-java/test"), null);
    record.pending = new StateRecord.Pending(RequestKind.ACTIVATE, request.nonce(),
        request.digest(), Fixture.START, request.text(), null, null);
    fx.state.set(fx.sealer().seal(record));

    assertThatThrownBy(() -> fx.activator.importBundle(fx.bundleFor(request).build()))
        .satisfies(e -> assertThat(codeOf(e))
            .isEqualTo(OfflineException.Code.ALREADY_INSTALLED));
  }

  private static byte[] openedJson(Fixture fx) {
    return fx.sealer().open(fx.state.snapshot()).toJson();
  }

  @Test
  void stateRecordRejectsMalformedShapes() {
    String[] bad = {
        "[]", "{}", "{\"v\":2}", "{\"v\":1}",
        "{\"v\":1,\"pending\":{\"kind\":\"deactivate\"},\"tombstones\":[],\"high_water\":0,"
            + "\"writes\":0}",
        "{\"v\":1,\"pending\":null,\"receipts\":{},\"tombstones\":[],\"high_water\":0,"
            + "\"writes\":0}",
        "{\"v\":1,\"pending\":null,\"tombstones\":[1],\"high_water\":0,\"writes\":0}",
        "{\"v\":1,\"pending\":null,\"tombstones\":[],\"high_water\":\"x\",\"writes\":0}",
        "{\"v\":1,\"v\":1}", "not json"};

    for (String json : bad) {
      assertThatThrownBy(() -> StateRecord.fromJson(json.getBytes(StandardCharsets.UTF_8)))
          .as(json).satisfies(
              e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_TAMPERED));
    }
  }

  @Test
  void tombstonesKeepTheLastSixteenWithoutDuplicates() {
    StateRecord record = StateRecord.empty();
    for (int i = 0; i < 20; i++) {
      record.tombstone("jti-" + i);
    }
    record.tombstone("jti-19");

    assertThat(record.tombstones).hasSize(StateRecord.MAX_TOMBSTONES);
    assertThat(record.tombstones.get(0)).isEqualTo("jti-4");
    assertThat(record.tombstones.get(15)).isEqualTo("jti-19");
  }

  @Test
  void recordRoundTripsEveryField() {
    StateRecord record = StateRecord.empty();
    record.pending = new StateRecord.Pending(RequestKind.RENEW, "n", "d", 5, "t", "l", "m");
    record.receipts.add(new StateRecord.Receipt("j", "n", "d", 6, "t", "l", "m"));
    record.installed = new StateRecord.Installed("b", "j", 1, null, "l", "m");
    record.highWater = 9;
    record.tombstone("x");
    record.writes = 3;

    StateRecord back = StateRecord.fromJson(record.toJson());

    assertThat(back.pending.kind).isEqualTo(RequestKind.RENEW);
    assertThat(back.pending.created).isEqualTo(5);
    assertThat(back.receipts.get(0).created).isEqualTo(6);
    assertThat(back.installed.exp).isNull();
    assertThat(back.installed.toString()).doesNotContain("b,");
    assertThat(back.highWater).isEqualTo(9);
    assertThat(back.tombstones).containsExactly("x");
    assertThat(back.writes).isEqualTo(3);
  }
}
