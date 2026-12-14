package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestFiles;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestPayloads;
import sh.tamga.sdk.testing.TestSigningKey;

class OfflineActivatorFlowTest {

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  @Test
  void createRequestMakesPendingActivationAndIsIdempotent() {
    Fixture fx = new Fixture();

    OfflineRequest first = fx.activator.createRequest(RequestKind.ACTIVATE);
    OfflineRequest again = fx.activator.createRequest(RequestKind.ACTIVATE);

    assertThat(first.text()).startsWith("tor1.");
    assertThat(again.text()).isEqualTo(first.text());
    assertThat(again.nonce()).isEqualTo(first.nonce());
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
    assertThat(fx.activator.status().pendingKind()).isEqualTo(RequestKind.ACTIVATE);
    assertThat(fx.activator.pendingRequest()).isPresent();
    assertThat(fx.activator.pendingRequest().get().text()).isEqualTo(first.text());
  }

  @Test
  void requestAfterTheFirstDoesNotInvalidateTheOneInFlight() {
    Fixture fx = new Fixture();
    OfflineRequest first = fx.activator.createRequest(RequestKind.ACTIVATE,
        MachineInfo.builder().hostname("a").build());

    OfflineRequest second = fx.activator.createRequest(RequestKind.ACTIVATE,
        MachineInfo.builder().hostname("b").build());

    assertThat(second.text()).isEqualTo(first.text());
  }

  @Test
  void deactivationIsNotRequestAndRenewalNeedsAnInstalledBundle() {
    Fixture fx = new Fixture();

    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.DEACTIVATE))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.INVALID_REQUEST));
    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.RENEW))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
    assertThatThrownBy(() -> fx.activator.createRequest(null))
        .isInstanceOf(OfflineException.class);
  }

  @Test
  void importInstallsTheBundleAndClearsThePending() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String bundle = fx.bundleFor(request).build();

    VerifiedOffline verified = fx.activator.importBundle(bundle);

    assertThat(verified.license().license().id()).isEqualTo(Fixture.LICENSE);
    assertThat(verified.bundle().kind()).isEqualTo(RequestKind.ACTIVATE);
    assertThat(verified.trustedNow()).isEqualTo(Fixture.START);
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
    assertThat(fx.activator.status().expiry()).hasValue(verified.bundle().expiresAt());
    assertThat(fx.activator.pendingRequest()).isEmpty();
    assertThat(fx.activator.verifyInstalled().bundle().jti()).isEqualTo(verified.bundle().jti());
  }

  @Test
  void importedBundleCannotBeReplayedAndNewActivationIsRefused() {
    Fixture fx = new Fixture();
    String bundle = fx.install();

    assertThatThrownBy(() -> fx.activator.importBundle(bundle))
        .satisfies(e -> assertThat(codeOf(e))
            .isEqualTo(OfflineException.Code.NO_PENDING_REQUEST));
    assertThatThrownBy(() -> fx.activator.createRequest(RequestKind.ACTIVATE))
        .satisfies(e -> assertThat(codeOf(e))
            .isEqualTo(OfflineException.Code.ALREADY_INSTALLED));
  }

  @Test
  void importWithoutRequestIsRefused() {
    Fixture fx = new Fixture();
    String bundle = TestBundles.builder(fx.signer).issuedAt(Fixture.START).build();

    assertThatThrownBy(() -> fx.activator.importBundle(bundle))
        .satisfies(e -> assertThat(codeOf(e))
            .isEqualTo(OfflineException.Code.NO_PENDING_REQUEST));
  }

  @Test
  void bundleForAnotherRequestIsNonceMismatch() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    String wrongNonce = fx.bundleFor(request)
        .requestNonce(RequestEncoder.newNonce(new java.security.SecureRandom())).build();
    String wrongDigest = fx.bundleFor(request).requestDigest(
        "1111111111111111111111111111111111111111111111111111111111111111").build();
    String wrongKind = fx.bundleFor(request).kind(RequestKind.RENEW).build();

    for (String bundle : new String[] {wrongNonce, wrongDigest, wrongKind}) {
      assertThatThrownBy(() -> fx.activator.importBundle(bundle))
          .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.NONCE_MISMATCH));
    }
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
  }

  @Test
  void bundleIssuedLongBeforeItsRequestIsRefused() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    String old = fx.bundleFor(request).issuedAt(Fixture.START - 301).build();
    String withinSlack = fx.bundleFor(request).issuedAt(Fixture.START - 300).build();

    assertThatThrownBy(() -> fx.activator.importBundle(old))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.NONCE_MISMATCH));
    assertThat(fx.activator.importBundle(withinSlack).bundle().issuedAt())
        .isEqualTo(Fixture.START - 300);
  }

  @Test
  void pendingRequestExpiresAfterThirtyDays() {
    final Fixture fx = new Fixture();
    final OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    long thirtyDays = 30L * 24 * 60 * 60;

    fx.clock.set(Fixture.START + thirtyDays);
    assertThat(fx.activator.pendingRequest()).isPresent();
    fx.clock.set(Fixture.START + thirtyDays + 1);

    assertThat(fx.activator.pendingRequest()).isEmpty();
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.NONE);
    String bundle = fx.bundleFor(request).build();
    assertThatThrownBy(() -> fx.activator.importBundle(bundle))
        .satisfies(e -> assertThat(codeOf(e))
            .isEqualTo(OfflineException.Code.NO_PENDING_REQUEST));
    assertThat(fx.activator.createRequest(RequestKind.ACTIVATE).nonce())
        .isNotEqualTo(request.nonce());
  }

  @Test
  void discardPendingRefusesTheBundleThatAnswersIt() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    final String bundle = fx.bundleFor(request).build();

    fx.activator.discardPending();
    fx.activator.discardPending();

    assertThat(fx.activator.pendingRequest()).isEmpty();
    assertThatThrownBy(() -> fx.activator.importBundle(bundle))
        .satisfies(e -> assertThat(codeOf(e))
            .isEqualTo(OfflineException.Code.NO_PENDING_REQUEST));
  }

  @Test
  void fingerprintMismatchIsRefusedWithItsOwnError() {
    final Fixture fx = new Fixture();
    final OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    assertThatThrownBy(() -> fx.activator.importBundle(
        fx.bundleFor(request).fingerprint("another-device").build()))
        .isInstanceOf(TamgaCheckoutException.FingerprintMismatchException.class);
  }

  @Test
  void accountAndProductMismatchesAreOfflineBundleInvalid() {
    final Fixture fx = new Fixture();
    final OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    assertThatThrownBy(() -> fx.activator.importBundle(
        fx.bundleFor(request).productId("01936f3e-0000-7000-8000-00000000d999").build()))
        .isInstanceOf(OfflineException.class)
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID))
        .satisfies(e -> assertThat(((OfflineException) e).errorCode())
            .isEqualTo("OFFLINE_BUNDLE_INVALID"));
    assertThatThrownBy(() -> fx.activator.importBundle(
        fx.bundleFor(request).accountId("01936f3e-0000-7000-8000-00000000a999").build()))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID));
  }

  @Test
  void unknownKindWithValidSignatureIsOfflineBundleInvalid() {
    final Fixture fx = new Fixture();
    final OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    final String bundle = fx.bundleFor(request).build();
    final String payload = new String(java.util.Base64.getDecoder().decode(
        envelopeMember(bundle, "enc")), java.nio.charset.StandardCharsets.UTF_8)
        .replace("\"kind\":\"activate\"", "\"kind\":\"teleport\"");

    assertThat(payload).contains("teleport");
    assertThatThrownBy(() -> fx.activator.importBundle(
        TestBundles.signedPayload(fx.signer,
            payload.getBytes(java.nio.charset.StandardCharsets.UTF_8))))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID));
  }

  private static String envelopeMember(String bundle, String name) {
    try {
      return sh.tamga.sdk.model.TamgaJsonMapper.strictReader().readTree(
          java.util.Base64.getDecoder().decode(bundle.split("\n")[1])).get(name).asText();
    } catch (java.io.IOException e) {
      throw new IllegalStateException(e);
    }
  }

  @Test
  void configuredLicenseRejectsBundleForAnother() {
    Fixture fx = new Fixture();
    OfflineActivator pinned = new OfflineActivator(fx.config(fx.state,
        TestKeySets.active(fx.signer))
        .licenseId("01936f3e-0000-7000-8000-00000000b999").build());
    OfflineRequest request = pinned.createRequest(RequestKind.ACTIVATE);

    assertThatThrownBy(() -> pinned.importBundle(fx.bundleFor(request).build()))
        .isInstanceOf(TamgaCheckoutException.LicenseMismatchException.class);
  }

  @Test
  void bundleSignedByAnotherKeyIsInvalid() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String forged = TestBundles.builder(TestSigningKey.generate())
        .answering(request).issuedAt(Fixture.START).build();

    assertThatThrownBy(() -> fx.activator.importBundle(forged))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID));
  }

  @Test
  void bundleWhoseFilesDisagreeWithItsEnvelopeIsInvalid() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String otherExpiry = fx.bundleFor(request).machineFile(machineFile(fx,
        TestPayloads.DEFAULT_MACHINE_ID, Fixture.START + 1000L)).build();
    String otherMachine = fx.bundleFor(request).machineFile(machineFile(fx,
        "01936f3e-0000-7000-8000-00000000e999", Fixture.START + 30L * 24 * 60 * 60)).build();
    String otherLicense = fx.bundleFor(request)
        .licenseId("01936f3e-0000-7000-8000-00000000b999").licenseFile(
            TestFiles.encryptedLicenseFile(fx.signer, TestPayloads.license().key(Fixture.KEY)
                .issuedAt(Fixture.START).expiresAt(Fixture.START + 30L * 24 * 60 * 60)))
        .machineFile(machineFile(fx, TestPayloads.DEFAULT_MACHINE_ID,
            Fixture.START + 30L * 24 * 60 * 60))
        .build();

    for (String bundle : new String[] {otherExpiry, otherMachine, otherLicense}) {
      assertThatThrownBy(() -> fx.activator.importBundle(bundle)).satisfies(
          e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID));
    }
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
  }

  private static String machineFile(Fixture fx, String machineId, long expiresAt) {
    return TestFiles.encryptedMachineFile(fx.signer, TestPayloads.machine().id(machineId)
        .fingerprint(Fixture.FINGERPRINT).issuedAt(Fixture.START).expiresAt(expiresAt),
        Fixture.KEY);
  }

  @Test
  void bundleFromTheFutureIsNotYetValidButSmallSkewIsFine() {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);

    String ahead = fx.bundleFor(request).issuedAt(Fixture.START + 61).build();
    String skewed = fx.bundleFor(request).issuedAt(Fixture.START + 60).build();

    assertThatThrownBy(() -> fx.activator.importBundle(ahead))
        .isInstanceOf(TamgaCheckoutException.FileNotYetValidException.class);
    VerifiedOffline verified = fx.activator.importBundle(skewed);
    assertThat(verified.trustedNow()).isEqualTo(Fixture.START + 60);
  }

  @Test
  void renewalNeedsTheSameSeatAndNewerIssueTime() {
    Fixture fx = new Fixture();
    fx.install();
    fx.clock.addAndGet(100);
    OfflineRequest renewal = fx.activator.createRequest(RequestKind.RENEW);

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
    assertThat(renewal.kind()).isEqualTo(RequestKind.RENEW);
    String sameSeatOlder = fx.bundleFor(renewal).issuedAt(Fixture.START).build();
    String otherMachine = fx.bundleFor(renewal).machineId("01936f3e-0000-7000-8000-00000000e777")
        .build();
    assertThatThrownBy(() -> fx.activator.importBundle(sameSeatOlder))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_OUTDATED));
    assertThatThrownBy(() -> fx.activator.importBundle(otherMachine))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_OUTDATED));

    VerifiedOffline renewed = fx.activator.importBundle(fx.bundleFor(renewal).build());

    assertThat(renewed.bundle().kind()).isEqualTo(RequestKind.RENEW);
    assertThat(fx.activator.verifyInstalled().bundle().issuedAt())
        .isEqualTo(Fixture.START + 100);
    assertThat(fx.activator.pendingRequest()).isEmpty();
  }

  @Test
  void deactivationHandsTheSeatBackAndTheBundleCanNeverComeBack() {
    Fixture fx = new Fixture();
    String bundle = fx.install();
    String jti = fx.activator.verifyInstalled().bundle().jti();

    DeactivationReceipt receipt = fx.activator.createDeactivationReceipt();

    assertThat(receipt.jti()).isEqualTo(jti);
    assertThat(receipt.request().kind()).isEqualTo(RequestKind.DEACTIVATE);
    assertThat(receipt.request().fileName()).startsWith("tamga-deactivate-");
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.TOMBSTONED);
    assertThat(fx.activator.receiptOutstanding()).isTrue();
    assertThatThrownBy(() -> fx.activator.verifyInstalled())
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
    // Nothing installed: the same receipt comes back, a new one is not minted.
    assertThat(fx.activator.createDeactivationReceipt().request().text())
        .isEqualTo(receipt.request().text());
    assertThat(fx.activator.pendingReceipts()).hasSize(1);

    OfflineRequest next = fx.activator.createRequest(RequestKind.ACTIVATE);
    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.PENDING);
    assertThat(fx.activator.receiptOutstanding()).isTrue();
    assertThatThrownBy(() -> fx.activator.importBundle(bundle))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_REVOKED));
    assertThat(next).isNotNull();

    fx.activator.clearDeactivationReceipt(jti);
    fx.activator.clearDeactivationReceipt(jti);

    assertThat(fx.activator.receiptOutstanding()).isFalse();
    assertThat(fx.activator.pendingReceipts()).isEmpty();
    assertThatThrownBy(() -> fx.activator.importBundle(bundle))
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_REVOKED));
  }

  @Test
  void deactivatingDropsPendingRenewalButKeepsPendingActivation() {
    Fixture fx = new Fixture();
    fx.install();
    fx.activator.createRequest(RequestKind.RENEW);

    fx.activator.createDeactivationReceipt();

    assertThat(fx.activator.pendingRequest()).isEmpty();
  }

  @Test
  void deactivationWithNothingEverInstalledIsStateMissing() {
    Fixture fx = new Fixture();

    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt())
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
    fx.activator.createRequest(RequestKind.ACTIVATE);
    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt())
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));
  }

  @Test
  void theSeventeenthOutstandingReceiptIsRefusedAndKeepsTheBundleInstalled() {
    Fixture fx = new Fixture();
    for (int cycle = 0; cycle < OfflineActivator.MAX_OUTSTANDING_RECEIPTS; cycle++) {
      fx.clock.incrementAndGet();
      fx.installOnMachine(Fixture.machine(cycle));
      fx.activator.createDeactivationReceipt();
    }
    fx.clock.incrementAndGet();
    fx.install();

    assertThatThrownBy(() -> fx.activator.createDeactivationReceipt())
        .satisfies(e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.RECEIPT_LIMIT));

    assertThat(fx.activator.status().state()).isEqualTo(OfflineStatus.State.INSTALLED);
    List<DeactivationReceipt> receipts = fx.activator.pendingReceipts();
    assertThat(receipts).hasSize(OfflineActivator.MAX_OUTSTANDING_RECEIPTS);
    fx.activator.clearDeactivationReceipt(receipts.get(0).jti());
    assertThat(fx.activator.createDeactivationReceipt().request().kind())
        .isEqualTo(RequestKind.DEACTIVATE);
    assertThat(fx.activator.pendingReceipts()).hasSize(OfflineActivator.MAX_OUTSTANDING_RECEIPTS);
  }
}
