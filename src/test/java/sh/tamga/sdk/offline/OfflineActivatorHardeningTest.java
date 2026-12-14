package sh.tamga.sdk.offline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.testing.TestSigningKey;

class OfflineActivatorHardeningTest {

  private static final ObjectMapper JSON = new ObjectMapper();

  private static OfflineException.Code codeOf(Throwable failure) {
    assertThat(failure).isInstanceOf(OfflineException.class);
    return ((OfflineException) failure).code();
  }

  @Test
  void tombstonedBundleInstalledAgainIsRefusedOnEveryRead() {
    Fixture fx = new Fixture();
    fx.install();
    StateRecord record = fx.sealer().open(fx.state.snapshot());
    record.tombstone(record.installed.jti);
    fx.state.set(fx.sealer().seal(record));

    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_REVOKED));
    assertThatThrownBy(() -> fx.activator.status()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_REVOKED));
  }

  @Test
  void verifyInstalledNeverWritesBackRecordLoadedBeforeItsVerification() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    OfflineActivator other = new OfflineActivator(fx.config(backend,
        sh.tamga.sdk.testing.TestKeySets.active(fx.signer)).build());
    fx.install();
    final String jti = fx.activator.verifyInstalled().bundle().jti();
    fx.clock.addAndGet(120);
    // Another process hands the seat back after verifyInstalled read the record and before it
    // takes the lock to persist the high-water mark.
    backend.beforeNextExclusive = other::createDeactivationReceipt;

    // A34: the call must not report success for a bundle that is gone by the time it writes.
    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_REVOKED));

    StateRecord stored = fx.sealer().open(backend.inner.snapshot());
    assertThat(stored.installed).isNull();
    assertThat(stored.tombstones).containsExactly(jti);
    assertThat(stored.receipts).hasSize(1);
    assertThat(stored.highWater).isEqualTo(Fixture.START);
    assertThat(other.receiptOutstanding()).isTrue();
  }

  @Test
  void verifyInstalledNeverCreatesRecordFromNothing() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    fx.install();
    fx.activator.verifyInstalled();
    fx.clock.addAndGet(120);
    backend.beforeNextExclusive = () -> backend.inner.set(null);

    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_MISSING));

    assertThat(backend.inner.snapshot()).isNull();
  }

  @Test
  void verifyInstalledVerifiesTheFreshRecordWhenAnotherProcessRenewedUnderTheLock() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    final OfflineActivator other = new OfflineActivator(fx.config(backend,
        sh.tamga.sdk.testing.TestKeySets.active(fx.signer)).build());
    fx.install();
    final String first = other.verifyInstalled().bundle().jti();
    fx.clock.addAndGet(120);
    final AtomicReference<String> renewed = new AtomicReference<>();
    backend.beforeNextExclusive = () -> {
      OfflineRequest request = other.createRequest(RequestKind.RENEW);
      renewed.set(other.importBundle(fx.bundleFor(request).kind(RequestKind.RENEW).build())
          .bundle().jti());
      fx.clock.addAndGet(100);
    };

    VerifiedOffline verified = fx.activator.verifyInstalled();

    assertThat(renewed.get()).isNotEqualTo(first);
    assertThat(verified.bundle().jti()).isEqualTo(renewed.get());
    assertThat(fx.sealer().open(backend.inner.snapshot()).highWater)
        .isEqualTo(Fixture.START + 220);
  }

  @Test
  void verifyInstalledRetriesOnlyOnceWhenTheRecordKeepsChanging() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    final OfflineActivator other = new OfflineActivator(fx.config(backend,
        sh.tamga.sdk.testing.TestKeySets.active(fx.signer)).build());
    fx.install();
    other.verifyInstalled();
    fx.clock.addAndGet(120);
    final AtomicInteger renewals = new AtomicInteger();
    backend.beforeEveryExclusive = () -> {
      if (renewals.incrementAndGet() <= 3) {
        OfflineRequest request = other.createRequest(RequestKind.RENEW);
        other.importBundle(fx.bundleFor(request).kind(RequestKind.RENEW).build());
        fx.clock.addAndGet(100);
      }
    };

    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> {
          assertThat(codeOf(e)).isEqualTo(OfflineException.Code.STATE_BACKEND);
          assertThat(e).hasMessageContaining("call again");
        });
    assertThat(renewals.get()).isEqualTo(2);
  }

  @Test
  void verifyInstalledRefusesBundleHandedBackAndReplacedUnderTheLock() {
    HookBackend backend = new HookBackend();
    Fixture fx = new Fixture(backend, true);
    final OfflineActivator other = new OfflineActivator(fx.config(backend,
        sh.tamga.sdk.testing.TestKeySets.active(fx.signer)).build());
    fx.install();
    fx.activator.verifyInstalled();
    fx.clock.addAndGet(120);
    backend.beforeNextExclusive = () -> {
      other.createDeactivationReceipt();
      OfflineRequest request = other.createRequest(RequestKind.ACTIVATE);
      other.importBundle(fx.bundleFor(request).build());
    };

    assertThatThrownBy(() -> fx.activator.verifyInstalled()).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_REVOKED));
  }

  @Test
  void writeIsNeverPerformedWithoutTheLock() {
    CountingBackend backend = new CountingBackend();
    Fixture fx = new Fixture(backend, true);

    fx.activator.createRequest(RequestKind.ACTIVATE);
    fx.installPending();

    assertThat(backend.stores).isPositive();
    assertThat(backend.exclusives).isEqualTo(backend.stores);
  }

  @Test
  void receiptDatedAheadOfTheTrustedTimeIsMadeFreshWhenShown() {
    Fixture kept = new Fixture();
    kept.install();
    kept.clock.set(Fixture.START + 300);
    DeactivationReceipt first = kept.activator.createDeactivationReceipt();
    kept.clock.set(Fixture.START);
    assertThat(kept.activator.pendingReceipts().get(0).request().text())
        .isEqualTo(first.request().text());

    Fixture ahead = new Fixture();
    ahead.install();
    ahead.clock.set(Fixture.START + 301);
    DeactivationReceipt old = ahead.activator.createDeactivationReceipt();
    ahead.clock.set(Fixture.START);

    DeactivationReceipt fresh = ahead.activator.pendingReceipts().get(0);

    assertThat(fresh.jti()).isEqualTo(old.jti());
    assertThat(fresh.createdAt()).isEqualTo(Fixture.START);
    assertThat(fresh.request().nonce()).isNotEqualTo(old.request().nonce());
  }

  private static String padded(String bundle, int padding) throws Exception {
    String body = bundle.replace("-----BEGIN TAMGA OFFLINE BUNDLE-----", "")
        .replace("-----END TAMGA OFFLINE BUNDLE-----", "").replaceAll("\\s", "");
    ObjectNode envelope = (ObjectNode) JSON.readTree(Base64.getDecoder().decode(body));
    envelope.put("padding", new String(new char[padding]).replace('\0', 'x'));
    String text = Base64.getEncoder().encodeToString(JSON.writeValueAsBytes(envelope));
    StringBuilder wrapped = new StringBuilder("\n\n-----BEGIN TAMGA OFFLINE BUNDLE-----\r\n");
    for (int i = 0; i < text.length(); i += 64) {
      wrapped.append(text, i, Math.min(text.length(), i + 64)).append("\r\n");
    }
    return wrapped.append("-----END TAMGA OFFLINE BUNDLE-----\n\n   ").toString();
  }

  @Test
  void theInstalledBundleIsStoredCanonicallyWithoutUnsignedPadding() throws Exception {
    Fixture fx = new Fixture();
    OfflineRequest request = fx.activator.createRequest(RequestKind.ACTIVATE);
    String raw = padded(fx.bundleFor(request).build(), 600_000);

    fx.activator.importBundle(raw);

    String stored = fx.sealer().open(fx.state.snapshot()).installed.bundle;
    assertThat(raw.length()).isGreaterThan(600_000);
    assertThat(stored.length()).isLessThan(60_000);
    assertThat(stored).startsWith("-----BEGIN TAMGA OFFLINE BUNDLE-----\n")
        .endsWith("-----END TAMGA OFFLINE BUNDLE-----\n");
    String body = stored.replace("-----BEGIN TAMGA OFFLINE BUNDLE-----", "")
        .replace("-----END TAMGA OFFLINE BUNDLE-----", "").trim();
    JsonNode envelope = JSON.readTree(Base64.getDecoder().decode(body));
    assertThat(envelope.fieldNames()).toIterable().containsExactlyInAnyOrder("enc", "sig", "alg");
    assertThat(fx.state.snapshot().length).isLessThan(120_000);
    assertThat(fx.activator.verifyInstalled().bundle().jti()).isNotEmpty();
  }

  @Test
  void keyListedTwiceInOneListIsRefusedNamingTheList() {
    TestSigningKey key = TestSigningKey.generate();
    TestSigningKey other = TestSigningKey.generate();

    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys(
        Arrays.asList(key.publicKeyBase64(), key.publicKeyBase64()),
        Arrays.asList(other.publicKeyBase64())))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(key.keyId()).hasMessageContaining("twice as active");
    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys(Arrays.asList(key.publicKeyBase64()),
        Arrays.asList(other.publicKeyBase64(), other.publicKeyBase64())))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(other.keyId()).hasMessageContaining("twice as retired")
        .hasMessageNotContaining("both");
  }

  @Test
  void keyListedAsBothActiveAndRetiredIsRefused() {
    TestSigningKey key = TestSigningKey.generate();

    assertThatThrownBy(() -> SigningKeySet.ofPublicKeys(Arrays.asList(key.publicKeyBase64()),
        Arrays.asList(key.publicKeyBase64())))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(key.keyId()).hasMessageContaining("both active and retired");
  }

  @Test
  void retiredKeysConfiguredThroughThePublicConstructorVerifyButDoNotImport() {
    Fixture fx = new Fixture();
    fx.install();
    TestSigningKey successor = TestSigningKey.generate();
    SigningKeySet rotated = SigningKeySet.ofPublicKeys(
        Arrays.asList(successor.publicKeyBase64()), Arrays.asList(fx.signer.publicKeyBase64()));
    OfflineActivator after = new OfflineActivator(fx.config(fx.state, rotated).build());

    assertThat(after.verifyInstalled().bundle().keyId()).isEqualTo(fx.signer.keyId());
    OfflineRequest renewal = after.createRequest(RequestKind.RENEW);
    String viaRetired = sh.tamga.sdk.testing.TestBundles.builder(fx.signer).answering(renewal)
        .issuedAt(Fixture.START + 10).build();

    fx.clock.addAndGet(10);
    assertThatThrownBy(() -> after.importBundle(viaRetired)).satisfies(
        e -> assertThat(codeOf(e)).isEqualTo(OfflineException.Code.BUNDLE_INVALID));
    assertThat(rotated.size()).isEqualTo(2);
  }
}
