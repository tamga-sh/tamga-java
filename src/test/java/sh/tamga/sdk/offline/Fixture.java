package sh.tamga.sdk.offline;

import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicLong;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.testing.TestBundles;
import sh.tamga.sdk.testing.TestKeySets;
import sh.tamga.sdk.testing.TestPayloads;
import sh.tamga.sdk.testing.TestSigningKey;

/** An activator over an in-memory state, a movable clock and a signer the activator trusts. */
final class Fixture {

  static final String ACCOUNT = TestBundles.DEFAULT_ACCOUNT_ID;
  static final String PRODUCT = TestPayloads.DEFAULT_PRODUCT_ID;
  static final String LICENSE = TestPayloads.DEFAULT_LICENSE_ID;
  static final String KEY = TestPayloads.DEFAULT_LICENSE_KEY;
  static final String FINGERPRINT = TestPayloads.DEFAULT_FINGERPRINT;
  static final long START = 1_790_000_000L;

  final TestSigningKey signer = TestSigningKey.generate();
  final MemoryStateBackend state;
  final AtomicLong clock = new AtomicLong(START);
  final OfflineActivator activator;

  Fixture() {
    this(new MemoryStateBackend());
  }

  private Fixture(MemoryStateBackend state) {
    this.state = state;
    this.activator = new OfflineActivator(config(state, TestKeySets.active(signer)).build());
  }

  /** A fixture whose activator keeps its state in {@code backend}; {@link #state} stays empty. */
  Fixture(StateBackend backend, boolean custom) {
    this.state = new MemoryStateBackend();
    this.activator = new OfflineActivator(config(backend, TestKeySets.active(signer)).build());
  }

  OfflineConfig.Builder config(StateBackend backend, SigningKeySet keys) {
    return OfflineConfig.builder().accountId(ACCOUNT).productId(PRODUCT).licenseKey(KEY)
        .fingerprint(FINGERPRINT).trustedKeys(keys).state(backend).clock(clock::get);
  }

  /** A bundle answering {@code request}, issued at the fixture's current time. */
  TestBundles.Builder bundleFor(OfflineRequest request) {
    return TestBundles.builder(signer).answering(request).issuedAt(clock.get());
  }

  StateSealer sealer() {
    return new StateSealer(KEY, ACCOUNT, PRODUCT, FINGERPRINT, new SecureRandom());
  }

  /** Installs a bundle through the public flow and returns the bundle text. */
  String install() {
    OfflineRequest request = activator.createRequest(RequestKind.ACTIVATE);
    String bundle = bundleFor(request).build();
    activator.importBundle(bundle);
    return bundle;
  }

  /**
   * Installs a bundle for another machine id. Importing a bundle voids the receipts of its own
   * machine, so a test that keeps several receipts outstanding needs a machine of its own each.
   */
  String installOnMachine(String machineId) {
    OfflineRequest request = activator.createRequest(RequestKind.ACTIVATE);
    String bundle = bundleFor(request).machineId(machineId).build();
    activator.importBundle(bundle);
    return bundle;
  }

  /** A machine id that differs from the default one in {@code n}. */
  static String machine(int n) {
    return String.format("01936f3e-0000-7000-8000-%012x", 0xa000L + n);
  }

  /** Completes the pending activation request through the public flow. */
  String installPending() {
    String bundle = bundleFor(activator.pendingRequest().get()).build();
    activator.importBundle(bundle);
    return bundle;
  }

  static byte[] sealed(MemoryStateBackend backend) {
    return backend.snapshot();
  }
}
