package sh.tamga.sdk.offline;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import sh.tamga.sdk.checkout.LicenseVerifyOptions;
import sh.tamga.sdk.checkout.OfflineCheckout;
import sh.tamga.sdk.checkout.VerifiedLicenseAndMachine;
import sh.tamga.sdk.error.TamgaCheckoutException;

/**
 * Offline activation for one (account, product, device): builds the requests a customer carries
 * to the activation page, imports the bundle the page returns, verifies the installed bundle at
 * every start, and hands the seat back.
 *
 * <p>It does no networking. Every method takes a lock around its read-modify-write of the state,
 * so one activator is safe to share between threads; use one activator per (account, product) per
 * device, because the file backend does not lock across processes. The methods block on file I/O
 * and, for {@link #importBundle} and {@link #verifyInstalled}, on signature checks: from an event
 * loop, call them on a worker thread.
 *
 * <p>The clock is read once per call, so a clock that moves while a call runs cannot make its two
 * halves disagree.
 */
public final class OfflineActivator {

  /** How many deactivation receipts may wait to be carried to the page. */
  public static final int MAX_OUTSTANDING_RECEIPTS = 16;

  /** A pending request older than this is forgotten: the server's freshness window. */
  private static final long PENDING_TTL_SECONDS = 30L * 24 * 60 * 60;
  /** A bundle may be issued this long before its request was created (device against server). */
  private static final long PENDING_CLOCK_SLACK_SECONDS = 300;
  /** A bundle may be issued this far ahead of the trusted clock. */
  private static final long ISSUED_AT_SKEW_SECONDS = 60;
  /** A receipt shown again after this long is re-made: the server refuses requests over 30 days. */
  private static final long RECEIPT_MAX_AGE_SECONDS = 7L * 24 * 60 * 60;
  /** {@link #verifyInstalled} persists the high-water mark at most this often. */
  private static final long PERSIST_INTERVAL_SECONDS = 60;

  /** Set while a body runs without the state lock, so that a write is caught, not performed. */
  private static final ThreadLocal<Boolean> UNLOCKED = new ThreadLocal<>();

  private final OfflineConfig config;
  private final StateBackend backend;
  private final StateSealer sealer;
  private final SecureRandom random = new SecureRandom();
  private final Object lock = new Object();

  /** Builds an activator from {@code config}. */
  public OfflineActivator(OfflineConfig config) {
    this.config = Objects.requireNonNull(config, "config");
    this.backend = config.state();
    this.sealer = new StateSealer(config.licenseKey(), config.accountId(), config.productId(),
        config.fingerprint(), random);
  }

  /**
   * Builds an activation or renewal request.
   *
   * <p>Idempotent: while a request of the same kind is waiting for its bundle, the same request
   * comes back (and {@code machine} is ignored), so an application that calls this at every start
   * never invalidates the request the customer is carrying to the page. A request of the other
   * kind replaces the pending one; {@link #discardPending()} drops it.
   *
   * <p>An {@link RequestKind#ACTIVATE} request is refused with {@code ALREADY_INSTALLED} while a
   * bundle is installed. A {@link RequestKind#RENEW} request needs an installed bundle
   * ({@code STATE_MISSING} otherwise). A deactivation is made with {@link
   * #createDeactivationReceipt()}.
   *
   * <p><b>Unreadable state.</b> An activation request over a state record that fails
   * authentication ({@code STATE_TAMPERED}) starts from an empty record: the only way out of a
   * corrupted or foreign file short of deleting it. That drops the rollback high-water mark, the
   * list of handed-back bundles and every outstanding deactivation receipt, so treat it as the
   * deliberate reset it is. Nothing else resets anything.
   *
   * @param kind {@code ACTIVATE} or {@code RENEW}
   * @param machine what to tell the page about this device; may be {@code null}
   * @throws OfflineException {@code CONFIG_INVALID} for a field the server would refuse,
   *     {@code REQUEST_TOO_LARGE} for a request over 1536 bytes
   */
  public OfflineRequest createRequest(RequestKind kind, MachineInfo machine) {
    if (kind == null || kind == RequestKind.DEACTIVATE) {
      throw OfflineException.invalidRequest("use createDeactivationReceipt for a deactivation");
    }
    synchronized (lock) {
      return lockToWrite(() -> createRequestLocked(kind, machine));
    }
  }

  /** {@link #createRequest(RequestKind, MachineInfo)} without a machine description. */
  public OfflineRequest createRequest(RequestKind kind) {
    return createRequest(kind, MachineInfo.none());
  }

  /**
   * The activation or renewal request still waiting for its bundle, exactly as it was handed out.
   * A deactivation receipt is not a pending request: see {@link #pendingReceipts()}.
   */
  public Optional<OfflineRequest> pendingRequest() {
    synchronized (lock) {
      long now = config.clock().getAsLong();
      StateRecord record = load();
      StateRecord.Pending pending = record == null ? null : livePending(record, now);
      return pending == null ? Optional.<OfflineRequest>empty()
          : Optional.of(rebuild(pending.kind, pending.text, pending.nonce));
    }
  }

  /**
   * Forgets the pending request, for example because the customer gave up on it. A bundle that
   * answers it is refused afterwards ({@code NO_PENDING_REQUEST}). Does nothing without one.
   */
  public void discardPending() {
    synchronized (lock) {
      lockToWrite(() -> {
        discardPendingLocked();
        return null;
      });
    }
  }

  /**
   * Imports the bundle the page returned.
   *
   * <p>The order is strict, and nothing of the bundle is decoded before its signature verified
   * against the compiled-in <em>active</em> keys: size, envelope and signature (every failure
   * {@code OFFLINE_BUNDLE_INVALID}), then the payload's shape, account and product (a mismatch
   * is {@code OFFLINE_BUNDLE_INVALID} too) and fingerprint ({@code FingerprintMismatchException}),
   * then the state: a handed-back bundle ({@code OFFLINE_BUNDLE_REVOKED}), the pending request
   * ({@code OFFLINE_NO_PENDING_REQUEST}, {@code OFFLINE_NONCE_MISMATCH}), an installed bundle
   * ({@code OFFLINE_ALREADY_INSTALLED}, {@code OFFLINE_BUNDLE_OUTDATED}), then the licence and
   * machine files at the trusted time.
   *
   * <p>There is no rollback check at import: a fresh bundle signed by the issuer is better
   * evidence of the time than a high-water mark a wrong clock may have inflated, and importing one
   * is how a device recovers from a stuck {@code CLOCK_ROLLBACK}.
   *
   * @param bundleText the contents of the {@code .tamga} file
   * @throws OfflineException for the offline-specific failures
   * @throws TamgaCheckoutException for a licence or machine file that does not verify
   */
  public VerifiedOffline importBundle(String bundleText) {
    BundleReader.Opened opened =
        BundleReader.open(bundleText, config.trustedKeys(), BundleReader.KeyUse.IMPORT);
    checkIdentity(opened);
    synchronized (lock) {
      return lockToWrite(() -> importBundleLocked(bundleText, opened));
    }
  }

  /**
   * Verifies the installed bundle. Call it at every start.
   *
   * <p>Nothing is cached between calls: each one opens and authenticates the state, verifies the
   * envelope signature and both files' signatures (ML-DSA-87) and decrypts both files. That is
   * cheap enough for a start-up check; keep the returned {@link VerifiedOffline} instead of
   * calling this per operation, and call it again when the clock may have moved far.
   *
   * <p>It re-checks the signature under any key of the set (a retired key still verifies what it
   * signed), the identity and the files at the trusted time, and moves the high-water mark
   * forward, persisted at most once a minute. A persistence failure is raised: continuing without
   * it would silently weaken the rollback protection.
   *
   * @throws OfflineException {@code STATE_MISSING}, {@code STATE_TAMPERED}, {@code CLOCK_ROLLBACK}
   *     and the other offline failures; a backend failure, including the installed bundle being
   *     replaced twice during one call ("the offline state changed again"), is a retryable
   *     {@code STATE_BACKEND}, never {@code STATE_MISSING}
   * @throws TamgaCheckoutException when a file no longer verifies (expired, suspended, ...)
   */
  public VerifiedOffline verifyInstalled() {
    synchronized (lock) {
      VerifiedOffline verified = verifyInstalledPass();
      if (verified == null) {
        // Another process replaced the installed bundle (a renewal) between the verification and
        // the locked write: verify what is installed now, once. A record still moving after that
        // is reported, not chased.
        verified = verifyInstalledPass();
      }
      if (verified == null) {
        throw new OfflineException(OfflineException.Code.STATE_BACKEND,
            "The offline state changed again; call again.");
      }
      return verified;
    }
  }

  /** One verification; {@code null} when the installed bundle changed under the locked write. */
  private VerifiedOffline verifyInstalledPass() {
    long systemNow = config.clock().getAsLong();
    StateRecord record = load();
    if (record == null || record.installed == null) {
      throw OfflineException.of(OfflineException.Code.STATE_MISSING);
    }
    requireNotRevoked(record);
    long trusted = trustedFrom(record, systemNow);
    BundleReader.Opened opened = BundleReader.open(record.installed.bundle,
        config.trustedKeys(), BundleReader.KeyUse.INSTALLED);
    checkIdentity(opened);
    if (opened.info.issuedAt() > saturatingAdd(trusted, ISSUED_AT_SKEW_SECONDS)) {
      throw new TamgaCheckoutException.FileNotYetValidException(opened.info.issuedAt(),
          trusted);
    }
    VerifiedOffline verified = verifyFiles(opened, trusted);
    if (systemNow >= saturatingAdd(record.highWater, PERSIST_INTERVAL_SECONDS)
        && !raiseHighWater(systemNow, record.installed.jti)) {
      return null;
    }
    return verified;
  }

  /**
   * Hands the seat back: removes the installed bundle, remembers its id so it cannot be imported
   * again, and returns the deactivation receipt to carry to the page. The state is written before
   * the receipt is returned, so a crash in between leaves the licence disabled locally, the safe
   * direction. A renewal request waiting for this seat is dropped.
   *
   * <p>With a bundle installed this always makes a <em>new</em> receipt, keyed by the bundle's id,
   * and appends it to the outstanding ones: replacing an undelivered receipt would strand the seat
   * it frees. With nothing installed it returns the most recent outstanding receipt again, so a
   * receipt lost on its way to the page can be shown again, else {@code STATE_MISSING}. At most
   * {@value #MAX_OUTSTANDING_RECEIPTS} can be outstanding; one more fails with
   * {@code OFFLINE_RECEIPT_LIMIT} and leaves the installed bundle alone until one is cleared with
   * {@link #clearDeactivationReceipt}.
   */
  public DeactivationReceipt createDeactivationReceipt() {
    synchronized (lock) {
      final long now = config.clock().getAsLong();
      StateRecord record = load();
      if (record == null) {
        throw OfflineException.of(OfflineException.Code.STATE_MISSING);
      }
      if (record.installed == null) {
        return lastReceipt(withFreshReceipts(record, now));
      }
      return exclusive(() -> createDeactivationReceiptLocked());
    }
  }

  /**
   * Every deactivation receipt not cleared yet, oldest first, to show again. A receipt older than
   * 7 days is re-made first (fresh nonce and time, same bundle id, licence and machine) and the
   * stored record replaced, because the server refuses requests older than 30 days; an
   * activation or renewal request is never re-made, since a bundle for it may be in flight.
   */
  public List<DeactivationReceipt> pendingReceipts() {
    synchronized (lock) {
      StateRecord record = load();
      List<DeactivationReceipt> out = new ArrayList<>();
      if (record != null) {
        for (StateRecord.Receipt receipt : withFreshReceipts(record,
            config.clock().getAsLong()).receipts) {
          out.add(receiptOf(receipt));
        }
      }
      return out;
    }
  }

  /**
   * Whether any deactivation receipt is still waiting to be carried to the page, whatever {@link
   * #status()} says (a new activation may be installed or pending while it is).
   */
  public boolean receiptOutstanding() {
    synchronized (lock) {
      StateRecord record = load();
      return record != null && !record.receipts.isEmpty();
    }
  }

  /**
   * Drops the receipt of the bundle {@code jti} once the page accepted it. Does nothing for an id
   * with no outstanding receipt. The bundle stays revoked either way.
   */
  public void clearDeactivationReceipt(String jti) {
    synchronized (lock) {
      lockToWrite(() -> {
        clearDeactivationReceiptLocked(jti);
        return null;
      });
    }
  }

  /**
   * {@code max(system clock, high-water mark)}, in Unix seconds.
   *
   * @throws OfflineException {@code CLOCK_ROLLBACK} when the system clock trails the high-water
   *     mark by more than the tolerance. With no stored state the system clock is the trusted time.
   */
  public long trustedNow() {
    synchronized (lock) {
      long systemNow = config.clock().getAsLong();
      StateRecord record = load();
      return record == null ? systemNow : trustedFrom(record, systemNow);
    }
  }

  /** Where the activator stands. */
  public OfflineStatus status() {
    synchronized (lock) {
      long now = config.clock().getAsLong();
      StateRecord record = load();
      if (record == null) {
        return OfflineStatus.none();
      }
      StateRecord.Pending pending = livePending(record, now);
      if (record.installed != null) {
        requireNotRevoked(record);
        return OfflineStatus.installed(record.installed.exp);
      }
      if (pending != null) {
        return OfflineStatus.pending(pending.kind);
      }
      return record.receipts.isEmpty() ? OfflineStatus.none() : OfflineStatus.tombstoned();
    }
  }

  private OfflineRequest createRequestLocked(RequestKind kind, MachineInfo machine) {
    final long now = config.clock().getAsLong();
    StateRecord record;
    try {
      record = load();
    } catch (OfflineException e) {
      if (e.code() != OfflineException.Code.STATE_TAMPERED || kind != RequestKind.ACTIVATE) {
        throw e;
      }
      record = StateRecord.empty();
    }
    if (record == null) {
      record = StateRecord.empty();
    }
    // An activation over an installed bundle would strand its seat: the old machine record
    // would stay on the server with nothing to free it.
    if (kind == RequestKind.ACTIVATE && record.installed != null) {
      throw OfflineException.of(OfflineException.Code.ALREADY_INSTALLED);
    }
    String licenseId = config.licenseId();
    String machineId = null;
    if (kind == RequestKind.RENEW) {
      if (record.installed == null) {
        throw OfflineException.of(OfflineException.Code.STATE_MISSING);
      }
      licenseId = record.installed.licenseId;
      machineId = record.installed.machineId;
    }
    StateRecord.Pending existing = livePending(record, now);
    if (existing != null && existing.kind == kind
        && Objects.equals(existing.licenseId, licenseId)
        && Objects.equals(existing.machineId, machineId)) {
      return rebuild(existing.kind, existing.text, existing.nonce);
    }
    OfflineRequest request = build(kind, licenseId, machineId, machine, now);
    record.pending = new StateRecord.Pending(kind, request.nonce(), request.digest(), now,
        request.text(), licenseId, machineId);
    save(record);
    return request;
  }

  private void discardPendingLocked() {
    StateRecord record = load();
    if (record != null && record.pending != null) {
      record.pending = null;
      save(record);
    }
  }

  private VerifiedOffline importBundleLocked(String bundleText, BundleReader.Opened opened) {
    long systemNow = config.clock().getAsLong();
    StateRecord record = load();
    if (record == null) {
      record = StateRecord.empty();
    }
    BundleInfo info = opened.info;
    checkAnswersPending(record, info, systemNow);
    if (info.kind() == RequestKind.ACTIVATE && record.installed != null) {
      throw OfflineException.of(OfflineException.Code.ALREADY_INSTALLED);
    }
    checkContinuity(record, opened);
    // The one check that still looks at the device clock: a bundle issued ahead of it means the
    // device is behind, and only the user can fix that.
    if (info.issuedAt() > saturatingAdd(systemNow, ISSUED_AT_SKEW_SECONDS)) {
      throw new TamgaCheckoutException.FileNotYetValidException(info.issuedAt(), systemNow);
    }
    long trusted = Math.max(systemNow, info.issuedAt());
    final VerifiedOffline verified = verifyFiles(opened, trusted);
    record.installed = new StateRecord.Installed(opened.canonical, info.jti(), info.issuedAt(),
        info.expiresAt(), info.licenseId(), info.machineId());
    record.pending = null;
    // A receipt says "this device disabled itself"; a bundle for the same machine makes that
    // false, so it must not stay submittable. Same record, same write: no helper that locks.
    final String machineId = info.machineId();
    record.receipts.removeIf(receipt -> receipt.machineId.equals(machineId));
    // May go down: a bundle's iat is the better evidence of the time.
    record.highWater = trusted;
    save(record);
    return verified;
  }

  private DeactivationReceipt createDeactivationReceiptLocked() {
    final long now = config.clock().getAsLong();
    StateRecord record = load();
    if (record == null) {
      throw OfflineException.of(OfflineException.Code.STATE_MISSING);
    }
    StateRecord.Installed installed = record.installed;
    if (installed == null) {
      // Already under the lock: refresh the record in hand, never take the lock again.
      return lastReceipt(refreshedUnderLock(record, now));
    }
    if (record.receipts.size() >= MAX_OUTSTANDING_RECEIPTS) {
      throw OfflineException.of(OfflineException.Code.RECEIPT_LIMIT);
    }
    final OfflineRequest request = build(RequestKind.DEACTIVATE, installed.licenseId,
        installed.machineId, MachineInfo.none(), now);
    record.installed = null;
    record.tombstone(installed.jti);
    // A renewal waiting for the seat just handed back can never complete.
    if (record.pending != null && record.pending.kind == RequestKind.RENEW) {
      record.pending = null;
    }
    StateRecord.Receipt receipt = new StateRecord.Receipt(installed.jti, request.nonce(),
        request.digest(), now, request.text(), installed.licenseId, installed.machineId);
    record.receipts.add(receipt);
    save(record);
    return receiptOf(receipt);
  }

  private void clearDeactivationReceiptLocked(String jti) {
    StateRecord record = load();
    if (record == null) {
      return;
    }
    boolean removed = record.receipts.removeIf(receipt -> receipt.jti.equals(jti));
    if (removed) {
      save(record);
    }
  }

  @Override
  public String toString() {
    return "OfflineActivator{config=" + config + "}";
  }

  private <T> T exclusive(Supplier<T> body) {
    try {
      return backend.exclusive(body::get);
    } catch (IOException e) {
      throw new OfflineException(OfflineException.Code.STATE_BACKEND,
          "The offline state could not be locked.", e);
    }
  }

  /**
   * Runs {@code body} on a lock-free snapshot first, and under the lock only if it turns out to
   * write: a refusal, a no-op or a read never takes the lock (and so never creates the state
   * directory or the lock file just to look). State is replaced atomically, so an unlocked read
   * always sees a whole record; a body that reaches {@link #save} is run again under the lock, on
   * a record loaded under it.
   */
  private <T> T lockToWrite(Supplier<T> body) {
    UNLOCKED.set(Boolean.TRUE);
    try {
      return body.get();
    } catch (NeedsLock e) {
      // fall through to the locked run
    } finally {
      UNLOCKED.remove();
    }
    return exclusive(body);
  }

  /** Thrown by a write attempted while the lock is not held; see {@link #lockToWrite}. */
  private static final class NeedsLock extends RuntimeException {
    private static final long serialVersionUID = 1L;

    NeedsLock() {
      super(null, null, false, false);
    }
  }

  /**
   * Raises the high-water mark on a freshly loaded record. The record the verification read may be
   * out of date by now (another process deactivated, renewed or imported meanwhile), and writing
   * it back would undo that: a lost update could bring a handed-back bundle back. So the fresh
   * record must still hold the bundle that was just verified: a handed-back one is {@code
   * OFFLINE_BUNDLE_REVOKED}, nothing installed is {@code STATE_MISSING} (a vanished record is
   * never created from nothing), and a different installed bundle answers {@code false}: the
   * caller verifies that one instead.
   */
  private boolean raiseHighWater(long systemNow, String verifiedJti) {
    return exclusive(() -> {
      StateRecord fresh = load();
      if (fresh != null && fresh.tombstones.contains(verifiedJti)) {
        throw OfflineException.of(OfflineException.Code.BUNDLE_REVOKED);
      }
      if (fresh == null || fresh.installed == null) {
        throw OfflineException.of(OfflineException.Code.STATE_MISSING);
      }
      requireNotRevoked(fresh);
      if (!fresh.installed.jti.equals(verifiedJti)) {
        return false;
      }
      if (fresh.highWater < systemNow) {
        fresh.highWater = systemNow;
        save(fresh);
      }
      return true;
    });
  }

  /** Defence in depth: an installed bundle that was handed back is refused even if restored. */
  private static void requireNotRevoked(StateRecord record) {
    if (record.tombstones.contains(record.installed.jti)) {
      throw OfflineException.of(OfflineException.Code.BUNDLE_REVOKED);
    }
  }

  private StateRecord load() {
    byte[] bytes;
    try {
      bytes = backend.load();
    } catch (StateBackend.CorruptStateException e) {
      // The backend's way of saying "something is there but it cannot be a record".
      throw new OfflineException(OfflineException.Code.STATE_TAMPERED,
          OfflineException.of(OfflineException.Code.STATE_TAMPERED).getMessage(), e);
    } catch (IOException e) {
      throw new OfflineException(OfflineException.Code.STATE_BACKEND,
          "The offline state could not be read.", e);
    }
    return bytes == null ? null : sealer.open(bytes);
  }

  private void save(StateRecord record) {
    if (UNLOCKED.get() != null) {
      throw new NeedsLock();
    }
    record.writes = record.writes == Long.MAX_VALUE ? record.writes : record.writes + 1;
    byte[] sealed = sealer.seal(record);
    try {
      backend.store(sealed);
    } catch (IOException e) {
      throw new OfflineException(OfflineException.Code.STATE_BACKEND,
          "The offline state could not be written.", e);
    }
  }

  private OfflineRequest build(RequestKind kind, String licenseId, String machineId,
      MachineInfo machine, long iat) {
    String nonce = RequestEncoder.newNonce(random);
    return RequestEncoder.encode(new RequestEncoder.Inputs(kind, config.accountId(),
        config.productId(), licenseId, machineId, config.fingerprint(),
        config.fingerprintScheme(), config.fingerprintSource(), machine, nonce, iat,
        SdkId.value()), config.pageBaseUrl());
  }

  /**
   * The record to show receipts from: with every receipt that is too old or dated ahead re-made
   * on the trusted time (never behind the high-water mark, and never refusing on a slipped
   * clock: a receipt must stay showable). The re-make is persisted when the lock can be taken and
   * the write lands; otherwise it is kept in memory only and the receipts are shown anyway, to be
   * re-made again by the next call.
   */
  private StateRecord withFreshReceipts(StateRecord record, long systemNow) {
    if (!anyReceiptStale(record, Math.max(systemNow, record.highWater))) {
      return record;
    }
    try {
      StateRecord saved = exclusive(() -> {
        StateRecord fresh = load();
        return fresh == null ? null : refreshedUnderLock(fresh, systemNow);
      });
      if (saved != null) {
        return saved;
      }
    } catch (OfflineException e) {
      if (e.code() != OfflineException.Code.STATE_BACKEND) {
        throw e;
      }
    }
    refreshStaleReceipts(record, Math.max(systemNow, record.highWater));
    return record;
  }

  /**
   * Re-makes the stale receipts of a record loaded under the lock and persists them; a write that
   * fails leaves the re-made receipts in memory only.
   */
  private StateRecord refreshedUnderLock(StateRecord record, long systemNow) {
    if (refreshStaleReceipts(record, Math.max(systemNow, record.highWater))) {
      try {
        save(record);
      } catch (OfflineException e) {
        if (e.code() != OfflineException.Code.STATE_BACKEND) {
          throw e;
        }
      }
    }
    return record;
  }

  private DeactivationReceipt lastReceipt(StateRecord record) {
    if (record.receipts.isEmpty()) {
      throw OfflineException.of(OfflineException.Code.STATE_MISSING);
    }
    return receiptOf(record.receipts.get(record.receipts.size() - 1));
  }

  private static boolean anyReceiptStale(StateRecord record, long now) {
    for (StateRecord.Receipt receipt : record.receipts) {
      if (isStale(receipt, now)) {
        return true;
      }
    }
    return false;
  }

  private static boolean isStale(StateRecord.Receipt receipt, long now) {
    return saturatingSubtract(now, receipt.created) > RECEIPT_MAX_AGE_SECONDS
        || saturatingSubtract(receipt.created, now) > PENDING_CLOCK_SLACK_SECONDS;
  }

  private boolean refreshStaleReceipts(StateRecord record, long now) {
    boolean changed = false;
    for (int i = 0; i < record.receipts.size(); i++) {
      StateRecord.Receipt old = record.receipts.get(i);
      if (isStale(old, now)) {
        OfflineRequest fresh = build(RequestKind.DEACTIVATE, old.licenseId, old.machineId,
            MachineInfo.none(), now);
        record.receipts.set(i, new StateRecord.Receipt(old.jti, fresh.nonce(), fresh.digest(),
            now, fresh.text(), old.licenseId, old.machineId));
        changed = true;
      }
    }
    return changed;
  }

  private OfflineRequest rebuild(RequestKind kind, String text, String nonce) {
    return RequestEncoder.wrap(kind, text, nonce, config.accountId(), config.fingerprint(),
        config.pageBaseUrl());
  }

  private DeactivationReceipt receiptOf(StateRecord.Receipt receipt) {
    return new DeactivationReceipt(receipt.jti,
        rebuild(RequestKind.DEACTIVATE, receipt.text, receipt.nonce), receipt.created);
  }

  /** Account, product and fingerprint of the bundle against the configuration. */
  private void checkIdentity(BundleReader.Opened opened) {
    if (!opened.accountId.equals(config.accountId())) {
      throw OfflineException.bundleInvalid();
    }
    if (!opened.productId.equals(config.productId())) {
      throw OfflineException.bundleInvalid();
    }
    if (!constantTimeEquals(opened.fingerprint, config.fingerprint())) {
      throw new TamgaCheckoutException.FingerprintMismatchException();
    }
  }

  /** The bundle must answer the pending request and must not be one that was handed back. */
  private static void checkAnswersPending(StateRecord record, BundleInfo info, long now) {
    // Ahead of the pending check so that a bundle handed back through a deactivation receipt
    // reports REVOKED, which the pending check would otherwise always pre-empt.
    if (record.tombstones.contains(info.jti())) {
      throw OfflineException.of(OfflineException.Code.BUNDLE_REVOKED);
    }
    StateRecord.Pending pending = livePending(record, now);
    if (pending == null) {
      throw OfflineException.of(OfflineException.Code.NO_PENDING_REQUEST);
    }
    if (pending.kind != info.kind()
        || !constantTimeEquals(pending.nonce, info.requestNonce())
        || !constantTimeEquals(pending.digest, info.requestDigest())
        // A bundle cannot answer a request made after it was issued.
        || info.issuedAt() < pending.created - PENDING_CLOCK_SLACK_SECONDS) {
      throw OfflineException.of(OfflineException.Code.NONCE_MISMATCH);
    }
  }

  /** A renewal continues the installed bundle; an activation answers the configured licence. */
  private void checkContinuity(StateRecord record, BundleReader.Opened opened) {
    BundleInfo info = opened.info;
    if (info.kind() == RequestKind.RENEW) {
      StateRecord.Installed installed = record.installed;
      if (installed == null || !installed.licenseId.equals(info.licenseId())
          || !installed.machineId.equals(info.machineId()) || info.issuedAt() <= installed.iat) {
        throw OfflineException.of(OfflineException.Code.BUNDLE_OUTDATED);
      }
    }
    if (config.licenseId() != null && !config.licenseId().equals(info.licenseId())) {
      throw new TamgaCheckoutException.LicenseMismatchException(config.licenseId(),
          info.licenseId());
    }
  }

  private long trustedFrom(StateRecord record, long systemNow) {
    if (saturatingAdd(systemNow, config.rollbackToleranceSeconds()) < record.highWater) {
      throw OfflineException.clockRollback(systemNow, record.highWater);
    }
    return Math.max(systemNow, record.highWater);
  }

  /** The pair verifier at the trusted time, then the checks tying the envelope to its files. */
  private VerifiedOffline verifyFiles(BundleReader.Opened opened, long trustedNow) {
    LicenseVerifyOptions options = config.verifyOptions().toBuilder()
        .expectedProductId(config.productId())
        .requireEncrypted(true)
        .nowUnixSeconds(trustedNow)
        .build();
    VerifiedLicenseAndMachine pair = OfflineCheckout.verifyLicenseAndMachine(opened.licenseFile,
        opened.machineFile, config.licenseKey(), config.fingerprint(), config.trustedKeys(),
        options);
    BundleInfo info = opened.info;
    if (!info.licenseId().equals(pair.license().license().id())
        || !info.machineId().equals(pair.machine().machine().id())
        || !Objects.equals(info.expiresAt(), pair.machine().claims().expiresAt())) {
      throw OfflineException.bundleInvalid();
    }
    return new VerifiedOffline(pair.license(), pair.machine(), info, trustedNow);
  }

  /**
   * The pending request unless it expired, or was made so far ahead of the clock that the clock
   * must have been wrong then: such a request would refuse every bundle for a nonce mismatch.
   */
  private static StateRecord.Pending livePending(StateRecord record, long now) {
    StateRecord.Pending pending = record.pending;
    if (pending == null || saturatingSubtract(now, pending.created) > PENDING_TTL_SECONDS
        || saturatingSubtract(pending.created, now) > PENDING_CLOCK_SLACK_SECONDS) {
      return null;
    }
    return pending;
  }

  private static boolean constantTimeEquals(String a, String b) {
    return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8),
        b.getBytes(StandardCharsets.UTF_8));
  }

  private static long saturatingAdd(long a, long b) {
    long sum = a + b;
    return ((a ^ sum) & (b ^ sum)) < 0 ? (a < 0 ? Long.MIN_VALUE : Long.MAX_VALUE) : sum;
  }

  private static long saturatingSubtract(long a, long b) {
    long difference = a - b;
    return ((a ^ b) & (a ^ difference)) < 0 ? (a < 0 ? Long.MIN_VALUE : Long.MAX_VALUE)
        : difference;
  }
}
