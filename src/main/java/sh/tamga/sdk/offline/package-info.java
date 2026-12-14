/**
 * Offline (air-gapped) activation: a device with no network builds a request, a person
 * carries it to the Tamga activation page on any connected device, and carries the {@code .tamga}
 * bundle the page returns back.
 *
 * <p>Start at {@link sh.tamga.sdk.offline.OfflineActivator}. The module does no networking and no
 * UI: it builds requests ({@link sh.tamga.sdk.offline.OfflineRequest}), imports and verifies
 * bundles (an ML-DSA-87 signature over a payload carrying an encrypted licence file and an
 * encrypted machine file, checked again by the existing pair verifier), keeps its state sealed
 * (AES-256-GCM under a key derived from the licence key, account, product and fingerprint) in a
 * {@link sh.tamga.sdk.offline.StateBackend}, and protects against clock rollback with a
 * high-water mark.
 *
 * <p><b>What the sealed state does not stop.</b> It stops third parties and casual edits, not the
 * licence holder: they hold the licence key and the fingerprint, so they can derive the key and
 * forge the record (replay an old bundle, undo a local deactivation, lower the high-water mark)
 * until the bundle's expiry. The real bounds are the server-side {@code offline_ttl} and the
 * transfer limit; a keychain-backed {@code StateBackend} raises the bar. A vendor who needs a hard
 * bound sets {@code offline_ttl}.
 *
 * <p><b>An authentication failure of the state is indistinguishable from damage.</b> A mis-set
 * licence key, another device's fingerprint, a corrupted file and a tampered one all report {@code
 * STATE_TAMPERED}; the recovery for every one is {@code createRequest(RequestKind.ACTIVATE)},
 * which starts from an empty record.
 *
 * <p><b>Cost.</b> {@link sh.tamga.sdk.offline.OfflineActivator#verifyInstalled()} caches nothing:
 * it opens the state and checks three ML-DSA-87 signatures, a few milliseconds on current
 * hardware. Call it at start-up and keep the result.
 */
package sh.tamga.sdk.offline;
