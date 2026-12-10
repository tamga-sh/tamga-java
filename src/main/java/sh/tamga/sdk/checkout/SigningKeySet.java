package sh.tamga.sdk.checkout;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.SigningKey;

/**
 * The ML-DSA-87 keys an offline file is allowed to have been signed by, indexed by the {@code kid}
 * its claims name.
 *
 * <p><b>The problem this closes.</b> Verifying against one embedded public key collapses two
 * completely different outcomes into one error. A file signed last month, before the account
 * rotated its signing key, is authentic and its license may well still be valid -- but against the
 * current key it fails with exactly the error a forgery produces, and the caller cannot tell "my
 * key set is stale" from "this file was tampered with". The first calls for shipping a release
 * with the new public key (or, in a vendor backend, refetching the set); the second calls for
 * refusing the customer. Through a key set the two are
 * {@link TamgaCheckoutException.UnknownSigningKeyException} and {@link
 * TamgaCheckoutException.SignatureVerificationException} respectively.
 *
 * <p><b>How the {@code kid} is used, and why that is safe.</b> The claim lives INSIDE the signed
 * (and possibly encrypted) payload, so reading it to pick a key would mean parsing
 * attacker-supplied bytes before anything has vouched for them -- inverting the one ordering rule
 * this package is built on. So the verifiers here do the opposite: every key in the set is tried
 * against the signature first, and the happy path never touches the payload unverified. The claim
 * is read only after every key has failed, at which point the file is already known not to be
 * authentic under anything held, and the only remaining question is which error to report. Its
 * value picks an error label and is used for nothing else; it can never introduce a key.
 *
 * <p>There is deliberately no "try every key, then accept the file anyway" fallback in the failure
 * path either: trying them all is what happens, and when none verifies the file is refused. What
 * the {@code kid} adds is only the reason.
 *
 * <p><b>One algorithm, four formats.</b> Every key the server publishes is ML-DSA-87, and {@code
 * .lic} files, {@code .machine} files, offline proofs and signed validation responses are all
 * signed with the account's active key, so one set serves all four. Each format is signed under
 * its own FIPS 204 context string ({@link MlDsa87.Context}), so a signature made for one never
 * verifies as another. There is no per-license signing scheme.
 *
 * <p><b>Trust anchor.</b> An application installed on a customer's machine or site builds this set
 * from public keys compiled into its build ({@link #ofPublicKeys}) and never merges keys fetched at
 * runtime into it: a fetched set is only as trustworthy as the host that answered, and a rogue
 * host, a TLS-intercepting proxy or an edited config would hand back the attacker's own key and
 * let them sign any license. Rotation is handled by shipping the new public key in a release
 * <em>before</em> rotating, and keeping retired keys in the set. Fetching ({@code
 * TamgaClient#signingKeySet()}) is for backends the vendor controls.
 *
 * <p>Immutable and safe to share across threads -- build one per process and keep it.
 */
public final class SigningKeySet {

  private final List<Entry> entries;
  private final List<String> keyIds;
  private final List<String> mismatchedKeyIds;
  private final List<String> skippedKeyIds;

  private SigningKeySet(List<Entry> entries, List<String> skippedKeyIds) {
    List<String> ids = new ArrayList<>(entries.size());
    List<String> mismatched = new ArrayList<>();
    for (Entry entry : entries) {
      ids.add(entry.key.keyId());
      if (!entry.computedKeyId.equals(entry.key.keyId())) {
        mismatched.add(entry.key.keyId());
      }
    }
    this.entries = Collections.unmodifiableList(entries);
    this.keyIds = Collections.unmodifiableList(ids);
    this.mismatchedKeyIds = Collections.unmodifiableList(mismatched);
    this.skippedKeyIds = Collections.unmodifiableList(skippedKeyIds);
  }

  /** A key set holding nothing. Every verification through it reports no usable key. */
  public static SigningKeySet empty() {
    return new SigningKeySet(Collections.<Entry>emptyList(), Collections.<String>emptyList());
  }

  /**
   * Builds a key set from the account's published keys, as returned by {@code
   * TamgaClient.listSigningKeys()}.
   *
   * <p>Lenient where {@link #ofPublicKeys} is strict, and for the opposite reason: this input is
   * the server's whole key history, and one unusable row -- another algorithm, or a key that does
   * not decode as an ML-DSA-87 SPKI -- must not strand every file the account has already signed.
   * Such entries are skipped, and a file naming one surfaces as {@link
   * TamgaCheckoutException.UnknownSigningKeyException} with the id in hand. Compare {@link #size()}
   * against the number of resources fetched if you need to know that something was dropped.
   *
   * <p>Each key's id is taken from the resource {@code id}, which IS the {@code kid} -- the server
   * sets it from the same value it writes into the file's claim, so no local hashing is required
   * on this path. It is computed anyway as a cross-check: see {@link #mismatchedKeyIds()}.
   */
  public static SigningKeySet of(Collection<SigningKey> keys) {
    List<Entry> entries = new ArrayList<>();
    List<String> skipped = new ArrayList<>();
    if (keys != null) {
      for (SigningKey key : keys) {
        Entry entry = entryFor(key);
        if (entry == null) {
          skipped.add(key == null ? "(null)" : String.valueOf(key.keyId()));
        } else {
          entries.add(entry);
        }
      }
    }
    return new SigningKeySet(entries, skipped);
  }

  /**
   * Builds a key set from public keys the caller holds, each standard base64 of the 2614-byte
   * ML-DSA-87 {@code SubjectPublicKeyInfo} DER -- the format the server publishes as {@code
   * mlDsa87PublicKey} (and as a key set's {@code publicKey}). Each key's id is derived locally
   * (first 8 bytes of SHA-384 over the DER),
   * so this needs no network access at all.
   *
   * <p><b>This is the path an embedded client actually has.</b> The signing-keys route requires
   * the {@code account.read} permission, which a license-key credential does not hold, so pinning
   * the account's published key (or keys, across a rotation) in the application binary is how an
   * offline verifier stays offline.
   *
   * <p>Strict on purpose: a key that is not valid base64 of an ML-DSA-87 SPKI throws rather than
   * being skipped. A typo in a key pinned in a binary must fail loudly at startup, not quietly
   * produce a set that reports every genuine file as signed by an unknown key, at runtime, in the
   * field.
   *
   * @throws TamgaCheckoutException.OfflineFileFormatException if any key is null, is not valid
   *     base64, or is not an ML-DSA-87 SPKI (wrong length or wrong algorithm prefix).
   */
  public static SigningKeySet ofPublicKeys(Collection<String> publicKeysBase64) {
    List<Entry> entries = new ArrayList<>();
    if (publicKeysBase64 != null) {
      for (String publicKey : publicKeysBase64) {
        byte[] decoded = decodeOrThrow(publicKey);
        String keyId = MlDsa87.keyId(decoded);
        entries.add(new Entry(SigningKey.mlDsa87(keyId, publicKey), decoded, keyId));
      }
    }
    return new SigningKeySet(entries, Collections.<String>emptyList());
  }

  /** As {@link #ofPublicKeys(Collection)}, for keys listed inline. */
  public static SigningKeySet ofPublicKeys(String... publicKeysBase64) {
    return ofPublicKeys(publicKeysBase64 == null ? Collections.<String>emptyList()
        : Arrays.asList(publicKeysBase64));
  }

  /** How many usable keys the set holds. */
  public int size() {
    return entries.size();
  }

  /**
   * Whether the set holds no usable key at all.
   *
   * <p>Not an error in itself -- every verification through it reports {@link
   * TamgaCheckoutException.NoUsableSigningKeyException}, which is the honest answer -- but it is
   * almost always a sign that the fetch or the embedded key list is wrong.
   */
  public boolean isEmpty() {
    return entries.isEmpty();
  }

  /**
   * The key ids this set can verify against, in the order it holds them. Useful in a log line next
   * to an unknown-key failure.
   */
  public List<String> keyIds() {
    return keyIds;
  }

  /**
   * The ids of keys whose published id does not match the one computed locally from their public
   * key.
   *
   * <p>Always empty against a correct server, and worth reporting upstream if it ever is not: it
   * means the account published a key under an id that is not the {@link MlDsa87#keyId(byte[])} of
   * its own public key, which no client can fix.
   *
   * <p><b>This is a reportable condition, not a second lookup path.</b> {@link #contains} matches
   * the served id alone -- the id the file's own {@code kid} is drawn from -- so a mislabelled key
   * is surfaced here rather than silently absorbed by a fallback that would hide it. Note what
   * this does and does not cost: keys are tried against the signature before any id is consulted
   * (see {@link SigningKeySelection}), so a mislabelled key still verifies its own files normally.
   * The served-id rule only decides which error a file that verified under NO key reports.
   */
  public List<String> mismatchedKeyIds() {
    return mismatchedKeyIds;
  }

  /**
   * The ids of published keys this set dropped as unusable -- another algorithm, an undecodable
   * public key, or a resource missing its id.
   *
   * <p>This is what {@link #of} skipped rather than failed on, and it is the answer to "the fetch
   * returned five keys and the set holds three". Empty for a set built with {@link #ofPublicKeys},
   * which throws instead of skipping.
   */
  public List<String> skippedKeyIds() {
    return skippedKeyIds;
  }

  /**
   * Whether the set holds a key under this id, matched against the published id or the locally
   * computed one.
   *
   * <p>Matching is exact and case-sensitive: the server emits lowercase hex on both sides, in the
   * resource id and in the file's claim alike.
   */
  public boolean contains(String keyId) {
    return find(keyId) != null;
  }

  /**
   * The entry held under {@code keyId}, or {@code null}. Package-private -- the public form of
   * this question is {@link #contains(String)}, which cannot hand out key bytes.
   */
  Entry find(String keyId) {
    if (keyId == null) {
      return null;
    }
    for (Entry entry : entries) {
      // The SERVED id only. The file's own kid and this id are both key_id() of the same stored
      // public key, so a disagreement means the server's metadata is wrong -- and matching the
      // locally computed id as a second spelling would invent a rule the wire does not have and
      // quietly absorb the very signal that says so. The disagreement is reported instead, by
      // mismatchedKeyIds(). Fleet-wide rule, matching tamga-rust and tamga-dotnet.
      if (keyId.equals(entry.key.keyId())) {
        return entry;
      }
    }
    return null;
  }

  /**
   * Reports whether any key in the set verifies {@code signature} over {@code message} under
   * {@code context}. For formats that carry no key id outside the signed bytes -- an offline proof
   * must be verified before its payload may be read, so its {@code kid} cannot be used to pick a
   * key.
   *
   * @param context the format the caller set out to verify; a signature made for another format
   *     never verifies.
   */
  public boolean verifiesWithAnyKey(byte[] message, byte[] signature, MlDsa87.Context context) {
    for (Entry entry : entries) {
      if (MlDsa87.verify(entry.publicKey(), message, signature, context)) {
        return true;
      }
    }
    return false;
  }

  /** The usable entries, in the order the set holds them. */
  List<Entry> entries() {
    return entries;
  }

  private static Entry entryFor(SigningKey key) {
    if (key == null || key.keyId() == null || key.publicKey() == null) {
      return null;
    }
    // An entry for another algorithm cannot verify an ML-DSA-87 signature; skipping it rather than
    // trying it is what lets the failure path say "no usable key" instead of "unknown key".
    if (!SigningKey.ML_DSA_87_ALGORITHM.equalsIgnoreCase(key.algorithm())) {
      return null;
    }
    byte[] decoded = Base64Codec.decodeOrNull(key.publicKey());
    if (decoded == null || !MlDsa87.isValidPublicKey(decoded)) {
      return null;
    }
    return new Entry(key, decoded, MlDsa87.keyId(decoded));
  }

  private static byte[] decodeOrThrow(String publicKey) {
    byte[] decoded = publicKey == null ? null : Base64Codec.decodeOrNull(publicKey);
    if (decoded == null || !MlDsa87.isValidPublicKey(decoded)) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "A pinned signing key must be standard base64 of a " + MlDsa87.PUBLIC_KEY_LENGTH
              + "-byte ML-DSA-87 SubjectPublicKeyInfo DER (the account's mlDsa87PublicKey); got "
              + (publicKey == null ? "null" : "'" + publicKey + "'") + ".");
    }
    return decoded;
  }

  /** One usable key: the published record, its decoded bytes, and its locally computed id. */
  static final class Entry {
    private final SigningKey key;
    private final byte[] publicKey;
    private final String computedKeyId;

    Entry(SigningKey key, byte[] publicKey, String computedKeyId) {
      this.key = key;
      this.publicKey = publicKey.clone();
      this.computedKeyId = computedKeyId;
    }

    SigningKey key() {
      return key;
    }

    /** The SPKI DER bytes, copied so the set stays immutable however a verifier treats them. */
    byte[] publicKey() {
      return publicKey.clone();
    }
  }
}
