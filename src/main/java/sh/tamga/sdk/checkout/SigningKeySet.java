package sh.tamga.sdk.checkout;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.SigningKey;

/**
 * The ML-DSA-87 keys an offline file is allowed to have been signed by, each identified by the
 * {@code kid} computed from its own public key.
 *
 * <p><b>The problem this closes.</b> Verifying against one embedded public key strands every file
 * signed before the account rotated its signing key: such a file is authentic and its license may
 * well still be valid, but against the current key it fails. A set that keeps the retired keys
 * verifies both.
 *
 * <p><b>The {@code kid} inside a file is never read to pick a key.</b> The claim lives INSIDE the
 * signed (and possibly encrypted) payload, so reading it would mean parsing attacker-supplied
 * bytes before anything has vouched for them. Every key in the set is tried against the signature
 * instead, and when none verifies the file is refused with {@link
 * TamgaCheckoutException.SignatureVerificationException}, whose message names this set's own key
 * ids -- never anything from the file.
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

  private SigningKeySet(List<Entry> entries, List<String> skippedKeyIds,
      List<String> mismatchedKeyIds) {
    List<String> ids = new ArrayList<>(entries.size());
    for (Entry entry : entries) {
      ids.add(entry.computedKeyId);
    }
    this.entries = Collections.unmodifiableList(entries);
    this.keyIds = Collections.unmodifiableList(ids);
    this.mismatchedKeyIds = Collections.unmodifiableList(mismatchedKeyIds);
    this.skippedKeyIds = Collections.unmodifiableList(skippedKeyIds);
  }

  /** A key set holding nothing. Every verification through it reports no usable key. */
  public static SigningKeySet empty() {
    return new SigningKeySet(Collections.<Entry>emptyList(), Collections.<String>emptyList(),
        Collections.<String>emptyList());
  }

  /**
   * Builds a key set from the account's published keys, as returned by {@code
   * TamgaClient.listSigningKeys()}.
   *
   * <p>Lenient where {@link #ofPublicKeys} is strict, and for the opposite reason: this input is
   * the server's whole key history, and one unusable row -- another algorithm, or a key that does
   * not decode as an ML-DSA-87 SPKI -- must not strand every file the account has already signed.
   * Such entries are skipped and listed in {@link #skippedKeyIds()}.
   *
   * <p>Each key's id is computed locally from its public key (first 8 bytes of SHA-384 over the
   * SPKI DER) and is the only id the set uses. An entry whose served resource {@code id} differs
   * from that is skipped too -- the server's metadata is wrong, and no client can tell which of the
   * two the account meant -- and listed in both {@link #skippedKeyIds()} and {@link
   * #mismatchedKeyIds()}.
   */
  public static SigningKeySet of(Collection<SigningKey> keys) {
    List<Entry> entries = new ArrayList<>();
    List<String> skipped = new ArrayList<>();
    List<String> mismatched = new ArrayList<>();
    if (keys != null) {
      for (SigningKey key : keys) {
        Entry entry = entryFor(key);
        String servedId = key == null ? "(null)" : String.valueOf(key.keyId());
        if (entry == null) {
          skipped.add(servedId);
        } else if (!entry.computedKeyId.equals(key.keyId())) {
          skipped.add(servedId);
          mismatched.add(servedId);
        } else {
          entries.add(entry);
        }
      }
    }
    return new SigningKeySet(entries, skipped, mismatched);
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
   * produce a set that refuses every genuine file, at runtime, in the field.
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
    return new SigningKeySet(entries, Collections.<String>emptyList(),
        Collections.<String>emptyList());
  }

  /**
   * As {@link #ofPublicKeys(Collection)}, for an account that has rotated: {@code active} are the
   * current signing keys and {@code retired} the ones rotated out, which still verify what they
   * signed. An offline bundle is imported only if an active key signed it, and an installed one
   * keeps verifying under a retired key.
   *
   * @throws IllegalArgumentException if a key is listed twice in one list, or both as active and as
   *     retired: which of the two the caller meant is not something to guess for a trust anchor.
   */
  public static SigningKeySet ofPublicKeys(Collection<String> active,
      Collection<String> retired) {
    List<Entry> entries = new ArrayList<>(ofPublicKeys(active).entries);
    Set<String> activeIds = new HashSet<>();
    for (Entry entry : entries) {
      if (!activeIds.add(entry.computedKeyId)) {
        throw new IllegalArgumentException("Signing key " + entry.computedKeyId
            + " is listed twice as active");
      }
    }
    Set<String> retiredIds = new HashSet<>();
    if (retired != null) {
      for (String publicKey : retired) {
        byte[] decoded = decodeOrThrow(publicKey);
        String keyId = MlDsa87.keyId(decoded);
        if (activeIds.contains(keyId)) {
          throw new IllegalArgumentException("Signing key " + keyId
              + " is listed as both active and retired");
        }
        if (!retiredIds.add(keyId)) {
          throw new IllegalArgumentException("Signing key " + keyId
              + " is listed twice as retired");
        }
        entries.add(new Entry(SigningKey.retiredMlDsa87(keyId, publicKey), decoded, keyId));
      }
    }
    return new SigningKeySet(entries, Collections.<String>emptyList(),
        Collections.<String>emptyList());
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
   * The key ids this set can verify against, computed from each public key, in the order it holds
   * them. These are what a {@link TamgaCheckoutException.SignatureVerificationException} names.
   */
  public List<String> keyIds() {
    return keyIds;
  }

  /**
   * The served ids of published keys that {@link #of} skipped because the id does not match the
   * {@link MlDsa87#keyId(byte[])} of the key's own public key.
   *
   * <p>Always empty against a correct server, and worth reporting upstream if it ever is not: the
   * account published a key under the wrong id, which no client can fix. Every id here is also in
   * {@link #skippedKeyIds()}.
   */
  public List<String> mismatchedKeyIds() {
    return mismatchedKeyIds;
  }

  /**
   * The ids of published keys this set dropped as unusable -- another algorithm, an undecodable
   * public key, a resource missing its id, or a served id that does not match the key.
   *
   * <p>This is what {@link #of} skipped rather than failed on, and it is the answer to "the fetch
   * returned five keys and the set holds three". Empty for a set built with {@link #ofPublicKeys},
   * which throws instead of skipping.
   */
  public List<String> skippedKeyIds() {
    return skippedKeyIds;
  }

  /**
   * Whether the set holds a key whose computed id is {@code keyId}.
   *
   * <p>Matching is exact and case-sensitive: computed ids are lowercase hex, as the server emits
   * them.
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
      // The id computed from the key itself. of() already skipped any entry whose served id
      // disagrees, so for every entry held the two are the same string.
      if (keyId.equals(entry.computedKeyId)) {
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

  /**
   * As {@link #verifiesWithAnyKey}, but only keys that are {@linkplain SigningKey#isLive() live}
   * (status {@code active}, as the server publishes it) may vouch for the signature.
   *
   * <p>For a document that must be freshly issued, such as an offline activation bundle being
   * imported: a retired key still verifies what it signed before the rotation, but it is not one
   * the server signs new bundles with.
   */
  public boolean verifiesWithLiveKey(byte[] message, byte[] signature, MlDsa87.Context context) {
    for (Entry entry : entries) {
      if (entry.key().isLive()
          && MlDsa87.verify(entry.publicKey(), message, signature, context)) {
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
    // trying it is what lets the failure path say "no usable key" instead of a signature failure.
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
