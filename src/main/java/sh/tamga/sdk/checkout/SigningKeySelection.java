package sh.tamga.sdk.checkout;

import java.util.function.Predicate;
import sh.tamga.sdk.error.TamgaCheckoutException;

/**
 * Picks the key an offline file was actually signed with out of the set of keys the caller trusts.
 *
 * <p>Every candidate key is tried against the signature, and nothing inside {@code enc} is read
 * first or afterwards: the file's {@code kid} claim lives inside the signed (and possibly
 * encrypted) payload, so reading it -- even only to choose an error message once every key has
 * failed -- would mean decoding, decrypting and parsing bytes nothing has vouched for. When no key
 * verifies, the one outcome is {@link TamgaCheckoutException.SignatureVerificationException},
 * naming the set's own key ids.
 *
 * <p>The cost is at most one signature check per key the account has ever held, which for a
 * realistic key set is a handful of ML-DSA-87 verifications.
 */
final class SigningKeySelection {

  private SigningKeySelection() {
  }

  /**
   * Returns the entry whose key verified the file.
   *
   * @param keys the caller's trusted set; {@code null} is treated as empty.
   * @param signatureVerifies runs the file's signature check against one candidate's raw public
   *     key. Must not throw -- {@code alg} validation belongs before this call, not once per key.
   * @throws TamgaCheckoutException.NoUsableSigningKeyException if the set holds no usable key.
   * @throws TamgaCheckoutException.SignatureVerificationException if no key in the set verifies.
   */
  static SigningKeySet.Entry resolve(SigningKeySet keys, Predicate<byte[]> signatureVerifies) {
    SigningKeySet set = keys == null ? SigningKeySet.empty() : keys;
    if (set.isEmpty()) {
      throw new TamgaCheckoutException.NoUsableSigningKeyException(set.skippedKeyIds());
    }

    for (SigningKeySet.Entry entry : set.entries()) {
      if (signatureVerifies.test(entry.publicKey())) {
        return entry;
      }
    }
    throw new TamgaCheckoutException.SignatureVerificationException(set.keyIds());
  }
}
