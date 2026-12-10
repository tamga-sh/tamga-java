package sh.tamga.sdk.checkout;

import sh.tamga.sdk.error.TamgaCheckoutException;

/**
 * The {@code alg} identifier of a {@code .lic} or {@code .machine} file.
 *
 * <p>Exactly two strings exist, and they are the only ones accepted: {@code base64+ml-dsa-87}
 * (plain) and {@code aes-256-gcm+ml-dsa-87} (encrypted). There is no version suffix, no other
 * signing suffix and no other encoding. An {@code ed25519}, {@code rsa-*} or {@code ecdsa-*} file
 * -- or any {@code +v2} file -- was issued by an older server and is refused with {@link
 * TamgaCheckoutException.UnsupportedAlgorithmException}, never routed to another verifier.
 *
 * <p>The match is exact string equality. A substring or prefix test would accept {@code
 * base64+ml-dsa-87+v2} and {@code xbase64+ml-dsa-87} too. {@code alg} is not covered by the
 * signature (nor by the FIPS 204 context), so it only ever decides whether {@code enc} is
 * encrypted -- the signature scheme stays pinned to ML-DSA-87.
 */
final class OfflineFileAlg {

  static final String PLAIN = "base64+ml-dsa-87";
  static final String ENCRYPTED = "aes-256-gcm+ml-dsa-87";

  private OfflineFileAlg() {
  }

  /**
   * Requires {@code alg} to be one of the two accepted strings and reports whether it names an
   * encrypted payload.
   *
   * @param kind what the file is called in the error message, e.g. "license file".
   * @throws TamgaCheckoutException.UnsupportedAlgorithmException for anything else.
   */
  static boolean requireEncrypted(String alg, String kind) {
    if (ENCRYPTED.equals(alg)) {
      return true;
    }
    if (PLAIN.equals(alg)) {
      return false;
    }
    throw new TamgaCheckoutException.UnsupportedAlgorithmException(
        "Unsupported " + kind + " algorithm: '" + alg + "'. Only '" + PLAIN + "' and '"
            + ENCRYPTED + "' are accepted; a file signed with an older algorithm must be checked "
            + "out again.");
  }
}
