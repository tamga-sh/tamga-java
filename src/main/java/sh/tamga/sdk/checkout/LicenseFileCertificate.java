package sh.tamga.sdk.checkout;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * The inner {@code {enc, sig, alg}} JSON structure carried inside a {@code .lic} file's PEM
 * envelope.
 */
final class LicenseFileCertificate {

  /**
   * Base64-encoded license payload -- either AES-256-GCM ciphertext (encrypted license) or plain
   * JSON (unencrypted), depending on {@link #alg}.
   */
  final String enc;

  /**
   * Base64-encoded ML-DSA-87 signature (4627 bytes), computed over the ASCII/UTF-8 bytes of {@link
   * #enc}'s base64 string itself, not the decoded payload bytes.
   */
  final String sig;

  /**
   * Algorithm identifier -- exactly {@code "base64+ml-dsa-87"} (plain) or {@code
   * "aes-256-gcm+ml-dsa-87"} (encrypted). {@link LicenseFile#verify} rejects anything else, which
   * is what closes the door on every file an older server issued.
   */
  final String alg;

  @JsonCreator
  LicenseFileCertificate(@JsonProperty("enc") String enc, @JsonProperty("sig") String sig,
      @JsonProperty("alg") String alg) {
    this.enc = enc;
    this.sig = sig;
    this.alg = alg;
  }
}
