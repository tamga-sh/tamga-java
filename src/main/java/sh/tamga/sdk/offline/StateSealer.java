package sh.tamga.sdk.offline;

import java.security.SecureRandom;
import java.util.Arrays;
import sh.tamga.sdk.crypto.AesGcm;
import sh.tamga.sdk.crypto.Hkdf;

/**
 * Seals the state record with AES-256-GCM under a key derived from the licence key, the account,
 * the product and the machine fingerprint, so a record copied to another install does not open.
 *
 * <p>Layout: {@code nonce (12) || ciphertext || tag (16)}, a fresh random nonce per write, the
 * fixed associated data {@code tamga-offline-state/v1}. Sealing makes the record tamper-evident
 * to anybody without the licence key and fingerprint. It does not stop the licence holder, and it
 * cannot stop someone who restores an older copy of the whole record.
 */
final class StateSealer {

  private static final byte[] AAD =
      "tamga-offline-state/v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

  private final byte[] key;
  private final SecureRandom random;

  StateSealer(String licenseKey, String accountId, String productId, String fingerprint,
      SecureRandom random) {
    this.key = Hkdf.deriveOfflineStateKey(licenseKey, accountId, productId, fingerprint);
    this.random = random;
  }

  byte[] seal(StateRecord record) {
    byte[] nonce = new byte[AesGcm.NONCE_LENGTH];
    random.nextBytes(nonce);
    AesGcm.SealedData sealed = AesGcm.seal(key, nonce, AAD, record.toJson());
    byte[] ciphertext = sealed.ciphertext();
    byte[] tag = sealed.tag();
    byte[] out = new byte[nonce.length + ciphertext.length + tag.length];
    System.arraycopy(nonce, 0, out, 0, nonce.length);
    System.arraycopy(ciphertext, 0, out, nonce.length, ciphertext.length);
    System.arraycopy(tag, 0, out, nonce.length + ciphertext.length, tag.length);
    return out;
  }

  /** Any failure, authentication or shape, is {@code STATE_TAMPERED}. */
  StateRecord open(byte[] bytes) {
    if (bytes.length < AesGcm.NONCE_LENGTH + AesGcm.TAG_LENGTH) {
      throw OfflineException.of(OfflineException.Code.STATE_TAMPERED);
    }
    byte[] nonce = Arrays.copyOfRange(bytes, 0, AesGcm.NONCE_LENGTH);
    byte[] ciphertext =
        Arrays.copyOfRange(bytes, AesGcm.NONCE_LENGTH, bytes.length - AesGcm.TAG_LENGTH);
    byte[] tag = Arrays.copyOfRange(bytes, bytes.length - AesGcm.TAG_LENGTH, bytes.length);
    byte[] plaintext;
    try {
      plaintext = AesGcm.open(key, nonce, AAD, ciphertext, tag);
    } catch (AesGcm.AesGcmException e) {
      throw OfflineException.of(OfflineException.Code.STATE_TAMPERED);
    }
    return StateRecord.fromJson(plaintext);
  }
}
