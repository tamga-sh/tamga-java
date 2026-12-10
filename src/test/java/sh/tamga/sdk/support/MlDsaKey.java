package sh.tamga.sdk.support;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;
import sh.tamga.sdk.crypto.MlDsa87;

/**
 * A throwaway ML-DSA-87 signing key for tests. Signs the way the server does: pure ML-DSA-87 over
 * the message itself, under the FIPS 204 context the caller names, a 4627-byte signature.
 *
 * <p>Files built with it exercise the SDK's wiring against its own signer, so they are no evidence
 * about the wire format -- the server-produced vectors under {@code src/test/resources/vectors}
 * and {@code machine-file-fixtures} are.
 */
public final class MlDsaKey {

  /** The fixed 22-byte {@code id-ml-dsa-87} SPKI prefix, as hex. */
  public static final String SPKI_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";

  private static final SecureRandom RANDOM = new SecureRandom();

  private final AsymmetricCipherKeyPair pair;

  private MlDsaKey(AsymmetricCipherKeyPair pair) {
    this.pair = pair;
  }

  /** Generates a fresh random key. */
  public static MlDsaKey generate() {
    MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
    generator.init(new MLDSAKeyGenerationParameters(RANDOM, MLDSAParameters.ml_dsa_87));
    return new MlDsaKey(generator.generateKeyPair());
  }

  /** The public key as {@code SubjectPublicKeyInfo} DER (2614 bytes). */
  public byte[] publicKey() {
    byte[] raw = ((MLDSAPublicKeyParameters) pair.getPublic()).getEncoded();
    byte[] prefix = hex(SPKI_PREFIX_HEX);
    byte[] spki = new byte[prefix.length + raw.length];
    System.arraycopy(prefix, 0, spki, 0, prefix.length);
    System.arraycopy(raw, 0, spki, prefix.length, raw.length);
    return spki;
  }

  /** The public key as the server publishes it: standard base64 of the SPKI DER. */
  public String publicKeyBase64() {
    return Base64.getEncoder().encodeToString(publicKey());
  }

  /** The key's {@code kid}: first 8 bytes of SHA-384 over the SPKI DER, lower-case hex. */
  public String keyId() {
    return MlDsa87.keyId(publicKey());
  }

  /** Signs {@code message} under {@code context}, returning the 4627-byte signature. */
  public byte[] sign(byte[] message, MlDsa87.Context context) {
    return signWithRawContext(message, context.bytes());
  }

  /**
   * Signs under an arbitrary context, including the empty one -- for tests proving that a
   * signature made under any context but the expected one is refused.
   */
  public byte[] signWithRawContext(byte[] message, byte[] context) {
    MLDSASigner signer = new MLDSASigner();
    signer.init(true, new ParametersWithContext(
        new ParametersWithRandom(pair.getPrivate(), RANDOM), context));
    signer.update(message, 0, message.length);
    try {
      return signer.generateSignature();
    } catch (CryptoException e) {
      throw new IllegalStateException("ML-DSA-87 signing unexpectedly failed", e);
    }
  }

  /** Signs {@code text}'s UTF-8 bytes and returns the signature as standard base64. */
  public String signBase64(String text, MlDsa87.Context context) {
    return Base64.getEncoder().encodeToString(sign(text.getBytes(StandardCharsets.UTF_8), context));
  }

  private static byte[] hex(String text) {
    byte[] out = new byte[text.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }
}
