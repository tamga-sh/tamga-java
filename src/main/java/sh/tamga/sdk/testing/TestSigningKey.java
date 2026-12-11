package sh.tamga.sdk.testing;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;
import sh.tamga.sdk.crypto.MlDsa87;

/**
 * <b>Test-only.</b> A throwaway ML-DSA-87 signing key that signs the way the Tamga server does:
 * pure ML-DSA-87 over the message itself, under the FIPS 204 context of the format being signed,
 * a 4627-byte signature.
 *
 * <p>The private key can be created ({@link #generate()}, {@link #fromSeed(byte[])}) and used to
 * sign, and nothing else: there is no way to read it back out or to import any other private key
 * format, and {@link #toString()} never shows key material. Never embed a test public key in a
 * shipped application and never sign real data with a test key.
 *
 * <p>Files built with this key exercise an application's wiring against the SDK's own verifier;
 * they are no evidence about the server's wire format, which the server-produced vectors prove.
 */
public final class TestSigningKey {

  /** Length in bytes of the FIPS 204 seed ({@code xi}) a key can be derived from. */
  public static final int SEED_LENGTH = 32;

  // The fixed id-ml-dsa-87 SubjectPublicKeyInfo prefix; MlDsa87.isValidPublicKey pins the result.
  private static final byte[] SPKI_PREFIX = hex("30820a32300b060960864801650304031303820a2100");

  private static final SecureRandom RANDOM = new SecureRandom();

  private final MLDSAPrivateKeyParameters privateKey;
  private final byte[] publicKeySpki;

  private TestSigningKey(MLDSAPrivateKeyParameters privateKey) {
    this.privateKey = privateKey;
    byte[] raw = privateKey.getPublicKeyParameters().getEncoded();
    byte[] spki = new byte[SPKI_PREFIX.length + raw.length];
    System.arraycopy(SPKI_PREFIX, 0, spki, 0, SPKI_PREFIX.length);
    System.arraycopy(raw, 0, spki, SPKI_PREFIX.length, raw.length);
    if (!MlDsa87.isValidPublicKey(spki)) {
      throw new IllegalStateException("The generated public key is not an ML-DSA-87 SPKI.");
    }
    this.publicKeySpki = spki;
  }

  /** Generates a fresh random key pair from the platform's {@link SecureRandom}. */
  public static TestSigningKey generate() {
    byte[] seed = new byte[SEED_LENGTH];
    RANDOM.nextBytes(seed);
    try {
      return fromSeed(seed);
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  /**
   * Derives the key pair deterministically from a FIPS 204 seed, for reproducible fixtures. The
   * seed is key material: a fixed seed written into a repository makes that key public, which is
   * fine for a test and exactly why a test key must never guard anything real.
   *
   * @param seed exactly {@value #SEED_LENGTH} bytes; copied, the caller's array is not retained.
   * @throws IllegalArgumentException if {@code seed} is null or not {@value #SEED_LENGTH} bytes.
   */
  public static TestSigningKey fromSeed(byte[] seed) {
    if (seed == null || seed.length != SEED_LENGTH) {
      throw new IllegalArgumentException(
          "An ML-DSA-87 seed is exactly " + SEED_LENGTH + " bytes.");
    }
    return new TestSigningKey(
        new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed.clone()));
  }

  /** The public key as {@code SubjectPublicKeyInfo} DER, 2614 bytes -- a fresh copy per call. */
  public byte[] publicKey() {
    return publicKeySpki.clone();
  }

  /**
   * The public key the way the server publishes it ({@code mlDsa87PublicKey}): standard base64 of
   * the SPKI DER. This is the form {@link sh.tamga.sdk.checkout.SigningKeySet#ofPublicKeys} takes.
   */
  public String publicKeyBase64() {
    return Base64.getEncoder().encodeToString(publicKeySpki);
  }

  /**
   * The key's {@code kid}: the first 8 bytes of SHA-384 over the SPKI DER, lower-case hex (16
   * characters), the same function the SDK's key sets use.
   */
  public String keyId() {
    return MlDsa87.keyId(publicKeySpki);
  }

  /**
   * Signs {@code message} (not a digest of it) under {@code context}.
   *
   * @return the raw 4627-byte FIPS 204 signature.
   */
  public byte[] sign(byte[] message, MlDsa87.Context context) {
    Objects.requireNonNull(context, "context");
    return signWithRawContext(message, context.bytes());
  }

  /**
   * Signs under an arbitrary context, the empty one included. <b>For negative tests only:</b> it
   * exists to prove that a signature made under any context but the expected one is refused, and
   * a real format always uses {@link #sign(byte[], MlDsa87.Context)}.
   *
   * @param context at most 255 bytes (a FIPS 204 limit).
   */
  public byte[] signWithRawContext(byte[] message, byte[] context) {
    Objects.requireNonNull(message, "message");
    Objects.requireNonNull(context, "context");
    MLDSASigner signer = new MLDSASigner();
    signer.init(true,
        new ParametersWithContext(new ParametersWithRandom(privateKey, RANDOM), context));
    signer.update(message, 0, message.length);
    try {
      return signer.generateSignature();
    } catch (CryptoException e) {
      throw new IllegalStateException("ML-DSA-87 signing unexpectedly failed.", e);
    }
  }

  /** Shows the key id only, never key material. */
  @Override
  public String toString() {
    return "TestSigningKey[kid=" + keyId() + "]";
  }

  private static byte[] hex(String text) {
    byte[] out = new byte[text.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }
}
