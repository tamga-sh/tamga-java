package sh.tamga.sdk.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * ML-DSA-87 signature verification (FIPS 204, pure mode, security category 5), the only asymmetric
 * signature Tamga produces or accepts.
 *
 * <p><b>Why BouncyCastle.</b> Every signature is made with a FIPS 204 context string that names
 * the signed format (see {@link Context}), and the JDK's own ML-DSA provider (JDK 24+) has no
 * public API for one: the JDK work on context strings (JDK-8351351) keeps its parameter spec
 * internal. BouncyCastle's lightweight {@link MLDSASigner} takes the context through {@link
 * ParametersWithContext}, runs on this module's Java 11 floor, and is used directly -- it is never
 * registered as a JCA {@code Provider}.
 *
 * <p><b>Encodings.</b> A public key is a {@code SubjectPublicKeyInfo} DER structure, exactly
 * {@value #PUBLIC_KEY_LENGTH} bytes: the fixed 22-byte prefix {@code
 * 30820a32300b060960864801650304031303820a2100} (OID 2.16.840.1.101.3.4.3.19,
 * {@code id-ml-dsa-87}) followed by the {@value #RAW_PUBLIC_KEY_LENGTH}-byte raw key. The prefix
 * and length are checked here rather than handed to a generic SPKI parser, which pins the
 * algorithm. A signature is the raw FIPS 204 encoding, exactly {@value #SIGNATURE_LENGTH} bytes.
 * The {@code kid} is the first eight bytes of SHA-384 over the SPKI DER bytes, lower-case hex (see
 * {@link #keyId(byte[])}).
 */
public final class MlDsa87 {

  /** Length of an ML-DSA-87 {@code SubjectPublicKeyInfo} DER encoding. */
  public static final int PUBLIC_KEY_LENGTH = 2614;

  /** Length of the raw ML-DSA-87 public key that follows the SPKI prefix. */
  public static final int RAW_PUBLIC_KEY_LENGTH = 2592;

  /** Length of an ML-DSA-87 signature. */
  public static final int SIGNATURE_LENGTH = 4627;

  /**
   * The FIPS 204 context string of each format one account key signs. A signature made for one
   * format never verifies as another, even over identical bytes.
   *
   * <p>The context comes from the kind the caller asked to verify -- the method it called -- and
   * never from the input: not from a value inside the payload and not from a certificate's {@code
   * BEGIN} label, which sits outside the signed bytes. The file readers require the label to be
   * the kind they verify and reject anything else before a signature is checked.
   *
   * <p>BouncyCastle encodes the context the FIPS 204 way ({@code 0x00 || len(ctx) || ctx ||
   * M}); it must never be emulated by prepending the string to the message.
   */
  public enum Context {
    /** A {@code -----BEGIN LICENSE FILE-----} certificate. */
    LICENSE_FILE("tamga/license-file/v1"),
    /** A {@code -----BEGIN MACHINE FILE-----} certificate. */
    MACHINE_FILE("tamga/machine-file/v1"),
    /** A {@code v3.} offline proof. */
    OFFLINE_PROOF("tamga/offline-proof/v3"),
    /** A signed validation response ({@code meta.signed}). */
    VALIDATION_RESPONSE("tamga/validation-response/v1"),
    /** A {@code -----BEGIN TAMGA OFFLINE BUNDLE-----} offline activation bundle. */
    OFFLINE_BUNDLE("tamga/offline-bundle/v1");

    private final String value;

    Context(String value) {
      this.value = value;
    }

    /** The context string, e.g. {@code tamga/license-file/v1}. */
    public String value() {
      return value;
    }

    /** The context string's ASCII bytes, with no terminator -- a fresh copy on every call. */
    public byte[] bytes() {
      return value.getBytes(StandardCharsets.US_ASCII);
    }
  }

  private static final byte[] SPKI_PREFIX = hex("30820a32300b060960864801650304031303820a2100");

  private static final String KEY_ID_DIGEST = "SHA-384";

  /** Bytes of the SHA-384 digest that make up a key id -- 8 bytes, so 16 hex characters. */
  private static final int KEY_ID_BYTES = 8;

  private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

  private MlDsa87() {
  }

  /**
   * Verifies a pure ML-DSA-87 signature made under {@code context}. Returns {@code false} -- never
   * throws -- for a key that is not an ML-DSA-87 SPKI, a signature that is not exactly {@value
   * #SIGNATURE_LENGTH} bytes, a null argument or a signature that does not verify: callers get a
   * uniform, fail-closed boolean whatever the reason.
   *
   * @param publicKeySpki the public key as {@code SubjectPublicKeyInfo} DER.
   * @param message the exact bytes the signature covers (not a digest of them).
   * @param signature the raw FIPS 204 signature.
   * @param context the format the caller set out to verify.
   */
  public static boolean verify(byte[] publicKeySpki, byte[] message, byte[] signature,
      Context context) {
    if (message == null || signature == null || context == null
        || signature.length != SIGNATURE_LENGTH || !isValidPublicKey(publicKeySpki)) {
      return false;
    }
    try {
      MLDSAPublicKeyParameters key = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87,
          Arrays.copyOfRange(publicKeySpki, SPKI_PREFIX.length, PUBLIC_KEY_LENGTH));
      MLDSASigner verifier = new MLDSASigner();
      verifier.init(false, new ParametersWithContext(key, context.bytes()));
      verifier.update(message, 0, message.length);
      return verifier.verifySignature(signature);
    } catch (RuntimeException e) {
      // BouncyCastle's lightweight API reports malformed input with unchecked exceptions rather
      // than a stable contract; fail closed instead of leaking an implementation-detail type.
      return false;
    }
  }

  /**
   * Whether {@code publicKeySpki} is an ML-DSA-87 {@code SubjectPublicKeyInfo}: exactly {@value
   * #PUBLIC_KEY_LENGTH} bytes beginning with the fixed {@code id-ml-dsa-87} prefix.
   */
  public static boolean isValidPublicKey(byte[] publicKeySpki) {
    if (publicKeySpki == null || publicKeySpki.length != PUBLIC_KEY_LENGTH) {
      return false;
    }
    for (int i = 0; i < SPKI_PREFIX.length; i++) {
      if (publicKeySpki[i] != SPKI_PREFIX[i]) {
        return false;
      }
    }
    return true;
  }

  /**
   * The {@code kid} an offline file names for a given ML-DSA-87 public key: the first eight bytes
   * of {@code SHA-384} over the key's SPKI DER bytes, lower-case hex, so exactly sixteen
   * characters.
   *
   * <p>The digest covers the {@value #PUBLIC_KEY_LENGTH} DER bytes -- not the base64 text and not
   * the raw key. Because the id is a pure function of the key, an application that pins a public
   * key in its binary can compute the id its files will name without any network access.
   *
   * @param publicKeySpki the public key as {@code SubjectPublicKeyInfo} DER.
   */
  public static String keyId(byte[] publicKeySpki) {
    MessageDigest sha384;
    try {
      sha384 = MessageDigest.getInstance(KEY_ID_DIGEST);
    } catch (NoSuchAlgorithmException e) {
      // Every Java SE implementation is required to provide SHA-384, so this cannot happen on a
      // conforming JVM -- but it is a checked exception and swallowing it would be worse.
      throw new IllegalStateException("SHA-384 is unavailable in this JVM.", e);
    }
    byte[] digest = sha384.digest(publicKeySpki);
    StringBuilder hex = new StringBuilder(KEY_ID_BYTES * 2);
    for (int i = 0; i < KEY_ID_BYTES; i++) {
      hex.append(HEX_DIGITS[(digest[i] >> 4) & 0x0f]).append(HEX_DIGITS[digest[i] & 0x0f]);
    }
    return hex.toString();
  }

  private static byte[] hex(String text) {
    byte[] out = new byte[text.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }
}
