package sh.tamga.sdk.testing;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import sh.tamga.sdk.crypto.AesGcm;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.crypto.MlDsa87;

/**
 * <b>Test-only.</b> Builds signed {@code .lic} (licence) and {@code .machine} certificates in
 * exactly the format the server sends: a PEM block whose body is base64 of
 * {@code {"enc","sig","alg"}}, where {@code sig} is an ML-DSA-87 signature over the ASCII bytes of
 * {@code enc} under the FIPS 204 context of the file kind.
 *
 * <p>A plain file's {@code enc} is base64 of the payload JSON ({@code alg} {@code
 * base64+ml-dsa-87}). An encrypted file's is AES-256-GCM under a key derived from the licence key
 * (and, for a machine file, the fingerprint) with HKDF-SHA256 ({@code alg} {@code
 * aes-256-gcm+ml-dsa-87}); the two kinds frame the ciphertext differently, as on the server.
 *
 * <p>Each method has two forms: one taking a payload builder from {@link TestPayloads}, whose
 * {@code kid} defaults to the signing key's, and one taking the payload JSON as given, which is
 * signed without being read -- the way to build a file that is malformed on purpose.
 */
public final class TestFiles {

  private static final String LICENSE_LABEL = "LICENSE FILE";
  private static final String MACHINE_LABEL = "MACHINE FILE";
  private static final String PLAIN_ALG = "base64+ml-dsa-87";
  private static final String ENCRYPTED_ALG = "aes-256-gcm+ml-dsa-87";

  private static final SecureRandom RANDOM = new SecureRandom();

  private TestFiles() {
  }

  /** A plain licence file around {@code payload}, signed by {@code signer}. */
  public static String plainLicenseFile(TestSigningKey signer,
      TestPayloads.LicensePayload payload) {
    return plainLicenseFile(signer, payload.toJson(signer.keyId()));
  }

  /** A plain licence file around the payload JSON exactly as given. */
  public static String plainLicenseFile(TestSigningKey signer, byte[] payloadJson) {
    return assemble(signer, MlDsa87.Context.LICENSE_FILE.bytes(), LICENSE_LABEL,
        Base64.getEncoder().encodeToString(payloadJson), PLAIN_ALG);
  }

  /**
   * An encrypted licence file around {@code payload}, keyed by the licence key the payload
   * carries.
   */
  public static String encryptedLicenseFile(TestSigningKey signer,
      TestPayloads.LicensePayload payload) {
    return encryptedLicenseFile(signer, payload.toJson(signer.keyId()), payload.licenseKey());
  }

  /** An encrypted licence file around the payload JSON as given, keyed by {@code licenseKey}. */
  public static String encryptedLicenseFile(TestSigningKey signer, byte[] payloadJson,
      String licenseKey) {
    return encryptedLicense(signer, MlDsa87.Context.LICENSE_FILE.bytes(), payloadJson, licenseKey);
  }

  /** A plain machine file around {@code payload}, signed by {@code signer}. */
  public static String plainMachineFile(TestSigningKey signer,
      TestPayloads.MachinePayload payload) {
    return plainMachineFile(signer, payload.toJson(signer.keyId()));
  }

  /** A plain machine file around the payload JSON exactly as given. */
  public static String plainMachineFile(TestSigningKey signer, byte[] payloadJson) {
    return assemble(signer, MlDsa87.Context.MACHINE_FILE.bytes(), MACHINE_LABEL,
        Base64.getEncoder().encodeToString(payloadJson), PLAIN_ALG);
  }

  /**
   * An encrypted machine file around {@code payload}, keyed by {@code licenseKey} and the
   * fingerprint the payload carries.
   */
  public static String encryptedMachineFile(TestSigningKey signer,
      TestPayloads.MachinePayload payload, String licenseKey) {
    return encryptedMachineFile(signer, payload.toJson(signer.keyId()), licenseKey,
        payload.fingerprintValue());
  }

  /**
   * An encrypted machine file around the payload JSON as given, keyed by {@code licenseKey} and
   * {@code fingerprint}.
   */
  public static String encryptedMachineFile(TestSigningKey signer, byte[] payloadJson,
      String licenseKey, String fingerprint) {
    return encryptedMachine(signer, MlDsa87.Context.MACHINE_FILE.bytes(), payloadJson, licenseKey,
        fingerprint);
  }

  /** The context-taking cores: the negative tests sign under a context the format never uses. */
  static String encryptedLicense(TestSigningKey signer, byte[] context, byte[] payloadJson,
      String licenseKey) {
    Objects.requireNonNull(licenseKey, "licenseKey");
    byte[] key = Hkdf.deriveLicenseFileKey(licenseKey);
    byte[] nonce = randomNonce();
    AesGcm.SealedData sealed = AesGcm.seal(key, nonce, payloadJson);
    // A licence file's enc is one blob: nonce || ciphertext || tag.
    byte[] blob = concat(nonce, sealed.ciphertext(), sealed.tag());
    return assemble(signer, context, LICENSE_LABEL, Base64.getEncoder().encodeToString(blob),
        ENCRYPTED_ALG);
  }

  static String encryptedMachine(TestSigningKey signer, byte[] context, byte[] payloadJson,
      String licenseKey, String fingerprint) {
    Objects.requireNonNull(licenseKey, "licenseKey");
    Objects.requireNonNull(fingerprint, "fingerprint");
    byte[] key = Hkdf.deriveMachineFileKey(licenseKey, fingerprint);
    byte[] nonce = randomNonce();
    AesGcm.SealedData sealed = AesGcm.seal(key, nonce, payloadJson);
    // A machine file's enc is "<nonce b64>.<ciphertext || tag b64>", each half encoded alone.
    String enc = Base64.getEncoder().encodeToString(nonce) + "."
        + Base64.getEncoder().encodeToString(concat(sealed.ciphertext(), sealed.tag()));
    return assemble(signer, context, MACHINE_LABEL, enc, ENCRYPTED_ALG);
  }

  static String assemble(TestSigningKey signer, byte[] context, String label, String enc,
      String alg) {
    byte[] signature = signer.signWithRawContext(enc.getBytes(StandardCharsets.UTF_8), context);
    Map<String, Object> certificate = new LinkedHashMap<>();
    certificate.put("enc", enc);
    certificate.put("sig", Base64.getEncoder().encodeToString(signature));
    certificate.put("alg", alg);
    String body = Base64.getEncoder().encodeToString(TestPayloads.toJson(certificate));
    return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----";
  }

  private static byte[] randomNonce() {
    byte[] nonce = new byte[AesGcm.NONCE_LENGTH];
    RANDOM.nextBytes(nonce);
    return nonce;
  }

  private static byte[] concat(byte[]... parts) {
    int length = 0;
    for (byte[] part : parts) {
      length += part.length;
    }
    byte[] out = new byte[length];
    int offset = 0;
    for (byte[] part : parts) {
      System.arraycopy(part, 0, out, offset, part.length);
      offset += part.length;
    }
    return out;
  }
}
