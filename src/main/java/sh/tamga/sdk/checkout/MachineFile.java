package sh.tamga.sdk.checkout;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.crypto.MlDsa87;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.LicenseFileClaims;
import sh.tamga.sdk.model.LicenseScheme;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * Parses, verifies, and decrypts an offline {@code .machine} file. Same inner {@code {enc, sig,
 * alg}} JSON shape as {@link LicenseFile}, signed the same way: pure ML-DSA-87 with the account's
 * key, a 4627-byte signature over {@code enc}'s string bytes, and the account's public key as a
 * 2614-byte {@code SubjectPublicKeyInfo} DER. There is no per-license signing scheme any more, so
 * nothing here dispatches on one.
 *
 * <p><b>Context string.</b> The signature is verified with the FIPS 204 context {@code
 * tamga/machine-file/v1} ({@link MlDsa87.Context#MACHINE_FILE}) because this is the machine-file
 * reader, not because of anything in the file. {@link #parse} requires the {@code -----BEGIN
 * MACHINE FILE-----} label and refuses any other, so a licence file handed to this class is
 * rejected before its signature is looked at -- and one relabelled as a machine file still fails,
 * since its signature was made under the licence-file context.
 *
 * <p>{@code alg} is exactly {@code "base64+ml-dsa-87"} or {@code "aes-256-gcm+ml-dsa-87"} and
 * nothing else -- see {@link OfflineFileAlg}. A file with any other value, including every
 * Ed25519, RSA, ECDSA or {@code +v2} file an older server issued, is refused with {@link
 * TamgaCheckoutException.UnsupportedAlgorithmException}.
 *
 * <p>The methods taking a {@link LicenseScheme} keep their shape so existing callers still compile.
 * The parameter no longer selects a verifier: it is a guard, and anything but {@link
 * LicenseScheme#ML_DSA_87_SIGN} (which is also what an absent license scheme reads as) is refused
 * with {@link TamgaCheckoutException.SchemeNotSupportedException} before any signature is checked.
 * In particular {@link LicenseScheme#UNKNOWN} is never treated as "unsigned" or "legacy".
 *
 * <p>Encryption key derivation is HKDF-SHA256 ({@link sh.tamga.sdk.crypto.Hkdf}), the same
 * primitive license checkout uses -- but with different, non-interchangeable parameters: salt
 * {@code "tamga:machine-file-key-v1"} and {@code info} = the machine fingerprint here, versus salt
 * {@code "tamga:license-file-key-v1"} and {@code info} = {@code "license-file"} there. Decryption
 * therefore requires BOTH the license key AND the target machine's fingerprint. GOTCHA: {@code
 * ttl} is server-validated {@code > 0 && <= 31536000} (365 days) -- {@link #validateTtl} mirrors
 * that bound client-side so a checkout request can fail fast instead of round-tripping to a
 * {@code 422 TTL_INVALID}.
 *
 * <p>An encrypted machine file's {@code enc} is {@code "<nonce_b64>.<ciphertext_b64>"}, NOT the
 * single {@code base64(nonce||ciphertext||tag)} blob a {@code .lic} file uses -- see {@link
 * EncryptedPayloadDecryptor}.
 *
 * <p>Expiry: the signed payload carries {@code meta.iat}/{@code exp}/{@code jti}/{@code kid} just
 * as a {@code .lic} file does, and {@link #verifyWithClaims} enforces {@code exp} with the same
 * 60-second clock-skew tolerance ({@link LicenseFile#CLOCK_SKEW_TOLERANCE_SECONDS}) and raises the
 * same {@link TamgaCheckoutException.LicenseFileExpiredException}. The {@code ttl}/{@code expiry}
 * echoed back in the JSON:API checkout envelope are metadata-only and unsigned -- never enforce
 * against those.
 */
public final class MachineFile {

  private static final String BEGIN_MARKER = "-----BEGIN MACHINE FILE-----";
  private static final String END_MARKER = "-----END MACHINE FILE-----";

  /** The maximum {@code ttl} the server accepts for machine checkout: 365 days in seconds. */
  public static final int MAX_TTL_SECONDS = 31_536_000;

  private final MachineFileCertificate certificate;

  private MachineFile(MachineFileCertificate certificate) {
    this.certificate = certificate;
  }

  /** Parses a PEM-wrapped {@code .machine} file. Does NOT verify the signature. */
  public static MachineFile parse(String pem) {
    String inner = PemEnvelope.strip(pem, BEGIN_MARKER, END_MARKER);
    byte[] jsonBytes = Base64Codec.decodeOrThrow(inner, "Machine file body is not valid base64.");

    MachineFileCertificate certificate;
    try {
      certificate = TamgaJsonMapper.instance().readValue(jsonBytes, MachineFileCertificate.class);
    } catch (IOException e) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "Machine file certificate JSON is malformed: " + e.getMessage(), e);
    }
    // SECURITY regression (found by independent review): a well-formed-but-incomplete
    // certificate (missing enc/sig/alg, or explicit JSON nulls for them) previously reached
    // certificate.enc.getBytes(...)/certificate.alg.contains(...) unguarded, throwing an
    // uncaught NullPointerException instead of the documented TamgaCheckoutException -- fail here
    // instead, with the right exception type, before any downstream code assumes non-null.
    if (certificate.enc == null || certificate.sig == null || certificate.alg == null) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "Machine file certificate is missing a required field (enc, sig, or alg).");
    }
    return new MachineFile(certificate);
  }

  /**
   * Client-side validation mirroring the server's {@code 422 TTL_INVALID} check -- fails fast
   * before a checkout request is even sent.
   */
  public static void validateTtl(int ttl) {
    if (ttl <= 0 || ttl > MAX_TTL_SECONDS) {
      throw new TamgaCheckoutException.TtlInvalidException(
          "ttl must be > 0 and <= " + MAX_TTL_SECONDS + " (365 days); got " + ttl + ".");
    }
  }

  /**
   * Verifies the signature against the account's public key (a 2614-byte ML-DSA-87 {@code
   * SubjectPublicKeyInfo} DER), under the machine-file context string.
   *
   * <p>The {@code alg} string is validated first ({@link OfflineFileAlg}): it must be exactly one
   * of the two ML-DSA-87 literals. {@code scheme} is a guard only -- see the type-level remarks.
   *
   * @throws TamgaCheckoutException.SchemeNotSupportedException if {@code scheme} is anything but
   *     {@link LicenseScheme#ML_DSA_87_SIGN}.
   * @throws TamgaCheckoutException.UnsupportedAlgorithmException if {@code alg} is not one of the
   *     two accepted strings.
   */
  public boolean verify(LicenseScheme scheme, byte[] publicKey) {
    requireMlDsaScheme(scheme);
    OfflineFileAlg.requireEncrypted(certificate.alg, "machine file");

    byte[] signature = Base64Codec.decodeOrNull(certificate.sig);
    byte[] message = certificate.enc.getBytes(StandardCharsets.UTF_8);
    return signature != null
        && MlDsa87.verify(publicKey, message, signature, MlDsa87.Context.MACHINE_FILE);
  }

  private static void requireMlDsaScheme(LicenseScheme scheme) {
    if (scheme != null && scheme != LicenseScheme.ML_DSA_87_SIGN) {
      throw new TamgaCheckoutException.SchemeNotSupportedException(
          "License scheme " + scheme + " is not supported: ML_DSA_87_SIGN is the only signing "
              + "scheme (the server answers 422 SCHEME_NOT_SUPPORTED to any other).");
    }
  }

  /**
   * Full verify pipeline: verifies the signature (fails closed), then decrypts (if {@code alg}
   * indicates AES-256-GCM, using the HKDF-derived key -- see {@code Hkdf}) or plain-decodes the
   * {@code enc} payload, parses the embedded {@code {"data": <MachineResource>, "meta": {...}}}
   * JSON, and enforces the signed {@code exp} claim against the local clock.
   *
   * <p>Uses {@link System#currentTimeMillis()}. An application that holds a server-supplied
   * timestamp should call {@link #verifyWithClaims} instead -- the local clock is under the user's
   * control, and winding it back is the obvious way to revive an expired file.
   *
   * @param scheme the license's signing scheme -- drives verifier dispatch, see type-level
   *     remarks.
   * @param licenseKey HKDF input keying material for an encrypted file.
   * @param fingerprint the target machine's fingerprint -- HKDF {@code info} for an encrypted
   *     file. Decryption fails closed (AES-GCM auth failure) if this doesn't match the machine
   *     the file was issued for.
   * @throws TamgaCheckoutException.LicenseFileExpiredException if the file's signed {@code exp}
   *     has passed -- the same distinct outcome the {@code .lic} path uses, so a caller can tell
   *     "expired, fetch a fresh one" from "forged or corrupt".
   */
  public Machine verifyAndDecrypt(LicenseScheme scheme, byte[] publicKey, String licenseKey,
      String fingerprint) {
    return verifyWithClaims(scheme, publicKey, licenseKey, fingerprint,
        MachineVerifyOptions.defaults()).machine();
  }

  /**
   * As {@link #verifyWithClaims(SigningKeySet, String, String, long)}, reading the current time
   * from {@link System#currentTimeMillis()}.
   */
  public VerifiedMachineFile verifyAndDecrypt(SigningKeySet signingKeys, String licenseKey,
      String fingerprint) {
    return verifyWithClaims(signingKeys, licenseKey, fingerprint,
        MachineVerifyOptions.defaults());
  }

  /**
   * As {@link #verifyAndDecrypt}, also returning the signed claims and taking the current time
   * from the caller.
   *
   * <p>Two uses for {@code nowUnixSeconds}, both mirroring {@link LicenseFile#verifyWithClaims}.
   * Tests get determinism. And an application that keeps a server-supplied timestamp -- the
   * recommended defence against a user winding the system clock back to revive an expired file --
   * can pass that instead of trusting the local clock.
   *
   * <p>Expiry is enforced either way; it is not opt-in. A file whose checkout carried no {@code
   * ttl} has no {@code exp} at all and genuinely never expires -- that absence is legitimate, not
   * an error.
   *
   * <p>Order is load-bearing: signature first, over the {@code enc} string exactly as it appears
   * in the certificate, and only then any decode, split or decrypt. Nothing attacker-controlled
   * gets parsed before it has been authenticated.
   */
  public Machine.MachineWithClaims verifyWithClaims(LicenseScheme scheme, byte[] publicKey,
      String licenseKey, String fingerprint, long nowUnixSeconds) {
    return verifyWithClaims(scheme, publicKey, licenseKey, fingerprint,
        MachineVerifyOptions.builder().nowUnixSeconds(nowUnixSeconds).build());
  }

  /**
   * As {@link #verifyWithClaims(LicenseScheme, byte[], String, String, long)}, with the full set
   * of requirements -- see {@link MachineVerifyOptions}.
   */
  public Machine.MachineWithClaims verifyWithClaims(LicenseScheme scheme, byte[] publicKey,
      String licenseKey, String fingerprint, MachineVerifyOptions options) {
    if (!verify(scheme, publicKey)) {
      throw new TamgaCheckoutException.SignatureVerificationException();
    }
    return decodeVerified(licenseKey, fingerprint, options);
  }

  /**
   * Verifies against a set of trusted signing keys rather than one public key, so a file signed
   * before the account rotated its key still verifies -- and one signed by a key the set does not
   * hold reports {@link TamgaCheckoutException.UnknownSigningKeyException} instead of the error a
   * forgery produces. See {@link LicenseFile#verifyWithClaims(SigningKeySet, String, long)} for
   * the full rationale and for how to build a set.
   *
   * <p>The key set holds the account's ML-DSA-87 keys, and a machine file's {@code kid} names the
   * key that signed it, so a rotation is a distinguishable outcome here exactly as it is for a
   * {@code .lic} file.
   *
   * <p>Ordering is unchanged: every key in the set is checked against the signature over {@code
   * enc}'s string bytes BEFORE anything inside {@code enc} is decoded, split or decrypted, and the
   * {@code kid} claim is read only after they have all failed, purely to choose which error to
   * report.
   */
  public VerifiedMachineFile verifyWithClaims(SigningKeySet signingKeys, String licenseKey,
      String fingerprint, long nowUnixSeconds) {
    return verifyWithClaims(signingKeys, licenseKey, fingerprint,
        MachineVerifyOptions.builder().nowUnixSeconds(nowUnixSeconds).build());
  }

  /**
   * As {@link #verifyWithClaims(SigningKeySet, String, String, long)}, with the full set of
   * requirements -- see {@link MachineVerifyOptions}. The fingerprint comparison always runs.
   */
  public VerifiedMachineFile verifyWithClaims(SigningKeySet signingKeys, String licenseKey,
      String fingerprint, MachineVerifyOptions options) {
    boolean encrypted = OfflineFileAlg.requireEncrypted(certificate.alg, "machine file");

    byte[] signature = Base64Codec.decodeOrNull(certificate.sig);
    byte[] message = certificate.enc.getBytes(StandardCharsets.UTF_8);

    SigningKeySet.Entry entry = SigningKeySelection.resolve(signingKeys,
        publicKey -> signature != null
            && MlDsa87.verify(publicKey, message, signature, MlDsa87.Context.MACHINE_FILE),
        () -> unverifiedKeyId(encrypted, licenseKey, fingerprint));

    Machine.MachineWithClaims result = decodeVerified(licenseKey, fingerprint, options);
    return new VerifiedMachineFile(result.machine(), result.claims(), entry.key(), result.raw());
  }

  private Machine.MachineWithClaims decodeVerified(String licenseKey, String fingerprint,
      MachineVerifyOptions options) {
    boolean encrypted = OfflineFileAlg.requireEncrypted(certificate.alg, "machine file");
    if (options.requireEncrypted() && !encrypted) {
      throw new TamgaCheckoutException.EncryptionRequiredException();
    }
    byte[] jsonBytes;
    if (encrypted) {
      if (licenseKey == null || fingerprint == null) {
        throw new TamgaCheckoutException(
            "The license key and the machine fingerprint are required to decrypt an encrypted"
                + " machine file.");
      }
      byte[] key = Hkdf.deriveMachineFileKey(licenseKey, fingerprint);
      jsonBytes = EncryptedPayloadDecryptor.decryptDotSeparated(certificate.enc, key,
          "Encrypted machine file");
    } else {
      jsonBytes =
          Base64Codec.decodeOrThrow(certificate.enc, "Machine file 'enc' is not valid base64.");
    }

    Machine.MachineWithClaims result;
    try {
      result = Machine.parseResourcePayloadWithClaims(jsonBytes);
    } catch (IOException e) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "Machine file payload JSON is malformed: " + e.getMessage(), e);
    }

    requireSignedIds(result);

    Machine machine = result.machine();
    LicenseFileClaims claims = result.claims();

    // A plain machine file can be copied to any number of machines, and its signature is equally
    // good on all of them: the fingerprint inside is the only thing that binds it to one.
    if (fingerprint != null && !fingerprint.equals(machine.fingerprint())) {
      throw new TamgaCheckoutException.FingerprintMismatchException();
    }

    checkBinding(machine, options);

    long now = options.now();
    Long expiresAt = claims.expiresAt();
    if (options.requireExpiry() && expiresAt == null) {
      throw new TamgaCheckoutException.ExpiryRequiredException();
    }
    if (claims.issuedAt() > now + LicenseFile.CLOCK_SKEW_TOLERANCE_SECONDS) {
      throw new TamgaCheckoutException.FileNotYetValidException(claims.issuedAt(), now);
    }
    // The signature proves the file is authentic. It does not prove it is still valid -- that is
    // this check, and skipping it is what made a checked-out machine permanent.
    if (expiresAt != null && now - LicenseFile.CLOCK_SKEW_TOLERANCE_SECONDS > expiresAt) {
      throw new TamgaCheckoutException.LicenseFileExpiredException(expiresAt);
    }

    return result;
  }

  /**
   * The server signs {@code license_id} and {@code policy_id} into every machine file it has
   * issued since 2026-09-06, so a file without them is not a file this SDK can bind to anything.
   * Absent (or not text) is a payload error, never a pass; a file issued earlier has to be checked
   * out again.
   */
  private static void requireSignedIds(Machine.MachineWithClaims result) {
    JsonNode attrs = result.raw().path("data").path("attributes");
    for (String field : new String[] {"license_id", "policy_id"}) {
      JsonNode id = attrs.get(field);
      if (id == null || !id.isTextual() || id.asText().isEmpty()) {
        throw new TamgaCheckoutException.OfflineFileFormatException(
            "The machine file carries no signed " + field + ". Files issued before 2026-09-06"
                + " lack it; check the machine file out again.");
      }
    }
  }

  private static void checkBinding(Machine machine, MachineVerifyOptions options) {
    String expectedLicense = options.expectedLicenseId();
    if (expectedLicense != null && !expectedLicense.equals(machine.licenseId())) {
      throw new TamgaCheckoutException.LicenseMismatchException(expectedLicense,
          machine.licenseId());
    }
    if (options.expectedPolicyIds() != null
        && !options.expectedPolicyIds().contains(machine.policyId())) {
      throw new TamgaCheckoutException.PolicyMismatchException(
          "The machine file was issued under policy '" + machine.policyId()
              + "', which is not one of the expected policies.", machine.policyId());
    }
  }

  private String unverifiedKeyId(boolean encrypted, String licenseKey, String fingerprint) {
    try {
      byte[] jsonBytes;
      if (encrypted) {
        jsonBytes = EncryptedPayloadDecryptor.decryptDotSeparated(certificate.enc,
            Hkdf.deriveMachineFileKey(licenseKey, fingerprint), "Encrypted machine file");
      } else {
        jsonBytes = Base64Codec.decodeOrNull(certificate.enc);
        if (jsonBytes == null) {
          return null;
        }
      }
      JsonNode kid = TamgaJsonMapper.instance().readTree(jsonBytes).path("meta").get("kid");
      return kid == null || kid.isNull() ? null : kid.asText();
    } catch (IOException | RuntimeException e) {
      return null;
    }
  }
}
