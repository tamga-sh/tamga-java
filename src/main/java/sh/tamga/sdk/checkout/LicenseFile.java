package sh.tamga.sdk.checkout;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import sh.tamga.sdk.crypto.Ed25519;
import sh.tamga.sdk.crypto.Hkdf;
import sh.tamga.sdk.error.TamgaCheckoutException;
import sh.tamga.sdk.model.License;
import sh.tamga.sdk.model.LicenseFileClaims;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * Parses, verifies, and decrypts an offline {@code .lic} license file:
 *
 * <pre>
 * -----BEGIN LICENSE FILE-----
 * &lt;base64 of JSON: { "enc": "&lt;base64&gt;", "sig": "&lt;base64 ed25519 sig&gt;",
 *                     "alg": "..." }&gt;
 * -----END LICENSE FILE-----
 * </pre>
 *
 * <p>The {@code +v2} suffix is load-bearing: a v1 file carried no expiry inside its signature, so
 * accepting one would hand back the permanent-file problem v2 exists to close. <b>v1 files are
 * rejected outright and there is no fallback path</b> -- a caller holding a pre-v2 {@code .lic}
 * must re-issue it.
 *
 * <p>{@code alg} is exactly {@code "base64+ed25519+v2"} (plain) or {@code "aes-256-gcm+ed25519+v2"}
 * (encrypted) -- Ed25519 ONLY for the checkout signature, independent of the license's own {@code
 * scheme} (contrast with {@link MachineFile}, which dispatches by scheme).
 *
 * <p><b>CRITICAL</b> -- the single most consequential correctness trap in this SDK: the Ed25519
 * signature covers {@code enc}'s ASCII/UTF-8 bytes of the BASE64 STRING ITSELF, NOT the
 * base64-decoded bytes. Get the byte source wrong and every {@code .lic} file either fails
 * verification (safe but broken) or, worse, a bug that skips verification silently accepts forged
 * files. See the {@code CRITICAL:} comment at the call site in {@link #verify}.
 *
 * <p>GOTCHA: {@code includes} is always {@code []} server-side -- this SDK does not model an
 * "embedded relationships via checkout" feature. GOTCHA: checkout {@code id} is a fresh UUIDv7 per
 * call, not idempotent.
 *
 * <p>Expiry: as of format v2 the {@code exp} claim IS carried inside the signed payload, alongside
 * {@code iat}/{@code jti}/{@code kid} (see {@link sh.tamga.sdk.model.LicenseFileClaims}), and
 * {@link #verifyWithClaims} enforces it with a 60-second clock-skew tolerance. The {@code
 * ttl}/{@code expiry} echoed back in the JSON:API checkout envelope remain metadata-only -- they
 * are not signed, so never enforce against those. Enforcement is still entirely client-side: the
 * server does not re-check an offline file's expiry on later validation.
 */
public final class LicenseFile {

  private static final String BEGIN_MARKER = "-----BEGIN LICENSE FILE-----";
  private static final String END_MARKER = "-----END LICENSE FILE-----";
  private static final String ALG_PLAIN = "base64+ed25519+v2";
  private static final String ALG_ENCRYPTED = "aes-256-gcm+ed25519+v2";

  /**
   * How much clock skew is tolerated when checking {@code exp}.
   *
   * <p>Deliberately small. The client's clock is under the attacker's control, so a generous
   * allowance is just a free extension on every expired file; this covers ordinary NTP drift and
   * nothing more.
   *
   * <p>Package-private rather than private so {@link MachineFile} enforces its own {@code exp}
   * against this exact value. Two constants would eventually drift, and then one of the two file
   * types would silently carry a different grace period than the other.
   */
  static final long CLOCK_SKEW_TOLERANCE_SECONDS = 60L;

  private final LicenseFileCertificate certificate;

  private LicenseFile(LicenseFileCertificate certificate) {
    this.certificate = certificate;
  }

  /**
   * Parses a PEM-wrapped {@code .lic} file. Does NOT verify the signature -- call {@link
   * #verify}/{@link #verifyAndDecrypt} separately.
   */
  public static LicenseFile parse(String pem) {
    String inner = PemEnvelope.strip(pem, BEGIN_MARKER, END_MARKER);
    byte[] jsonBytes = Base64Codec.decodeOrThrow(inner, "License file body is not valid base64.");

    LicenseFileCertificate certificate;
    try {
      certificate = TamgaJsonMapper.instance().readValue(jsonBytes, LicenseFileCertificate.class);
    } catch (IOException e) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "License file certificate JSON is malformed: " + e.getMessage(), e);
    }
    // SECURITY regression (found by independent review): a well-formed-but-incomplete
    // certificate (missing enc/sig/alg, or explicit JSON nulls for them) previously reached
    // certificate.enc.getBytes(...)/Base64.getDecoder().decode(null) unguarded, throwing an
    // uncaught NullPointerException instead of the documented TamgaCheckoutException -- fail here
    // instead, with the right exception type, before any downstream code assumes non-null.
    if (certificate.enc == null || certificate.sig == null || certificate.alg == null) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "License file certificate is missing a required field (enc, sig, or alg).");
    }
    return new LicenseFile(certificate);
  }

  /**
   * Verifies the Ed25519 signature against the account's raw 32-byte Ed25519 public key. Returns
   * {@code false} rather than throwing on a verification failure specifically -- callers that need
   * a fail-closed exception should use {@link #verifyAndDecrypt}.
   *
   * @throws TamgaCheckoutException.UnsupportedAlgorithmException if {@code alg} is not one of the
   *     two documented ed25519 literals.
   */
  public boolean verify(byte[] publicKey) {
    requireSupportedAlg();

    byte[] signature = Base64Codec.decodeOrNull(certificate.sig);
    if (signature == null) {
      return false;
    }

    // CRITICAL: sign/verify over enc's base64 STRING bytes (UTF-8 of the string itself), NOT the
    // base64-decoded payload bytes. See type-level remarks.
    byte[] message = certificate.enc.getBytes(StandardCharsets.UTF_8);
    return Ed25519.verify(publicKey, message, signature);
  }

  /**
   * Full verify pipeline: verifies the Ed25519 signature (fails closed), then decrypts (if {@code
   * alg} indicates AES-256-GCM) or plain-decodes the {@code enc} payload, and parses the embedded
   * {@code {"data": <LicenseResource>}} JSON into a {@link License}.
   *
   * @param licenseKey used to derive the AES-256-GCM key (via {@code Hkdf}) for an encrypted
   *     file. Ignored for a plain (unencrypted) file, but still required for a uniform call shape
   *     across both cases.
   */
  public License verifyAndDecrypt(byte[] publicKey, String licenseKey) {
    return verifyWithClaims(publicKey, licenseKey, LicenseVerifyOptions.defaults()).license();
  }

  /**
   * As {@link #verifyAndDecrypt(byte[], String)}, choosing the key from a set of trusted keys by
   * the file's own {@code kid} claim -- so a file signed before the account rotated its signing
   * key still verifies, and one signed by a key the set does not hold is reported as such rather
   * than as a forgery.
   *
   * <p>This is what makes a key rotation survivable. Against a single key the two outcomes are one
   * error; through a key set they are distinct:
   *
   * <ul>
   *   <li>no key in the set verifies and the file names one the set does not hold -&gt; {@link
   *       TamgaCheckoutException.UnknownSigningKeyException}: the application's compiled-in key
   *       set is out of date, so ship a release carrying the new public key. (Only a backend the
   *       vendor controls may refetch the set instead; see {@code
   *       TamgaClient#signingKeySet()}.);
   *   <li>the file names a key the set DOES hold and the signature still fails -&gt; {@link
   *       TamgaCheckoutException.SignatureVerificationException}: refuse the file.
   * </ul>
   *
   * <p><b>An application installed on a customer's machine or site builds the set from public keys
   * compiled into its build, via {@link SigningKeySet#ofPublicKeys}, and from nothing else.</b> It
   * must never merge keys fetched at runtime into that set -- a rogue host, a TLS-intercepting
   * proxy or an edited config could then inject the attacker's own key and sign any license -- and
   * the signing-keys route is closed to a license-key credential anyway. Rotation is handled by
   * shipping the new public key in a release before rotating, keeping retired keys in the set.
   * {@code TamgaClient.signingKeySet()} is for vendor backends.
   *
   * <p>Ordering is unchanged from the single-key path: every key in the set is checked against the
   * signature BEFORE anything inside {@code enc} is decoded, and the {@code kid} claim is read
   * only once they have all failed, purely to choose which error to report. See {@link
   * SigningKeySelection}.
   */
  public VerifiedLicenseFile verifyAndDecrypt(SigningKeySet signingKeys, String licenseKey) {
    return verifyWithClaims(signingKeys, licenseKey, LicenseVerifyOptions.defaults());
  }

  /**
   * As {@link #verifyAndDecrypt(SigningKeySet, String)}, applying the caller's requirements --
   * product, policy, encryption, expiry, license state and entitlements. See {@link
   * LicenseVerifyOptions}; this is the overload an application with more than one product on its
   * account must use.
   */
  public VerifiedLicenseFile verifyAndDecrypt(SigningKeySet signingKeys, String licenseKey,
      LicenseVerifyOptions options) {
    return verifyWithClaims(signingKeys, licenseKey, options);
  }

  /**
   * As {@link #verifyAndDecrypt(byte[], String)}, also returning the signed claims and taking the
   * current time from the caller.
   *
   * <p>Two uses for {@code nowUnixSeconds}. Tests get determinism. And an application that keeps a
   * server-supplied timestamp -- the recommended defence against a user winding the system clock
   * back to revive an expired file -- can pass that instead of trusting the local clock.
   *
   * <p>Expiry is enforced either way; it is not opt-in.
   */
  public License.LicenseWithClaims verifyWithClaims(
      byte[] publicKey, String licenseKey, long nowUnixSeconds) {
    return verifyWithClaims(publicKey, licenseKey,
        LicenseVerifyOptions.builder().nowUnixSeconds(nowUnixSeconds).build());
  }

  /** As {@link #verifyWithClaims(byte[], String, long)}, with the full set of requirements. */
  public License.LicenseWithClaims verifyWithClaims(
      byte[] publicKey, String licenseKey, LicenseVerifyOptions options) {
    if (!verify(publicKey)) {
      throw new TamgaCheckoutException.SignatureVerificationException();
    }
    return decodeVerified(licenseKey, options);
  }

  /**
   * As {@link #verifyAndDecrypt(SigningKeySet, String)}, taking the current time from the caller
   * -- see {@link #verifyWithClaims(byte[], String, long)} for why that matters.
   *
   * <p>The verified key comes back on {@link VerifiedLicenseFile#key()}, so a caller can tell an
   * active key from a retired one: a file that verifies only under a retired key is authentic and
   * also a signal that whatever issued it is overdue for a fresh checkout.
   */
  public VerifiedLicenseFile verifyWithClaims(SigningKeySet signingKeys, String licenseKey,
      long nowUnixSeconds) {
    return verifyWithClaims(signingKeys, licenseKey,
        LicenseVerifyOptions.builder().nowUnixSeconds(nowUnixSeconds).build());
  }

  /**
   * As {@link #verifyWithClaims(SigningKeySet, String, long)}, with the full set of requirements.
   * The checks run in a fixed order: signature, encryption requirement, decryption, payload shape,
   * license-key match, product/policy, {@code exp}/{@code iat}, license state, entitlements.
   * Failures up to and including the product/policy check never expose the license or claims.
   */
  public VerifiedLicenseFile verifyWithClaims(SigningKeySet signingKeys, String licenseKey,
      LicenseVerifyOptions options) {
    requireSupportedAlg();

    byte[] signature = Base64Codec.decodeOrNull(certificate.sig);
    // CRITICAL: the same base64 STRING bytes the single-key path signs over -- see verify().
    byte[] message = certificate.enc.getBytes(StandardCharsets.UTF_8);

    SigningKeySet.Entry entry = SigningKeySelection.resolve(signingKeys,
        publicKey -> signature != null && Ed25519.verify(publicKey, message, signature),
        () -> unverifiedKeyId(licenseKey));

    License.LicenseWithClaims result = decodeVerified(licenseKey, options);
    return new VerifiedLicenseFile(result.license(), result.claims(), entry.key(), result.raw());
  }

  /**
   * Exact match against the two documented literal values -- LicenseFile's alg is always ed25519
   * and always one of exactly these two literals, unlike MachineFile's compound
   * encryption-prefix/signature-suffix alg space across 5 schemes.
   */
  private void requireSupportedAlg() {
    if (!ALG_PLAIN.equals(certificate.alg) && !ALG_ENCRYPTED.equals(certificate.alg)) {
      throw new TamgaCheckoutException.UnsupportedAlgorithmException(
          "Unsupported license file algorithm: '" + certificate.alg + "'. Only ed25519-signed "
              + "license files are supported.");
    }
  }

  /**
   * Decodes, decrypts and checks the payload of a file whose signature has ALREADY verified. Never
   * call this on unverified bytes.
   */
  private License.LicenseWithClaims decodeVerified(String licenseKey,
      LicenseVerifyOptions options) {
    boolean encrypted = ALG_ENCRYPTED.equals(certificate.alg);
    if (options.requireEncrypted() && !encrypted) {
      throw new TamgaCheckoutException.EncryptionRequiredException();
    }

    byte[] payloadBytes =
        Base64Codec.decodeOrThrow(certificate.enc, "License file 'enc' is not valid base64.");

    byte[] jsonBytes;
    if (encrypted) {
      if (licenseKey == null) {
        throw new TamgaCheckoutException(
            "The license key is required to decrypt an encrypted license file.");
      }
      byte[] key = Hkdf.deriveLicenseFileKey(licenseKey);
      jsonBytes = EncryptedPayloadDecryptor.decrypt(payloadBytes, key, "Encrypted license file");
    } else if (ALG_PLAIN.equals(certificate.alg)) {
      jsonBytes = payloadBytes;
    } else {
      // Defensive: unreachable in practice since the alg check above already validated alg is one
      // of these two exact literals and throws immediately if that fails.
      throw new TamgaCheckoutException.UnsupportedAlgorithmException(
          "Unsupported license file algorithm: '" + certificate.alg + "'.");
    }

    License.LicenseWithClaims result;
    try {
      result = License.parseResourcePayloadWithClaims(jsonBytes);
    } catch (IOException e) {
      throw new TamgaCheckoutException.OfflineFileFormatException(
          "License file payload JSON is malformed: " + e.getMessage(), e);
    }

    License license = result.license();
    LicenseFileClaims claims = result.claims();

    // A plain file is readable by anyone, so the signature alone does not say it was issued to the
    // key the caller holds. The comparison is constant time: the file's key is the credential.
    if (!encrypted && licenseKey != null && license.key() != null
        && !MessageDigest.isEqual(license.key().getBytes(StandardCharsets.UTF_8),
            licenseKey.getBytes(StandardCharsets.UTF_8))) {
      throw new TamgaCheckoutException.LicenseKeyMismatchException();
    }

    // Product and policy come BEFORE anything about time or state, so that an expired or suspended
    // file of another product is reported as the other product's, and never hands the caller that
    // product's license through an error that carries it.
    checkProductAndPolicy(license, options);

    long now = options.now();
    Long exp = claims.expiresAt();
    if (options.requireExpiry() && exp == null) {
      throw new TamgaCheckoutException.ExpiryRequiredException();
    }
    // A file "issued" in the future is what a wound-back clock looks like.
    if (claims.issuedAt() > now + CLOCK_SKEW_TOLERANCE_SECONDS) {
      throw new TamgaCheckoutException.FileNotYetValidException(claims.issuedAt(), now);
    }
    // The signature proves the file is authentic. It does not prove it is still valid -- that is
    // this check, and skipping it is what made v1 files permanent.
    if (exp != null && now - CLOCK_SKEW_TOLERANCE_SECONDS > exp) {
      throw new TamgaCheckoutException.LicenseFileExpiredException(exp, license, claims);
    }

    if (options.enforceLicenseState()) {
      checkLicenseState(license, claims, now);
    }
    checkEntitlements(license, options);
    return result;
  }

  private static void checkProductAndPolicy(License license, LicenseVerifyOptions options) {
    String expectedProduct = options.expectedProductId();
    if (expectedProduct != null && !expectedProduct.equals(license.productId())) {
      throw new TamgaCheckoutException.ProductMismatchException(expectedProduct,
          license.productId());
    }
    if (options.expectedPolicyIds() != null
        && !options.expectedPolicyIds().contains(license.policyId())) {
      throw new TamgaCheckoutException.PolicyMismatchException("The file was issued under policy '"
          + license.policyId() + "', which is not one of the expected policies.",
          license.policyId());
    }
  }

  private static void checkLicenseState(License license, LicenseFileClaims claims, long now) {
    if (license.suspended()) {
      throw new TamgaCheckoutException.LicenseSuspendedException(license, claims);
    }
    if (license.expiry() != null
        && license.expiry().getEpochSecond() + CLOCK_SKEW_TOLERANCE_SECONDS < now) {
      throw new TamgaCheckoutException.LicenseExpiredException(license, claims);
    }
  }

  private static void checkEntitlements(License license, LicenseVerifyOptions options) {
    List<String> required = options.requiredEntitlements();
    if (required == null || required.isEmpty()) {
      return;
    }
    List<String> present = license.entitlements();
    if (present == null) {
      throw new TamgaCheckoutException.EntitlementsUnavailableException();
    }
    List<String> missing = new ArrayList<>();
    for (String code : required) {
      if (!present.contains(code) && !missing.contains(code)) {
        missing.add(code);
      }
    }
    if (!missing.isEmpty()) {
      throw new TamgaCheckoutException.EntitlementsMissingException(missing);
    }
  }

  /**
   * Reads the {@code kid} claim out of bytes NOTHING has vouched for, or {@code null} if it cannot
   * be read at all.
   *
   * <p>Only ever called once every trusted key has already failed to verify the signature, and its
   * result is used for one thing: choosing between "your key set is stale" and "this file is
   * forged". It selects nothing and trusts nothing. Any failure -- unparseable base64, a wrong
   * license key, malformed JSON -- collapses to {@code null}, which reports the plain signature
   * failure, because a file that will not say which key signed it has told us nothing to act on.
   */
  private String unverifiedKeyId(String licenseKey) {
    try {
      byte[] payloadBytes = Base64Codec.decodeOrNull(certificate.enc);
      if (payloadBytes == null) {
        return null;
      }
      byte[] jsonBytes = payloadBytes;
      if (ALG_ENCRYPTED.equals(certificate.alg)) {
        if (licenseKey == null) {
          return null;
        }
        jsonBytes = EncryptedPayloadDecryptor.decrypt(payloadBytes,
            Hkdf.deriveLicenseFileKey(licenseKey), "Encrypted license file");
      }
      JsonNode kid = TamgaJsonMapper.instance().readTree(jsonBytes).path("meta").get("kid");
      return kid == null || kid.isNull() ? null : kid.asText();
    } catch (IOException | RuntimeException e) {
      return null;
    }
  }
}
