package sh.tamga.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.OutputStream;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import sh.tamga.sdk.checkout.SigningKeySet;
import sh.tamga.sdk.error.TamgaActivationRejectedException;
import sh.tamga.sdk.error.TamgaActivationRollbackFailedException;
import sh.tamga.sdk.error.TamgaActivationValidationException;
import sh.tamga.sdk.error.TamgaApiException;
import sh.tamga.sdk.error.TamgaMachineOverLimitException;
import sh.tamga.sdk.error.TamgaMeterLimitExceededException;
import sh.tamga.sdk.error.TamgaTransportException;
import sh.tamga.sdk.fingerprint.Detector;
import sh.tamga.sdk.fingerprint.HardwareFingerprint;
import sh.tamga.sdk.fingerprint.HardwareFingerprints;
import sh.tamga.sdk.model.ActivationOptions;
import sh.tamga.sdk.model.ActivationResult;
import sh.tamga.sdk.model.Artifact;
import sh.tamga.sdk.model.ArtifactDownload;
import sh.tamga.sdk.model.CheckOutOptions;
import sh.tamga.sdk.model.Component;
import sh.tamga.sdk.model.CreateComponentOptions;
import sh.tamga.sdk.model.CreateMachineOptions;
import sh.tamga.sdk.model.CreateProcessOptions;
import sh.tamga.sdk.model.Entitlement;
import sh.tamga.sdk.model.HealthStatus;
import sh.tamga.sdk.model.HeartbeatPing;
import sh.tamga.sdk.model.HeartbeatSequenceStatus;
import sh.tamga.sdk.model.HeartbeatStatus;
import sh.tamga.sdk.model.License;
import sh.tamga.sdk.model.ListOptions;
import sh.tamga.sdk.model.Machine;
import sh.tamga.sdk.model.MachineListOptions;
import sh.tamga.sdk.model.OfflineProofResult;
import sh.tamga.sdk.model.OffsetPage;
import sh.tamga.sdk.model.Page;
import sh.tamga.sdk.model.Policy;
import sh.tamga.sdk.model.Process;
import sh.tamga.sdk.model.Release;
import sh.tamga.sdk.model.ReleaseListOptions;
import sh.tamga.sdk.model.Scope;
import sh.tamga.sdk.model.SigningKey;
import sh.tamga.sdk.model.UpdateMachineOptions;
import sh.tamga.sdk.model.UpgradeCheckOptions;
import sh.tamga.sdk.model.UpgradeCheckResult;
import sh.tamga.sdk.model.ValidateOptions;
import sh.tamga.sdk.model.ValidationCode;
import sh.tamga.sdk.model.ValidationMeta;
import sh.tamga.sdk.model.ValidationResult;

/**
 * The Tamga API client: one blocking method per server endpoint.
 *
 * <p>Build one with {@link #builder(String)}, supplying the account id and an
 * {@link AuthTransport}. A client is immutable and thread-safe, and holds a connection pool, so
 * create one per application rather than one per call.
 *
 * <pre>{@code
 * TamgaClient client = TamgaClient.builder("acct-123")
 *     .auth(AuthTransport.licenseKey("LICENSE-KEY"))
 *     .build();
 *
 * ValidationResult result = client.validateByKey("LICENSE-KEY");
 * if (result.meta().code() == ValidationCode.EXPIRED) {
 *   // ...
 * }
 * }</pre>
 *
 * <p>Every method throws {@link TamgaApiException} for a non-2xx response and
 * {@code TamgaTransportException} when no response arrived at all. That distinction matters:
 * a transport failure says nothing about the license, whereas an API error does.
 *
 * <p>HTTP 429 is retried transparently for safe requests -- see {@link Transport}. Machine
 * creation is deliberately excluded, so a rate-limited activation surfaces rather than silently
 * burning a second seat.
 *
 * <p><b>Every endpoint is authenticated server-side</b>, and the default license-key transport
 * additionally requires the license's policy to permit license-key authentication -- see
 * {@link AuthTransport}. A policy left at its default answers {@code 401 LICENSE_NOT_ALLOWED} to
 * every call here.
 *
 * <p>Offline verification does not go through this class and needs no client at all -- see
 * {@link sh.tamga.sdk.checkout.LicenseFile}, {@link sh.tamga.sdk.checkout.MachineFile} and
 * {@link sh.tamga.sdk.proof.OfflineProofV3}.
 */
public final class TamgaClient {

  /** The production API host, used unless {@link Builder#host(String)} overrides it. */
  public static final String DEFAULT_HOST = "https://api.tamga.sh";

  /**
   * Default per-request timeout.
   *
   * <p>Deliberately longer than the server's own 30-second request timeout. Matching it exactly
   * makes the two race on any slow request, and the local timeout usually wins -- which throws
   * away the server's {@code 504} and, with it, the {@code X-Request-Id} that is the only handle
   * support has on a slow request.
   */
  static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(45);

  /**
   * The page size {@link #hasEntitlement} requests. This is the server's maximum, and it fetches a
   * single page -- see that method's note on the resulting limitation.
   */
  static final int ENTITLEMENT_LOOKUP_PAGE_SIZE = 100;

  /**
   * The {@code limit} sent when the caller does not choose one.
   *
   * <p>Not left to the server. Its own default is 25, these listings carry no {@code meta.page}
   * and no {@code links}, and the only end-of-list signal is a page shorter than a limit the
   * client already knows -- so accepting the server default silently truncated at 25 rows with no
   * cursor to continue from. Sending the server maximum explicitly makes the page-full test
   * meaningful again.
   */
  static final int DEFAULT_PAGE_SIZE = 100;

  private final Transport transport;
  private final EntitlementCache entitlementCache;

  private final String accountId;
  private final String productId;
  private final boolean licenseKeyAuth;
  private final String description;

  private TamgaClient(Transport transport, EntitlementCache entitlementCache, String accountId,
      String productId, boolean licenseKeyAuth, String description) {
    this.transport = transport;
    this.accountId = accountId;
    this.entitlementCache = entitlementCache;
    this.productId = productId;
    this.licenseKeyAuth = licenseKeyAuth;
    this.description = description;
  }

  /** Never prints a credential: only the account, host and auth scheme (itself redacted). */
  @Override
  public String toString() {
    return description;
  }

  /**
   * The scope a validation call actually sends: the caller's, with this client's product pin
   * filled in when the caller did not name a product. An explicit scope wins.
   */
  private Scope effectiveScope(Scope scope) {
    if (productId == null || (scope != null && scope.product() != null)) {
      return scope;
    }
    return (scope == null ? Scope.none() : scope).withProduct(productId);
  }

  /**
   * Defence in depth for a server that ignores {@code scope}, and fail-closed: when the caller
   * asked about a product (or policy), a reply whose {@code product_id} ({@code policy_id}) is
   * absent or different is not valid for it, whatever the server said. An absent id is treated
   * like a different one because "the reply does not say" is exactly what an old server, or a
   * stripped response, looks like. Applies to 2xx replies only; an error reply never gets here.
   */
  private static ValidationMeta assertScope(License license, ValidationMeta meta, Scope scope) {
    if (scope == null || meta == null) {
      return meta;
    }
    String product = license == null ? null : license.productId();
    if (scope.product() != null && !scope.product().equals(product)) {
      return ValidationMeta.of(meta.ts(), false,
          "The license does not belong to the product requested.",
          ValidationCode.PRODUCT_SCOPE_MISMATCH);
    }
    String policy = license == null ? null : license.policyId();
    if (scope.policy() != null && !scope.policy().equals(policy)) {
      return ValidationMeta.of(meta.ts(), false,
          "The license does not belong to the policy requested.",
          ValidationCode.POLICY_SCOPE_MISMATCH);
    }
    return meta;
  }

  /** Starts building a client for the given account id, which is always required. */
  public static Builder builder(String accountId) {
    return new Builder(accountId);
  }

  // ---------------------------------------------------------------- licenses

  /**
   * Validates a license by its raw key.
   *
   * <p>This endpoint takes no scope -- use {@link #validateById} for scoped validation.
   */
  public ValidationResult validateByKey(String key) {
    return validateByKey(key, null);
  }

  /**
   * As {@link #validateByKey(String)}, asserting a scope -- product, policy, user, environment,
   * entitlements or fingerprint -- as the server's own constraint.
   *
   * <p>A client built with {@link Builder#productId(String)} adds that product to the scope unless
   * this one names another. The answer is additionally checked here against the product and policy
   * ids the response carries, so a server that ignores {@code scope} (one that predates it) still
   * cannot pass off another product's license as valid: the verdict becomes {@code
   * PRODUCT_SCOPE_MISMATCH} or {@code POLICY_SCOPE_MISMATCH}. {@code version} and {@code checksum}
   * are dropped, as for {@link #validateById}.
   *
   * <p>When {@link Builder#responseSigning response signing} is configured the reply is verified
   * before it is returned.
   */
  public ValidationResult validateByKey(String key, Scope scope) {
    Scope effective = effectiveScope(scope);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("key", key);
    Map<String, Object> scopeMap = effective == null ? null : effective.toRequestMap();
    if (scopeMap != null && !scopeMap.isEmpty()) {
      body.put("scope", scopeMap);
    }
    JsonNode root = transport.postJsonVerified(
        Arrays.asList("licenses", "actions", "validate-key"), body);
    return checked(root, effective);
  }

  private static ValidationResult checked(JsonNode root, Scope effective) {
    License license = License.fromResourceNode(root.get("data"));
    ValidationMeta meta = assertScope(license, ValidationMeta.fromJson(root.get("meta")),
        effective);
    return new ValidationResult(license, meta);
  }

  /** Validates a license by id, optionally constrained by a {@link Scope}. */
  public ValidationResult validateById(String licenseId, ValidateOptions options) {
    ValidateOptions opts = options == null ? ValidateOptions.defaults() : options;
    Map<String, Object> meta = new LinkedHashMap<>();
    Scope scope = effectiveScope(opts.scope());
    // An unset scope is omitted entirely rather than sent as null: the server treats a present
    // key as a constraint to evaluate. The emptiness test is on the rendered map, not on
    // Scope.isEmpty(): a scope carrying only the two unsendable fields (version, checksum) renders
    // to nothing, and sending "scope": {} for it would be noise.
    Map<String, Object> scopeMap = scope == null ? null : scope.toRequestMap();
    if (scopeMap != null && !scopeMap.isEmpty()) {
      meta.put("scope", scopeMap);
    }
    // After the scope, so the bytes match the shared response-signature vectors exactly.
    meta.put("skip_touch", opts.skipTouch());
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("meta", meta);
    JsonNode root = transport.postJsonVerified(
        Arrays.asList("licenses", licenseId, "actions", "validate"), body);
    return checked(root, scope);
  }

  /**
   * Validates a license by id, returning only the verdict.
   *
   * <p>This is the one endpoint whose response is <b>flat</b>: there is no {@code data} envelope
   * and no license resource, just the four validation fields at the top level.
   *
   * <p><b>This call is not product-bound.</b> It cannot carry a {@code scope}, and its flat reply
   * has no {@code product_id} for the client-side scope assertion to check, so a product pin set
   * with {@link Builder#productId(String)} has no effect on it. A client with a product pin, or
   * any explicit scope, must use {@link #validateById}, which sends the scope and checks the
   * answer. When response signing is configured the reply's signature is still verified.
   *
   * <p><b>This does touch the license.</b> It writes {@code last_validated_at} -- unless the
   * request carries an {@code Origin} header, in which case the server skips the write entirely.
   * The response is byte-identical either way, so a caller cannot tell which happened. That
   * matters because a license with no machines and no {@code last_validated_at} reports
   * {@code INACTIVE}, and the check-in-overdue worker measures from the same column: behind a
   * proxy that adds {@code Origin}, this endpoint can never move either. This SDK never sets
   * {@code Origin} itself. For a genuinely side-effect-free check use
   * {@link #validateById} with {@link ValidateOptions#withSkipTouch}, which is honoured
   * unconditionally.
   */
  public ValidationMeta quickValidate(String licenseId) {
    JsonNode root = transport.getJsonVerified(
        Arrays.asList("licenses", licenseId, "actions", "validate"), null);
    return ValidationMeta.fromJson(root);
  }

  /**
   * Checks a license in.
   *
   * <p>Gate this on the policy's {@code requireCheckIn} rather than calling it unconditionally and
   * catching {@link TamgaApiException.CheckInNotRequiredException}.
   */
  public License checkIn(String licenseId) {
    JsonNode root =
        transport.postJson(Arrays.asList("licenses", licenseId, "actions", "check-in"), null);
    return License.fromResourceNode(root.get("data"));
  }

  /**
   * Fetches a license by id.
   *
   * <p>Read-only: unlike {@link #quickValidate}, this touches nothing and returns no verdict. Use
   * it to read the stored fields -- {@code expiry}, {@code status}, {@code machinesCount},
   * {@code maxMachines} -- without asking the server to judge them.
   *
   * <p><b>Do not treat what comes back as scoped to the caller.</b> This route authorises on the
   * {@code license.read} permission alone and never checks that a license-key credential is asking
   * about its own license, so a key that can call this at all can read <em>every</em> license in
   * the account, including each one's {@code key} attribute in plain text. That is a server-side
   * gap, reported upstream; no client can close it. It is documented here so nobody builds a
   * "read your own license" feature on this route and describes it as isolated -- it is not.
   */
  public License getLicense(String licenseId) {
    JsonNode root = transport.getJson(Arrays.asList("licenses", licenseId), null);
    return License.fromResourceNode(root.get("data"));
  }

  // ---------------------------------------------------------------- policies

  /**
   * Fetches the policy a license runs under.
   *
   * <p><b>This, not {@link #getPolicy}, is the policy read an embedded client can perform.</b> The
   * route is authorised as a license read ({@code license.read}), which the license-key credential
   * this SDK defaults to does hold. {@link #getPolicy} wants {@code policy.read}, which it does
   * not.
   *
   * <p>The main reason to call it is {@link Policy#effectiveHeartbeatWindow()}: it is the only
   * dependable way to learn the heartbeat window a machine will be measured against, and
   * {@link HeartbeatScheduler.Builder#policy(Policy)} sizes the ping interval directly from it.
   *
   * <p>{@code max_memory} and {@code max_disk} are absent from every policy response the server
   * serialises, so {@link Policy} does not model them -- those two limits are observable only
   * after the fact, as {@link ValidationCode#TOO_MUCH_MEMORY} or
   * {@link ValidationCode#TOO_MUCH_DISK} from a validation.
   */
  public Policy getLicensePolicy(String licenseId) {
    JsonNode root = transport.getJson(Arrays.asList("licenses", licenseId, "policy"), null);
    return Policy.fromResourceNode(root.get("data"));
  }

  /**
   * Fetches a policy by id.
   *
   * <p><b>A license-key credential cannot call this.</b> The route requires the {@code policy.read}
   * permission, which is not in a license token's set, so
   * {@link AuthTransport#licenseKey(String)} answers {@code 403}
   * ({@link TamgaApiException.ForbiddenException}) here however well-formed the request is. It is
   * exposed for callers holding an admin, developer, product or environment token. Anything
   * running under a license key wants {@link #getLicensePolicy} instead, which reaches the same
   * resource through a route it is allowed to use.
   */
  public Policy getPolicy(String policyId) {
    JsonNode root = transport.getJson(Arrays.asList("policies", policyId), null);
    return Policy.fromResourceNode(root.get("data"));
  }

  // ---------------------------------------------------------------- checkout

  /**
   * Downloads an offline {@code .lic} certificate and returns its PEM text.
   *
   * <p>Verify the result with {@link sh.tamga.sdk.checkout.LicenseFile}, which needs no network
   * access.
   */
  public String checkOutLicense(String licenseId, CheckOutOptions options) {
    return checkOut(Arrays.asList("licenses", licenseId, "actions", "check-out"), options);
  }

  /**
   * Downloads an offline {@code .machine} certificate and returns its PEM text.
   *
   * <p>Verify the result with {@link sh.tamga.sdk.checkout.MachineFile}. Every file is signed with
   * the account's ML-DSA-87 key, whatever the license's own settings.
   */
  public String checkOutMachine(String machineId, CheckOutOptions options) {
    return checkOut(Arrays.asList("machines", machineId, "actions", "check-out"), options);
  }

  private String checkOut(List<String> segments, CheckOutOptions options) {
    CheckOutOptions opts = options == null ? CheckOutOptions.defaults() : options;
    // Under a license key the server refuses a plain file, and a plain file is readable by anyone
    // holding it -- so encrypt unless the caller said otherwise. A vendor token keeps plain.
    boolean encrypt = opts.isEncryptExplicit() ? opts.encrypt() : licenseKeyAuth;
    if (opts.usingPost()) {
      Map<String, Object> meta = new LinkedHashMap<>();
      meta.put("encrypt", encrypt);
      meta.put("ttl", opts.ttl());
      Map<String, Object> body = new LinkedHashMap<>();
      body.put("meta", meta);
      JsonNode root = transport.postJson(segments, body);
      JsonNode certificate = root.path("data").path("attributes").get("certificate");
      return certificate == null || certificate.isNull() ? "" : certificate.asText();
    }
    Map<String, String> query = new LinkedHashMap<>();
    query.put("encrypt", Boolean.toString(encrypt));
    if (opts.ttl() != null) {
      query.put("ttl", Integer.toString(opts.ttl()));
    }
    return transport.getText(segments, query);
  }

  // ----------------------------------------------------------- signing keys

  /**
   * Lists the account's published ML-DSA-87 signing keys, current and retired.
   *
   * <p>This is what makes a key rotation survivable offline. An offline {@code .lic} or {@code
   * .machine} file names the key that signed it in its {@code kid} claim, and a client holding a
   * file issued before the last rotation needs that key -- see {@link SigningKeySet}. Retired keys
   * are included by design; that is the point of the route.
   *
   * <p><b>A license-key credential cannot call this.</b> The route requires the {@code
   * account.read} permission, which is not in the {@code LicenseToken} permission set, so
   * {@link AuthTransport#licenseKey(String)} answers {@code 403}
   * ({@link TamgaApiException.ForbiddenException}) here however well-formed the request is. Unlike
   * {@link #getPolicy} and {@link #getLicensePolicy} there is no second route reaching the same
   * resource under a permission a license key does hold.
   *
   * <p>That is not fatal to offline verification, and building a product around this call would be
   * the mistake: an offline verifier's keys are compiled into its build with {@link
   * SigningKeySet#ofPublicKeys}, fetched by <em>your</em> build step or a backend of your own that
   * holds an admin token, never by the installed application. <b>An offline verifier that only
   * works while it has a network is not offline.</b>
   *
   * <p><b>Trust anchor.</b> A key set fetched at runtime is only trustworthy in a backend the
   * vendor controls. An application installed on a customer's machine or site must verify only
   * against keys compiled into its build ({@link SigningKeySet#ofPublicKeys}), and must never merge
   * fetched keys into that set: merging lets a rogue host, a TLS-intercepting proxy or an edited
   * config inject the attacker's own key and sign any license. Handle rotation by shipping the new
   * public key in a release <em>before</em> rotating, and keep retired keys in the set. This
   * method exists for vendor tooling and backends.
   *
   * <p>Every account publishes its active key from creation, and rotation retires rather than
   * deletes, so the list is never empty for an account that exists.
   *
   * <p>Only public halves come back: the server's own row type has no field for a private key, so
   * one cannot leak through this route.
   *
   * @return the keys newest first, as the server orders them; never null.
   */
  public List<SigningKey> listSigningKeys() {
    JsonNode root = transport.getJson(Collections.singletonList("signing-keys"), null);
    List<SigningKey> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      SigningKey key = SigningKey.fromResourceNode(node);
      if (key != null) {
        items.add(key);
      }
    }
    return Collections.unmodifiableList(items);
  }

  /**
   * Fetches the account's signing keys and indexes them for offline verification -- {@link
   * SigningKeySet#of}{@code (}{@link #listSigningKeys()}{@code )}.
   *
   * <p>For a vendor backend: one call, cacheable for the life of the process, whose result can be
   * passed to {@link sh.tamga.sdk.checkout.LicenseFile#verifyWithClaims(SigningKeySet, String,
   * long)} or its machine-file counterpart. Every caveat on {@link #listSigningKeys()} applies, in
   * particular that a license-key credential is refused with {@code 403}.
   *
   * <p><b>Do not call this from an application installed on a customer's machine or site, and do
   * not merge its result into the keys that application trusts.</b> Verify against keys compiled
   * into the build instead: a key set fetched at runtime is only as trustworthy as the host that
   * answered, and a rogue host, a TLS-intercepting proxy or an edited config would hand back the
   * attacker's own key and let them sign any license. Rotation is handled by shipping the new
   * public key in a release before rotating, and keeping retired keys in the set.
   *
   * <p>Unusable rows -- another algorithm, a key that is not an ML-DSA-87 SPKI -- are skipped
   * rather than failing the whole set; {@link SigningKeySet#skippedKeyIds()} names them.
   */
  public SigningKeySet signingKeySet() {
    return SigningKeySet.of(listSigningKeys());
  }

  // ---------------------------------------------------------------- machines

  /**
   * Registers a machine against a license.
   *
   * <p><b>Policy limits are checked here</b>, through the policy's overage strategy: a strict
   * policy rejects with {@code 422} and one of
   * {@link TamgaApiException.MachineLimitExceededException},
   * {@link TamgaApiException.CoreLimitExceededException},
   * {@link TamgaApiException.MemoryLimitExceededException} or
   * {@link TamgaApiException.DiskLimitExceededException}, while a permissive one
   * ({@code ALLOW_ACCESS}, {@code ALLOW_1_25X_OVERAGE}) creates the row and leaves the limit to
   * surface at validation. Uniqueness is checked before all of them, so re-sending a fingerprint
   * that is already activated answers {@code 409 FINGERPRINT_TAKEN} rather than a limit error.
   *
   * <p>Prefer {@link #activateMachine}, which reports both limit paths as one outcome.
   *
   * <p>{@code memory} and {@code disk} on {@link CreateMachineOptions} are <b>megabytes</b>.
   */
  public Machine createMachine(CreateMachineOptions options) {
    JsonNode root = transport.postJson(Collections.singletonList("machines"),
        options.toRequestBody());
    return Machine.fromResourceNode(root.get("data"));
  }

  /**
   * Deletes a machine, freeing its seat.
   *
   * <p>With a licence-key credential this is a seat handback, and a policy's {@code
   * max_transfers_per_year} can refuse it: a {@link TamgaApiException} whose {@code code()} is
   * {@code TRANSFER_LIMIT_EXCEEDED} (HTTP 422). The failure is not caught here; the seat stays in
   * use.
   */
  public void deleteMachine(String machineId) {
    transport.deleteNoContent(Arrays.asList("machines", machineId));
  }

  /**
   * Fetches a machine by id.
   *
   * <p><b>This is a read, and that is what makes it different from a ping.</b> The server resolves
   * it through a query that joins {@code policies}, so two fields carry their true values here and
   * only here among the routes an embedded client calls on a timer:
   *
   * <ul>
   *   <li>{@link Machine#heartbeatStatus()} can genuinely report {@link HeartbeatStatus#DEAD}. A
   *       ping cannot: it writes {@code last_heartbeat_at = NOW()} and then derives the status
   *       from that same timestamp, so it always answers {@code ALIVE} or {@code RESURRECTED}.
   *       This route measures against a timestamp nothing just reset.
   *   <li>{@link Machine#nextHeartbeatAt()} is computed against the policy's real heartbeat window
   *       rather than the 600-second fallback the bare-write routes report.
   * </ul>
   *
   * <p>A {@code DEAD} reading still does not mean the row was culled -- the status is derived from
   * the timestamp alone and never consults {@code require_heartbeat}, which defaults to false and
   * is what the cull job requires. Keep pinging; the only row-is-gone signal is a {@code 404} from
   * the ping itself.
   *
   * <p><b>Not scoped to the caller's own license.</b> No machine route applies a license-scope
   * check, so a credential holding {@code machine.read} reads any machine in the account. The
   * resource carries no license id either, so a machine read this way cannot be attributed to a
   * license from its own fields.
   */
  public Machine getMachine(String machineId) {
    JsonNode root = transport.getJson(Arrays.asList("machines", machineId), null);
    return Machine.fromResourceNode(root.get("data"));
  }

  /**
   * Lists the account's machines, one <b>offset</b>-paginated page at a time.
   *
   * <p>The one listing in this SDK that pages this way. It takes {@code page[number]} and
   * {@code page[size]} and answers with a {@code meta.page} block, so
   * {@link OffsetPage#hasNextPage()} is the server's own answer rather than the "was the page
   * full?" guess the keyset listings force. {@link #listComponents} and
   * {@link #listMachineProcesses} are keyset and return {@link Page}; do not interchange them.
   *
   * <p><b>The filters do not include the fingerprint itself</b> (only its server-rated strength,
   * {@link MachineListOptions#fingerprintStrengths}). {@code filter[q]} is a substring match
   * across name, hostname and fingerprint, which narrows a search but never identifies one machine
   * -- use {@link #findMachineByFingerprint} when an exact match is what is wanted.
   */
  public OffsetPage<Machine> listMachines(MachineListOptions options) {
    MachineListOptions opts = options == null ? MachineListOptions.defaults() : options;
    int size = opts.pageSize() > 0 ? opts.pageSize() : DEFAULT_PAGE_SIZE;
    JsonNode root =
        transport.getJson(Collections.singletonList("machines"), opts.toQuery(size));
    List<Machine> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      items.add(Machine.fromResourceNode(node));
    }
    return OffsetPage.fromMetaNode(items, root.get("meta"));
  }

  /**
   * Finds the machine registered under an exact fingerprint, or {@code null} if there is none.
   *
   * <p>Composed rather than an endpoint, because the server has no fingerprint filter. It sends
   * the fingerprint as {@code filter[q]} -- a case-insensitive substring match over name, hostname
   * and fingerprint -- narrowed by {@code filter[license]} when a license id is supplied, and then
   * <b>compares {@link Machine#fingerprint()} exactly</b> on the rows that come back. That second
   * step is not optional: {@code filter[q]} would also match a machine whose <em>hostname</em>
   * merely contains the fingerprint, and a substring hit is not the same machine.
   *
   * <p>Reads one page at the server's maximum size. A fingerprint is unique within its policy's
   * uniqueness scope, so a matching row is on the first page unless more than 100 other machines
   * happen to contain the same substring -- in which case this reports {@code null} rather than
   * paging on, and a caller who needs certainty there should walk {@link #listMachines} itself.
   *
   * @param fingerprint the exact fingerprint to look for; {@code null} or empty returns
   *     {@code null} without a request
   * @param licenseId narrows the search to one license, or {@code null} to search the account
   * @return the matching machine, or {@code null} when no row carries that exact fingerprint
   */
  public Machine findMachineByFingerprint(String fingerprint, String licenseId) {
    if (fingerprint == null || fingerprint.isEmpty()) {
      return null;
    }
    MachineListOptions options = MachineListOptions.defaults()
        .search(fingerprint)
        .size(DEFAULT_PAGE_SIZE);
    if (licenseId != null && !licenseId.isEmpty()) {
      options = options.licenseId(licenseId);
    }
    for (Machine machine : listMachines(options).items()) {
      if (machine != null && fingerprint.equals(machine.fingerprint())) {
        return machine;
      }
    }
    return null;
  }

  /**
   * Updates a machine's mutable attributes.
   *
   * <p><b>Absent means "leave alone", so this cannot clear a field.</b> The server merges with
   * {@code COALESCE}, so a field the request omits keeps its stored value -- and so does a field
   * sent explicitly as {@code null}. {@link UpdateMachineOptions} omits anything the caller did not
   * set, which makes the partial update work but leaves no way to null a column back out through
   * this route.
   *
   * <p>{@code fingerprint} is not updatable, deliberately: it is the machine's identity and the
   * thing uniqueness is enforced on. Neither are the license, policy, owner or group relationships.
   *
   * <p>{@code memory} and {@code disk} are <b>megabytes</b>, exactly as on
   * {@link CreateMachineOptions}.
   *
   * <p><b>This is a write whose response can still report {@link HeartbeatStatus#DEAD}</b>, which
   * makes it the exception to the otherwise reliable rule that a write never can. The rule holds
   * because a write normally sets {@code last_heartbeat_at} and then derives the status from the
   * timestamp it just wrote; this update touches neither, so the status is measured against a
   * clock nothing reset. Its {@code UPDATE ... RETURNING} also does not join {@code policies}, so
   * the {@link Machine#nextHeartbeatAt()} that comes back is computed against the 600-second
   * fallback rather than the policy window -- treat a machine from this route as unusable for
   * sizing a heartbeat interval.
   *
   * <p><b>Not scoped to the caller's own license.</b> The server authorises this on the
   * {@code machine.update} permission alone and applies no license-scope check to any machine
   * route, so a credential that can call this can update any machine in the account. That is a
   * server-side gap, reported upstream; do not build on the assumption that it is confined.
   */
  public Machine updateMachine(String machineId, UpdateMachineOptions options) {
    UpdateMachineOptions opts = options == null ? UpdateMachineOptions.none() : options;
    JsonNode root =
        transport.patchJson(Arrays.asList("machines", machineId), opts.toRequestBody());
    return Machine.fromResourceNode(root.get("data"));
  }

  /**
   * Registers a machine and validates the license in one step, reporting an over-limit license as
   * one outcome however the server chose to report it.
   *
   * <p>This is a composite, not a single endpoint: create, then validate, then delete on any
   * verdict but {@code VALID}. <b>Both halves of that are load-bearing</b>, because the server
   * enforces limits twice and which one fires depends on the policy:
   *
   * <ul>
   *   <li>Creation runs the machine/core/memory/disk checks through the policy's overage strategy.
   *       A strict policy rejects the create with {@code 422 MACHINE_LIMIT_EXCEEDED} and friends;
   *       nothing was created, so nothing is rolled back.
   *   <li>Under a permissive strategy ({@code ALLOW_ACCESS}, {@code ALLOW_1_25X_OVERAGE}) that
   *       same check passes and the limit appears only in the validate verdict. The machine row
   *       exists at that point and is deleted, or it would go on consuming a seat.
   * </ul>
   *
   * <p>Either way the caller gets {@link TamgaMachineOverLimitException} carrying a validation
   * code, so the two vocabularies never reach product code. {@code rolledBack()} on the exception
   * says which path ran.
   *
   * <p>If the validation call itself fails, the machine is <b>not</b> deleted: a network blip is
   * not a verdict about the license, and deleting on one destroys a seat the license may well be
   * entitled to. It is handed back on {@link TamgaActivationValidationException} so the caller can
   * retry validation or delete it. This matches {@code tamga-go}.
   *
   * @throws TamgaMachineOverLimitException if the license is over a policy limit, whether the
   *     server said so at creation or at validation. No machine row survives in either case; the
   *     exception carries the validation meta so the caller can tell which limit was exceeded.
   * @throws TamgaActivationRejectedException if the validation verdict is anything but {@code
   *     VALID} and not an over-limit code -- suspended, expired, another product or policy, a
   *     missing entitlement. The machine is deleted first.
   * @throws TamgaActivationRollbackFailedException if the verdict refused the activation and the
   *     delete of the machine also failed; it carries both, and the machine that may still hold a
   *     seat.
   * @throws TamgaActivationValidationException if the validation call itself failed. The machine
   *     still exists and is carried on the exception.
   */
  public ActivationResult activateMachine(CreateMachineOptions options, Scope scope) {
    return activateMachine(options, scope, ActivationOptions.defaults());
  }

  /**
   * Registers a machine and validates the license, with control over what happens when the
   * fingerprint is already taken.
   *
   * <p>Identical to {@link #activateMachine(CreateMachineOptions, Scope)} when passed
   * {@link ActivationOptions#defaults()}. With
   * {@link ActivationOptions#reuseTakenFingerprint(boolean) reuseTakenFingerprint(true)} a
   * {@code 409 FINGERPRINT_TAKEN} stops being a dead end: the machine already registered under
   * that fingerprint on this license is fetched and validated in place of a newly created one,
   * which makes re-activation idempotent.
   *
   * <p>That conflict is not an edge case. A fingerprint is stable by design, so an application
   * that activates on every launch gets a 409 on every launch after the first -- the server treats
   * re-registration as a conflict deliberately, and without this the caller is left holding an
   * error where it wanted a machine id.
   *
   * <p><b>A reused machine is never rolled back.</b> If validation reports an over-limit verdict
   * the pre-existing row stays: it predates this call and its seat is not this activation's to
   * release. {@link TamgaMachineOverLimitException#rolledBack()} is {@code false} in that case, and
   * unlike the create-time refusal a machine row does still exist -- see that method.
   *
   * @param options the machine to register
   * @param scope the validation scope, or {@code null} for none
   * @param activationOptions how to handle an already-registered fingerprint; {@code null} means
   *     {@link ActivationOptions#defaults()}
   * @throws TamgaMachineOverLimitException if the license is over a policy limit
   * @throws TamgaActivationValidationException if the validation call itself failed
   */
  public ActivationResult activateMachine(CreateMachineOptions options, Scope scope,
      ActivationOptions activationOptions) {
    ActivationOptions activationOpts =
        activationOptions == null ? ActivationOptions.defaults() : activationOptions;
    // A fingerprint the vendor chose rather than the SDK detected is described as "custom", so the
    // server can tell the two apart. Done before any request: a caller whose own metadata already
    // holds the reserved key must find out without a machine row having been created.
    CreateMachineOptions described = options.describedForActivation();
    Machine machine;
    boolean reused = false;
    try {
      machine = createMachine(described);
    } catch (TamgaApiException e) {
      // A create-time limit rejection is the same product event as an over-limit validate verdict,
      // so it is translated rather than passed through -- otherwise the caller has to handle two
      // sets of names for one condition, and which one they see depends on a policy setting they
      // do not control. Anything else (auth, transport) is not a limit and is rethrown untouched.
      ValidationCode limit = ValidationCode.fromMachineLimitErrorCode(e.code());
      if (limit == null) {
        Machine existing = recoverTakenFingerprint(options, activationOpts, e);
        if (existing == null) {
          throw e;
        }
        machine = existing;
        reused = true;
      } else {
        throw new TamgaMachineOverLimitException(
            ValidationMeta.of(Instant.now(), false, e.error() == null ? null : e.error().detail(),
                limit),
            false, e);
      }
    }
    ValidationResult validation;
    try {
      // validateById merges the client's product pin itself.
      validation = validateById(options.licenseId(), ValidateOptions.defaults().withScope(scope));
    } catch (RuntimeException e) {
      // Deliberately NOT rolled back. Whether the machine is permitted is unknown, and a transient
      // failure is not grounds to destroy a seat the license may be entitled to. The machine goes
      // back to the caller on the exception, which is what makes not deleting it safe.
      throw new TamgaActivationValidationException(machine, e);
    }

    ValidationMeta meta = validation.meta();
    if (isActivationVerdictOk(meta)) {
      return new ActivationResult(machine, meta);
    }
    // Any verdict short of VALID refuses the activation, not only the five over-limit codes: a
    // machine registered under a suspended, expired or other-product license holds a seat it was
    // never entitled to, and handing it back as a success is what "fail open" means here.
    boolean limit = meta != null && meta.code() != null && meta.code().overLimit();
    if (reused) {
      // Not ours to delete. The row was there before this call, and destroying a machine the
      // customer already licensed because of a verdict about the license would free a seat at the
      // wrong machine's expense.
      if (limit) {
        throw new TamgaMachineOverLimitException(meta, false, null);
      }
      throw new TamgaActivationRejectedException(meta, machine, false);
    }
    RuntimeException rollbackFailure = rollBack(machine);
    if (rollbackFailure != null) {
      throw new TamgaActivationRollbackFailedException(meta, machine, rollbackFailure);
    }
    if (limit) {
      throw new TamgaMachineOverLimitException(meta);
    }
    throw new TamgaActivationRejectedException(meta, machine, true);
  }

  /**
   * Registers a machine under a fingerprint detected from its hardware.
   *
   * <p>Shorthand for {@code activateMachine(CreateMachineOptions.of(fingerprint, licenseId),
   * scope)}: the activation also tells the server how the fingerprint was made, as
   * {@code metadata.fingerprint}. See {@link #activateMachine(CreateMachineOptions, Scope)} for
   * what it throws.
   *
   * @param fingerprint a fingerprint from {@link #detectFingerprint()} or a {@link Detector}
   * @param licenseId the license to register the machine against
   * @param scope the validation scope, or {@code null} for none
   * @return the registered machine and the validation verdict
   */
  public ActivationResult activateMachine(HardwareFingerprint fingerprint, String licenseId,
      Scope scope) {
    return activateMachine(CreateMachineOptions.of(fingerprint, licenseId), scope);
  }

  /**
   * Starts a hardware-fingerprint detector namespaced by this client's account.
   *
   * <p>Use it to pin a source or opt in to OS-install ids; {@link #detectFingerprint()} is the
   * shorthand for the defaults.
   *
   * @return a detector with the default source order
   * @throws sh.tamga.sdk.fingerprint.InvalidNamespaceException if this client's account id is a
   *     slug rather than the account UUID. A slug is refused so one application using the slug and
   *     another using the UUID cannot split one machine into two seats; pass the UUID to
   *     {@link HardwareFingerprints#detector(java.util.UUID)} instead.
   */
  public Detector fingerprintDetector() {
    return HardwareFingerprints.detector(accountId);
  }

  /**
   * Detects this machine's hardware fingerprint with the default source order.
   *
   * <p>A blocking call of a few milliseconds that reads local files or makes local OS calls; it
   * makes no network request. Do not call it from a UI thread or an event loop.
   *
   * @return the detected fingerprint
   * @throws sh.tamga.sdk.fingerprint.NoUsableSourceException if no source is usable
   * @throws sh.tamga.sdk.fingerprint.InvalidNamespaceException if the account id is a slug
   */
  public HardwareFingerprint detectFingerprint() {
    return fingerprintDetector().detect();
  }

  /**
   * Reports whether a validation verdict clears an activation: {@code valid} with code {@code
   * VALID}. {@code HEARTBEAT_NOT_STARTED} is the one other code that does -- a machine that was
   * created a moment ago cannot have pinged yet, so a policy that requires heartbeats says so for
   * every first activation, and refusing it would make such a policy impossible to activate.
   */
  private static boolean isActivationVerdictOk(ValidationMeta meta) {
    if (meta == null || meta.code() == null) {
      return false;
    }
    if (meta.code() == ValidationCode.HEARTBEAT_NOT_STARTED) {
      return true;
    }
    return meta.valid() && meta.code() == ValidationCode.VALID;
  }

  /**
   * Resolves a {@code 409 FINGERPRINT_TAKEN} to the machine that already holds the fingerprint, or
   * {@code null} when that is not what happened or the row cannot be found on this license.
   *
   * <p>Deliberately narrow. It fires only on that one error code and only when the caller opted
   * in. The fallback search below additionally only accepts a machine the {@code filter[license]}
   * narrowing proves belongs to the license being activated against -- a machine resource carries
   * no license id of its own, so a row found any other way could not be shown to be the right one.
   *
   * <p>Since the API patch a same-license conflict names the existing machine in
   * {@code meta.machineId}; that is read first with one {@link #getMachine}, and the
   * {@code filter[license]}-narrowed search is the fallback for a conflict without {@code meta}.
   *
   * <p><b>{@link #getMachine} is not scoped to the caller's license</b> (see its Javadoc): any
   * credential with {@code machine.read} can fetch any machine in the account, so a row it returns
   * is an optimization hint, never a trust boundary. The fast path therefore accepts it only when
   * {@link Machine#fingerprint()} matches the fingerprint being activated exactly -- the same
   * guard {@link #findMachineByFingerprint} applies -- and falls through to that license-scoped
   * search on any mismatch, exactly as it already does when {@code meta} names no machine at all.
   */
  private Machine recoverTakenFingerprint(CreateMachineOptions options, ActivationOptions opts,
      TamgaApiException failure) {
    if (!opts.reusesTakenFingerprint()
        || !(failure instanceof TamgaApiException.FingerprintTakenException)) {
      return null;
    }
    // Fast path: a same-license conflict names the machine, so one read replaces the search. The
    // server sends meta.machineId only for the requested license, so the row is ours to adopt --
    // but only once its fingerprint is confirmed, since getMachine itself proves nothing about
    // license ownership.
    String namedId = ((TamgaApiException.FingerprintTakenException) failure).existingMachineId();
    if (namedId != null) {
      try {
        Machine named = getMachine(namedId);
        if (named != null && options.fingerprint().equals(named.fingerprint())) {
          return named;
        }
      } catch (TamgaApiException.NotFoundException gone) {
        // Deleted between the conflict and this read. The search below finds nothing and the
        // caller rethrows the conflict -- never this 404.
      }
    }
    return findMachineByFingerprint(options.fingerprint(), options.licenseId());
  }

  /**
   * Deletes a machine during activation rollback and returns the failure, if any.
   *
   * <p>The caller is already throwing a verdict, so a failed delete cannot replace it -- but it
   * must not vanish either: an orphaned row keeps counting against the license's seats. The
   * failure is handed back to be carried on the exception that reports the verdict.
   */
  private RuntimeException rollBack(Machine machine) {
    if (machine == null || machine.id() == null) {
      return null;
    }
    try {
      deleteMachine(machine.id());
      return null;
    } catch (RuntimeException e) {
      return e;
    }
  }

  /**
   * Sends a heartbeat ping for a machine.
   *
   * <p>The server's heartbeat window is the policy's {@code heartbeat_duration} when that field is
   * set, and 600 seconds only when it is null. Use {@link HeartbeatScheduler} rather than driving
   * this by hand -- but note its default interval is derived from the 600s fallback, so on a
   * policy with a shorter window the caller must set the interval explicitly.
   */
  public Machine pingHeartbeat(String machineId) {
    JsonNode root = transport.postJson(
        Arrays.asList("machines", machineId, "actions", "ping-heartbeat"), null);
    return Machine.fromResourceNode(root.get("data"));
  }

  /**
   * {@link #pingHeartbeat} carrying the heartbeat sequence: sends the stored value and this
   * process's boot nonce, and stores the value the server returns before this call returns.
   *
   * @param machineId the machine to ping
   * @param sequence {@link InstallationIdentity#heartbeatSequence()}
   * @return the machine and the server's verdict on the sequence
   * @throws sh.tamga.sdk.error.TamgaInstallationIdentityException when the stored identity cannot
   *     be read or written
   */
  public HeartbeatPing pingHeartbeatWithSequence(String machineId, HeartbeatSequence sequence) {
    return pingHeartbeatWithSequence(machineId, sequence, new AtomicBoolean());
  }

  /** As the public method; {@code answered} is set once the server has answered the ping. */
  HeartbeatPing pingHeartbeatWithSequence(String machineId, HeartbeatSequence sequence,
      AtomicBoolean answered) {
    if (sequence == null) {
      throw new NullPointerException("sequence");
    }
    // Queues this object's pings ahead of the store's lock, which not every backend can queue on.
    ReentrantLock gate = sequence.gate();
    gate.lock();
    try {
      InstallationIdentity identity = sequence.identity();
      return identity.locked(() -> pingLocked(machineId, identity, answered));
    } finally {
      gate.unlock();
    }
  }

  private HeartbeatPing pingLocked(String machineId, InstallationIdentity identity,
      AtomicBoolean answered) {
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put("sequence", identity.sequenceFor(machineId));
    meta.put("boot", HeartbeatSequence.BOOT);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("meta", meta);
    JsonNode root = transport.postJson(
        Arrays.asList("machines", machineId, "actions", "ping-heartbeat"), body);
    answered.set(true);
    Machine machine = Machine.fromResourceNode(root.get("data"));
    JsonNode answer = root.path("meta");
    String next = answer.path("sequence").textValue();
    if (next != null) {
      identity.saveSequence(machineId, next);
    }
    String status = answer.path("sequence_status").textValue();
    return new HeartbeatPing(machine,
        status == null ? null : HeartbeatSequenceStatus.of(status));
  }

  /**
   * Resets a machine's heartbeat, returning it to the not-started state.
   *
   * <p><b>Always {@code 403} for a license-key credential.</b> The server gates this on role, not
   * on permission: only an admin, developer, product or environment token may call it, and
   * {@link AuthTransport#licenseKey} is none of those. Worth knowing because this is the only
   * server-side way to unstick a machine whose heartbeat job is wedged -- an embedded client
   * cannot perform that recovery itself and should surface it as an operator task.
   */
  public Machine resetHeartbeat(String machineId) {
    JsonNode root = transport.postJson(
        Arrays.asList("machines", machineId, "actions", "reset-heartbeat"), null);
    return Machine.fromResourceNode(root.get("data"));
  }

  /**
   * Generates a signed offline proof for a machine over the supplied dataset.
   *
   * <p>Verify it later with {@code sh.tamga.sdk.proof.OfflineProofV3} against the same dataset. The
   * proof is {@code v3.<payload>.<signature>}; the dataset is echoed inside the signed payload.
   *
   * <p><b>Always {@code 403} for a license-key credential</b>, the same role gate as
   * {@link #resetHeartbeat} -- and it holds even though that credential carries the
   * {@code machine.proofs.generate} permission. Proofs have to be minted by a back-office
   * credential and shipped to the client.
   */
  public OfflineProofResult generateOfflineProof(String machineId, Map<String, Object> dataset) {
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put("dataset", dataset == null ? new LinkedHashMap<String, Object>() : dataset);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("meta", meta);
    JsonNode root = transport.postJson(
        Arrays.asList("machines", machineId, "actions", "generate-offline-proof"), body);
    JsonNode proof = root.path("meta").get("proof");
    return new OfflineProofResult(Machine.fromResourceNode(root.get("data")),
        proof == null || proof.isNull() ? null : proof.asText());
  }

  // ------------------------------------------------- components and processes

  /** Registers a component against a machine. */
  public Component createComponent(CreateComponentOptions options) {
    JsonNode root = transport.postJson(Collections.singletonList("components"),
        options.toRequestBody());
    return Component.fromResourceNode(root.get("data"));
  }

  /** Lists a machine's components, one keyset-paginated page at a time. */
  public Page<Component> listComponents(String machineId, ListOptions options) {
    ListOptions opts = options == null ? ListOptions.defaults() : options;
    JsonNode root = transport.getJson(Arrays.asList("machines", machineId, "components"),
        pageQuery(opts));
    List<Component> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      items.add(Component.fromResourceNode(node));
    }
    return new Page<>(synthesizeCursor(items.size(), opts, lastId(root)), items);
  }

  /**
   * Lists a machine's processes, one keyset-paginated page at a time.
   *
   * <p>Keyset, like {@link #listComponents} and unlike {@link #listMachines}: this route takes
   * {@code limit} and {@code page[after]}, sends no {@code meta.page}, and the next cursor is
   * synthesized from the last row's id when a full page came back.
   *
   * <p>Pair it with {@link #deleteProcess} to find the rows nothing is reaping: a machine whose
   * process list keeps growing across runs is one whose application never disposed of its
   * registrations.
   */
  public Page<Process> listMachineProcesses(String machineId, ListOptions options) {
    ListOptions opts = options == null ? ListOptions.defaults() : options;
    JsonNode root = transport.getJson(Arrays.asList("machines", machineId, "processes"),
        pageQuery(opts));
    List<Process> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      items.add(Process.fromResourceNode(node));
    }
    return new Page<>(synthesizeCursor(items.size(), opts, lastId(root)), items);
  }

  /** Registers a running process against a machine. */
  public Process createProcess(CreateProcessOptions options) {
    JsonNode root = transport.postJson(Collections.singletonList("processes"),
        options.toRequestBody());
    return Process.fromResourceNode(root.get("data"));
  }

  /**
   * Sends a heartbeat ping for a process.
   *
   * <p>The process window is a hardcoded 30 seconds with no resurrection grace: a dead process row
   * is deleted outright. Use {@link ProcessHeartbeatScheduler} rather than driving this by hand.
   */
  public Process pingProcess(String processId) {
    JsonNode root =
        transport.postJson(Arrays.asList("processes", processId, "actions", "ping"), null);
    return Process.fromResourceNode(root.get("data"));
  }

  /**
   * Deletes a process registration.
   *
   * <p><b>Call this.</b> The server's own reaper for expired process rows is not wired up, so
   * nothing removes them on its own: a row created by {@link #createProcess} outlives the process
   * it describes and goes on counting against the license's {@code TOO_MANY_PROCESSES} limit until
   * something deletes it. An application that registers a process per run and never deletes one
   * accumulates rows until activation starts failing on a limit no running process is actually
   * using.
   *
   * <p>{@link ProcessHeartbeatScheduler#dispose()} pairs the two: it stops pinging and deletes the
   * row in one call, which is the shape most callers want at shutdown.
   *
   * <p>Answers {@code 204} with no content. A row that is already gone answers
   * {@code 404 NOT_FOUND} ({@link TamgaApiException.NotFoundException}), which for a deletion is
   * usually the outcome the caller wanted anyway.
   */
  public void deleteProcess(String processId) {
    transport.deleteNoContent(Arrays.asList("processes", processId));
  }

  // ------------------------------------------------------------ entitlements

  /**
   * Lists a license's entitlements: direct and policy-inherited, in one unpaginated response.
   *
   * <p><b>This route does not paginate.</b> Its listing is a union of two tables, so a single
   * keyset cursor cannot describe it and the server accepts {@code page[after]} only for wire
   * compatibility -- it is read into a field it never uses. This SDK therefore never sends the
   * parameter (a cursor that is not a UUID would be rejected outright by the server's query
   * decoding) and {@link Page#nextCursor()} is always {@code null} here. {@code limit} still
   * works and is capped at 100.
   *
   * <p><b>Consequence:</b> a license with more than 100 effective entitlements cannot be
   * enumerated completely through this endpoint at all. A short result is not proof that no more
   * exist -- 100 items back means the list was truncated with no way to continue.
   *
   * <p>{@link Entitlement#inherited()} distinguishes the two sources.
   */
  public Page<Entitlement> listEntitlements(String licenseId, ListOptions options) {
    ListOptions opts = options == null ? ListOptions.defaults() : options;
    Map<String, String> query = new LinkedHashMap<>();
    query.put("limit", Integer.toString(effectivePageSize(opts)));
    JsonNode root = transport.getJson(Arrays.asList("licenses", licenseId, "entitlements"), query);
    List<Entitlement> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      items.add(Entitlement.fromResourceNode(node));
    }
    // Unconditionally null: there is nothing to continue from, and synthesizing a cursor here
    // would invite a loop that refetches the same first page forever.
    return new Page<>(null, items);
  }

  /**
   * Fetches a single <b>directly attached</b> entitlement of a license by id.
   *
   * <p>This route joins only the license's own attachments, so an entitlement that
   * {@link #listEntitlements} returned with {@link Entitlement#inherited()} {@code true} answers
   * {@code 404} here. List-then-get-each is not a valid pattern on this resource; take the
   * resources the listing already returned.
   */
  public Entitlement getEntitlement(String licenseId, String entitlementId) {
    JsonNode root = transport.getJson(
        Arrays.asList("licenses", licenseId, "entitlements", entitlementId), null);
    return Entitlement.fromResourceNode(root.get("data"));
  }

  /**
   * Reports whether a license carries an entitlement with the given code, caching the result for
   * 60 seconds.
   *
   * <p>Matching is on {@code code}, the stable developer-facing identifier. Never match on
   * {@code name}, which is a display label that may collide or change.
   *
   * <p><b>Known limitation:</b> this fetches {@value #ENTITLEMENT_LOOKUP_PAGE_SIZE} entitlements,
   * the server's maximum, and that endpoint does not paginate -- so a license carrying more than
   * that is truncated here with no way to read the rest. A {@code true} result is always
   * authoritative; a {@code false} one is authoritative only for a license below that ceiling.
   */
  public boolean hasEntitlement(String licenseId, String code) {
    Set<String> cached = entitlementCache.fresh(licenseId);
    if (cached == null) {
      Page<Entitlement> page =
          listEntitlements(licenseId, ListOptions.ofLimit(ENTITLEMENT_LOOKUP_PAGE_SIZE));
      Set<String> codes = new HashSet<>();
      for (Entitlement entitlement : page.items()) {
        if (entitlement != null && entitlement.code() != null) {
          codes.add(entitlement.code());
        }
      }
      entitlementCache.put(licenseId, codes);
      cached = codes;
    }
    return cached.contains(code);
  }

  /** Drops the cached entitlement set for a license, forcing the next lookup to refetch. */
  public void invalidateEntitlementCache(String licenseId) {
    entitlementCache.invalidate(licenseId);
  }

  /**
   * Increments a meter entitlement's usage count by {@code 1}.
   *
   * @see #incrementEntitlementUsage(String, String, int)
   */
  public Entitlement incrementEntitlementUsage(String licenseId, String entitlementId) {
    return meterAction(licenseId, entitlementId, "increment", null);
  }

  /**
   * Increments a meter entitlement's usage count by {@code increment}.
   *
   * <p>Mirrors {@link #pingHeartbeat}'s shape one path segment deeper: a bare action call that
   * decodes back into the full resource, so the caller sees the fresh
   * {@link Entitlement#currentValue()} (and {@link Entitlement#maxValue()}) without a second round
   * trip.
   *
   * <p><b>Requires the entitlement to be directly attached to this license.</b> One that is only
   * inherited via the policy (no {@code license_entitlements} row) answers {@code 404} here --
   * attach it directly first to start tracking.
   *
   * <p>{@code increment} is clamped to a minimum of {@code 1} server-side: {@code 0} or a negative
   * value is raised to {@code 1}, never rejected.
   *
   * @throws TamgaMeterLimitExceededException if {@code current_value + increment > max_value}
   */
  public Entitlement incrementEntitlementUsage(String licenseId, String entitlementId,
      int increment) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("increment", increment);
    return meterAction(licenseId, entitlementId, "increment", body);
  }

  /**
   * Decrements a meter entitlement's usage count by {@code 1}.
   *
   * @see #decrementEntitlementUsage(String, String, int)
   */
  public Entitlement decrementEntitlementUsage(String licenseId, String entitlementId) {
    return meterAction(licenseId, entitlementId, "decrement", null);
  }

  /**
   * Decrements a meter entitlement's usage count by {@code decrement}.
   *
   * <p>Same shape as {@link #incrementEntitlementUsage(String, String, int)}, one verb over.
   * {@code current_value} is floored at {@code 0} server-side -- it never goes negative, and this
   * action never raises {@link TamgaMeterLimitExceededException}. {@code decrement} is clamped to a
   * minimum of {@code 1} server-side, the same as {@code increment}.
   *
   * <p>Requires the entitlement to be directly attached to this license, exactly as
   * {@link #incrementEntitlementUsage(String, String, int)} does.
   */
  public Entitlement decrementEntitlementUsage(String licenseId, String entitlementId,
      int decrement) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("decrement", decrement);
    return meterAction(licenseId, entitlementId, "decrement", body);
  }

  /**
   * Resets a meter entitlement's usage count to {@code 0}.
   *
   * <p>Mirrors {@link #resetHeartbeat}'s shape one path segment deeper. Requires the entitlement to
   * be directly attached to this license, exactly as {@link #incrementEntitlementUsage(String,
   * String, int)} does.
   */
  public Entitlement resetEntitlementUsage(String licenseId, String entitlementId) {
    return meterAction(licenseId, entitlementId, "reset", null);
  }

  /**
   * Shared plumbing for the three meter actions above: posts to
   * {@code .../entitlements/{id}/actions/{verb}} and normalizes a {@code 422
   * METER_LIMIT_EXCEEDED} into {@link TamgaMeterLimitExceededException}, mirroring how {@code
   * activateMachine} normalizes a machine-limit rejection into
   * {@link TamgaMachineOverLimitException}. Only {@code increment} can actually raise the limit
   * error; {@code decrement} and {@code reset} simply never hit the catch clause.
   */
  private Entitlement meterAction(String licenseId, String entitlementId, String verb,
      Map<String, Object> body) {
    try {
      JsonNode root = transport.postJson(
          Arrays.asList("licenses", licenseId, "entitlements", entitlementId, "actions", verb),
          body);
      return Entitlement.fromResourceNode(root.get("data"));
    } catch (TamgaApiException.MeterLimitExceededException e) {
      String resolvedEntitlementId = e.entitlementId() == null ? entitlementId : e.entitlementId();
      throw new TamgaMeterLimitExceededException(resolvedEntitlementId, e);
    }
  }

  // ----------------------------------------------------------------- releases

  /**
   * Asks whether a newer release is available for an installed version.
   *
   * <p><b>Read {@link UpgradeCheckResult} before rendering the answer.</b> The negative case means
   * "nothing is available to you", not "you are up to date": the server answers {@code 204} both
   * when no newer release exists and when one exists that this license is not entitled to, and it
   * does that deliberately so a refusal cannot leak the existence of a build the caller cannot
   * have. There is no client-side way to tell the two apart.
   *
   * <p>This route is {@code OptionalAuth}: a product whose distribution strategy is open answers
   * an unauthenticated caller, so an auto-updater keeps working for an installation with no
   * credential. This SDK sends its credential regardless, per its rule that credentials go on
   * every request.
   *
   * <p><b>Without {@link UpgradeCheckOptions#withConstraint} the server offers patch releases
   * only</b> ({@code ~x.y.z} of the installed version); a constraint such as {@code >=1.0.0}
   * widens it. A version with a {@code v} prefix is {@code 422 INVALID_VERSION}, and {@code 204}
   * means nothing newer. A missing parameter is {@code 400 INVALID_QUERY}.
   *
   * <p>No download URL comes back on this route -- the release resource carries none. Fetch the
   * offered release's artifacts with {@link #listArtifacts} and mint a URL for the one you want
   * with {@link #requestArtifactDownload(String)}.
   *
   * @param options the product, platform, file type, installed version and channel to check
   * @return the offered release, or {@link UpgradeCheckResult#none()}
   */
  public UpgradeCheckResult checkForUpgrade(UpgradeCheckOptions options) {
    JsonNode root = transport.getJsonOrNoContent(
        Arrays.asList("releases", "actions", "upgrade"), options.toQuery());
    if (root == null) {
      return UpgradeCheckResult.none();
    }
    Release release = Release.fromResourceNode(root.get("data"));
    if (release == null) {
      // A 200 that carried no resource is not the same event as a 204, and collapsing them would
      // report "no update" for what is actually a malformed response.
      throw new TamgaTransportException(
          "The upgrade check answered 200 with no release resource.");
    }
    return UpgradeCheckResult.of(release);
  }

  // ---------------------------------------------------------------- releases

  /**
   * Lists the releases this credential may see, <b>offset</b>-paginated like
   * {@link #listMachines}. A license sees only releases it may reach; {@link OffsetPage#total()}
   * counts only those.
   *
   * @param options the page and filters; {@link ReleaseListOptions#defaults()} for everything
   * @return one page
   * @throws NullPointerException if {@code options} is {@code null}
   */
  public OffsetPage<Release> listReleases(ReleaseListOptions options) {
    Objects.requireNonNull(options, "options");
    int size = options.pageSize() > 0 ? options.pageSize() : DEFAULT_PAGE_SIZE;
    JsonNode root =
        transport.getJson(Collections.singletonList("releases"), options.toQuery(size));
    List<Release> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      items.add(Release.fromResourceNode(node));
    }
    return OffsetPage.fromMetaNode(items, root.get("meta"));
  }

  /**
   * Reads one release.
   *
   * @param releaseId the release
   * @return the release
   * @throws NullPointerException if {@code releaseId} is {@code null}
   */
  public Release getRelease(String releaseId) {
    Objects.requireNonNull(releaseId, "releaseId");
    JsonNode root = transport.getJson(Arrays.asList("releases", releaseId), null);
    return Release.fromResourceNode(root.get("data"));
  }

  // --------------------------------------------------------------- artifacts

  /**
   * Lists a release's artifacts, one keyset-paginated page at a time.
   *
   * <p>Keyset, like {@link #listComponents}: this route takes {@code limit} and
   * {@code page[after]}, sends no {@code meta.page} and no {@code links}, so the next cursor is
   * synthesized from the last row's id when a full page came back.
   *
   * <p>{@link Artifact#redirectUrl()} is {@code null} on every row here. The field is omitted
   * entirely by the list and show routes; only {@link #requestArtifactDownload(String)} populates
   * it.
   *
   * <p>Unlike the download action, this route enforces the {@code artifact.read} permission and
   * nothing else -- it does not consult the owning release's access gate. A release whose build
   * this license may not download can still have its artifact metadata listed.
   *
   * @param releaseId the release whose artifacts to list -- typically
   *     {@code checkForUpgrade(...).release().id()}
   */
  public Page<Artifact> listArtifacts(String releaseId, ListOptions options) {
    ListOptions opts = options == null ? ListOptions.defaults() : options;
    JsonNode root = transport.getJson(Arrays.asList("releases", releaseId, "artifacts"),
        pageQuery(opts));
    List<Artifact> items = new ArrayList<>();
    for (JsonNode node : root.path("data")) {
      items.add(Artifact.fromResourceNode(node));
    }
    return new Page<>(synthesizeCursor(items.size(), opts, lastId(root)), items);
  }

  /**
   * Reads one artifact's metadata.
   *
   * <p>Carries no download URL: {@link Artifact#redirectUrl()} is {@code null} here, as on the
   * listing. Use {@link #requestArtifactDownload(String)} to obtain one.
   */
  public Artifact getArtifact(String artifactId) {
    JsonNode root = transport.getJson(Arrays.asList("artifacts", artifactId), null);
    return Artifact.fromResourceNode(root.get("data"));
  }

  /**
   * Asks the server for a short-lived presigned URL to an artifact's bytes, at the server's
   * default lifetime of {@link Artifact#DEFAULT_DOWNLOAD_TTL}.
   *
   * <p>Equivalent to {@link #requestArtifactDownload(String, Duration)} with a null lifetime.
   */
  public Artifact requestArtifactDownload(String artifactId) {
    return requestArtifactDownload(artifactId, null);
  }

  /**
   * Asks the server for a short-lived presigned URL to an artifact's bytes, and returns the
   * artifact with {@link Artifact#redirectUrl()} populated.
   *
   * <p><b>This method does not fetch the bytes, deliberately.</b> The URL it returns points at the
   * object store rather than at the API, and the presigned query string is the entire
   * authorisation on it. Fetch it with a client that sends <em>no</em> credentials: no
   * {@code Authorization} header, no session cookie. Passing this SDK's licence key to a storage
   * host would hand a live credential to a third party, and this SDK cannot do it on your behalf
   * even by accident -- {@link Transport} builds every URL from the one configured API host, so it
   * has no way to address the storage host at all.
   *
   * <p><b>Why the redirect is never followed.</b> The route answers {@code 303 See Other} by
   * default, pointing at that same presigned URL, and this SDK always sends
   * {@code ?redirect=false} instead so the URL comes back in the body. Two independent reasons,
   * both measured rather than assumed:
   *
   * <ul>
   *   <li><b>Credentials follow the redirect, and which one depends on the origin.</b> Probed
   *       against okhttp 5.4.0 with a two-server harness, both credential kinds this SDK issues on
   *       the same request, and the first leg asserted so "absent" means stripped rather than
   *       never sent. On a <em>cross-origin</em> redirect OkHttp strips {@code Authorization} --
   *       where the bearer, basic and licence-key transports all put their credential -- but
   *       replays a {@code Cookie} header set directly on the request, which is exactly how
   *       {@code AuthTransport.sessionCookie} sends its own. On a <em>same-origin</em> redirect it
   *       carries both intact, licence key included. Same-origin is not hypothetical: a server
   *       configured with an {@code s3_endpoint} and path-style addressing serves storage from the
   *       API's own origin. Note this is OkHttp's behaviour and not a portable one -- the same
   *       probe on other runtimes in this fleet produced three different answers.
   *   <li><b>Following it buffers the artifact.</b> The redirect target is the file, and
   *       {@link Transport} reads a response into memory under a 32 MiB ceiling. An artifact
   *       routinely exceeds that -- the server accepts uploads up to 1 GiB -- so a followed
   *       redirect trades a URL for either an out-of-memory guard or a very expensive surprise.
   *       This reason holds whatever the storage host's origin is.
   * </ul>
   *
   * <p>The client built by {@link Builder} also refuses redirects outright
   * ({@code followRedirects(false)}), so the default {@code 303} surfaces as an error rather than
   * being followed -- but a caller who supplies their own {@link OkHttpClient} opts out of that
   * protection, and {@code ?redirect=false} keeps this call correct for them too.
   *
   * <p>The URL that comes back is checked before it is handed over: absent, relative, or carrying
   * any scheme but {@code http}/{@code https}, it is refused with a
   * {@link sh.tamga.sdk.error.TamgaTransportException} rather than returned. It is chosen by the
   * server, not by the caller, and goes straight to an HTTP client that would act on it.
   *
   * <p><b>A {@code 403} here is not necessarily an auth misconfiguration.</b> The handler enforces
   * the owning release's read gate as well as the {@code artifact.download} permission
   * ({@code artifacts/download_artifact.rs} calls
   * {@code releases::service::enforce_release_access}), so the binary of a release whose product
   * uses the {@code CLOSED} distribution strategy is refused to a licence key that genuinely holds
   * the permission -- that strategy admits only admins, developers and product tokens
   * ({@code releases/policy.rs:106-116}). The same {@code 403} also covers a suspended license, an
   * expired one whose policy forbids new builds, and a license lacking the release's entitlements.
   * All four carry the generic code {@code FORBIDDEN} and differ only in {@code detail}, so treat
   * the code as "not for this license" rather than as a credential problem to retry.
   *
   * <p>For a license key or an anonymous caller the server caps the URL at <b>300 seconds</b>,
   * whatever {@code ttl} asks for; vendor and product tokens may ask for up to a week.
   *
   * <p>An artifact with no finished upload is {@code 409 ARTIFACT_NOT_READY}
   * ({@link TamgaApiException.ArtifactNotReadyException}) to vendor credentials, {@code 404} to
   * others.
   *
   * <p>A {@code 422 STORAGE_UNAVAILABLE} means the server has no object storage configured. A
   * lifetime outside the accepted range that reaches the server comes back as {@code 422
   * PRESIGN_TTL_INVALID} -- note the prefix: that is a different code from the {@code TTL_INVALID}
   * the checkout routes use, so it does <b>not</b> arrive as
   * {@link TamgaApiException.TtlInvalidException}. The range is checked here anyway, so a caller
   * should not be able to provoke it.
   *
   * @param artifactId the artifact to mint a URL for
   * @param ttl how long the URL should stay valid, between {@link Artifact#MIN_DOWNLOAD_TTL} and
   *     {@link Artifact#MAX_DOWNLOAD_TTL}, or {@code null} for the server's
   *     {@link Artifact#DEFAULT_DOWNLOAD_TTL}. Pick one that outlasts the download itself: the URL
   *     expires while a slow transfer is still running.
   * @throws IllegalArgumentException if {@code ttl} is outside the range the server accepts, which
   *     is checked here so it costs no round trip
   */
  public Artifact requestArtifactDownload(String artifactId, Duration ttl) {
    Objects.requireNonNull(artifactId, "artifactId");
    Map<String, String> query = new LinkedHashMap<>();
    // Always explicit, never omitted -- the default is the 303 this SDK must not follow.
    query.put("redirect", "false");
    if (ttl != null) {
      if (ttl.compareTo(Artifact.MIN_DOWNLOAD_TTL) < 0
          || ttl.compareTo(Artifact.MAX_DOWNLOAD_TTL) > 0) {
        throw new IllegalArgumentException("A download URL lifetime must be between "
            + Artifact.MIN_DOWNLOAD_TTL.getSeconds() + " and "
            + Artifact.MAX_DOWNLOAD_TTL.getSeconds() + " seconds, but was " + ttl.getSeconds()
            + ".");
      }
      query.put("ttl", Long.toString(ttl.getSeconds()));
    }
    JsonNode root = transport.getJson(
        Arrays.asList("artifacts", artifactId, "actions", "download"), query);
    Artifact artifact = Artifact.fromResourceNode(root.get("data"));
    if (artifact == null) {
      throw new TamgaTransportException(
          "The artifact download action answered with no artifact resource.");
    }
    requireFetchableUrl(artifact.redirectUrl());
    return artifact;
  }

  /**
   * Downloads an artifact into {@code destination}, checking it against the published
   * {@code filesize} and {@code checksum} while it streams. The stream is left open.
   *
   * <p>The bytes are written before the checksum is known. When this throws, discard what was
   * written; {@link #downloadArtifactToFile} does that for you.
   *
   * <p>The bytes come from the presigned storage URL, fetched without the API credential. A
   * redirect from the storage host is an error.
   *
   * @param artifactId the artifact
   * @param destination where the bytes go
   * @return what was written and verified
   * @throws sh.tamga.sdk.error.TamgaArtifactIntegrityException when the bytes do not match, or the
   *     artifact publishes no checksum or one that cannot be verified
   * @throws NullPointerException if {@code artifactId} or {@code destination} is {@code null}
   * @throws java.io.UncheckedIOException when writing to {@code destination} fails
   * @throws TamgaTransportException when the download itself fails
   */
  public ArtifactDownload downloadArtifact(String artifactId, OutputStream destination) {
    return downloadArtifact(artifactId, destination, null);
  }

  /** As {@link #downloadArtifact(String, OutputStream)}, naming the download URL's lifetime. */
  public ArtifactDownload downloadArtifact(String artifactId, OutputStream destination,
      Duration ttl) {
    Objects.requireNonNull(artifactId, "artifactId");
    Objects.requireNonNull(destination, "destination");
    return new ArtifactFetcher(transport.httpClient())
        .toStream(requestArtifactDownload(artifactId, ttl), destination);
  }

  /**
   * Downloads an artifact to {@code target} with the checks of {@link #downloadArtifact}. The bytes
   * go to a temporary file beside the target and replace it only once they verified, so a failed
   * download leaves an existing file as it was and no partial file behind.
   */
  public ArtifactDownload downloadArtifactToFile(String artifactId, Path target) {
    return downloadArtifactToFile(artifactId, target, null);
  }

  /**
   * As {@link #downloadArtifactToFile(String, Path)}, naming the download URL's lifetime.
   *
   * @param artifactId the artifact
   * @param target the file to create or replace
   * @param ttl as for {@link #requestArtifactDownload(String, Duration)}; may be {@code null}
   */
  public ArtifactDownload downloadArtifactToFile(String artifactId, Path target, Duration ttl) {
    Objects.requireNonNull(artifactId, "artifactId");
    Objects.requireNonNull(target, "target");
    return new ArtifactFetcher(transport.httpClient())
        .toFile(requestArtifactDownload(artifactId, ttl), target);
  }

  /**
   * Refuses a download URL this SDK would not itself be willing to fetch.
   *
   * <p>The URL is chosen by the server, not by the caller, and it is handed straight to whatever
   * HTTP client the application uses. A value that is absent, relative, or carries a scheme other
   * than {@code http}/{@code https} -- {@code file:} being the obvious one -- would point that
   * client somewhere it was never meant to go, and "it parsed" is not the same test as "it is an
   * HTTP URL". {@link HttpUrl#parse} answers exactly the right question: it returns null for every
   * non-HTTP scheme, for a relative path and for a Windows path, and accepts the scheme
   * case-insensitively.
   *
   * <p>The rejected value is not echoed into the message. A presigned URL carries its
   * authorisation in the query string, and a message that quotes one lands in a log.
   */
  private static void requireFetchableUrl(String redirectUrl) {
    if (redirectUrl == null || redirectUrl.isEmpty()) {
      throw new TamgaTransportException("The artifact download action answered without a"
          + " redirectUrl. Sending redirect=false is what asks for one, so a response missing it"
          + " is not something a caller can act on.");
    }
    if (HttpUrl.parse(redirectUrl) == null) {
      int colon = redirectUrl.indexOf(':');
      String scheme = colon > 0 ? redirectUrl.substring(0, colon) : "none";
      throw new TamgaTransportException("The artifact download action answered with a redirectUrl"
          + " that is not an http or https URL (scheme: " + scheme + "). Refusing to hand it back"
          + " rather than letting it reach an HTTP client that might follow it.");
    }
  }

  // -------------------------------------------------------------- diagnostics

  /**
   * Reads the server's liveness report.
   *
   * <p>The one route this client calls that is <b>not</b> under
   * {@code /v1/accounts/{accountId}}, and the only one whose response is not a JSON:API document
   * -- see {@link HealthStatus}. It is public server-side and exempt from host-header
   * verification.
   *
   * <p><b>That exemption is what makes it a diagnostic.</b> If every other call is failing with
   * {@code 403} and "The Host header does not match any configured host" while this one succeeds,
   * the fault is the server's allowed-hosts configuration rather than the caller's credential. The
   * converse does not hold: this route succeeds for a caller whose credential is wrong, invalid or
   * absent, so a healthy answer says nothing about authentication.
   */
  public HealthStatus health() {
    return HealthStatus.fromJson(transport.getRootJson(Arrays.asList("v1", "health"), null));
  }

  // ----------------------------------------------------------------- helpers

  /**
   * Returns the page size to request: the caller's, or {@link #DEFAULT_PAGE_SIZE} when they did not
   * choose one.
   *
   * <p>Never zero, and never left to the server. Cursor synthesis below compares the row count to
   * the requested limit, which is only possible when the limit is one this client picked.
   */
  private static int effectivePageSize(ListOptions opts) {
    return opts.pageSize() > 0 ? opts.pageSize() : DEFAULT_PAGE_SIZE;
  }

  private static Map<String, String> pageQuery(ListOptions opts) {
    Map<String, String> query = new LinkedHashMap<>();
    query.put("limit", Integer.toString(effectivePageSize(opts)));
    if (opts.afterCursor() != null) {
      query.put("page[after]", opts.afterCursor());
    }
    return query;
  }

  /**
   * Derives the next cursor for a page.
   *
   * <p>These endpoints return no cursor metadata or links, so the cursor is synthesized: the last
   * item's id, and only when the page came back full. A short or empty page means there is nothing
   * further to fetch, so the cursor is null.
   */
  private static String synthesizeCursor(int returned, ListOptions opts, String lastId) {
    return returned < effectivePageSize(opts) ? null : lastId;
  }

  private static String lastId(JsonNode root) {
    JsonNode data = root.path("data");
    if (!data.isArray() || data.size() == 0) {
      return null;
    }
    JsonNode id = data.get(data.size() - 1).get("id");
    return id == null || id.isNull() ? null : id.asText();
  }

  /** Builds a {@link TamgaClient}. The account id and an {@link AuthTransport} are required. */
  public static final class Builder {

    private final String accountId;
    private String host = DEFAULT_HOST;
    private String apiVersion = Transport.DEFAULT_API_VERSION;
    private String otp;
    private AuthTransport auth;
    private int maxRetries = Transport.DEFAULT_MAX_RETRIES;
    private Duration timeout = DEFAULT_TIMEOUT;
    private OkHttpClient httpClient;
    private Random jitter;
    private long maxResponseBytes = Transport.MAX_RESPONSE_BYTES;
    private String productId;
    private String environment;
    private SigningKeySet responseKeys;
    private boolean requireSignedResponses;
    private Supplier<String> nonceSource;

    private Builder(String accountId) {
      this.accountId = accountId;
    }

    /**
     * Overrides the API host. Accepts a bare host or a full URL; a trailing slash is trimmed and an
     * explicit {@code http://} scheme is preserved rather than upgraded, so a local mock server
     * works without a test-only code path.
     */
    public Builder host(String value) {
      this.host = value;
      return this;
    }

    /** Sets the authentication transport. Required. */
    public Builder auth(AuthTransport value) {
      this.auth = value;
      return this;
    }

    /**
     * Overrides the {@code Tamga-Version} header. Defaults to the version this SDK release was
     * built against -- override it only deliberately.
     */
    public Builder apiVersion(String value) {
      this.apiVersion = value;
      return this;
    }

    /** Sets a TOTP code, sent as {@code Tamga-OTP} on every request. */
    public Builder otp(String value) {
      this.otp = value;
      return this;
    }

    /** Sets how many times a rate-limited request is retried. Zero disables retrying. */
    public Builder maxRetries(int value) {
      this.maxRetries = Math.max(0, value);
      return this;
    }

    /** Overrides the per-request timeout. A null or non-positive value keeps the default. */
    public Builder timeout(Duration value) {
      this.timeout = value == null || value.isNegative() || value.isZero()
          ? DEFAULT_TIMEOUT : value;
      return this;
    }

    /** Supplies a preconfigured HTTP client, for callers that need proxies or custom TLS. */
    public Builder httpClient(OkHttpClient value) {
      this.httpClient = value;
      return this;
    }

    /**
     * Pins this client to one product. Every validation call then asserts that product in its
     * {@code scope} (an explicit {@code scope.product} wins), and the answer is checked against
     * the product id the response carries.
     *
     * <p>Set it: an account's keys and endpoints serve every product it sells, and without a pin
     * one product's license key validates in another.
     *
     * <p>Not applied to {@link TamgaClient#quickValidate}, which takes no scope and whose reply
     * carries no license resource to check.
     */
    public Builder productId(String value) {
      this.productId = value;
      return this;
    }

    /**
     * Verifies the signature on every validation response ({@code validateByKey}, {@code
     * validateById}, {@code quickValidate}).
     *
     * <p>The client then sends {@code Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce=...}
     * with a fresh nonce on each of those calls. The server answers with a {@code meta.signed}
     * envelope in the body (an ML-DSA-87 signature under the context {@code
     * tamga/validation-response/v1}); the client verifies it against the key in {@code keys} that
     * the signature names, and only then decodes the original body it carries. A reply that fails
     * is a {@link sh.tamga.sdk.error.TamgaResponseSignatureException.InvalidException} and is never
     * returned or cached.
     *
     * <p>With {@code require} set, an unsigned reply is a {@link
     * sh.tamga.sdk.error.TamgaResponseSignatureException.MissingException} rather than a verdict
     * taken on trust. Without it, an unsigned reply -- from a server that predates signing -- is
     * passed through <b>unverified</b>.
     *
     * <p><b>Where {@code keys} may come from.</b> Compile the account's public key(s) into your
     * build with {@link SigningKeySet#ofPublicKeys}. Do not build the set from {@link
     * TamgaClient#signingKeySet()} in an application that runs on a customer's machine: see that
     * method.
     *
     * @param keys the trusted keys
     * @param require whether an unsigned response is an error
     */
    public Builder responseSigning(SigningKeySet keys, boolean require) {
      if (keys == null) {
        throw new IllegalArgumentException("responseSigning needs a key set.");
      }
      this.responseKeys = keys;
      this.requireSignedResponses = require;
      return this;
    }

    /**
     * Sends {@code Tamga-Environment} on every API request, naming an environment by id or code
     * (an Enterprise feature: a Community server answers {@code 402 EE_REQUIRED}). {@code null},
     * the default, sends no header.
     *
     * @throws IllegalArgumentException for an empty value or one with spaces or non-ASCII
     *     characters
     */
    public Builder environment(String value) {
      if (value != null && !value.matches("[\\x21-\\x7e]+")) {
        throw new IllegalArgumentException(
            "environment must be an environment id or code: printable ASCII without spaces.");
      }
      this.environment = value;
      return this;
    }

    Builder nonceSource(Supplier<String> value) {
      this.nonceSource = value;
      return this;
    }

    @Override
    public String toString() {
      HttpUrl shown = HttpUrl.parse(normalizeHost(host));
      return "TamgaClient.Builder{accountId=" + accountId + ", host="
          + (shown == null ? "<invalid>" : shown.redact()) + ", auth="
          + auth + ", otp=" + (otp == null ? "null" : "***") + "}";
    }

    /** Injects a jitter source so retry backoff is deterministic under test. */
    Builder jitter(Random value) {
      this.jitter = value;
      return this;
    }

    /** Lowers the response-body ceiling so tests can exercise it without allocating megabytes. */
    Builder maxResponseBytes(long value) {
      this.maxResponseBytes = value;
      return this;
    }

    /**
     * Builds the client.
     *
     * @throws IllegalStateException if the account id or auth transport is missing, or the host is
     *     not a usable URL. The account segment is required in every server mode, so there is no
     *     valid client without one.
     */
    public TamgaClient build() {
      if (accountId == null || accountId.isEmpty()) {
        throw new IllegalStateException("accountId is required.");
      }
      if (auth == null) {
        throw new IllegalStateException(
            "An AuthTransport is required -- see AuthTransport.licenseKey(String).");
      }
      HttpUrl parsed = HttpUrl.parse(normalizeHost(host));
      if (parsed == null) {
        throw new IllegalStateException("host is not a valid URL: " + host);
      }
      OkHttpClient client = httpClient != null ? httpClient
          : new OkHttpClient.Builder()
              .callTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
              // SECURITY: redirects are not followed.
              //
              // This client only ever calls a small fixed set of paths under one configured host,
              // so a 3xx is never a legitimate response -- but following one is actively unsafe.
              // OkHttp strips the Authorization header on a cross-origin redirect, and it does
              // NOT do the same for a Cookie header set directly on the request, which is exactly
              // how AuthTransport.sessionCookie sends its credential. Confirmed against okhttp
              // 5.4.0 with a two-server probe: the session cookie was replayed verbatim to the
              // redirect target while Authorization was correctly withheld. An open redirect on
              // the API host, or an injected 3xx on a plaintext connection, would hand a session
              // id to whatever host the Location header names.
              //
              // A caller supplying their own OkHttpClient opts out of this and owns the decision.
              .followRedirects(false)
              .followSslRedirects(false)
              .build();
      Transport.ResponseSigning signing = responseKeys == null ? null
          : new Transport.ResponseSigning(responseKeys, requireSignedResponses, nonceSource);
      Transport transport = new Transport(client, parsed, accountId, apiVersion, otp,
          userAgent(), auth, maxRetries, jitter, maxResponseBytes, signing, environment);
      boolean licenseKeyAuth = auth instanceof CredentialAuth
          && ((CredentialAuth) auth).isLicenseKey();
      String description = "TamgaClient{accountId=" + accountId + ", host=" + parsed.redact()
          + ", auth=" + auth + "}";
      return new TamgaClient(transport, new EntitlementCache(System::currentTimeMillis),
          accountId, productId, licenseKeyAuth, description);
    }

    private static String normalizeHost(String host) {
      String trimmed = host == null ? "" : host.trim();
      while (trimmed.endsWith("/")) {
        trimmed = trimmed.substring(0, trimmed.length() - 1);
      }
      if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
        return trimmed;
      }
      return "https://" + trimmed;
    }

    private static String userAgent() {
      String version = TamgaClient.class.getPackage().getImplementationVersion();
      return "tamga-java/" + (version == null ? "dev" : version);
    }
  }
}
