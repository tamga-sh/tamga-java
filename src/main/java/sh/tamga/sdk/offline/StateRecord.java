package sh.tamga.sdk.offline;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import sh.tamga.sdk.model.TamgaJsonMapper;

/**
 * The decrypted state record: the pending request, the outstanding deactivation receipts, the
 * installed bundle, the trusted-time high-water mark and the last tombstoned bundle ids.
 *
 * <p>The layout is this SDK's own, not a cross-SDK format. Reading is strict: anything unexpected
 * is {@code STATE_TAMPERED}.
 */
final class StateRecord {

  static final int VERSION = 1;
  /** How many handed-back bundle ids are remembered. */
  static final int MAX_TOMBSTONES = 16;

  private static final ObjectMapper WRITER = new ObjectMapper();

  Pending pending;
  final List<Receipt> receipts = new ArrayList<>();
  Installed installed;
  long highWater;
  final List<String> tombstones = new ArrayList<>();
  long writes;

  static StateRecord empty() {
    return new StateRecord();
  }

  /** Remembers {@code jti} as handed back, keeping the newest {@value #MAX_TOMBSTONES}. */
  void tombstone(String jti) {
    if (!tombstones.contains(jti)) {
      tombstones.add(jti);
    }
    while (tombstones.size() > MAX_TOMBSTONES) {
      tombstones.remove(0);
    }
  }

  /** An activation or renewal request waiting for its bundle. */
  static final class Pending {
    final RequestKind kind;
    final String nonce;
    final String digest;
    final long created;
    /** The full request text, so a request lost on its way to the page can be shown again. */
    final String text;
    final String licenseId;
    final String machineId;

    Pending(RequestKind kind, String nonce, String digest, long created, String text,
        String licenseId, String machineId) {
      this.kind = kind;
      this.nonce = nonce;
      this.digest = digest;
      this.created = created;
      this.text = text;
      this.licenseId = licenseId;
      this.machineId = machineId;
    }
  }

  /**
   * The deactivation request handed out when a seat was given back. It lives apart from {@link
   * Pending} so a later activation request can never overwrite it.
   */
  static final class Receipt {
    final String jti;
    final String nonce;
    final String digest;
    final long created;
    final String text;
    final String licenseId;
    final String machineId;

    Receipt(String jti, String nonce, String digest, long created, String text,
        String licenseId, String machineId) {
      this.jti = jti;
      this.nonce = nonce;
      this.digest = digest;
      this.created = created;
      this.text = text;
      this.licenseId = licenseId;
      this.machineId = machineId;
    }
  }

  /** The bundle in force. */
  static final class Installed {
    final String bundle;
    final String jti;
    final long iat;
    final Long exp;
    final String licenseId;
    final String machineId;

    Installed(String bundle, String jti, long iat, Long exp, String licenseId,
        String machineId) {
      this.bundle = bundle;
      this.jti = jti;
      this.iat = iat;
      this.exp = exp;
      this.licenseId = licenseId;
      this.machineId = machineId;
    }

    @Override
    public String toString() {
      return "Installed{jti=" + jti + ", iat=" + iat + ", exp=" + exp + "}";
    }
  }

  byte[] toJson() {
    ObjectNode root = WRITER.createObjectNode();
    root.put("v", VERSION);
    if (pending == null) {
      root.putNull("pending");
    } else {
      ObjectNode node = root.putObject("pending");
      node.put("kind", pending.kind.wireName());
      node.put("nonce", pending.nonce);
      node.put("digest", pending.digest);
      node.put("created", pending.created);
      node.put("text", pending.text);
      putNullable(node, "license_id", pending.licenseId);
      putNullable(node, "machine_id", pending.machineId);
    }
    ArrayNode receiptNodes = root.putArray("receipts");
    for (Receipt receipt : receipts) {
      ObjectNode node = receiptNodes.addObject();
      node.put("jti", receipt.jti);
      node.put("nonce", receipt.nonce);
      node.put("digest", receipt.digest);
      node.put("created", receipt.created);
      node.put("text", receipt.text);
      node.put("license_id", receipt.licenseId);
      node.put("machine_id", receipt.machineId);
    }
    if (installed == null) {
      root.putNull("installed");
    } else {
      ObjectNode node = root.putObject("installed");
      node.put("bundle", installed.bundle);
      node.put("jti", installed.jti);
      node.put("iat", installed.iat);
      if (installed.exp == null) {
        node.putNull("exp");
      } else {
        node.put("exp", installed.exp.longValue());
      }
      node.put("license_id", installed.licenseId);
      node.put("machine_id", installed.machineId);
    }
    root.put("high_water", highWater);
    ArrayNode tombstoneNodes = root.putArray("tombstones");
    for (String jti : tombstones) {
      tombstoneNodes.add(jti);
    }
    root.put("writes", writes);
    try {
      return WRITER.writeValueAsBytes(root);
    } catch (IOException e) {
      throw new OfflineException(OfflineException.Code.INTERNAL,
          "The state record could not be encoded.", e);
    }
  }

  /** Parses a decrypted record; any deviation is {@code STATE_TAMPERED}. */
  static StateRecord fromJson(byte[] json) {
    try {
      return parse(TamgaJsonMapper.strictReader().readTree(json));
    } catch (OfflineException e) {
      throw e;
    } catch (IOException | RuntimeException e) {
      throw OfflineException.of(OfflineException.Code.STATE_TAMPERED);
    }
  }

  private static StateRecord parse(JsonNode root) {
    if (root == null || !root.isObject() || root.path("v").asInt(-1) != VERSION
        || !root.path("v").isInt()) {
      throw tampered();
    }
    StateRecord record = new StateRecord();
    JsonNode pending = root.get("pending");
    if (pending != null && !pending.isNull()) {
      RequestKind kind = RequestKind.fromWire(text(pending, "kind"));
      if (kind == null || kind == RequestKind.DEACTIVATE) {
        throw tampered();
      }
      record.pending = new Pending(kind, text(pending, "nonce"), text(pending, "digest"),
          number(pending, "created"), text(pending, "text"), nullableText(pending, "license_id"),
          nullableText(pending, "machine_id"));
    }
    JsonNode receiptNodes = root.get("receipts");
    if (receiptNodes != null && !receiptNodes.isArray()) {
      throw tampered();
    }
    if (receiptNodes != null) {
      for (JsonNode node : receiptNodes) {
        record.receipts.add(new Receipt(text(node, "jti"), text(node, "nonce"),
            text(node, "digest"), number(node, "created"), text(node, "text"),
            text(node, "license_id"), text(node, "machine_id")));
      }
    }
    JsonNode installed = root.get("installed");
    if (installed != null && !installed.isNull()) {
      JsonNode exp = installed.get("exp");
      Long expiry = exp == null || exp.isNull() ? null : Long.valueOf(number(installed, "exp"));
      record.installed = new Installed(text(installed, "bundle"), text(installed, "jti"),
          number(installed, "iat"), expiry, text(installed, "license_id"),
          text(installed, "machine_id"));
    }
    record.highWater = number(root, "high_water");
    JsonNode tombstoneNodes = root.get("tombstones");
    if (tombstoneNodes == null || !tombstoneNodes.isArray()) {
      throw tampered();
    }
    for (JsonNode node : tombstoneNodes) {
      if (!node.isTextual()) {
        throw tampered();
      }
      record.tombstones.add(node.asText());
    }
    record.writes = number(root, "writes");
    return record;
  }

  private static String text(JsonNode node, String name) {
    JsonNode member = node == null ? null : node.get(name);
    if (member == null || !member.isTextual()) {
      throw tampered();
    }
    return member.asText();
  }

  private static String nullableText(JsonNode node, String name) {
    JsonNode member = node.get(name);
    if (member == null || member.isNull()) {
      return null;
    }
    return text(node, name);
  }

  private static long number(JsonNode node, String name) {
    JsonNode member = node == null ? null : node.get(name);
    if (member == null || !member.isIntegralNumber() || !member.canConvertToLong()) {
      throw tampered();
    }
    return member.asLong();
  }

  private static void putNullable(ObjectNode node, String name, String value) {
    if (value == null) {
      node.putNull(name);
    } else {
      node.put(name, value);
    }
  }

  private static OfflineException tampered() {
    return OfflineException.of(OfflineException.Code.STATE_TAMPERED);
  }
}
