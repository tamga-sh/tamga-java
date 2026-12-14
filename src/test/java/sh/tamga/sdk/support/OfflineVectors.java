package sh.tamga.sdk.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;

/** Loads the offline-activation vectors shipped in {@code src/test/resources/offline-vectors}. */
public final class OfflineVectors {

  private static final ObjectMapper JSON = new ObjectMapper();

  private OfflineVectors() {
  }

  /** The request vectors ({@code offline-request-v1.json}). */
  public static JsonNode requests() {
    return load("offline-request-v1.json");
  }

  /** The bundle vectors ({@code offline-bundle-v1.json}). */
  public static JsonNode bundles() {
    return load("offline-bundle-v1.json");
  }

  /** The case named {@code name} of {@code document}. */
  public static JsonNode caseNamed(JsonNode document, String name) {
    for (JsonNode vectorCase : document.path("cases")) {
      if (name.equals(vectorCase.path("name").asText())) {
        return vectorCase;
      }
    }
    throw new IllegalStateException("No vector case named " + name);
  }

  /** The raw bytes of a vector file, for the provenance hash check. */
  public static byte[] bytes(String name) {
    String path = "/offline-vectors/" + name;
    try (InputStream stream = OfflineVectors.class.getResourceAsStream(path)) {
      if (stream == null) {
        throw new IllegalStateException("Missing offline vector resource: " + name);
      }
      return stream.readAllBytes();
    } catch (IOException e) {
      throw new IllegalStateException("Unreadable offline vector resource: " + name, e);
    }
  }

  private static JsonNode load(String name) {
    try {
      return JSON.readTree(bytes(name));
    } catch (IOException e) {
      throw new IllegalStateException("Unreadable offline vector resource: " + name, e);
    }
  }
}
