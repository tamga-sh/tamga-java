package sh.tamga.sdk.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;

/** Loads the cross-SDK golden vectors shipped in {@code src/test/resources/vectors}. */
public final class Vectors {

  private static final ObjectMapper JSON = new ObjectMapper();

  private Vectors() {
  }

  /** Loads and parses the named vector file from the test resources. */
  public static JsonNode load(String name) {
    try (InputStream stream = Vectors.class.getResourceAsStream("/vectors/" + name)) {
      if (stream == null) {
        throw new IllegalStateException("Missing test vector resource: " + name);
      }
      return JSON.readTree(stream);
    } catch (IOException e) {
      throw new IllegalStateException("Unreadable test vector resource: " + name, e);
    }
  }
}
