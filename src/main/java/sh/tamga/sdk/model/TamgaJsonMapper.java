package sh.tamga.sdk.model;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

/**
 * Shared {@link ObjectMapper} configuration: {@code snake_case} wire keys mapped to
 * {@code camelCase} Java fields, ISO-8601 timestamps via {@link java.time.Instant}, and forward
 * compatibility with server-added fields ({@code FAIL_ON_UNKNOWN_PROPERTIES} disabled). Used by
 * both the offline checkout/proof file parsers and (eventually) {@code TamgaClient}'s response
 * mapping, so both paths decode identically -- see {@link sh.tamga.sdk.checkout.LicenseFile} and
 * {@link sh.tamga.sdk.checkout.MachineFile}.
 */
public final class TamgaJsonMapper {

  private static final ObjectMapper INSTANCE = build();

  private TamgaJsonMapper() {
  }

  /**
   * Returns the shared, immutable mapper instance -- {@link ObjectMapper} is thread-safe for
   * concurrent reads once configured, so this is safe to reuse across calls/threads.
   */
  public static ObjectMapper instance() {
    return INSTANCE;
  }

  /**
   * A reader for signed or signature-carrying input -- offline files, their payloads, offline
   * proofs and signed response envelopes. It refuses a duplicated key anywhere in the document and
   * anything after the root value, so two parsers can never disagree about which of two values
   * was meant. {@code NaN}/{@code Infinity} literals are refused as well (Jackson's default), and
   * every refusal is an {@link java.io.IOException}, never an unchecked exception.
   *
   * <p>Each call builds a new reader over the shared mapper; that is cheap, because the mapper
   * keeps the deserializer caches.
   *
   * @return a strict reader
   */
  public static ObjectReader strictReader() {
    return INSTANCE.reader()
        .with(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
        .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
  }

  private static ObjectMapper build() {
    ObjectMapper mapper = new ObjectMapper();
    mapper.setPropertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE);
    mapper.registerModule(new JavaTimeModule());
    mapper.registerModule(new Jdk8Module());
    mapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    return mapper;
  }
}
