package sh.tamga.sdk.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;

/** Compares a parser's {@link Outcome} with a vector's {@code {"value"}} or {@code {"reason"}}. */
final class VectorAssert {

  private VectorAssert() {
  }

  static void assertOutcome(Outcome actual, JsonNode expect) {
    if (expect.has("value")) {
      assertThat(actual.isValue()).as("is a value, got reason %s", actual.reason()).isTrue();
      assertThat(actual.value()).isEqualTo(expect.get("value").asText());
    } else {
      assertThat(actual.isValue()).as("is a reason, got a value").isFalse();
      assertThat(actual.reason().label()).isEqualTo(expect.get("reason").asText());
    }
  }
}
