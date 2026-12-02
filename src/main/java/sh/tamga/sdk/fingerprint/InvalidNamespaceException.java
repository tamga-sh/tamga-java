package sh.tamga.sdk.fingerprint;

/**
 * The namespace is not a lowercase hyphenated UUID.
 *
 * <p>A slug is refused on purpose: one application using the slug and another using the UUID would
 * split one machine into two seats. The message never echoes the rejected input.
 */
public final class InvalidNamespaceException extends IllegalArgumentException {

  private static final long serialVersionUID = 1L;

  InvalidNamespaceException() {
    super("The fingerprint namespace must be the Tamga account UUID in lowercase hyphenated form"
        + " (8-4-4-4-12), not a slug.");
  }
}
