package sh.tamga.sdk.offline;

/** What an offline request asks for. */
public enum RequestKind {
  /** First activation of this device, or recovery of a lost state. */
  ACTIVATE("activate"),
  /** A fresh bundle for the installed one. */
  RENEW("renew"),
  /** Hand the seat back. */
  DEACTIVATE("deactivate");

  private final String wireName;

  RequestKind(String wireName) {
    this.wireName = wireName;
  }

  /** The wire spelling, lower case: {@code activate}, {@code renew} or {@code deactivate}. */
  public String wireName() {
    return wireName;
  }

  /** The kind spelled {@code wireName}, or {@code null} when it is not exactly one of the three. */
  static RequestKind fromWire(String wireName) {
    for (RequestKind kind : values()) {
      if (kind.wireName.equals(wireName)) {
        return kind;
      }
    }
    return null;
  }
}
