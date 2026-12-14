package sh.tamga.sdk.offline;

import sh.tamga.sdk.TamgaClient;

/** The {@code sdk} member of every request, in the form the client's user agent uses. */
final class SdkId {

  private SdkId() {
  }

  static String value() {
    String version = TamgaClient.class.getPackage().getImplementationVersion();
    return "tamga-java/" + (version == null ? "dev" : version);
  }
}
