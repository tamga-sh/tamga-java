package sh.tamga.sdk.offline;

import sh.tamga.sdk.TamgaClient;

/** The {@code sdk} member of every request, in the form the client's user agent uses. */
final class SdkId {

  private SdkId() {
  }

  static String value() {
    return forVersion(TamgaClient.class.getPackage().getImplementationVersion());
  }

  static String forVersion(String version) {
    return "tamga-java/" + (version == null ? "dev" : version);
  }
}
