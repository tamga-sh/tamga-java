/**
 * <b>Test-only.</b> A throwaway ML-DSA-87 signer and builders for the signed artefacts the Tamga
 * server produces, so an application's own tests can feed the SDK's public verifiers without a
 * server: {@code .lic} and {@code .machine} files (plain and encrypted), the {@code v3.} offline
 * proof, signed validation responses, offline activation bundles ({@code TestBundles}) and a
 * {@link sh.tamga.sdk.checkout.SigningKeySet} with a retired key.
 *
 * <p>Every signature carries the FIPS 204 context string of its format, so none of this can be
 * done with a generic signing tool: see {@link sh.tamga.sdk.crypto.MlDsa87.Context}.
 *
 * <p><b>Never</b> use this package outside tests: do not call it from a shipped build, never embed
 * a test public key in an application that ships, and never sign real data with a test key. The
 * verification path of this SDK does not depend on anything here and is unchanged by it.
 */
package sh.tamga.sdk.testing;
