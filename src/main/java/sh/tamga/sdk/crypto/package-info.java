/**
 * Native Java implementations of the cryptographic primitives Tamga's offline verification needs:
 * ML-DSA-87 verify with a FIPS 204 context string (and the {@code kid} derivation), AES-256-GCM
 * open/seal and HKDF-SHA256 derive. ML-DSA-87 goes through BouncyCastle's lightweight API, because
 * the JDK's own ML-DSA provider has no public context-string API; everything else is a JDK
 * built-in.
 *
 * <p>This package, {@code checkout}, and {@code proof} are the only packages allowed to import
 * from here directly -- see this repository's {@code CLAUDE.md} "Crypto Architecture" section.
 */
package sh.tamga.sdk.crypto;
