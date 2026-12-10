/**
 * Machine offline proof (air-gapped verification) -- a lighter-weight alternative to full checkout
 * for periodic "prove this machine is still valid" pings in air-gapped environments.
 *
 * <p>Proof verification is implemented and tested in {@link sh.tamga.sdk.proof.OfflineProofV3}.
 * Obtaining a proof from the server is {@code TamgaClient#generateOfflineProof}.
 *
 * <p><b>security-reviewer MANDATORY</b> on every change in this package -- the signature covers the
 * ASCII bytes of the base64url payload segment, so it must be verified before that segment is
 * decoded or parsed. See this repository's {@code CLAUDE.md}.
 */
package sh.tamga.sdk.proof;
