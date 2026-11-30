package sh.tamga.sdk.error;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import sh.tamga.sdk.model.ValidationCode;
import sh.tamga.sdk.model.ValidationMeta;

/** The messages and accessors of the new activation and verification errors. */
class HardeningErrorsTest {

  private static final ValidationMeta SUSPENDED =
      ValidationMeta.of(Instant.parse("2026-01-01T00:00:00Z"), false, "suspended",
          ValidationCode.SUSPENDED);

  @Test
  void rejectedActivationSaysWhetherTheMachineWasRemoved() {
    TamgaActivationRejectedException removed =
        new TamgaActivationRejectedException(SUSPENDED, null, true);
    TamgaActivationRejectedException kept =
        new TamgaActivationRejectedException(SUSPENDED, null, false);

    assertThat(removed.getMessage()).contains("SUSPENDED").contains("The machine was removed");
    assertThat(kept.getMessage()).contains("left in place");
    assertThat(removed.validationMeta()).isSameAs(SUSPENDED);
    assertThat(removed.detail()).isEqualTo("suspended");
  }

  @Test
  void rejectedActivationWithoutVerdictReportsUnknown() {
    TamgaActivationRejectedException none =
        new TamgaActivationRejectedException(null, null, true);

    assertThat(none.code()).isEqualTo(ValidationCode.UNKNOWN);
    assertThat(none.detail()).isNull();
    assertThat(none.getMessage()).contains("unknown");
  }

  @Test
  void anOverLimitExceptionWithoutRollbackFailureReportsNone() {
    TamgaMachineOverLimitException limit = new TamgaMachineOverLimitException(SUSPENDED);

    assertThat(limit.rolledBack()).isTrue();
  }

  @Test
  void theSignatureErrorsCarryTheirCodes() {
    assertThat(new TamgaResponseSignatureException.MissingException().errorCode())
        .isEqualTo("RESPONSE_SIGNATURE_MISSING");
    assertThat(new TamgaResponseSignatureException.InvalidException("why").getMessage())
        .contains("why");
  }

  @Test
  void legacyCheckoutErrorHasNoCode() {
    assertThat(new TamgaCheckoutException("plain").errorCode()).isNull();
    assertThat(new TamgaCheckoutException.LicenseFileExpiredException(5L).license()).isNull();
  }

  @Test
  void theProofAndFileTimingErrorsExposeTheirTimes() {
    assertThat(new TamgaCheckoutException.FileNotYetValidException(10L, 5L).issuedAt())
        .isEqualTo(10L);
    assertThat(new TamgaCheckoutException.ProofTooOldException(1L, 2L).errorCode())
        .isEqualTo("PROOF_TOO_OLD");
    assertThat(new TamgaCheckoutException.ProductMismatchException("e", "a").actualProductId())
        .isEqualTo("a");
    assertThat(new TamgaCheckoutException.PolicyMismatchException("m", "p").actualPolicyId())
        .isEqualTo("p");
    assertThat(new TamgaCheckoutException.LicenseSuspendedException().license()).isNull();
  }

  @Test
  void rollbackFailedExposesBothFailuresAndToleratesMissingVerdict() {
    RuntimeException deleteFailure = new IllegalStateException("delete failed");
    TamgaActivationRollbackFailedException failed =
        new TamgaActivationRollbackFailedException(SUSPENDED, null, deleteFailure);
    TamgaActivationRollbackFailedException bare =
        new TamgaActivationRollbackFailedException(null, null, deleteFailure);

    assertThat(failed.errorCode()).isEqualTo("ACTIVATION_ROLLBACK_FAILED");
    assertThat(failed.code()).isEqualTo(ValidationCode.SUSPENDED);
    assertThat(failed.detail()).isEqualTo("suspended");
    assertThat(failed.rollbackFailure()).isSameAs(deleteFailure);
    assertThat(failed.machine()).isNull();
    assertThat(bare.code()).isEqualTo(ValidationCode.UNKNOWN);
    assertThat(bare.detail()).isNull();
    assertThat(bare.getMessage()).contains("unknown").contains("IllegalStateException");
  }
}
