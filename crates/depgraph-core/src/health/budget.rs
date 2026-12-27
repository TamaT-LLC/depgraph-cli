#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HealthAnalysisError {
    #[error("health analysis was cancelled")]
    Cancelled,
    #[error("health analysis exhausted its bounded work budget")]
    ResourceExhausted,
    /// The analysis produced more findings than the response may carry
    /// (Issue #581 names this bound apart from the work budget).
    #[error("health analysis exceeded its finding limit")]
    FindingLimit,
    #[error("health analysis detected an invalid graph result")]
    Integrity,
}

pub(crate) struct HealthAnalysisBudget {
    used: usize,
    maximum: usize,
}

impl HealthAnalysisBudget {
    pub(crate) const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    pub(crate) const fn used(&self) -> usize {
        self.used
    }

    pub(crate) fn step(
        &mut self,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<(), HealthAnalysisError> {
        check_cancelled(is_cancelled)?;
        if self.used >= self.maximum {
            return Err(HealthAnalysisError::ResourceExhausted);
        }
        self.used += 1;
        Ok(())
    }
}

/// Observe cancellation on a row that is not charged.
pub(crate) fn check_cancelled(
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<(), HealthAnalysisError> {
    if is_cancelled() {
        return Err(HealthAnalysisError::Cancelled);
    }
    Ok(())
}
