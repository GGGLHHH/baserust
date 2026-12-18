/// 面板记录的证书状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateStatus {
    /// 记录建好了，面板还没开始申请。
    NotStarted,
    Applying,
    Ready,
    /// 其余一切取值：`applyError`、`error`，以及以后新增的。
    Failed,
}

impl CertificateStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "init",
            Self::Applying => "applying",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }
}

impl From<&str> for CertificateStatus {
    fn from(text: &str) -> Self {
        match text.to_ascii_lowercase().as_str() {
            "" | "init" => Self::NotStarted,
            "applying" => Self::Applying,
            "ready" => Self::Ready,
            _ => Self::Failed,
        }
    }
}
