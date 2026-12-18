/// 和面板打交道时出的错。文字直接给人看，不含密钥，也不含面板返回的原始页面。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PanelError {
    /// 面板收到了请求并拒绝，内容是它给的原因。
    #[error("{0}")]
    Rejected(String),
    #[error("和面板通信失败：{0}")]
    Unreachable(String),
    /// 多半是地址填错了，连到了别的服务，或者面板的登录页。
    #[error("面板返回了无法识别的内容（HTTP {0}）")]
    Unrecognised(u16),
    /// 面板缺少必要的条件，整批都不该开始。
    #[error("{0}")]
    NotReady(String),
}
