/// 文本不是约定的取值之一：库里的值被手工改过，或者两边版本不一致。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown value: {0}")]
pub struct UnknownText(String);

impl UnknownText {
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self(text.to_owned())
    }
}
