//! 各模块共用的输入规则(garde 的 `custom`)。只有一个模块用的规则写在它自己的 `model.rs`。

/// 文本里不许有 NUL 字符(`\0`)。Postgres 的 `text` 存不了它:不在这里挡住,就成了数据库报错、对外 500,而这明明是调用方
/// 填得不对。用户能填、会落库的文本字段都带上:`#[garde(length(…), custom(no_nul))]`。
pub fn no_nul(value: &str, _: &()) -> garde::Result {
    if value.contains('\0') {
        return Err(garde::Error::new("must not contain NUL characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_nul_is_refused() {
        for refused in ["\0", "a\0b", "尾巴\0"] {
            assert!(no_nul(refused, &()).is_err(), "{refused:?}");
        }
        for accepted in ["", "a", "换行\n和制表符\t都行", "\u{1}"] {
            assert!(no_nul(accepted, &()).is_ok(), "{accepted:?}");
        }
    }
}
