use std::ffi::OsStr;
use std::fmt;
use std::path::Path;

pub(crate) fn escape_os(value: &OsStr) -> impl fmt::Display {
    escape_bytes(value.as_encoded_bytes())
}

pub(crate) fn escape_path(path: &Path) -> impl fmt::Display {
    escape_os(path.as_os_str())
}

// Also used after fork. Stream valid text and preserve invalid bytes without allocating.
pub(crate) fn escape_bytes(bytes: &[u8]) -> impl fmt::Display {
    fmt::from_fn(move |f| {
        for chunk in bytes.utf8_chunks() {
            for ch in chunk.valid().chars() {
                if ch.is_ascii() {
                    write!(f, "{}", std::ascii::escape_default(ch as u8))?;
                } else {
                    write!(f, "{}", ch.escape_debug())?;
                }
            }
            write!(f, "{}", chunk.invalid().escape_ascii())?;
        }
        Ok(())
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn os_diagnostics_preserve_non_utf8_bytes() {
        use std::os::unix::ffi::OsStringExt;

        let mut value = std::ffi::OsString::from("日志/Café/");
        value.push(std::ffi::OsString::from_vec(vec![0xff, b'\n']));
        value.push("服务\u{202e}");
        assert_eq!(
            escape_os(&value).to_string(),
            r"日志/Café/\xff\n服务\u{202e}"
        );
    }
}
