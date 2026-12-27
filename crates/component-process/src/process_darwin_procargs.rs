use std::mem::size_of;

/// Resolves the exec path, keeping a non-empty `proc_pidinfo` result and falling back to
/// `KERN_PROCARGS2` only when that lookup fails or yields an empty path.
pub(crate) fn resolve_exec_path(
    proc_info: anyhow::Result<String>,
    proc_args: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    match proc_info {
        Ok(path) if !path.is_empty() => Ok(path),
        Err(proc_info_err) => match proc_args() {
            Ok(path) if !path.is_empty() => Ok(path),
            _ => Err(proc_info_err),
        },
        Ok(_) => match proc_args() {
            Ok(path) if !path.is_empty() => Ok(path),
            Err(proc_args_err) => Err(proc_args_err),
            Ok(_) => Err(anyhow::anyhow!("the kern.procargs2 exec path is empty")),
        },
    }
}

/// Extracts the exec path from a `KERN_PROCARGS2` buffer: the leading native `argc` followed by
/// the NUL-terminated exec path.
pub(crate) fn parse_proc_args_exec_path(buf: &[u8]) -> anyhow::Result<String> {
    let after_argc = buf
        .get(size_of::<libc::c_int>()..)
        .ok_or_else(|| anyhow::anyhow!("the kern.procargs2 buffer is shorter than its argc prefix"))?;
    let end = after_argc
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| anyhow::anyhow!("the kern.procargs2 exec path is not NUL-terminated"))?;
    let path = after_argc.get(..end).unwrap_or_default();
    if path.is_empty() {
        return Err(anyhow::anyhow!("the kern.procargs2 exec path is empty"));
    }

    Ok(String::from_utf8_lossy(path).into_owned())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::{parse_proc_args_exec_path, resolve_exec_path};

    #[test]
    fn parse_proc_args_exec_path_skips_the_leading_argc_and_stops_at_the_first_nul() {
        let mut buf = 2i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/Applications/Murmur.app/Contents/MacOS/murmur\0\0argv0\0");
        assert_eq!(
            parse_proc_args_exec_path(&buf).expect("exec path"),
            "/Applications/Murmur.app/Contents/MacOS/murmur"
        );
    }

    #[test]
    fn parse_proc_args_exec_path_rejects_an_empty_buffer() {
        assert!(parse_proc_args_exec_path(&[]).is_err());
    }

    #[test]
    fn parse_proc_args_exec_path_rejects_a_path_without_a_nul_terminator() {
        let mut buf = 1i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/local/bin/murmur");
        assert!(parse_proc_args_exec_path(&buf).is_err());
    }

    #[test]
    fn parse_proc_args_exec_path_rejects_an_empty_exec_path() {
        let mut buf = 1i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"\0argv0\0");
        assert!(parse_proc_args_exec_path(&buf).is_err());
    }

    #[test]
    fn a_non_empty_proc_pidinfo_path_does_not_call_the_procargs2_fallback() {
        let called = Cell::new(false);
        let path = resolve_exec_path(Ok("/bin/murmur".to_owned()), || {
            called.set(true);
            Ok("/fallback".to_owned())
        })
        .expect("exec path");
        assert_eq!(path, "/bin/murmur");
        assert!(!called.get());
    }

    #[test]
    fn a_failed_proc_pidinfo_lookup_falls_back_to_procargs2() {
        let path = resolve_exec_path(Err(anyhow::anyhow!("proc_pidinfo failed")), || Ok("/bin/murmur".to_owned()))
            .expect("exec path");
        assert_eq!(path, "/bin/murmur");
    }

    #[test]
    fn an_empty_proc_pidinfo_path_falls_back_to_procargs2() {
        let path = resolve_exec_path(Ok(String::new()), || Ok("/bin/murmur".to_owned())).expect("exec path");
        assert_eq!(path, "/bin/murmur");
    }

    #[test]
    fn when_both_lookups_fail_the_proc_pidinfo_error_is_returned() {
        let err = resolve_exec_path(Err(anyhow::anyhow!("proc_pidinfo failed")), || {
            Err(anyhow::anyhow!("kern.procargs2 failed"))
        })
        .expect_err("both lookups failed");
        assert_eq!(err.to_string(), "proc_pidinfo failed");
    }

    #[test]
    fn an_empty_proc_pidinfo_path_with_a_failed_fallback_returns_the_fallback_error() {
        let err = resolve_exec_path(Ok(String::new()), || Err(anyhow::anyhow!("kern.procargs2 failed")))
            .expect_err("both lookups produced no path");
        assert_eq!(err.to_string(), "kern.procargs2 failed");
    }

    #[test]
    fn an_empty_proc_pidinfo_path_with_an_empty_fallback_returns_an_error() {
        let err = resolve_exec_path(Ok(String::new()), || Ok(String::new()))
            .expect_err("both lookups produced an empty path");
        assert_eq!(err.to_string(), "the kern.procargs2 exec path is empty");
    }
}
