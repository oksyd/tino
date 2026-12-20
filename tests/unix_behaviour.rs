#![cfg(target_os = "linux")]

mod common;

use common::seccomp::{ALLOW, DENY, SYSCALL, arg, eq, restrict};

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn tino_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tino")
}

fn tino_command() -> Command {
    let mut command = Command::new(tino_bin());
    for name in common::RUNTIME_ENV {
        command.env_remove(name);
    }
    command.arg("--no-config");
    command
}

const EXEC_POLICY: &[&str] = &["--exec-allow", "/bin/true"];

fn landlock_available(policy: &[&str]) -> bool {
    let output = tino_command()
        .arg("--restrict-warn-only")
        .args(policy)
        .args(["--", "/bin/true"])
        .output()
        .expect("run Landlock probe");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Landlock probe {policy:?} exited with {}: {stderr}",
        output.status
    );
    let available = !stderr.contains("access restriction unavailable; continuing");
    assert!(
        available || std::env::var_os("TINO_TEST_REQUIRE_LANDLOCK").is_none(),
        "Landlock policy {policy:?} unavailable: {stderr}"
    );
    available
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn unique_name(prefix: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(unique_name(prefix))
}

fn quoted_canonical_path(path: impl AsRef<std::path::Path>) -> String {
    let path = std::fs::canonicalize(path).unwrap();
    format!("\"{}\"", path.to_str().unwrap().escape_debug())
}

fn exec_paths(stdout: &[u8]) -> &str {
    str::from_utf8(stdout)
        .unwrap()
        .lines()
        .find(|line| line.starts_with("exec_restrict.allow_paths:"))
        .expect("missing execution allowlist")
}

fn write_exec_fixture(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).expect("write executable fixture");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod executable fixture");
}

fn without_capabilities(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    // Even a root CI runner must encounter EACCES on execute-only files. These
    // calls only reduce the forked launcher's privileges and allocate nothing.
    unsafe {
        command.pre_exec(|| {
            let header = [0x2008_0522u32, 0]; // Linux capability ABI version 3, self.
            let data = [0u32; 6]; // Two effective/permitted/inheritable triples.
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
                || libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[test]
fn exec_diagnostic_reaches_datagram_stderr_in_one_record() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    let (reader, writer) = UnixDatagram::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    let missing = format!("/tino-missing-{}", "\t".repeat(100));
    let status = tino_command()
        .arg("--")
        .arg(&missing)
        .stderr(OwnedFd::from(writer))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(127));
    let expected = format!(
        "tino: execvp failed for '{}': command or interpreter not found (errno 2)\n",
        missing.as_bytes().escape_ascii()
    );
    let mut record = [0; 1024];
    let len = reader.recv(&mut record).unwrap();
    assert_eq!(&record[..len], expected.as_bytes());
}

#[test]
fn long_warnings_preserve_utf8_in_each_stderr_datagram() {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

    let (reader, writer) = UnixDatagram::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    // Three-byte characters span multiple buffers regardless of the log prefix.
    let value = "界".repeat(libc::PIPE_BUF);
    let status = tino_command()
        .env("TINO_SUBREAPER", &value)
        .args(["--", "/bin/true"])
        .stderr(OwnedFd::from(writer))
        .status()
        .unwrap();
    assert!(status.success(), "{status}");

    let mut warning = String::new();
    let mut record = [0; libc::PIPE_BUF];
    while !warning.ends_with('\n') {
        let len = reader.recv(&mut record).unwrap();
        warning.push_str(str::from_utf8(&record[..len]).unwrap());
    }
    assert_eq!(
        warning,
        format!("WARN tino: invalid boolean env default: TINO_SUBREAPER={value}\n")
    );
}

#[test]
fn long_exec_diagnostic_reaches_regular_stderr_in_full() {
    let program = format!("/{}", "\x1b".repeat(80_000));
    let path = unique_temp_dir("tino-long-stderr");
    let status = tino_command()
        .arg("--")
        .arg(&program)
        .stderr(std::fs::File::create_new(&path).unwrap())
        .status()
        .unwrap();
    let diagnostic = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(status.code(), Some(126));
    assert_eq!(diagnostic.matches(r"\x1b").count(), program.len() - 1);
    assert!(diagnostic.ends_with(&format!("(errno {})\n", libc::ENAMETOOLONG)));
}

#[test]
fn diagnostics_reach_inherited_pipe_without_reopen_permission() {
    use std::os::fd::AsRawFd;

    let missing = format!("/tino-missing-{}\t", "a".repeat(150));
    for (args, code, tail) in [
        (vec!["--", missing.as_str()], 127, "(errno 2)\n"),
        (
            vec!["--unknown-option"],
            2,
            "Try 'tino --help' for usage.\n",
        ),
        (vec![], 2, "Try 'tino --help' for usage.\n"),
    ] {
        let expected = tino_command()
            .args(&args)
            .output()
            .expect("capture diagnostic");
        assert_eq!(expected.status.code(), Some(code));
        assert!(expected.stderr.ends_with(tail.as_bytes()));
        let (reader, writer) = std::io::pipe().expect("create stderr pipe");
        assert_eq!(unsafe { libc::fchmod(writer.as_raw_fd(), 0o400) }, 0);
        // One pipe buffer has room for an earlier message and the diagnostic.
        assert!(unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 1) } > 0);
        let prefix = "previous log\n";
        let iov = libc::iovec {
            iov_base: prefix.as_ptr().cast_mut().cast(),
            iov_len: prefix.len(),
        };
        let written = unsafe {
            libc::syscall(
                libc::SYS_pwritev2,
                writer.as_raw_fd(),
                &raw const iov,
                1,
                -1 as libc::c_long,
                -1 as libc::c_long,
                libc::RWF_NOWAIT,
            )
        };
        let prefix = if written < 0 {
            // Older kernels and restricted runtimes can only relay into an empty slot.
            let errno = std::io::Error::last_os_error().raw_os_error();
            assert!(
                matches!(
                    errno,
                    Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM | libc::EACCES)
                ),
                "{errno:?}"
            );
            ""
        } else {
            assert_eq!(written as usize, prefix.len());
            prefix
        };
        let status = {
            let mut command = tino_command();
            without_capabilities(&mut command);
            command
                .args(args)
                .stderr(writer)
                .status()
                .expect("run tino")
        };
        assert_eq!(status.code(), Some(code));
        let stderr = std::io::read_to_string(reader).expect("read diagnostic");
        assert_eq!(
            stderr,
            format!("{prefix}{}", String::from_utf8(expected.stderr).unwrap())
        );
    }
}

#[test]
fn landlock_exec_allows_execute_only_main_by_absolute_path_and_path_search() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-execute-only-main");
    std::fs::create_dir_all(&root).expect("create execute-only fixture directory");
    let program = root.join("probe");
    std::fs::copy("/bin/true", &program).expect("copy execute-only program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o111))
        .expect("remove read permissions");
    for main in [program.as_os_str(), std::ffi::OsStr::new("probe")] {
        let mut command = tino_command();
        command
            .env("PATH", &root)
            .args(["--exec-allow", "/bin/true", "--"])
            .arg(main);
        without_capabilities(&mut command);
        let output = command.output().expect("run execute-only main");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{main:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::remove_dir_all(root).expect("remove execute-only fixtures");
}

fn deny_syscall(command: &mut Command, syscall: libc::c_long) {
    restrict(command, [SYSCALL, eq(syscall as u32, 0, 1), DENY, ALLOW]);
}

#[test]
fn exec_path_search_keeps_commands_when_the_access_probe_is_unavailable() {
    let root = unique_temp_dir("tino-filtered-exec-access");
    std::fs::create_dir(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let denied = root.join("pwd");
    let interpreter = root.join("interpreter");
    write_exec_fixture(&interpreter, "#!/bin/sh\n");
    std::fs::write(&denied, "#!./interpreter\n").unwrap();
    std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o641)).unwrap();

    let mut command = tino_command();
    command
        .current_dir(&root)
        .env(
            "PATH",
            std::env::join_paths([root.as_path(), "/bin".as_ref()]).unwrap(),
        )
        .args(["--explain", "--exec-allow", "true", "--", "pwd"]);
    without_capabilities(&mut command);
    deny_syscall(&mut command, libc::SYS_faccessat2);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_exec_paths(&output.stdout, &["/bin/true".as_ref(), "/bin/pwd".as_ref()]);
    let paths = exec_paths(&output.stdout);
    for excluded in [denied, interpreter] {
        assert!(!paths.contains(&quoted_canonical_path(excluded)), "{paths}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_skips_main_without_effective_execute_permission() {
    let root = unique_temp_dir("tino-main-exec-access");
    std::fs::create_dir(&root).unwrap();
    let program = root.join("probe");
    std::fs::write(&program, "#!/bin/sh\n").unwrap();
    // The current user owns the file. Only other users have execute permission.
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o641)).unwrap();

    let allow_paths = |main: Option<&std::ffi::OsStr>| {
        let mut command = tino_command();
        command
            .env("PATH", &root)
            .args(["--explain", "--exec-allow", "/bin/true", "--"])
            .args(main);
        without_capabilities(&mut command);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        exec_paths(&output.stdout).to_owned()
    };
    // Neither the inaccessible script nor its shell should add a grant.
    let explicit_only = allow_paths(None);
    for main in [std::ffi::OsStr::new("probe"), program.as_os_str()] {
        assert_eq!(allow_paths(Some(main)), explicit_only, "{main:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_preserves_inaccessible_main_command_status() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-inaccessible-main");
    let private = root.join("private");
    std::fs::create_dir_all(&private).expect("create inaccessible main fixture");
    let program = private.join("main");
    std::fs::copy("/bin/true", &program).expect("copy inaccessible main");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600))
        .expect("remove directory search permission");

    for restricted in [false, true] {
        let mut command = tino_command();
        if restricted {
            command.args(["--exec-allow", "/bin/true"]);
        }
        command.arg("--").arg(&program);
        without_capabilities(&mut command);
        let output = command.output().expect("run inaccessible main");
        assert_eq!(
            output.status.code(),
            Some(126),
            "restricted={restricted}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("permission denied"));
    }

    // An explicitly requested allow path still requires successful validation.
    let mut command = tino_command();
    command
        .arg("--exec-allow")
        .arg(&program)
        .args(["--", "/bin/true"]);
    without_capabilities(&mut command);
    let output = command
        .output()
        .expect("validate inaccessible explicit allow path");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("open exec allow path"));

    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
        .expect("restore fixture directory access");
    std::fs::remove_dir_all(root).expect("remove inaccessible main fixture");
}

#[test]
fn landlock_exec_preserves_unexecutable_main_errors() {
    use std::os::unix::ffi::OsStrExt;

    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-unexecutable-main");
    std::fs::create_dir(&root).expect("create unexecutable main fixture");
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let loop_path = root.join("loop");
    std::os::unix::fs::symlink("loop", &loop_path).expect("create symlink loop");
    let long_path = root.join("x".repeat(256));
    let fifo = root.join("fifo");
    let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o700) }, 0);
    for (path, reason) in [
        (loop_path, "too many symbolic links or nested interpreters"),
        (long_path, "path or file name too long"),
        (fifo, "permission denied"),
        ("/dev/null".into(), "permission denied"),
    ] {
        for restricted in [false, true] {
            let mut command = tino_command();
            if restricted {
                command.args(["--exec-allow", "/bin/true"]);
            }
            let output = command.arg("--").arg(&path).output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(126),
                "path={path:?}, restricted={restricted}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(reason), "{path:?}: {stderr}");
        }
        let output = tino_command()
            .arg("--exec-allow")
            .arg(&path)
            .args(["--", "/bin/true"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "explicit path={path:?}");
    }
}

// Locate ELF segments without depending on patchelf or a compiler. /bin/true
// may be static on minimal systems, in which case interpreter tests skip it.
fn native_elf_segment(
    bytes: &[u8],
    kind: usize,
) -> Option<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    if !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    let little = bytes[5] == 1;
    let number = |offset: usize, len: usize| -> usize {
        let slice = &bytes[offset..offset + len];
        if little {
            slice
                .iter()
                .rev()
                .fold(0, |value, byte| (value << 8) | usize::from(*byte))
        } else {
            slice
                .iter()
                .fold(0, |value, byte| (value << 8) | usize::from(*byte))
        }
    };
    let (table, stride, count, offset_field, size_field, word) = match bytes[4] {
        1 => (number(28, 4), number(42, 2), number(44, 2), 4, 16, 4),
        2 => (number(32, 8), number(54, 2), number(56, 2), 8, 32, 8),
        _ => return None,
    };
    for index in 0..count {
        let header = table + index * stride;
        if number(header, 4) == kind {
            let offset = number(header + offset_field, word);
            return Some((
                header..header + stride,
                offset..offset + number(header + size_field, word),
            ));
        }
    }
    None
}

fn native_elf_interpreter_range(bytes: &[u8]) -> Option<std::ops::Range<usize>> {
    native_elf_segment(bytes, 3).map(|(_, range)| range)
}

#[test]
fn landlock_exec_uses_first_elf_interpreter() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let original = std::fs::read("/bin/true").expect("read native executable");
    let Some((interpreter_header, _)) = native_elf_segment(&original, 3) else {
        return;
    };
    let Some((note_header, _)) = native_elf_segment(&original, 4) else {
        return;
    };
    assert!(note_header.start > interpreter_header.start);
    let root = unique_temp_dir("tino-multiple-elf-interpreters");
    let allowed = root.join("empty");
    std::fs::create_dir_all(&allowed).unwrap();
    let program = root.join("probe");
    let (offset_field, size_field, word) = if original[4] == 2 {
        (8, 32, 8)
    } else {
        (4, 16, 4)
    };
    for invalid_range in [false, true] {
        let mut bytes = original.clone();
        bytes[note_header.clone()].copy_from_slice(&original[interpreter_header.clone()]);
        let extra = b"/definitely/missing/tino-ignored-interpreter\0";
        let offset = bytes.len() + if invalid_range { 4096 } else { 0 };
        for (field, value) in [(offset_field, offset), (size_field, extra.len())] {
            let value = value as u64;
            let (encoded, start) = if original[5] == 1 {
                (value.to_le_bytes(), 0)
            } else {
                (value.to_be_bytes(), 8 - word)
            };
            let field = note_header.start + field;
            bytes[field..field + word].copy_from_slice(&encoded[start..start + word]);
        }
        bytes.extend_from_slice(extra);
        std::fs::write(&program, bytes).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Command::new(&program).status().unwrap().success());
        // Cover automatic main-command discovery and strict explicit entries.
        for allow in [&allowed, &program] {
            let output = tino_command()
                .arg("--exec-allow")
                .arg(allow)
                .arg("--")
                .arg(&program)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(0),
                "invalid_range={invalid_range}, allow={allow:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_allows_file_backed_load_segments_past_eof() {
    use std::os::unix::ffi::OsStrExt;

    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let original = std::fs::read("/bin/true").expect("read native executable");
    let Some(interpreter) = native_elf_interpreter_range(&original) else {
        return;
    };
    let Some((extra_header, _)) = native_elf_segment(&original, 0x6474_e552) else {
        return; // Use the optional GNU_RELRO entry without changing the table size.
    };
    let root = unique_temp_dir("tino-elf-load-past-eof");
    let allowed = root.join("empty");
    std::fs::create_dir_all(&allowed).unwrap();
    let loader = std::ffi::OsStr::from_bytes(
        original[interpreter.clone()]
            .split(|byte| *byte == 0)
            .next()
            .unwrap(),
    );
    // A distinct inode prevents the shell fallback's system loader grant from
    // hiding failure to discover the main executable's actual interpreter.
    std::fs::copy(loader, root.join("ld")).expect("copy local loader");
    let program = root.join("probe");
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let offset = original.len().div_ceil(page) * page + page;
    let (offset_field, vaddr_field, size_field, memsz_field, align_field, flags_field, word) =
        if original[4] == 2 {
            (8, 16, 32, 40, 48, 4, 8)
        } else {
            (4, 8, 16, 20, 28, 24, 4)
        };
    for filesz in [0, 1, page] {
        let mut bytes = original.clone();
        bytes[interpreter.clone()].fill(0);
        bytes[interpreter.start..interpreter.start + 3].copy_from_slice(b"ld\0");
        bytes[extra_header.clone()].fill(0);
        for (field, len, value) in [
            (0, 4, 1),           // PT_LOAD
            (flags_field, 4, 4), // PF_R
            (offset_field, word, offset),
            (vaddr_field, word, 0x100_0000),
            (size_field, word, filesz),
            (memsz_field, word, page),
            (align_field, word, page),
        ] {
            let (encoded, start) = if original[5] == 1 {
                ((value as u64).to_le_bytes(), 0)
            } else {
                ((value as u64).to_be_bytes(), 8 - len)
            };
            let field = extra_header.start + field;
            bytes[field..field + len].copy_from_slice(&encoded[start..start + len]);
        }
        std::fs::write(&program, bytes).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Command::new(&program)
                .current_dir(&root)
                .status()
                .unwrap()
                .success(),
            "kernel must accept the fixture, filesz={filesz}"
        );
        for allow in [&allowed, &program] {
            let output = tino_command()
                .current_dir(&root)
                .arg("--exec-allow")
                .arg(allow)
                .arg("--")
                .arg(&program)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(0),
                "filesz={filesz}, allow={allow:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_resolves_bare_elf_loader_from_cwd() {
    use std::os::unix::ffi::OsStrExt;

    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let original = std::fs::read("/bin/true").expect("read native executable");
    let Some(range) = native_elf_interpreter_range(&original) else {
        return;
    };
    let loader = std::ffi::OsStr::from_bytes(
        original[range.clone()]
            .split(|byte| *byte == 0)
            .next()
            .unwrap(),
    );
    let root = unique_temp_dir("tino-relative-elf-loader");
    let allowed = root.join("empty");
    std::fs::create_dir_all(&allowed).expect("create ELF fixture directory");
    std::os::unix::fs::symlink(loader, root.join("auditld")).expect("link local loader");
    let program = root.join("probe");
    for interpreter in [b"auditld\0".as_slice(), b"./auditld\0"] {
        assert!(interpreter.len() <= range.len());
        let mut bytes = original.clone();
        bytes[range.clone()].fill(0);
        bytes[range.start..range.start + interpreter.len()].copy_from_slice(interpreter);
        std::fs::write(&program, bytes).expect("write native ELF with relative loader");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Command::new(&program)
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        let output = tino_command()
            .current_dir(&root)
            .env("PATH", &allowed)
            .arg("--exec-allow")
            .arg(&allowed)
            .arg("--")
            .arg(&program)
            .output()
            .expect("run ELF with relative loader under Landlock");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{interpreter:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::remove_dir_all(root).expect("remove ELF fixtures");
}

#[test]
fn landlock_exec_ignores_unreadable_later_path_candidate() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-unreadable-path");
    let first = root.join("first");
    let second = root.join("second");
    std::fs::create_dir_all(&first).expect("create first PATH dir");
    std::fs::create_dir_all(&second).expect("create second PATH dir");
    write_exec_fixture(&first.join("probe"), "#!/bin/sh\nexit 37\n");
    let unreadable = second.join("probe");
    std::fs::copy("/bin/true", &unreadable).expect("copy execute-only binary");
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o111))
        .expect("remove read permission");
    let path = std::env::join_paths([&first, &second]).expect("PATH");
    for args in [
        vec!["--", "probe"],
        vec!["--exec-allow", "/bin/true", "--", "probe"],
        vec!["--exec-allow", "probe", "--", "/usr/bin/env", "probe"],
    ] {
        let mut command = tino_command();
        command.env("PATH", &path).args(&args);
        without_capabilities(&mut command);
        let output = command
            .output()
            .expect("run past unreadable PATH candidate");
        assert_eq!(
            output.status.code(),
            Some(37),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // Explicitly requesting inspection of this file remains an error, proving
    // the permission fixture is effective even when the runner starts as root.
    let mut explicit = tino_command();
    explicit
        .arg("--exec-allow")
        .arg(&unreadable)
        .args(["--", "/bin/true"]);
    without_capabilities(&mut explicit);
    let output = explicit
        .output()
        .expect("probe unreadable explicit allow path");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("for interpreter discovery"));
    std::fs::remove_dir_all(root).expect("remove PATH fixtures");
}

#[test]
fn recursive_env_split_string_reports_an_error_without_aborting() {
    let root = unique_temp_dir("tino-recursive-env-split");
    std::fs::create_dir_all(&root).unwrap();
    let script = root.join("script");
    write_exec_fixture(&script, "#!/usr/bin/env -S ${TINO_SPLIT_LOOP}\n");
    for value in ["-S ${TINO_SPLIT_LOOP}", "--split-string=${TINO_SPLIT_LOOP}"] {
        let mut child = tino_command()
            .env("TINO_SPLIT_LOOP", value)
            .args(["--explain", "--exec-allow"])
            .arg(&script)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let status = wait_child_with_timeout(&mut child, Duration::from_secs(2));
        if status.is_none() {
            let _ = child.kill();
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            status.and_then(|status| status.code()),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("env split-string expansion exceeds 32 steps")
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_matches_kernel_shebang_argument_truncation() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-shebang-truncate");
    std::fs::create_dir_all(&root).expect("create shebang fixtures");
    let runner = root.join("runner");
    let extra = root.join("runnerX");
    write_exec_fixture(&runner, "#!/bin/sh\nexit 37\n");
    write_exec_fixture(&extra, "#!/bin/sh\nexit 39\n");
    let script = root.join("main");
    let command = "./runnerX";
    let prefix = "#!/usr/bin/env -S ";
    let padding = 256 - prefix.len() - command.len();
    write_exec_fixture(
        &script,
        &format!("{prefix}{}{command}\n", " ".repeat(padding)),
    );
    let allowed = root.join("empty");
    std::fs::create_dir(&allowed).unwrap();
    for allow in [None, Some(&allowed), Some(&script)] {
        let mut command = tino_command();
        command.current_dir(&root);
        if let Some(path) = allow {
            command.arg("--exec-allow").arg(path);
        }
        let output = command.arg("--").arg(&script).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(37),
            "allow={allow:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_preserves_env_dash_after_option_terminator() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-env-dash");
    std::fs::create_dir_all(&root).expect("create env dash fixtures");
    let runner = root.join("runner");
    write_exec_fixture(&runner, "#!/bin/sh\nexit 37\n");
    let script = root.join("main");
    write_exec_fixture(&script, "#!/usr/bin/env -S -- - ./runner\n");
    for allow in [None, Some("/bin/true"), Some(script.to_str().unwrap())] {
        let mut command = tino_command();
        if let Some(path) = allow {
            command.args(["--exec-allow", path]);
        }
        let output = command
            .current_dir(&root)
            .arg("--")
            .arg(&script)
            .output()
            .expect("run env dash script");
        assert_eq!(
            output.status.code(),
            Some(37),
            "allow={allow:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::remove_dir_all(root).expect("remove env dash fixtures");
}

#[test]
fn landlock_exec_preserves_env_single_quote_escapes() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-env-quote");
    std::fs::create_dir_all(&root).expect("create env quote fixtures");
    let script = root.join("main");
    for name in ["runner'quoted", r"runner\slash", "runner with spaces"] {
        let runner = root.join(name);
        write_exec_fixture(&runner, "#!/bin/sh\nexit 37\n");
        let escaped = name.replace('\\', "\\\\").replace('\'', "\\'");
        write_exec_fixture(&script, &format!("#!/usr/bin/env -S './{escaped}'\n"));
        for allow in [None, Some("/bin/true"), Some(script.to_str().unwrap())] {
            let mut command = tino_command();
            if let Some(path) = allow {
                command.args(["--exec-allow", path]);
            }
            let output = command
                .current_dir(&root)
                .arg("--")
                .arg(&script)
                .output()
                .expect("run escaped env interpreter");
            assert_eq!(
                output.status.code(),
                Some(37),
                "{name:?}, allow={allow:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    std::fs::remove_dir_all(root).expect("remove env quote fixtures");
}

#[test]
fn landlock_exec_discovers_env_aliases_with_nested_context() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-env-alias");
    let work = root.join("work");
    std::fs::create_dir_all(&work).expect("create env alias fixtures");
    // Keep argv[0]'s basename valid for env implementations that inspect it.
    // This remains an alias outside the standard /usr/bin/env and /bin/env paths.
    let alias = root.join("env");
    std::os::unix::fs::symlink("/usr/bin/env", &alias).expect("create env alias");
    let main = root.join("main");
    let runner = work.join("runner");
    write_exec_fixture(&work.join("leaf"), "#!/bin/sh\nexit 37\n");
    let allowed = root.join("empty");
    std::fs::create_dir(&allowed).unwrap();
    for (outer, inner) in [
        (
            "#!/proc/self/cwd/env -S PATH=work SELECTED=leaf runner\n",
            "#!/proc/self/cwd/env -S ${SELECTED}\n",
        ),
        (
            "#!./env -S -C work PATH=. SELECTED=leaf runner\n",
            "#!../env -S ${SELECTED}\n",
        ),
    ] {
        write_exec_fixture(&main, outer);
        write_exec_fixture(&runner, inner);
        for allow in [None, Some(&allowed), Some(&main)] {
            let mut command = tino_command();
            command
                .current_dir(&root)
                .env("PATH", "/usr/bin:/bin")
                .env_remove("SELECTED");
            if let Some(path) = allow {
                command.arg("--exec-allow").arg(path);
            }
            let output = command.arg("--").arg(&main).output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(37),
                "outer={outer:?}, inner={inner:?}, allow={allow:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_does_not_treat_an_unrelated_env_name_as_env() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-unrelated-env");
    std::fs::create_dir_all(&root).expect("create unrelated env fixtures");
    let interpreter = root.join("env");
    write_exec_fixture(&interpreter, "#!/bin/sh\nexec \"$TARGET\"\n");
    let helper = root.join("helper");
    std::fs::copy("/bin/false", &helper).expect("copy helper executable");
    let main = root.join("main");
    write_exec_fixture(&main, "#!./env -S helper\n");
    let allowed = root.join("empty");
    std::fs::create_dir(&allowed).unwrap();
    for allow in [None, Some(&allowed), Some(&main)] {
        let mut command = tino_command();
        command
            .current_dir(&root)
            .env("PATH", &root)
            .env("TARGET", &helper);
        if let Some(path) = allow {
            command.arg("--exec-allow").arg(path);
        }
        let output = command.arg("--").arg(&main).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(if allow.is_none() { 1 } else { 126 }),
            "allow={allow:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

fn native_env_fixture_status(command: &mut Command) -> ExitStatus {
    // GNU env and uutils differ on some option combinations. Compare tino
    // with the same fixture executed directly by the installed interpreter.
    let output = command.output().expect("run native env fixture");
    assert!(
        matches!(output.status.code(), Some(37 | 125)),
        "unexpected native env status {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.status
}

#[test]
fn landlock_exec_preserves_env_chdir_behavior() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-env-final-chdir");
    let work = root.join("work");
    let blocked = root.join("blocked");
    let allowed = root.join("empty");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(blocked.join("nested")).unwrap();
    std::fs::create_dir(&allowed).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |root| {
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    });
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
    write_exec_fixture(&work.join("runner"), "#!/bin/sh\nexit 37\n");
    std::os::unix::fs::symlink("/usr/bin/env", root.join("env")).unwrap();
    let main = root.join("main");
    for interpreter in ["/usr/bin/env", "./env"] {
        for options in [
            "-C missing -C work",
            "--chdir=blocked/nested --chdir=work",
            "-C '' -C work",
            "-C work -C work",
            "-C work -C missing",
            "-C work --chdir=blocked/nested",
            "-C work -C ''",
        ] {
            write_exec_fixture(&main, &format!("#!{interpreter} -S {options} ./runner\n"));
            let mut native = Command::new(&main);
            native.current_dir(&root);
            without_capabilities(&mut native);
            let expected = native_env_fixture_status(&mut native);
            for allow in [None, Some(&allowed), Some(&main)] {
                let mut command = tino_command();
                command.current_dir(&root);
                if let Some(path) = allow {
                    command.arg("--exec-allow").arg(path);
                }
                command.arg("--").arg(&main);
                without_capabilities(&mut command);
                let output = command.output().unwrap();
                assert_eq!(
                    output.status.code(),
                    expected.code(),
                    "interpreter={interpreter}, options={options}, allow={allow:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
    let runner = work.join("runner").canonicalize().unwrap();
    let expected = quoted_canonical_path(&runner);
    for (dir, allowed) in [("work", true), ("blocked", false)] {
        write_exec_fixture(&main, &format!("#!/usr/bin/env -S -C {dir} ${{RUNNER}}\n"));
        let mut command = tino_command();
        command
            .current_dir(&root)
            .env("RUNNER", &runner)
            .args(["--explain", "--exec-allow"])
            .arg(&main);
        without_capabilities(&mut command);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let paths = exec_paths(&output.stdout);
        assert_eq!(paths.contains(&expected), allowed, "{paths}");
    }
}

#[test]
fn landlock_exec_preserves_env_unset_behavior() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-env-ignore-unset");
    std::fs::create_dir(&root).unwrap();
    let runner = root.join("runner");
    write_exec_fixture(
        &runner,
        "#!/bin/sh\n[ \"$SELECTED\" = kept ] || exit 38\nexit 37\n",
    );
    let allowed = root.join("empty");
    std::fs::create_dir(&allowed).unwrap();
    std::os::unix::fs::symlink("/usr/bin/env", root.join("env")).unwrap();
    let main = root.join("main");
    for interpreter in ["/usr/bin/env", "./env"] {
        for options in [
            "-u = -i",
            "-i -u =",
            "--unset= --ignore-environment",
            "-u = -",
            "-u = -- -",
            "-u = -S '-i'",
            "-u SELECTED",
            "-u =",
            "--unset=",
        ] {
            write_exec_fixture(
                &main,
                &format!("#!{interpreter} -S {options} SELECTED=kept ./runner\n"),
            );
            let expected = native_env_fixture_status(
                Command::new(&main)
                    .current_dir(&root)
                    .env("SELECTED", "inherited"),
            );
            for allow in [None, Some(&allowed), Some(&main)] {
                let mut command = tino_command();
                command.current_dir(&root).env("SELECTED", "inherited");
                if let Some(path) = allow {
                    command.arg("--exec-allow").arg(path);
                }
                let output = command.arg("--").arg(&main).output().unwrap();
                assert_eq!(
                    output.status.code(),
                    expected.code(),
                    "interpreter={interpreter}, options={options}, allow={allow:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_preserves_env_signal_disposition_behavior() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-env-signal-options");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let runner = root.join("runner");
    write_exec_fixture(&runner, "#!/bin/sh\nexit 37\n");
    let allowed = root.join("empty");
    std::fs::create_dir(&allowed).unwrap();
    std::os::unix::fs::symlink("/usr/bin/env", root.join("env")).unwrap();
    let main = root.join("main");
    let mut cases = vec![
        "--ignore-signal=KILL --default-signal".to_owned(),
        "--default-signal=STOP --ignore-signal".to_owned(),
        "--default-signal --ignore-signal=KILL".to_owned(),
        "--ignore-signal --default-signal=STOP".to_owned(),
        "--ignore-signal=KILL --default-signal=TERM".to_owned(),
        "--ignore-signal=KILL --default-signal=".to_owned(),
        "--block-signal=KILL --default-signal".to_owned(),
        "--ignore-signal=0 --default-signal".to_owned(),
        "--ignore-signal=NOPE --default-signal".to_owned(),
        "--ignore-signal=999 --default-signal".to_owned(),
        "--block-signal=34".to_owned(),
        "--block-signal=RTMIN1,RTMIN-0,RTMAX+0".to_owned(),
        "--block-signal='RTMIN +1,RTMAX -1'".to_owned(),
        "--ignore-signal=RTMIN+30".to_owned(),
    ];
    for signal in [32, 33] {
        cases.extend([
            format!("--ignore-signal={signal} --default-signal"),
            format!("--default-signal={signal} --ignore-signal"),
            format!("--default-signal --ignore-signal={signal}"),
            format!("--block-signal={signal} --block-signal"),
            format!("--block-signal={signal} --default-signal"),
        ]);
    }
    for interpreter in ["/usr/bin/env", "./env"] {
        for options in &cases {
            write_exec_fixture(&main, &format!("#!{interpreter} -S {options} ./runner\n"));
            let expected = native_env_fixture_status(Command::new(&main).current_dir(&root));
            for allow in [None, Some(&allowed), Some(&main)] {
                let mut command = tino_command();
                command.current_dir(&root);
                if let Some(path) = allow {
                    command.arg("--exec-allow").arg(path);
                }
                let output = command.arg("--").arg(&main).output().unwrap();
                assert_eq!(
                    output.status.code(),
                    expected.code(),
                    "interpreter={interpreter}, options={options}, allow={allow:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

#[test]
fn landlock_exec_preserves_nested_env_context() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-nested-env");
    let work = root.join("work");
    let nested = work.join("nested");
    std::fs::create_dir_all(&nested).expect("create nested work dir");
    let start = root.join("start");
    let runner = work.join("runner");
    for path in [work.join("helper"), nested.join("helper")] {
        write_exec_fixture(&path, "#!/bin/sh\nexit 37\n");
    }
    let cases = [
        (
            "#!/usr/bin/env -S PATH=work runner\n",
            "#!/usr/bin/env helper\n",
        ),
        (
            "#!/usr/bin/env -S PATH=work SELECTED=helper runner\n",
            "#!/usr/bin/env -S ${SELECTED}\n",
        ),
        ("#!/usr/bin/env -S -C work ./runner\n", "#!./helper\n"),
        (
            "#!/usr/bin/env -S -C work ./runner\n",
            "#!/usr/bin/env -S -C nested ./helper\n",
        ),
        (
            "#!/usr/bin/env -S -C work PATH=. runner\n",
            "#!/usr/bin/env helper\n",
        ),
    ];
    for (outer, inner) in cases {
        write_exec_fixture(&start, outer);
        write_exec_fixture(&runner, inner);
        for explicit in [
            None,
            Some("/bin/true"),
            Some(start.to_str().expect("fixture path")),
        ] {
            let mut command = tino_command();
            command
                .current_dir(&root)
                .env("PATH", "/usr/bin:/bin")
                .env_remove("SELECTED");
            if let Some(path) = explicit {
                command.args(["--exec-allow", path]);
            }
            let output = command
                .arg("--")
                .arg(&start)
                .output()
                .expect("run nested interpreters");
            assert_eq!(
                output.status.code(),
                Some(37),
                "outer={outer:?}, inner={inner:?}, allow={explicit:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    std::fs::remove_dir_all(root).expect("remove nested env fixtures");
}

#[test]
fn landlock_exec_discovers_shared_interpreter_in_each_environment() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-shared-interpreter");
    std::fs::create_dir(&root).unwrap();
    let shared = root.join("shared");
    write_exec_fixture(&shared, "#!/usr/bin/env helper\n");
    for (name, code) in [("first", 11), ("second", 37)] {
        let dir = root.join(name);
        std::fs::create_dir(&dir).unwrap();
        write_exec_fixture(
            &dir.join("probe"),
            &format!("#!/usr/bin/env -S PATH={name} runner\n"),
        );
        std::os::unix::fs::symlink(&shared, dir.join("runner")).expect("shared runner symlink");
        write_exec_fixture(&dir.join("helper"), &format!("#!/bin/sh\nexit {code}\n"));
    }
    let output = tino_command()
        .current_dir(&root)
        .env("PATH", "first:second")
        .args([
            "--exec-allow",
            "probe",
            "--",
            "/bin/sh",
            "-c",
            "exec \"$1\"",
            "sh",
        ])
        .arg("second/probe")
        .output()
        .expect("run second shared interpreter context");
    assert_eq!(
        output.status.code(),
        Some(37),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(root).expect("remove shared interpreter fixtures");
}

#[test]
fn broken_stderr_logging_does_not_signal_the_managed_command() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    for verbose in [false, true] {
        let (reader, writer) = std::io::pipe().expect("create broken stderr pipe");
        drop(reader);
        let mut command = tino_command();
        if verbose {
            command.arg("-vv");
        }
        let mut child = command
            .args([
                "--exec-allow",
                "/bin/sleep",
                "--",
                "/bin/sh",
                "-c",
                "sleep 0.2; exit 37",
            ])
            .stdout(Stdio::null())
            .stderr(writer)
            .spawn()
            .expect("spawn broken stderr probe");
        let status = wait_child_with_timeout(&mut child, Duration::from_secs(5));
        if status.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(37),
            "verbose: {verbose}"
        );
    }
}

#[test]
fn externally_sent_sigpipe_is_forwarded() {
    let mut child = tino_command()
        .args([
            "--",
            "/bin/sh",
            "-c",
            "printf 'ready\\n'; read token; exit 99",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn external SIGPIPE probe");
    let mut stdout = BufReader::new(child.stdout.take().expect("probe stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read readiness marker");
    assert_eq!(line.trim(), "ready");
    // SAFETY: child.id() is the live supervisor PID returned by spawn.
    assert_eq!(
        unsafe { libc::kill(child.id().cast_signed(), libc::SIGPIPE) },
        0
    );
    let status = wait_child_with_timeout(&mut child, Duration::from_secs(2));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert_eq!(status.and_then(|s| s.code()), Some(128 + libc::SIGPIPE));
}

#[test]
fn default_shutdown_gives_the_service_time_to_finish() {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, time
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGUSR1})
def forwarded(sig):
    os.kill(os.getppid(), sig)
    if signal.sigtimedwait({sig}, 3) is None:
        os._exit(1)
forwarded(signal.SIGTERM)
time.sleep(0.8)
forwarded(signal.SIGTERM)
forwarded(signal.SIGUSR1)
os._exit(42)
"#;
    let status = tino_command()
        .args(["--", "python3", "-c", service])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(42));
}

fn assert_group_shutdown_waits_for_workers(options: &[&str], stop: &str) {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, sys, time
sig = signal.Signals[sys.argv[1]]
stop = {sig}
signal.pthread_sigmask(signal.SIG_BLOCK, stop)
supervisor, main = os.getppid(), os.getpid()
print(main, flush=True)
if os.fork():
    os.kill(supervisor, sig)
    os._exit(42 if signal.sigtimedwait(stop, 3) else 1)

signal.alarm(5)
signal.sigwait(stop)
# Wait for the supervisor to reap the main process before sending another stop.
while os.path.exists(f"/proc/{main}"):
    time.sleep(0.005)
if os.getppid() == supervisor:
    os.kill(supervisor, sig)
    signal.sigwait(stop)
    time.sleep(0.8)
    if os.getppid() == supervisor:
        print("worker finished", flush=True)
"#;
    let output = tino_command()
        .args(["-s", "-g", "-v", "-e", "42"])
        .args(options)
        .args(["--", "python3", "-c", service, stop])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let pid: u32 = stdout
        .strip_suffix("\nworker finished\n")
        .unwrap()
        .parse()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let first_stop = format!("INFO tino: forwarded {stop} to PGID {pid}");
    assert_eq!(
        stderr.lines().filter(|line| *line == first_stop).count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("main PID {pid} exited with status 42 after ")),
        "{stderr}"
    );
    let summary = stderr
        .lines()
        .find_map(|line| line.strip_prefix("INFO tino: exiting with 0; cleanup="))
        .unwrap();
    let (ms, counts) = summary.split_once(" ms, ").unwrap();
    assert!(ms.parse::<u128>().unwrap() >= 800, "{stderr}");
    assert_eq!(counts, "reaped_secondary=1, sigkill_sent=false");
}

#[test]
fn default_group_shutdown_waits_for_workers_after_main_exit() {
    assert_group_shutdown_waits_for_workers(&[], "SIGQUIT");
}

#[test]
fn custom_stop_signal_waits_for_workers_after_main_exit() {
    assert_group_shutdown_waits_for_workers(&["--stop-signal=usr1"], "SIGUSR1");
}

#[test]
fn custom_stop_signal_starts_local_escalation() {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, sys
sig = int(sys.argv[1])
marker = signal.SIGUSR2
signal.pthread_sigmask(signal.SIG_BLOCK, {sig, marker})
os.kill(os.getppid(), sig)
if signal.sigtimedwait({sig}, 2):
    os.kill(os.getppid(), marker)
    os._exit(42 if signal.sigtimedwait({marker}, 2) else 1)
os._exit(1)
"#;
    let realtime = libc::SIGRTMAX().to_string();
    for (opt, sig, code) in [
        (None, libc::SIGUSR1, 42),
        (Some("USR1"), libc::SIGUSR1, 137),
        (Some(&realtime), libc::SIGRTMAX(), 137),
        (Some("USR1"), libc::SIGTERM, 137),
    ] {
        let mut cmd = tino_command();
        if let Some(stop) = opt {
            cmd.args(["--stop-signal", stop]);
        }
        let output = cmd
            .args(["-t0", "--", "python3", "-c", service, &sig.to_string()])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{opt:?} {sig}: {output:?}"
        );
    }
}

#[test]
fn timed_group_shutdown_preserves_the_original_signal() {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, sys, time
stop = signal.Signals[sys.argv[1]]
marker = signal.SIGUSR2
signal.pthread_sigmask(signal.SIG_BLOCK, {stop, signal.SIGTERM, marker})
supervisor, main = os.getppid(), os.getpid()
reader, writer = os.pipe()
if os.fork():
    os.close(writer)
    os.kill(supervisor, stop)
    if not signal.sigtimedwait({stop}, 3):
        os._exit(1)
    os._exit(42 if os.read(reader, 1) else 1)

os.close(reader)
signal.alarm(5)
signal.sigwait({stop})
os.write(writer, b'1')
# A marker forwarded after the main process was reaped synchronizes with cleanup.
while os.path.exists(f'/proc/{main}'):
    time.sleep(0.005)
os.kill(supervisor, marker)
signal.sigwait({marker})
if signal.sigtimedwait({stop, signal.SIGTERM}, 0) is None:
    print('worker finished', flush=True)
"#;
    for stop in ["SIGTERM", "SIGQUIT"] {
        let output = tino_command()
            .args([
                "-s",
                "-g",
                "--grace-ms=5000",
                "--",
                "python3",
                "-c",
                service,
                stop,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(42), "{stop}: {output:?}");
        assert_eq!(output.stdout, b"worker finished\n", "{stop}");
    }
}

#[test]
fn queued_stop_signal_takes_precedence_over_natural_group_cleanup() {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, time
supervisor, main = os.getppid(), os.getpid()
# Python and tino may use different libcs with different SIGRTMIN values.
traffic, stop = signal.SIGRTMAX - 1, signal.SIGRTMAX
signal.pthread_sigmask(signal.SIG_BLOCK, {traffic, stop, signal.SIGTERM})
def wait_state(pid, wanted):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        with open(f'/proc/{pid}/stat') as stat:
            if stat.read().rsplit(')', 1)[1].split()[0] == wanted:
                return
        time.sleep(0.001)
    raise TimeoutError(f'process {pid} never reached {wanted}')
if os.fork():
    # Queue the stop while the main service is alive, then exit before tino can run.
    os.kill(supervisor, signal.SIGSTOP)
    wait_state(supervisor, 'T')
    for _ in range(96):
        os.kill(supervisor, traffic)
    os.kill(supervisor, stop)
    os._exit(42)

try:
    wait_state(main, 'Z')
finally:
    os.kill(supervisor, signal.SIGCONT)
signal.alarm(3)
print(signal.sigwait({stop, signal.SIGTERM}).name, flush=True)
# Concurrent tests share the per-user real-time signal queue limit. One
# forwarded marker suffices to prove the ordinary signal filter was restored.
signal.sigwait({traffic})
print('traffic delivered', flush=True)
"#;
    for grace in [&[][..], &["--grace-ms=2000"]] {
        let output = tino_command()
            .args(grace)
            .args(["-s", "-g", "--stop-signal"])
            .arg(libc::SIGRTMAX().to_string())
            .args(["--", "python3", "-c", service])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(42), "{output:?}");
        assert_eq!(
            output.stdout, b"SIGRTMAX\ntraffic delivered\n",
            "{output:?}"
        );
    }
}

#[test]
fn natural_main_exit_bounds_default_group_cleanup() {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, time
stop = {signal.SIGTERM}
signal.pthread_sigmask(signal.SIG_BLOCK, stop)
if os.fork():
    # The original group still needs cleanup after the leader leaves it.
    os.setpgid(0, os.getpgid(os.getppid()))
    os._exit(42)
if signal.sigtimedwait(stop, 3):
    print("stopping", flush=True)
time.sleep(3)
print("outlived cleanup", flush=True)
"#;
    let mut command = tino_command();
    // Model a runtime that lets processes change only their own group.
    restrict(
        &mut command,
        [
            SYSCALL,
            eq(libc::SYS_setpgid as u32, 0, 3),
            arg(0),
            eq(0, 1, 0),
            DENY,
            ALLOW,
        ],
    );
    let output = command
        .args(["-s", "-g", "--", "python3", "-c", service])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(42));
    assert_eq!(output.stdout, b"stopping\n");
}

#[test]
fn first_stop_during_natural_cleanup_waits_for_adopted_worker() {
    if !python3_available() {
        return;
    }
    let service = r#"import os, signal, time
supervisor, main = os.getppid(), os.getpid()
if os.fork():
    os._exit(42)
signal.alarm(3)
# Wait until tino has reaped the main process and is polling for this worker.
while True:
    with open(f'/proc/{supervisor}/stat') as stat:
        if not os.path.exists(f'/proc/{main}') and stat.read().rsplit(')', 1)[1].startswith(' S '):
            break
    time.sleep(0.001)
os.kill(supervisor, signal.SIGTERM)
time.sleep(0.05)
"#;
    let output = tino_command()
        .args(["-s", "-v", "-t3000", "--", "python3", "-c", service])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(42), "{output:?}");
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(log.contains("received SIGTERM after main PID"), "{log}");
    assert!(
        log.contains("reaped_secondary=1, sigkill_sent=false"),
        "{log}"
    );
}

#[test]
fn shutdown_grace_is_shared_by_main_and_descendant_cleanup() {
    if !python3_available() {
        return;
    }
    let script = r#"import os, signal, time
# The worker inherits the blocked signal. Only the main process consumes it.
stop = {signal.SIGTERM}
signal.pthread_sigmask(signal.SIG_BLOCK, stop)
pid = os.fork()
if pid == 0:
    time.sleep(5)
    os._exit(1)
print(pid, flush=True)
signal.sigwait(stop)
time.sleep(1.3)
os._exit(37)
"#;
    let mut child = tino_command()
        .args([
            "-s",
            "-g",
            "--grace-ms",
            "2000",
            "--",
            "python3",
            "-c",
            script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shared grace probe");
    let mut stdout = BufReader::new(child.stdout.take().expect("probe stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read grandchild PID");
    let grandchild: libc::pid_t = line.trim().parse().expect("grandchild PID");
    let started = Instant::now();
    // SAFETY: child.id() is the live supervisor PID returned by spawn.
    assert_eq!(
        unsafe { libc::kill(child.id().cast_signed(), libc::SIGTERM) },
        0
    );
    // A restarted grace period would take at least 3.3 seconds. Allow 0.9
    // seconds for scheduling and reaping beyond the shared 2-second deadline.
    let status = wait_child_with_timeout(&mut child, Duration::from_millis(2900));
    if status.is_none() {
        let _ = unsafe { libc::kill(grandchild, libc::SIGKILL) };
        if wait_child_with_timeout(&mut child, Duration::from_secs(1)).is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(37),
        "elapsed: {:?}",
        started.elapsed()
    );
    assert!(!process_exists(grandchild), "descendant must be reaped");
}

#[test]
fn signals_during_group_cleanup_preserve_main_exit_and_are_forwarded() {
    if !python3_available() {
        return;
    }
    let script = r#"import os, signal, time
reader, writer = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(reader)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGUSR1, lambda *_: os._exit(0))
    signal.signal(signal.SIGUSR2, signal.SIG_IGN)
    os.write(writer, b'1')
    os.close(writer)
    while True: time.sleep(1)
else:
    os.close(writer)
    os.read(reader, 1)
    os.close(reader)
    print(pid, flush=True)
    os._exit(37)
"#;
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGUSR1, libc::SIGUSR2] {
        let mut child = tino_command()
            .args([
                "-s",
                "-g",
                "-v",
                "--stop-signal=USR2",
                "--grace-ms",
                "5000",
                "--",
                "python3",
                "-c",
                script,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cleanup probe");
        let mut stdout = BufReader::new(child.stdout.take().expect("probe stdout"));
        let mut line = String::new();
        stdout.read_line(&mut line).expect("read grandchild PID");
        let grandchild: libc::pid_t = line.trim().parse().expect("grandchild PID");
        let mut stderr = BufReader::new(child.stderr.take().expect("probe stderr"));
        loop {
            line.clear();
            assert_ne!(stderr.read_line(&mut line).expect("read cleanup log"), 0);
            if line.contains("sent SIGTERM to PGID") {
                break;
            }
        }
        // The log marks entry into cleanup, after the main exit is recorded.
        assert_eq!(unsafe { libc::kill(child.id().cast_signed(), sig) }, 0);
        let status = wait_child_with_timeout(&mut child, Duration::from_secs(2));
        if status.is_none() {
            let _ = child.kill();
            let _ = unsafe { libc::kill(grandchild, libc::SIGKILL) };
            let _ = child.wait();
        }
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(37),
            "cleanup signal {sig}"
        );
        assert!(
            !process_exists(grandchild),
            "cleanup must reap the descendant"
        );
        let log = std::io::read_to_string(stderr).unwrap();
        let sent_kill = sig != libc::SIGUSR1;
        assert!(
            log.contains(&format!("reaped_secondary=1, sigkill_sent={sent_kill}")),
            "{log}"
        );
    }
}

fn assert_landlock_preserves_exec_format(path: &std::path::Path, shell_stdout: Option<&[u8]>) {
    let native = tino_command().arg("--").arg(path).output().unwrap();
    let restricted = tino_command()
        .arg("--exec-allow")
        .arg(path)
        .arg("--")
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(restricted, native, "exec result for {path:?}");
    if cfg!(target_env = "musl") {
        // musl returns ENOEXEC directly for these files.
        assert_eq!(native.status.code(), Some(126));
        assert!(
            String::from_utf8_lossy(&native.stderr).contains("not a recognized executable format")
        );
    } else if let Some(stdout) = shell_stdout {
        assert!(native.status.success());
        assert_eq!(native.stdout, stdout);
    } else {
        assert!(!native.status.success());
        assert!(!String::from_utf8_lossy(&native.stderr).contains("tino: execvp failed"));
    }
}

fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if let Some(status) = child.try_wait().expect("poll child status") {
            return Some(status);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn process_exists(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 performs existence/permission checking without delivering a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    err.raw_os_error().is_some_and(|code| code == libc::EPERM)
}

fn wait_for_process_to_exit(pid: libc::pid_t, timeout: Duration) -> bool {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if !process_exists(pid) {
            return true;
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn parse_pid_and_pgid(output: &[u8]) -> (libc::pid_t, libc::pid_t) {
    let stdout = String::from_utf8_lossy(output);
    let mut fields = stdout.split_whitespace();
    let pid = fields
        .next()
        .expect("pid field")
        .parse::<libc::pid_t>()
        .expect("parse pid field");
    let pgid = fields
        .next()
        .expect("pgid field")
        .parse::<libc::pid_t>()
        .expect("parse pgid field");
    assert!(
        fields.next().is_none(),
        "unexpected extra process group fields: {stdout:?}"
    );
    (pid, pgid)
}

#[test]
fn help_flag_prints_usage_and_exits_successfully() {
    let output = tino_command()
        .arg("--help")
        .output()
        .expect("failed to run tino --help");

    assert!(output.status.success(), "help flag exited with failure");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("usage: tino [OPTIONS] [--] CMD [ARGS...]")
            && stdout.contains("tino --explain [OPTIONS] [[--] CMD [ARGS...]]")
            && stdout.contains("tino (--print-config | --write-config) [OPTIONS]")
            && stdout.contains("tino --check-config\n"),
        "unexpected help output\n{}",
        stdout
    );
    assert!(output.stderr.is_empty(), "help should not write to stderr");
    for flag in [
        "--subreaper",
        "--parent-death-signal",
        "--pgroup-kill",
        "--warn-on-reap",
        "--grace-ms",
        "--remap-exit",
        "--verbose",
        "--help",
        "--version",
        "--write-restrict",
        "--write-allow",
        "--write-preset",
        "--write-no-dev",
        "--restrict-warn-only",
        "--bind-tcp-allow",
        "--connect-tcp-allow",
        "--scope-signals",
        "--scope-abstract-unix",
        "--exec-allow",
        "--device-ioctl-allow",
        "--expand-env",
        "--print-config",
        "--write-config",
        "--check-config",
        "--no-config",
        "--explain",
    ] {
        assert!(
            stdout.split_ascii_whitespace().any(|word| word == flag),
            "help is missing public option {flag}"
        );
    }
}

#[test]
fn diagnostic_file_size_limits_preserve_exit_status() {
    use std::os::unix::process::CommandExt;

    let root = unique_temp_dir("tino-diagnostic-file-limit");
    std::fs::create_dir(&root).unwrap();
    let missing = root.join("missing");
    for (args, expected, stdout) in [
        (vec!["--invalid"], 2, false),
        (
            vec![
                "--write-allow",
                missing.to_str().unwrap(),
                "--",
                "/bin/true",
            ],
            1,
            false,
        ),
        (vec!["--help"], 1, true),
        (vec!["--print-config", "--subreaper"], 1, true),
        (vec!["--explain", "--", "/bin/true"], 1, true),
    ] {
        let file = std::fs::File::create(root.join("output")).unwrap();
        let mut command = tino_command();
        command.args(&args);
        if stdout {
            command.stdout(file);
        } else {
            command.stderr(file);
        }
        // SAFETY: only the forked launcher's resource limit changes; no
        // allocation or locking occurs before exec.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let result = command.output().expect("run with diagnostic file limit");
        assert_eq!(result.status.code(), Some(expected), "{args:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn control_commands_report_stdout_write_failures() {
    for args in [
        &["-h"][..],
        &["--help"],
        &["-V"],
        &["--version"],
        &["--explain"],
        &["--print-config", "--subreaper"],
    ] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open full output device");
        let read_only = std::fs::File::open("/dev/null").unwrap();
        for stdout in [full, read_only] {
            let output = tino_command()
                .args(args)
                .stdout(stdout)
                .output()
                .expect("run control command with failing stdout");
            assert_eq!(output.status.code(), Some(1), "{args:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("write stdout"),
                "{args:?}: {:?}",
                output.stderr
            );
        }
    }
}

#[test]
fn version_flag_prints_version_and_exits_successfully() {
    let output = tino_command()
        .arg("--version")
        .output()
        .expect("failed to run tino --version");

    assert!(output.status.success(), "version flag exited with failure");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("tino "),
        "unexpected version output\n{}",
        stdout
    );
}

#[test]
fn parse_errors_give_one_help_hint_without_requiring_a_command() {
    for (option, reason) in [
        ("--nope", "unexpected argument: --nope"),
        ("--print-config", "--print-config does not accept CMD"),
        ("--write-config", "--write-config does not accept CMD"),
        ("--check-config", "--check-config does not accept CMD"),
    ] {
        let output = Command::new(tino_bin())
            .args([option, "--", "/bin/true"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{option}");
        assert!(output.stdout.is_empty(), "{option}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("ERROR tino: {reason}\nTry 'tino --help' for usage.\n")
        );
    }
}

#[test]
fn long_supervision_options_match_short_forms() {
    let run = |args: &[&str]| {
        let output = tino_command().args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    assert_eq!(
        run(&["-pTERM", "-vv", "--explain", "--", "/bin/true"]),
        run(&[
            "--parent-death-signal=TERM",
            "--verbose",
            "--verbose",
            "--explain",
            "--",
            "/bin/true"
        ])
    );
    let output = tino_command()
        .args(["--", "/bin/echo", "--parent-death-signal=TERM", "--verbose"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"--parent-death-signal=TERM --verbose\n");
}

#[test]
fn usage_errors_return_two_before_signal_setup() {
    for args in [
        &["--print-config", "--", "/bin/sh", "-c", "printf unexpected"][..],
        &["--write-config", "--", "/bin/sh", "-c", "printf unexpected"],
        &["--explain", "--print-config", "--", "/bin/true"],
        &["--write-allow", "relative", "--", "/bin/true"],
        // Reject the relative exec path before trying to open /dev/null as a directory.
        &[
            "--write-allow=/dev/null",
            "--exec-allow=./service",
            "--",
            "/bin/true",
        ],
        &["--device-ioctl-allow", "dev", "--", "/bin/true"],
        &["--expand-env", "--", "/bin/echo", "${UNFINISHED"],
        &["--", ""],
    ] {
        let mut command = tino_command();
        let output = command.args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        deny_syscall(&mut command, libc::SYS_signalfd4);
        assert_eq!(command.output().unwrap(), output, "{args:?}");
    }
}

#[test]
fn signal_read_failure_reports_the_operation_and_os_error() {
    let mut command = tino_command();
    // Fail the fixed-size signal read after the child exits.
    restrict(
        &mut command,
        [
            SYSCALL,
            eq(libc::SYS_read as u32, 0, 3),
            arg(2),
            eq(size_of::<libc::signalfd_siginfo>() as u32, 0, 1),
            DENY,
            ALLOW,
        ],
    );
    let output = command
        .args(["-e", "1", "--", "/bin/true"])
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("read signalfd"), "{stderr}");
    let denied = std::io::Error::from_raw_os_error(libc::EPERM);
    assert!(stderr.contains(&denied.to_string()), "{stderr}");
}

#[test]
fn operational_failures_and_child_exit_codes_are_preserved() {
    let mut command = tino_command();
    deny_syscall(&mut command, libc::SYS_signalfd4);
    let output = command.args(["--", "/bin/true"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("signalfd"));

    let missing = unique_temp_dir("tino-missing-allow-dir");
    let output = tino_command()
        .arg("--write-allow")
        .arg(&missing)
        .args(["--", "/bin/sh", "-c", "printf unexpected"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    for code in [1, 2, 23] {
        let output = tino_command()
            .args(["--", "/bin/sh", "-c", &format!("exit {code}")])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn conflicting_control_modes_exit_with_error() {
    let output = Command::new(tino_bin())
        .args(["--check-config", "--write-config"])
        .output()
        .expect("failed to run tino conflicting control-mode test");

    assert_eq!(output.status.code(), Some(2), "conflicting modes must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--check-config cannot be used with --write-config"),
        "unexpected stderr:\n{stderr}"
    );
}

#[test]
fn no_config_check_config_exits_with_error() {
    let output = tino_command()
        .arg("--check-config")
        .output()
        .expect("failed to run tino no-config check-config test");

    assert_eq!(
        output.status.code(),
        Some(2),
        "contradictory config modes must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--no-config cannot be used with --check-config"),
        "unexpected stderr:\n{stderr}"
    );
}

#[test]
fn check_config_rejects_inline_runtime_options() {
    for (args, option) in [
        (
            vec!["--check-config", "--write-allow", "/tmp"],
            "--write-allow",
        ),
        (vec!["--check-config", "--grace-ms", "500"], "--grace-ms"),
        (
            vec!["--check-config", "--stop-signal", "USR1"],
            "--stop-signal",
        ),
        (vec!["-t500", "--check-config"], "--grace-ms"),
        (vec!["--check-config", "--verbose"], "--verbose"),
        (
            vec!["--check-config", "--parent-death-signal=TERM"],
            "--parent-death-signal",
        ),
    ] {
        let output = Command::new(tino_bin())
            .args(args)
            .output()
            .expect("failed to run tino check-config inline option test");

        assert_eq!(
            output.status.code(),
            Some(2),
            "check-config with inline runtime option must fail"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("--check-config does not accept {option}")),
            "unexpected stderr:\n{stderr}"
        );
    }
}

#[test]
fn attached_flag_values_are_rejected_before_running_the_command() {
    for flag in [
        "--no-config=false",
        "--restrict-warn-only=false",
        "--help=false",
        "-h=false",
        "-V=",
        "-gh=false",
        "-vV=false",
        "-g=false",
        "-s=false",
        "-w=false",
        "-v=2",
    ] {
        let output = tino_command()
            .args([flag, "--", "/bin/sh", "-c", "printf child-was-started"])
            .output()
            .expect("run malformed flag probe");
        assert_eq!(output.status.code(), Some(2), "{flag}");
        assert!(output.stdout.is_empty(), "{flag}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("does not take a value"),
            "{flag}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn landlock_path_options_reject_surrounding_whitespace() {
    let output = tino_command()
        .args(["--write-allow", " /tmp", "--explain", "--", "/bin/true"])
        .output()
        .expect("failed to run tino whitespace path option test");

    assert!(
        !output.status.success(),
        "path option with surrounding whitespace must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--write-allow DIR cannot have surrounding whitespace")
            && stderr.contains("' /tmp'"),
        "unexpected stderr:\n{stderr}"
    );
}

#[test]
fn landlock_path_options_reject_relative_allow_paths() {
    let output = tino_command()
        .args(["--write-allow", "logs", "--explain", "--", "/bin/true"])
        .output()
        .expect("failed to run tino relative path option test");

    assert!(
        !output.status.success(),
        "relative write allow path must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--write-allow DIR must be an absolute path") && stderr.contains("'logs'"),
        "unexpected stderr:\n{stderr}"
    );
}

#[test]
fn missing_command_exits_with_error() {
    let output = tino_command()
        .env("TINO_KILL_PROCESS_GROUP", "bad")
        .args(["-wvv", "--"])
        .output()
        .expect("failed to run tino without a command");

    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2 when CMD is missing"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "ERROR tino: missing CMD\nTry 'tino --help' for usage.\n"
    );
}

#[test]
fn successful_command_is_quiet_by_default() {
    let output = tino_command()
        .args(["--", "/bin/true"])
        .output()
        .expect("failed to run tino quiet-default test");

    assert!(
        output.status.success(),
        "quiet-default command failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "default successful execution should not emit logs\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn default_run_preserves_parent_process_group() {
    // SAFETY: getpgrp(2) has no preconditions.
    let parent_pgid = unsafe { libc::getpgrp() };
    let output = tino_command()
        .args([
            "--",
            "sh",
            "-c",
            r#"printf '%s %s\n' "$$" "$(cut -d ' ' -f 5 /proc/$$/stat)""#,
        ])
        .output()
        .expect("failed to run tino process-group default test");

    assert!(
        output.status.success(),
        "process-group default test failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let (_, child_pgid) = parse_pid_and_pgid(&output.stdout);
    assert_eq!(
        child_pgid, parent_pgid,
        "default mode should not create a child process group"
    );
}

#[test]
fn pgroup_failure_prevents_launch_even_with_exit_remapping() {
    let mut command = tino_command();
    deny_syscall(&mut command, libc::SYS_setpgid);
    let output = command
        .args(["-g", "-e", "1", "--", "/bin/echo", "started"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("child process group"));
}

#[test]
fn child_signal_mask_failure_reports_errno_before_exec() {
    let mut command = tino_command();
    restrict(
        &mut command,
        [
            SYSCALL,
            eq(libc::SYS_rt_sigprocmask as u32, 0, 3),
            arg(0),
            eq(libc::SIG_SETMASK as u32, 0, 1),
            DENY,
            ALLOW,
        ],
    );
    let output = command
        .args(["-e1", "--", "/bin/echo", "started"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason = format!(
        "failed to restore signal mask in child (errno {})",
        libc::EPERM
    );
    assert!(stderr.contains(&reason), "{stderr}");
}

#[test]
fn pgroup_kill_starts_child_as_process_group_leader() {
    let output = tino_command()
        .args([
            "-g",
            "--",
            "sh",
            "-c",
            r#"printf '%s %s\n' "$$" "$(cut -d ' ' -f 5 /proc/$$/stat)""#,
        ])
        .output()
        .expect("failed to run tino process-group enabled test");

    assert!(
        output.status.success(),
        "process-group enabled test failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let (child_pid, child_pgid) = parse_pid_and_pgid(&output.stdout);
    assert_eq!(
        child_pgid, child_pid,
        "--pgroup-kill should make the child the process-group leader"
    );
}

#[test]
fn invalid_env_default_warning_escapes_control_bytes() {
    for args in [&["--", "/bin/true"][..], &["--explain"][..]] {
        let output = tino_command()
            .args(args)
            .env("TINO_SUBREAPER", "\u{1b}[31m")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let bytes = if args == ["--explain"] {
            &output.stdout
        } else {
            &output.stderr
        };
        let diagnostic = String::from_utf8_lossy(bytes);
        assert!(
            diagnostic.contains(r"invalid boolean env default: TINO_SUBREAPER=\x1b[31m"),
            "{diagnostic}"
        );
        assert!(!diagnostic.contains('\u{1b}'), "{diagnostic}");
    }
}

#[test]
fn explain_validates_verbosity_environment_range() {
    for name in ["TINO_VERBOSITY", "TINI_VERBOSITY"] {
        for value in ["0", "1", "2", "3"] {
            assert_explain_lines(
                tino_command().env(name, value),
                &[
                    &format!("verbosity: {value}"),
                    &format!("verbosity.source: env:{name}"),
                ],
            );
        }
        for value in ["4", "255", "256", "-1", "noise", ""] {
            assert_explain_lines(
                tino_command().env(name, value),
                &[
                    "verbosity: 0",
                    "verbosity.source: default",
                    &format!("- invalid {name}={value}: expected 0-3"),
                ],
            );
        }
    }
}

#[test]
fn invalid_verbosity_warning_escapes_control_bytes() {
    for name in ["TINO_VERBOSITY", "TINI_VERBOSITY"] {
        let output = tino_command()
            .env_clear()
            .env(name, "\u{1b}[31m")
            .args(["--", "/bin/true"])
            .output()
            .expect("run tino with invalid verbosity");
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(r"invalid {name}=\x1b[31m")),
            "{stderr}"
        );
        assert!(!stderr.contains('\u{1b}'), "{stderr}");
    }
}

#[test]
fn verbose_successful_command_reports_exit() {
    let output = tino_command()
        .args(["-v", "-g", "--", "/bin/true"])
        .output()
        .expect("failed to run tino verbose exit test");

    assert!(
        output.status.success(),
        "verbose command failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("SIGTERM"), "{stderr}");
    assert!(
        stderr.contains("INFO tino: exiting with 0"),
        "verbose execution should report exit status\n{stderr}"
    );
}

#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn remapping_only_zero_needs_no_shared_memory() {
    for codes in [&["-e0"][..], &["-e0", "--remap-exit=0"]] {
        let mut command = tino_command();
        restrict(
            &mut command,
            [
                SYSCALL,
                eq(libc::SYS_mmap as u32, 0, 3),
                arg(3),
                eq((libc::MAP_SHARED | libc::MAP_ANONYMOUS) as u32, 0, 1),
                DENY,
                ALLOW,
            ],
        );
        let output = command
            .args(codes)
            .args(["--", "/bin/sh", "-c", "exit 37"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(37), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
}

#[test]
fn remap_exit_only_zeroes_matching_service_statuses() {
    for (codes, script, expected) in [
        (&["-e1"][..], "exit 1", 0),
        (&["-e0", "-e3"], "exit 3", 0),
        (&["-e3", "-e0"], "exit 5", 5),
        (&["-e126"], "exit 126", 0),
        (&["-e127"], "exit 127", 0),
        (&["-e143"], "kill -TERM $$", 0),
        (&["-e255"], "exit 255", 0),
    ] {
        let output = tino_command()
            .args(codes)
            .args(["--", "/bin/sh", "-c", script])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{script}: {output:?}");
        assert!(output.stderr.is_empty(), "{script}: {output:?}");
    }
}

#[test]
fn expand_env_preserves_child_argument_boundaries() {
    let output = tino_command()
        .args([
            "--expand-env",
            "--",
            "/bin/sh",
            "-c",
            r#"printf '%s\0' "$@""#,
            "sh",
            "-port=${SERVICE_PORT:-8900}",
            "${SERVICE_NAME}",
            "${SERVICE_PORT}",
            "--",
            "",
        ])
        .env_remove("SERVICE_PORT")
        .env("SERVICE_NAME", "collector * $HOME")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"-port=8900\0collector * $HOME\0\0--\0\0");
}

#[test]
fn expand_env_leaves_unbraced_dollar_names_unchanged() {
    let output = tino_command()
        .args(["--expand-env", "--", "/bin/echo", "$SERVICE_PORT"])
        .env("SERVICE_PORT", "9000")
        .output()
        .expect("failed to run tino unbraced expand-env test");

    assert!(
        output.status.success(),
        "unbraced expand-env scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "$SERVICE_PORT\n");
}

#[test]
fn expand_env_keeps_escaped_dollar_inside_default_literal() {
    let missing = format!(
        "__TINO_TEST_MISSING_LITERAL_DEFAULT_{}__",
        std::process::id()
    );
    let arg = format!("${{{missing}:-x$${{HOME}}y}}");
    let output = tino_command()
        .args(["--expand-env", "--", "/bin/echo"])
        .arg(arg)
        .env_remove(&missing)
        .output()
        .expect("failed to run tino escaped-default expand-env test");

    assert!(
        output.status.success(),
        "escaped-default expand-env scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "x${HOME}y\n");
}

#[test]
fn expand_env_preserves_balanced_braces_in_defaults() {
    let output = tino_command()
        .env("SERVICE_PORT", "9000")
        .env_remove("SERVICE_CONFIG")
        .args([
            "--expand-env",
            "--",
            "/bin/echo",
            r#"${SERVICE_PORT:-{"port":8900}}"#,
            r#"${SERVICE_CONFIG:-{"options":{},"port":${SERVICE_PORT}}/tail}"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "9000 {\"options\":{},\"port\":9000}/tail\n"
    );
}

#[test]
fn expand_env_reports_invalid_syntax() {
    let output = tino_command()
        .args(["--expand-env", "--", "/bin/echo", "${SERVICE_PORT"])
        .output()
        .expect("failed to run tino invalid expand-env test");

    assert!(
        !output.status.success(),
        "expected invalid expansion syntax to fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("missing closing '}'"),
        "expected missing-brace error\n{stderr}"
    );
}

#[test]
fn expand_env_limits_only_defaults_that_are_evaluated() {
    for (depth, value, expected_code, expected_stdout) in [
        (32, "", 0, "fallback\n"),
        (33, "", 2, ""),
        (33, "set", 0, "set\n"),
    ] {
        let expression = format!(
            "{}fallback{}",
            "${TINO_NESTED:-".repeat(depth),
            "}".repeat(depth)
        );
        let output = tino_command()
            .args(["--expand-env", "--", "/bin/echo"])
            .arg(expression)
            .env("TINO_NESTED", value)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected_code), "{output:?}");
        assert_eq!(output.stdout, expected_stdout.as_bytes());
        if expected_code == 2 {
            assert!(String::from_utf8_lossy(&output.stderr).contains("nesting exceeds 32 levels"));
        }
    }
}

#[test]
fn expand_env_points_to_the_invalid_argument_without_echoing_its_contents() {
    for expression in [
        "${TOKEN:=private-marker}",
        "${private-marker!:-value}",
        "${BAD:\u{1b}}",
    ] {
        let output = tino_command()
            .args([
                "--expand-env",
                "--",
                "/bin/echo",
                "other-marker",
                expression,
            ])
            .output()
            .expect("run invalid expansion");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("private-marker"), "{stderr}");
        assert!(!stderr.contains("other-marker"), "{stderr}");
        assert!(!stderr.contains('\u{1b}'), "{stderr}");
        assert!(stderr.contains("argv[2]"), "{stderr}");
        assert!(stderr.contains("${VAR:-default}"), "{stderr}");
    }
}

#[test]
fn expand_env_rejects_non_utf8_values_as_invalid_arguments() {
    use std::os::unix::ffi::OsStrExt;

    for explain in [false, true] {
        let output = tino_command()
            .args(explain.then_some("--explain"))
            .args([
                "--expand-env",
                "--",
                "/bin/echo",
                "${SERVICE_NAME:-fallback}",
            ])
            .env(
                "SERVICE_NAME",
                std::ffi::OsStr::from_bytes(b"private-marker\xff"),
            )
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("argv[1]"), "{stderr}");
        assert!(
            stderr.contains("'SERVICE_NAME' is not valid UTF-8"),
            "{stderr}"
        );
        assert!(!stderr.contains("private-marker"), "{stderr}");
    }
}

#[test]
fn empty_program_stops_expansion_before_later_arguments() {
    use std::os::unix::ffi::OsStrExt;

    for explain in [false, true] {
        for extra in [None, Some("${TINO_LATER}")] {
            let output = tino_command()
                .args(explain.then_some("--explain"))
                .args(["--expand-env", "--", "${TINO_MISSING_PROGRAM}"])
                .args(extra)
                .env_remove("TINO_MISSING_PROGRAM")
                .env("TINO_LATER", std::ffi::OsStr::from_bytes(b"\xff"))
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.contains("command program cannot be empty"),
                "{stderr}"
            );
            assert!(!stderr.contains("TINO_LATER"), "{stderr}");
        }
    }
}

#[test]
fn print_config_emits_line_based_config_without_running_child() {
    let output = tino_command()
        .args([
            "--print-config",
            "--grace-ms=500",
            "--expand-env",
            "--write-preset",
            "runtime",
            "--write-allow",
            "/tmp",
            "--bind-tcp-allow",
            "8900",
            "--exec-allow",
            "/bin/sh",
        ])
        .output()
        .expect("failed to run tino print-config test");

    assert!(
        output.status.success(),
        "print-config failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        concat!(
            "grace-ms 500\n",
            "write-allow /tmp\n",
            "write-preset runtime\n",
            "bind-tcp-allow 8900\n",
            "exec-allow /bin/sh\n",
            "expand-env\n",
        )
    );
}

#[test]
fn print_config_rejects_missing_write_allow_path() {
    let missing = unique_temp_dir("tino-missing-print-config").join("服务日志");
    let missing = missing
        .to_str()
        .expect("missing print-config path must be UTF-8");
    let output = tino_command()
        .args([
            "--print-config",
            "--restrict-warn-only",
            "--write-allow",
            missing,
        ])
        .output()
        .expect("failed to run tino print-config missing-path test");

    assert!(
        !output.status.success(),
        "print-config should reject missing write allow paths"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "--write-allow directory '{}'",
            missing.escape_debug()
        )) && stderr.contains(&std::io::Error::from_raw_os_error(libc::ENOENT).to_string()),
        "expected write-allow validation error\n{stderr}"
    );
}

#[test]
fn warn_only_rejects_a_file_as_a_writable_directory_before_launch() {
    let output = tino_command()
        .args([
            "--restrict-warn-only",
            "--write-allow",
            "/bin/sh",
            "--",
            "/bin/echo",
            "started",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--write-allow directory '/bin/sh'"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string()),
        "{stderr}"
    );
}

#[test]
fn print_config_validates_runtime_options() {
    let missing = format!("__tino_missing_print_config_{}__", std::process::id());
    let output = tino_command()
        .args(["--print-config", "--exec-allow"])
        .arg(missing)
        .output()
        .expect("failed to run tino print-config validation test");

    assert!(
        !output.status.success(),
        "print-config should reject invalid runtime options"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("resolve exec allow path"),
        "expected exec-allow validation error\n{stderr}"
    );
}

#[test]
fn explain_lists_only_effective_exit_mappings() {
    assert_explain_lines(tino_command().args(["-e0", "-e0"]), &["remap_exit: []"]);
    assert_explain_lines(
        tino_command().args(["-e143", "-e0", "-e3", "--remap-exit=143"]),
        &["remap_exit: [3, 143]"],
    );
}

#[test]
fn explain_lists_each_default_stop_signal_once() {
    for extra in [None, Some("term"), Some("SIGINT"), Some("3")] {
        let mut command = tino_command();
        if let Some(signal) = extra {
            command.args(["--stop-signal", signal]);
        }
        assert_explain_lines(&mut command, &["stop_signals: [SIGTERM, SIGINT, SIGQUIT]"]);
    }
}

#[test]
fn explain_reports_effective_configuration() {
    let root = unique_temp_dir("tino-explain");
    let allowed_dir = root.join("服务 日志");
    std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");

    let output = tino_command()
        .args([
            "--expand-env",
            "--stop-signal=usr1",
            "--parent-death-signal=TERM",
            "--write-restrict",
            "--write-allow",
            allowed_dir.to_str().expect("allowed dir utf-8"),
            "--explain",
            "--",
            "/bin/echo",
            "-port=${SERVICE_PORT:-8900}",
        ])
        .env_remove("SERVICE_PORT")
        .env("TINO_SUBREAPER", "1")
        .env("TINO_KILL_PROCESS_GROUP", "1")
        .env("TINO_VERBOSITY", "2")
        .output()
        .expect("failed to run tino explain test");

    assert!(
        output.status.success(),
        "explain scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.lines().any(|line| line == "grace_ms: external"));
    assert!(
        stdout
            .lines()
            .any(|line| line == "stop_signals: [SIGTERM, SIGINT, SIGQUIT, SIGUSR1]")
    );
    assert!(
        stdout.contains("mode: explain"),
        "missing explain header\n{stdout}"
    );
    assert!(
        stdout.contains("subreaper: true"),
        "missing effective subreaper\n{stdout}"
    );
    for expected in [
        "subreaper.source: env:TINO_SUBREAPER",
        "pgroup_kill: true",
        "pgroup_kill.source: env:TINO_KILL_PROCESS_GROUP",
        "verbosity: 2",
        "verbosity.source: env:TINO_VERBOSITY",
        "parent_death_signal: SIGTERM",
    ] {
        assert!(stdout.lines().any(|line| line == expected), "{stdout}");
    }
    assert!(!stdout.contains("pdeath:"), "{stdout}");
    assert!(
        stdout.contains(r#"command.effective: ["/bin/echo", "-port=8900"]"#),
        "missing effective command\n{stdout}"
    );
    assert!(
        stdout.contains("write_restrict.enabled: true"),
        "missing write restriction status\n{stdout}"
    );
    assert!(
        stdout.contains("write_restrict.presets: []"),
        "missing preset list\n{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line == "write_restrict.auto_allow_dev: true"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&quoted_canonical_path(&allowed_dir)),
        "missing canonical allowlist path\n{stdout}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn warn_on_reap_takes_precedence_over_subreaper_defaults() {
    for (name, value) in [
        ("TINO_SUBREAPER", "yes"),
        ("TINO_SUBREAPER", "invalid"),
        ("TINI_SUBREAPER", "0"),
    ] {
        let output = tino_command()
            .args(["-w", "--explain"])
            .env(name, value)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let preview = String::from_utf8_lossy(&output.stdout);
        assert!(preview.contains("subreaper: true"), "{preview}");
        assert!(
            preview.contains("subreaper.source: --warn-on-reap"),
            "{preview}"
        );
        assert!(!preview.contains(name), "{preview}");
    }
}

fn assert_explain_lines(command: &mut Command, expected: &[&str]) {
    let output = command.arg("--explain").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for &expected in expected {
        assert!(
            stdout.lines().any(|line| line == expected),
            "missing {expected:?}\n{stdout}"
        );
    }
}

#[test]
fn explain_reports_tini_environment_defaults() {
    assert_explain_lines(
        tino_command()
            .env("TINI_SUBREAPER", "")
            .env("TINI_KILL_PROCESS_GROUP", "0")
            .env("TINI_VERBOSITY", "3"),
        &[
            "subreaper: true",
            "subreaper.source: env:TINI_SUBREAPER",
            "pgroup_kill: true",
            "pgroup_kill.source: env:TINI_KILL_PROCESS_GROUP",
            "verbosity: 3",
            "verbosity.source: env:TINI_VERBOSITY",
        ],
    );
}

#[test]
fn explain_prefers_tino_environment_per_setting() {
    assert_explain_lines(
        tino_command()
            .env("TINI_SUBREAPER", "1")
            .env("TINI_KILL_PROCESS_GROUP", "false")
            .env("TINI_VERBOSITY", "3")
            .env("TINO_SUBREAPER", "false")
            .env("TINO_VERBOSITY", "0"),
        &[
            "subreaper: false",
            "subreaper.source: env:TINO_SUBREAPER",
            "pgroup_kill: true",
            "pgroup_kill.source: env:TINI_KILL_PROCESS_GROUP",
            "verbosity: 0",
            "verbosity.source: env:TINO_VERBOSITY",
        ],
    );
}

#[test]
fn invalid_tino_defaults_warn_without_falling_back_to_tini() {
    use std::os::unix::ffi::OsStrExt;

    assert_explain_lines(
        tino_command()
            .env("TINI_SUBREAPER", "1")
            .env("TINI_KILL_PROCESS_GROUP", "1")
            .env("TINI_VERBOSITY", "3")
            .env("TINO_SUBREAPER", "maybe")
            .env(
                "TINO_KILL_PROCESS_GROUP",
                std::ffi::OsStr::from_bytes(b"1\xff"),
            )
            .env("TINO_VERBOSITY", "noise"),
        &[
            "subreaper: false",
            "subreaper.source: default",
            "pgroup_kill: false",
            "pgroup_kill.source: default",
            "verbosity: 0",
            "verbosity.source: default",
            "- invalid boolean env default: TINO_SUBREAPER=maybe",
            r"- invalid boolean env default: TINO_KILL_PROCESS_GROUP=1\xff",
            "- invalid TINO_VERBOSITY=noise: expected 0-3",
        ],
    );
}

#[test]
fn explain_reports_configured_sources_when_flags_override_environment() {
    assert_explain_lines(
        tino_command()
            .arg("-sgv")
            .env("TINO_SUBREAPER", "false")
            .env("TINO_KILL_PROCESS_GROUP", "0")
            .env("TINO_VERBOSITY", "3"),
        &[
            "subreaper: true",
            "subreaper.source: configured",
            "pgroup_kill: true",
            "pgroup_kill.source: configured",
            "verbosity: 1",
            "verbosity.source: configured",
        ],
    );
}

#[test]
fn debug_log_reports_effective_environment_defaults() {
    let output = tino_command()
        .args(["--", "/bin/true"])
        .env("TINO_SUBREAPER", "false")
        .env("TINI_KILL_PROCESS_GROUP", "0")
        .env("TINO_VERBOSITY", "3")
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    for expected in [
        "DEBUG tino: subreaper disabled via TINO_SUBREAPER",
        "DEBUG tino: process group kill enabled via TINI_KILL_PROCESS_GROUP",
        "DEBUG tino: verbosity sourced from TINO_VERBOSITY: 3",
    ] {
        assert!(stderr.lines().any(|line| line == expected), "{stderr}");
    }
}

#[test]
fn explain_reports_write_preset_expansion() {
    let output = tino_command()
        .args(["--write-preset", "tmp", "--explain", "--", "/bin/true"])
        .output()
        .expect("failed to run tino explain preset test");

    assert!(
        output.status.success(),
        "explain preset scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#"write_restrict.presets: ["tmp"]"#),
        "missing preset list\n{stdout}"
    );
    assert!(
        stdout.contains("/tmp"),
        "missing expanded tmp preset path\n{stdout}"
    );
}

fn limit_spare_fds(command: &mut Command, spare: libc::rlim_t) {
    use std::os::unix::process::CommandExt;

    let max_fds = 3 + spare; // stdin, stdout, stderr
    let limit = libc::rlimit {
        rlim_cur: max_fds,
        rlim_max: max_fds,
    };
    // The budget excludes terminal job control. Redirecting stdio alone
    // still lets tino open the test runner's controlling terminal via /dev/tty.
    // SAFETY: both calls affect only the forked child before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 || libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[test]
fn verbose_exit_status_is_logged_with_one_spare_fd() {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    let (reader, writer) = UnixStream::pair().unwrap();
    let mut command = tino_command();
    limit_spare_fds(&mut command, 1);
    let status = command
        .args(["-v", "--", "/bin/sh", "-c", "exit 42"])
        .stderr(OwnedFd::from(writer))
        .status()
        .unwrap();
    drop(command);
    assert_eq!(status.code(), Some(42));
    let log = std::io::read_to_string(reader).unwrap();
    assert!(log.contains("exiting with 42"), "{log:?}");
}

#[test]
fn nonblocking_terminal_with_one_spare_fd() {
    use std::os::fd::AsRawFd;

    let (master, slave) = common::open_pty();
    // SAFETY: this test exclusively owns the fresh terminal pair.
    assert_eq!(
        unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        0
    );
    let run = |args: &[&str]| {
        let mut command = tino_command();
        limit_spare_fds(&mut command, 1);
        command
            .args(args)
            .stderr(slave.try_clone().unwrap())
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(run(&["--bad-option"]), Some(2));
    if landlock_available(&["--write-restrict", "--write-no-dev"]) {
        assert_eq!(
            run(&["--write-restrict", "--write-no-dev", "--", "/bin/true"]),
            Some(0)
        );
    }
    drop(slave);
    // Linux returns EIO after the last slave closes.
    let mut lines = BufReader::new(master).lines().map_while(Result::ok);
    assert!(lines.any(|line| line.contains("--bad-option")));
}

#[test]
fn landlock_needs_only_one_free_descriptor_for_the_ruleset() {
    let mut policy = vec!["--write-restrict", "--write-no-dev"];
    if !landlock_available(&policy) {
        return;
    }
    let root = unique_temp_dir("tino-ruleset-fd");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let check = |dir: &str, options: &[&str], expected| {
        let mut command = tino_command();
        limit_spare_fds(&mut command, 1);
        let output = command
            .args(options)
            .args(["--", "/bin/sh", "-c", r#"mkdir "$1" || exit 42"#, "probe"])
            .arg(root.join(dir))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{dir}: {output:?}");
        assert_eq!(root.join(dir).exists(), expected == 0);
    };
    // The same descriptor limit must allow the command to create a directory.
    check("control", &[], 0);
    check("strict", &policy, 42);
    policy.push("--restrict-warn-only");
    check("warn", &policy, 42);
}

#[test]
fn explain_requires_a_validated_explicit_path_match() {
    let explain = |spare, args: &[&str]| {
        let mut command = tino_command();
        limit_spare_fds(&mut command, spare);
        command
            .env("PATH", "/bin")
            .arg("--explain")
            .args(args)
            .output()
            .unwrap()
    };

    let missing = explain(1, &["--exec-allow", "/tmp", "--exec-allow", "true"]);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");

    let missing = explain(1, &["--exec-allow", "/dev/null/cmd", "--", "/dev/null/cmd"]);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");

    // A single slot pins the main executable but cannot inspect its interpreter.
    let args = ["--exec-allow", "true", "--", "/bin/true"];
    let incomplete = explain(1, &args);
    assert_eq!(incomplete.status.code(), Some(1), "{incomplete:?}");
    assert!(incomplete.stdout.is_empty());

    let loader = native_elf_interpreter_range(&std::fs::read("/bin/true").unwrap()).is_some();
    let existing = explain(2 + libc::rlim_t::from(loader), &args);
    assert!(existing.status.success(), "{existing:?}");
    assert_exec_paths(&existing.stdout, &["/bin/true".as_ref()]);
}

#[test]
fn expand_env_resolves_the_program_once_for_preview_and_launch() {
    let root = unique_temp_dir("tino-expanded-program");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let program = root.join("服务 ${LITERAL}");
    write_exec_fixture(&program, "#!/bin/sh\nprintf '%s\\n' \"$1\"\n");

    let run = |explain: bool| {
        tino_command()
            .env("PROGRAM", &program)
            .env("LITERAL", "unexpected")
            .args(explain.then_some("--explain"))
            .arg("--expand-env")
            .args(EXEC_POLICY)
            .args(["--", "${PROGRAM}", "$${LITERAL}"])
            .output()
            .unwrap()
    };
    let preview = run(true);
    assert!(preview.status.success(), "{preview:?}");
    assert_exec_paths(&preview.stdout, &[&program, "/bin/true".as_ref()]);
    let stdout = str::from_utf8(&preview.stdout).unwrap();
    let original = r#"command.original: ["${PROGRAM}", "$${LITERAL}"]"#;
    let effective = format!(r#"command.effective: [{program:?}, "${{LITERAL}}"]"#);
    for expected in [original, &effective] {
        assert!(stdout.lines().any(|line| line == expected), "{stdout}");
    }

    if landlock_available(EXEC_POLICY) {
        let output = run(false);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"${LITERAL}\n");
    }
}

#[test]
fn explain_opens_explicit_main_command_once() {
    // After inspecting the program and its optional loader, reuse the reader's
    // descriptor for the directory, even when it appears first on the CLI.
    let program = "/bin/true";
    let loader = native_elf_interpreter_range(&std::fs::read(program).unwrap()).is_some();
    let mut command = tino_command();
    limit_spare_fds(&mut command, 2 + libc::rlim_t::from(loader));
    let output = command
        .env("TINO_TEST_PROGRAM", program)
        .args(["--explain", "--expand-env", "--exec-allow", "/tmp"])
        .args(["--exec-allow", program])
        .args(["--", "${TINO_TEST_PROGRAM}"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_exec_paths(&output.stdout, &[program.as_ref(), "/tmp".as_ref()]);
}

fn assert_exec_paths(stdout: &[u8], expected: &[&std::path::Path]) {
    let paths = exec_paths(stdout);
    for entry in expected {
        assert!(paths.contains(&quoted_canonical_path(entry)), "{paths}");
    }
}

#[test]
fn shared_exec_interpreter_needs_only_one_pinned_descriptor() {
    let root = unique_temp_dir("tino-shared-exec");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let first = root.join("first");
    let second = root.join("second");
    for script in [&first, &second] {
        write_exec_fixture(script, "#!/bin/true\n");
    }

    // Two scripts, one interpreter, its optional loader and one reader.
    let loader = native_elf_interpreter_range(&std::fs::read("/bin/true").unwrap()).is_some();
    let descriptors = 4 + libc::rlim_t::from(loader);
    for preview in [true, false] {
        if !preview && !landlock_available(EXEC_POLICY) {
            break;
        }
        let mut command = tino_command();
        if preview {
            command.arg("--explain");
        }
        // Supervision also owns a signalfd.
        limit_spare_fds(&mut command, descriptors + libc::rlim_t::from(!preview));
        let output = command
            .arg("--exec-allow")
            .arg(&first)
            .arg("--exec-allow")
            .arg(&second)
            .arg("--")
            .arg(&first)
            .output()
            .unwrap();
        assert!(output.status.success(), "preview={preview}: {output:?}");
        if preview {
            assert_exec_paths(&output.stdout, &[&first, &second, "/bin/true".as_ref()]);
        }
    }
}

#[test]
fn explain_escapes_canonical_paths_once_in_each_allowlist() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};

    let root = unique_temp_dir("tino-explain-路径");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let target = root.join(std::ffi::OsStr::from_bytes(b"quote\"-\xff-\n"));
    std::fs::create_dir(&target).unwrap();
    let link = root.join("link");
    symlink(&target, &link).unwrap();

    let mut command = tino_command();
    command.arg("--explain");
    for option in ["--write-allow", "--exec-allow", "--device-ioctl-allow"] {
        command.arg(option).arg(&link).arg(option).arg(&root);
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let root = root.canonicalize().unwrap();
    let root = root.to_str().unwrap().escape_debug();
    for key in [
        "write_restrict.allow_dirs",
        "exec_restrict.allow_paths",
        "device_ioctl_restrict.allow_paths",
    ] {
        let expected = format!(r#"{key}: ["{root}", "{root}/quote\"-\xff-\n"]"#);
        assert!(stdout.lines().any(|line| line == expected), "{stdout}");
    }
}

#[test]
fn explain_opens_repeated_allow_directory_once() {
    for (option, expected) in [
        ("--write-allow", r#"write_restrict.allow_dirs: ["/"]"#),
        ("--exec-allow", r#"exec_restrict.allow_paths: ["/"]"#),
        (
            "--device-ioctl-allow",
            r#"device_ioctl_restrict.allow_paths: ["/"]"#,
        ),
    ] {
        let mut command = tino_command();
        if option == "--write-allow" {
            // Extra separators and "." still name the same directory.
            command.args(["--write-no-dev", "--write-allow", "/./"]);
        }
        command.args(["--explain", option, "/", option, "/"]);
        limit_spare_fds(&mut command, 1);
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{option} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.lines().any(|line| line == expected), "{stdout}");
    }
}

#[test]
fn explain_reports_tcp_restrictions() {
    let output = tino_command()
        .args([
            "--bind-tcp-allow=65535",
            "--bind-tcp-allow=8900",
            "--bind-tcp-allow",
            "8900",
            "--connect-tcp-allow",
            "443",
            "--explain",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("failed to run tino explain tcp test");

    assert!(
        output.status.success(),
        "explain TCP scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("tcp_restrict.enabled: true"),
        "missing TCP restriction status\n{stdout}"
    );
    assert!(
        stdout.contains("tcp_restrict.bind_allow_ports: [8900, 65535]"),
        "missing bind TCP allowlist\n{stdout}"
    );
    assert!(
        stdout.contains("tcp_restrict.connect_allow_ports: [443]"),
        "missing connect TCP allowlist\n{stdout}"
    );
}

#[test]
fn explain_distinguishes_each_tcp_direction() {
    for (options, bind, connect) in [
        (&[][..], "unrestricted", "unrestricted"),
        (&["--bind-tcp-allow=8080"][..], "allowlist", "unrestricted"),
        (
            &["--connect-tcp-allow=443"][..],
            "unrestricted",
            "allowlist",
        ),
        (
            &["--bind-tcp-allow=8080", "--connect-tcp-allow=443"][..],
            "allowlist",
            "allowlist",
        ),
    ] {
        let output = tino_command()
            .arg("--explain")
            .args(options)
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        for (direction, mode) in [("bind", bind), ("connect", connect)] {
            let expected = format!("tcp_restrict.{direction}_mode: {mode}");
            assert!(stdout.lines().any(|line| line == expected), "{stdout}");
        }
    }
}

#[test]
fn explain_distinguishes_an_explicit_dev_rule_from_the_default() {
    let alias = unique_temp_dir("tino-dev-alias");
    std::os::unix::fs::symlink("/dev", &alias).unwrap();
    let _cleanup = std::mem::DropGuard::new(&alias, |path| std::fs::remove_file(path).unwrap());
    let dev = std::path::Path::new("/dev");
    for (path, disable_default) in [(dev, false), (dev, true), (alias.as_path(), false)] {
        let mut command = tino_command();
        command.arg("--write-allow").arg(path).arg("--explain");
        if disable_default {
            command.arg("--write-no-dev");
        }
        limit_spare_fds(&mut command, 1);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        for expected in [
            "write_restrict.auto_allow_dev: false",
            r#"write_restrict.allow_dirs: ["/dev"]"#,
        ] {
            assert!(stdout.lines().any(|line| line == expected), "{stdout}");
        }
        assert!(!stdout.contains("write_restrict.dev_writable:"), "{stdout}");
    }
}

#[test]
fn explain_reports_ipc_scopes() {
    let output = tino_command()
        .args([
            "--scope-signals",
            "--scope-abstract-unix",
            "--explain",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("failed to run tino explain scope test");

    assert!(
        output.status.success(),
        "explain IPC scope scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ipc_scope.enabled: true"),
        "missing IPC scope status\n{stdout}"
    );
    assert!(
        stdout.contains("ipc_scope.signals: true"),
        "missing signal scope status\n{stdout}"
    );
    assert!(
        stdout.contains("ipc_scope.abstract_unix: true"),
        "missing abstract UNIX scope status\n{stdout}"
    );
}

#[test]
fn explain_reports_exec_restrictions() {
    let output = tino_command()
        .args(["--exec-allow", "/bin/sh", "--explain", "--", "/bin/true"])
        .output()
        .expect("failed to run tino explain exec test");

    assert!(
        output.status.success(),
        "explain exec scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("exec_restrict.enabled: true"),
        "missing exec restriction status\n{stdout}"
    );
    assert_exec_paths(&output.stdout, &["/bin/sh".as_ref(), "/bin/true".as_ref()]);
}

#[test]
fn explain_reports_device_ioctl_restrictions() {
    let output = tino_command()
        .args([
            "--device-ioctl-allow",
            "/dev/null",
            "--explain",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("failed to run tino explain device ioctl test");

    assert!(
        output.status.success(),
        "explain device ioctl scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("device_ioctl_restrict.enabled: true"),
        "missing device ioctl restriction status\n{stdout}"
    );
    assert!(
        stdout.contains("/dev/null"),
        "missing configured device ioctl allow path\n{stdout}"
    );
}

#[test]
fn explain_does_not_execute_child() {
    let root = unique_temp_dir("tino-explain-noexec");
    std::fs::create_dir_all(&root).expect("create explain root");
    let marker = root.join("marker");

    let output = tino_command()
        .args(["--explain", "--", "sh", "-c", r#"touch "$MARKER""#])
        .env("MARKER", &marker)
        .output()
        .expect("failed to run tino explain noexec test");

    assert!(
        output.status.success(),
        "explain noexec scenario failed: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !marker.exists(),
        "expected explain mode to avoid executing the child"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn explain_can_preview_a_missing_command() {
    let missing = unique_temp_dir("tino-preview-command");
    let output = tino_command()
        .args(["--explain", "--"])
        .arg(&missing)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = format!("command.effective: [{missing:?}]");
    assert!(stdout.lines().any(|line| line == expected), "{stdout}");
    assert!(!stdout.contains("command.present:"), "{stdout}");
}

fn assert_exec_failure(program: impl AsRef<std::ffi::OsStr>, code: i32, diagnostic: &str) {
    for policy in [
        &[][..],
        &["--restrict-warn-only", "--exec-allow", "/bin/sh"],
    ] {
        for remap in [&[][..], &["-e", "126", "-e", "127"]] {
            let output = tino_command()
                .args(policy)
                .args(remap)
                .arg("--")
                .arg(&program)
                .output()
                .unwrap();
            let stderr = str::from_utf8(&output.stderr).unwrap();
            assert_eq!(
                output.status.code(),
                Some(code),
                "{policy:?} {remap:?}: {stderr}"
            );
            assert!(
                stderr.contains(diagnostic),
                "{policy:?} {remap:?}: {stderr}"
            );
            assert!(!stderr.contains('\u{1b}'), "{stderr}");
        }
    }
}

#[test]
fn exec_failure_reports_missing_binary_reason() {
    assert_exec_failure(
        "/definitely/missing/tino-test-binary",
        127,
        "command or interpreter not found",
    );
}

#[test]
fn missing_script_interpreter_preserves_launch_failure_status() {
    let script = unique_temp_dir("tino-missing-interpreter");
    write_exec_fixture(&script, "#!/definitely/missing/tino-interpreter\n");
    let _cleanup = std::mem::DropGuard::new(&script, |path| std::fs::remove_file(path).unwrap());
    assert_exec_failure(&script, 127, "command or interpreter not found");
}

#[test]
fn exec_failure_escapes_control_bytes_in_program_name() {
    assert_exec_failure("/definitely/missing/服务-\u{1b}[31m", 127, r"服务-\x1b[31m");
}

#[test]
fn exec_failure_escapes_quotes_in_program_name() {
    assert_exec_failure(
        r#"/definitely/missing/tino-'quote""#,
        127,
        r#"tino-\'quote\""#,
    );
}

#[test]
fn exec_failure_reports_non_executable_reason() {
    let script = unique_temp_dir("tino-non-executable");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    let _cleanup = std::mem::DropGuard::new(&script, |path| std::fs::remove_file(path).unwrap());
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_exec_failure(&script, 126, "permission denied or file is not executable");
}

#[test]
fn exec_failure_reports_not_directory_as_command_not_found() {
    assert_exec_failure(
        "/bin/true/child",
        127,
        "a path component is not a directory",
    );
}

#[test]
fn signal_forwarding_reaches_child() {
    let mut child = tino_command()
        .stdout(Stdio::piped())
        .args([
            "--",
            "sh",
            "-c",
            "trap 'exit 42' TERM; printf 'ready\\n'; while :; do :; done",
        ])
        .spawn()
        .expect("failed to spawn tino signal test");

    let mut stdout = BufReader::new(child.stdout.take().expect("signal test stdout"));
    let mut ready = String::new();
    stdout
        .read_line(&mut ready)
        .expect("read readiness marker for signal test");

    assert_eq!(ready.trim_end(), "ready", "unexpected readiness marker");
    drop(stdout);
    // SAFETY: child.id() is the live child PID returned by std::process::Child.
    let rc = unsafe { libc::kill(child.id().cast_signed(), libc::SIGTERM) };
    assert_eq!(
        rc,
        0,
        "failed to send SIGTERM: {}",
        std::io::Error::last_os_error()
    );

    let status = child.wait().expect("failed to wait on tino signal test");
    assert_eq!(
        status.code(),
        Some(42),
        "expected child to receive forwarded SIGTERM"
    );
}

#[test]
fn second_stop_escalates_without_reporting_a_timeout() {
    if !python3_available() {
        return;
    }
    // Wait for the first delivery so the kernel cannot coalesce the two stops.
    let service = r#"import os, signal
signal.alarm(3)
supervisor = os.getppid()
stop = {signal.SIGTERM}
signal.pthread_sigmask(signal.SIG_BLOCK, stop)
os.kill(supervisor, signal.SIGTERM)
signal.sigwait(stop)
os.kill(supervisor, signal.SIGTERM)
signal.pause()
"#;
    let output = tino_command()
        .args(["-v", "--grace-ms=30000", "--", "python3", "-c", service])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(137), "{output:?}");
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(log.contains("second stop signal; sending SIGKILL"), "{log}");
    assert!(!log.contains("grace period expired"), "{log}");
}

#[test]
fn signal_forwarding_escalates_after_grace_without_process_group() {
    let mut child = tino_command()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "-v",
            "-t",
            "50",
            "--",
            "sh",
            "-c",
            "trap '' TERM; echo $$; while :; do :; done",
        ])
        .spawn()
        .expect("failed to spawn tino single-process grace test");

    let mut stdout = BufReader::new(child.stdout.take().expect("grace test stdout"));
    let mut ready = String::new();
    stdout
        .read_line(&mut ready)
        .expect("read readiness marker for grace test");

    let pid: u32 = ready.trim_end().parse().expect("main child PID");
    drop(stdout);
    // SAFETY: child.id() is the live child PID returned by std::process::Child.
    let rc = unsafe { libc::kill(child.id().cast_signed(), libc::SIGTERM) };
    assert_eq!(
        rc,
        0,
        "failed to send SIGTERM: {}",
        std::io::Error::last_os_error()
    );

    let output = child
        .wait_with_output()
        .expect("failed to wait on tino grace test");
    assert_eq!(
        output.status.code(),
        Some(137),
        "expected non-pgroup child to be escalated to SIGKILL"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr
            .lines()
            .any(|line| line == format!("INFO tino: forwarded SIGTERM to PID {pid}")),
        "{stderr}"
    );
    let main = format!("INFO tino: main PID {pid} exited with status 137 (SIGKILL) after ");
    assert!(
        stderr.contains("grace period expired; sending SIGKILL"),
        "{stderr}"
    );
    let ms = stderr
        .lines()
        .find_map(|line| line.strip_prefix(&main))
        .unwrap();
    assert!(
        ms.strip_suffix(" ms").unwrap().parse::<u128>().unwrap() >= 50,
        "{stderr}"
    );
    assert!(
        stderr.contains("reaped_secondary=0, sigkill_sent=true"),
        "{stderr}"
    );
}

#[test]
fn denied_sigkill_is_not_reported_as_sent() {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    for (options, service, target) in [
        (
            &[][..],
            r#"trap '' TERM; kill -TERM "$PPID"; read gate; exit 42"#,
            "PID",
        ),
        (
            &["-s", "-g"],
            "trap '' TERM; exec 3<&0; read gate <&3 & exit 42",
            "PGID",
        ),
    ] {
        let mut command = tino_command();
        restrict(
            &mut command,
            [
                SYSCALL,
                eq(libc::SYS_kill as u32, 0, 3),
                arg(1),
                eq(libc::SIGKILL as u32, 0, 1),
                DENY,
                ALLOW,
            ],
        );
        let (reader, writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut child = command
            .args(options)
            .args(["-v", "-t0", "--", "/bin/sh", "-c", service])
            .stdin(Stdio::piped())
            .stderr(OwnedFd::from(writer))
            .spawn()
            .unwrap();
        drop(command);
        // Release the service or its worker only after the failed signal attempt.
        let mut log = String::new();
        for line in BufReader::new(reader).lines() {
            let line = line.unwrap();
            if line.starts_with("WARN tino:") {
                drop(child.stdin.take());
            }
            log.push_str(&line);
            log.push('\n');
        }
        assert_eq!(child.wait().unwrap().code(), Some(42), "{log}");
        assert!(
            log.contains(&format!("failed to send SIGKILL to {target} ")),
            "{log}"
        );
        assert!(log.contains("sigkill_sent=false"), "{log}");
        assert!(!log.contains("sending SIGKILL"), "{log}");
    }
}

#[test]
fn spontaneous_sigkill_is_not_reported_as_supervisor_escalation() {
    for verbose in [false, true] {
        let mut cmd = tino_command();
        if verbose {
            cmd.arg("-v");
        }
        let output = cmd
            .args(["--", "sh", "-c", "kill -KILL $$"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(137));
        let stderr = String::from_utf8(output.stderr).unwrap();
        if verbose {
            assert!(
                stderr.contains("exited with status 137 (SIGKILL)\n"),
                "{stderr}"
            );
            assert!(
                stderr.contains("reaped_secondary=0, sigkill_sent=false"),
                "{stderr}"
            );
        } else {
            assert!(stderr.is_empty(), "{stderr}");
        }
    }
}

#[test]
fn pdeath_signal_is_configured_for_execed_child() {
    if !python3_available() {
        return;
    }

    let script = r#"import ctypes, signal, sys
libc = ctypes.CDLL(None)
value = ctypes.c_int()
if libc.prctl(2, ctypes.byref(value), 0, 0, 0) != 0:
    sys.exit(100)
sys.exit(0 if value.value == signal.SIGUSR1 else 101)
"#;

    for option in ["-p", "--parent-death-signal"] {
        let status = tino_command()
            .args([option, "USR1", "--", "python3", "-c", script])
            .status()
            .expect("failed to run tino pdeath test");
        assert!(
            status.success(),
            "expected execed child to inherit configured PDEATHSIG, got {status:?}"
        );
    }
}

#[test]
fn signal_forwarding_preserves_unlisted_linux_signals() {
    let signal = libc::SIGXCPU;
    let mut child = tino_command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .args([
            "--",
            "sh",
            "-c",
            "trap 'exit 45' \"$SIGNAL\"; printf 'ready\\n'; read token; exit 99",
        ])
        .env("SIGNAL", signal.to_string())
        .spawn()
        .expect("failed to spawn tino unlisted signal test");

    let mut stdout = BufReader::new(child.stdout.take().expect("unlisted signal test stdout"));
    let mut ready = String::new();
    stdout
        .read_line(&mut ready)
        .expect("read readiness marker for unlisted signal test");

    assert_eq!(ready.trim_end(), "ready", "unexpected readiness marker");
    drop(stdout);
    // SAFETY: child.id() is the live child PID returned by std::process::Child.
    let rc = unsafe { libc::kill(child.id().cast_signed(), signal) };
    assert_eq!(
        rc,
        0,
        "failed to send unlisted signal: {}",
        std::io::Error::last_os_error()
    );

    let status = wait_child_with_timeout(&mut child, Duration::from_secs(2)).unwrap_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        panic!("timed out waiting for unlisted signal forwarding test");
    });
    assert_eq!(
        status.code(),
        Some(45),
        "expected child to receive forwarded unlisted signal"
    );
}

#[test]
fn warn_on_reap_emits_warning() {
    let output = tino_command()
        .args(["-w", "--", "sh", "-c", "(sleep 0.1 &) && exit 0"])
        .output()
        .expect("failed to run tino warning test");

    assert!(
        output.status.success(),
        "warn-on-reap scenario failed: {:?}",
        output.status.code()
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("reaped secondary PID"),
        "expected warning about secondary PID\n{stderr}"
    );
}

#[test]
fn pgroup_kill_escalates_once_and_reaps_workers() {
    let service = r#"
        trap '' TERM
        for n in 1 2 3 4; do
            sleep 3 &
            echo "$!"
        done
        kill -TERM "$PPID"
        wait
    "#;
    for grace in ["0", "50"] {
        let output = tino_command()
            .args([
                "-s", "-g", "-v", "-t", grace, "--", "/bin/sh", "-ec", service,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(137), "{output:?}");
        let log = String::from_utf8(output.stderr).unwrap();
        assert_eq!(log.matches("sending SIGKILL").count(), 1, "{log}");
        assert!(log.contains("sigkill_sent=true"), "{log}");
        let workers = String::from_utf8(output.stdout).unwrap();
        assert_eq!(workers.lines().count(), 4, "{log}");
        for pid in workers.lines() {
            assert!(
                !process_exists(pid.parse().unwrap()),
                "worker {pid} remains\n{log}"
            );
        }
    }
}

#[test]
fn pgroup_kill_escalates_unwaitable_group_members_after_main_exit() {
    let root = unique_temp_dir("tino-pgroup-unwaitable");
    std::fs::create_dir_all(&root).expect("create pgroup test root");
    let pid_file = root.join("grandchild.pid");

    let status = tino_command()
        .args([
            "-g",
            "-t",
            "50",
            "--",
            "sh",
            "-c",
            r#"trap '' TERM; while true; do sleep 1; done & printf '%s\n' "$!" > "$PID_FILE"; exit 0"#,
        ])
        .env("PID_FILE", &pid_file)
        .status()
        .expect("failed to run tino pgroup unwaitable-member test");

    assert!(
        status.success(),
        "main process exit should still determine tino status, got {status:?}"
    );

    let pid = std::fs::read_to_string(&pid_file)
        .expect("read grandchild pid")
        .trim()
        .parse::<libc::pid_t>()
        .expect("parse grandchild pid");
    let exited = wait_for_process_to_exit(pid, Duration::from_secs(2));
    if !exited {
        // SAFETY: pid comes from the child process we just spawned; cleanup is best-effort.
        let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    assert!(
        exited,
        "process group member that ignored SIGTERM should be SIGKILLed"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn landlock_allows_writes_within_allowlist() {
    if !landlock_available(&["--write-restrict"]) {
        return;
    }

    let root = unique_temp_dir("tino-landlock-allow");
    let allowed_dir = root.join("allowed\tlogs");
    std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());

    let output = tino_command()
        .args([
            "-vv",
            "--write-restrict",
            "--write-allow",
            allowed_dir.to_str().expect("allowed dir utf-8"),
            "--",
            "sh",
            "-c",
            r#"set -e; echo ok > "$ALLOWED/ok""#,
        ])
        .env("ALLOWED", &allowed_dir)
        .output()
        .expect("run tino landlock allow test");

    let log = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{log}");
    assert!(log.contains("landlock policy prepared"), "{log}");
    assert!(log.contains(r"allowed\tlogs"), "{log}");
    assert!(
        allowed_dir.join("ok").exists(),
        "expected allowlisted file to be created"
    );
}

#[test]
fn repeated_write_allow_grants_both_directories_but_not_their_parent() {
    if !landlock_available(&["--write-restrict"]) {
        return;
    }

    let root = unique_temp_dir("tino-write-allow-enables");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let logs = root.join("logs");
    let data = root.join("data");
    std::fs::create_dir(&logs).unwrap();
    std::fs::create_dir(&data).unwrap();

    let status = tino_command()
        .current_dir(&root)
        .arg("--write-allow")
        .arg(&logs)
        .arg("--write-allow")
        .arg(&data)
        .args([
            "--",
            "/bin/sh",
            "-ec",
            "echo ok > logs/ok; echo ok > data/ok; (echo denied > deny) 2>/dev/null || exit 13",
        ])
        .status()
        .expect("run tino write-allow auto restriction test");

    assert_eq!(status.code(), Some(13));
    assert!(logs.join("ok").exists());
    assert!(data.join("ok").exists());
    assert!(!root.join("deny").exists());
}

#[test]
fn write_preset_tmp_allows_writes_in_tmp() {
    if !landlock_available(&["--write-restrict"]) {
        return;
    }

    // The preset grants /tmp and /var/tmp regardless of the runner's TMPDIR.
    let root = std::path::Path::new("/tmp").join(unique_name("tino-write-preset-tmp"));
    std::fs::create_dir(&root).expect("create tmp preset root");
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());

    let status = tino_command()
        .args([
            "--write-preset",
            "tmp",
            "--",
            "sh",
            "-c",
            r#"set -e; echo ok > "$TARGET/ok""#,
        ])
        .env("TARGET", &root)
        .status()
        .expect("run tino write preset tmp test");

    assert!(
        status.success(),
        "expected tmp preset to allow writes under /tmp"
    );
    assert!(
        root.join("ok").exists(),
        "expected tmp preset file to be created"
    );
}

#[test]
fn landlock_allows_bind_only_on_allowlisted_tcp_ports() {
    if !landlock_available(&["--bind-tcp-allow", "1"]) || !python3_available() {
        return;
    }

    let bind_script = r#"import socket, sys
with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        sock.bind(("127.0.0.1", int(sys.argv[1])))
    except PermissionError:
        sys.exit(13)
"#;
    // Hold the listener across both probes. SO_REUSEPORT lets the permitted
    // child bind the same address while ordinary competing binds are excluded.
    let run_probes = r#"import socket, subprocess, sys
tino, probe = sys.argv[1:]
with socket.socket() as reservation:
    reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    reservation.bind(("127.0.0.1", 0))
    reservation.listen()
    port = reservation.getsockname()[1]
    other_port = 1 if port != 1 else 2
    for allowed, expected in ((port, 0), (other_port, 13)):
        result = subprocess.run([tino, "--no-config", "--bind-tcp-allow", str(allowed),
                                 "--", sys.executable, "-c", probe, str(port)])
        if result.returncode != expected:
            sys.exit(f"bind {port} with allowlist [{allowed}]: expected {expected}, got {result.returncode}")
"#;
    let mut command = Command::new("python3");
    for name in common::RUNTIME_ENV {
        command.env_remove(name);
    }
    let status = command
        .args(["-c", run_probes, tino_bin(), bind_script])
        .status()
        .expect("run TCP bind probes");
    assert!(status.success(), "TCP bind probes failed: {status}");
}

#[test]
fn landlock_allows_connect_only_on_allowlisted_tcp_ports() {
    if !landlock_available(&["--connect-tcp-allow", "1"]) || !python3_available() {
        return;
    }

    let allowed_listener =
        TcpListener::bind(("127.0.0.1", 0)).expect("bind allowlisted TCP listener");
    let denied_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind denied TCP listener");
    let allowed_port = allowed_listener
        .local_addr()
        .expect("query allowlisted TCP listener addr")
        .port();
    let denied_port = denied_listener
        .local_addr()
        .expect("query denied TCP listener addr")
        .port();
    let connect_script = r#"import socket, sys
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1]))).close()
except PermissionError:
    sys.exit(13)
"#;

    let allowed = tino_command()
        .args([
            "--connect-tcp-allow",
            &allowed_port.to_string(),
            "--",
            "python3",
            "-c",
            connect_script,
            &allowed_port.to_string(),
        ])
        .status()
        .expect("run tino connect TCP allow test");
    assert!(
        allowed.success(),
        "expected allowlisted TCP connect to succeed, got {allowed:?}"
    );

    let denied = tino_command()
        .args([
            "--connect-tcp-allow",
            &allowed_port.to_string(),
            "--",
            "python3",
            "-c",
            connect_script,
            &denied_port.to_string(),
        ])
        .status()
        .expect("run tino connect TCP deny test");
    assert_eq!(
        denied.code(),
        Some(13),
        "expected non-allowlisted TCP connect to fail"
    );

    drop(allowed_listener);
    drop(denied_listener);
}

#[test]
fn landlock_exec_restrict_auto_allows_main_command() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let status = tino_command()
        .args(["--exec-allow", "/bin/sh", "--", "/bin/true"])
        .status()
        .expect("run tino exec auto-allow test");

    assert!(
        status.success(),
        "expected exec restriction to auto-allow main command, got {status:?}"
    );
}

#[test]
fn landlock_exec_restrict_auto_allows_env_shebang_command() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-env-shebang");
    std::fs::create_dir(&root).expect("create env shebang dir");
    let script = root.join("script");
    write_exec_fixture(&script, "#!/usr/bin/env sh\nexit 37\n");

    let status = tino_command()
        .env("PATH", "/bin:/usr/bin")
        .arg("--exec-allow")
        .arg(&script)
        .arg("--")
        .arg(&script)
        .status()
        .expect("run tino env shebang exec test");

    std::fs::remove_dir_all(root).unwrap();
    assert_eq!(status.code(), Some(37));
}

#[test]
fn explicit_exec_names_validate_the_same_interpreters_as_paths() {
    let root = unique_temp_dir("tino-explicit-exec");
    std::fs::create_dir(&root).unwrap();
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    let script = root.join("runner");
    write_exec_fixture(&script, "#!/usr/bin/env missing-runtime\n");
    let wrapper = root.join("wrapper");
    write_exec_fixture(&wrapper, "#!/usr/bin/env runner\n");
    write_exec_fixture(&root.join("again"), "#!/usr/bin/env again\n");

    for path in [
        std::env::join_paths([&root]).unwrap(),
        std::env::join_paths([&root, &root]).unwrap(),
    ] {
        for (program, expected) in [
            (script.as_os_str(), "missing-runtime"),
            ("runner".as_ref(), "missing-runtime"),
            (wrapper.as_os_str(), "missing-runtime"),
            ("again".as_ref(), "unresolved executable dependency"),
        ] {
            let output = tino_command()
                .env("PATH", &path)
                .args(["--explain", "--exec-allow"])
                .arg(program)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{program:?}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(expected),
                "{output:?}"
            );
        }
    }
}

#[test]
fn landlock_exec_restrict_preserves_path_fallbacks() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }
    let root = unique_temp_dir("tino-exec-path-fallback");
    let first = root.join("first");
    let second = root.join("second");
    std::fs::create_dir_all(&first).expect("create first PATH directory");
    let _cleanup = std::mem::DropGuard::new(&root, |path| std::fs::remove_dir_all(path).unwrap());
    std::fs::create_dir_all(&second).expect("create second PATH directory");
    let broken = first.join("probe");
    write_exec_fixture(&broken, "#!./missing-interpreter\n");
    write_exec_fixture(&second.join("probe"), "#!/bin/sh\nexit 37\n");
    let path = std::env::join_paths([&first, &second]).expect("build PATH");
    for args in [
        vec!["--", "probe"],
        vec!["--exec-allow", "/bin/true", "--", "probe"],
        vec!["--exec-allow", "probe", "--", "/usr/bin/env", "probe"],
    ] {
        let output = tino_command()
            .current_dir(&root)
            .env("PATH", &path)
            .args(&args)
            .output()
            .expect("run PATH fallback");
        assert_eq!(
            output.status.code(),
            Some(37),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Empty PATH entries name the current directory, even when repeated.
    let output = tino_command()
        .current_dir(&first)
        .env("PATH", format!(":{}:", second.display()))
        .args(["-vv", "--exec-allow", "probe", "--", "probe"])
        .output()
        .expect("run with a repeated PATH directory");
    assert_eq!(output.status.code(), Some(37), "{output:?}");
    let log = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        log.matches("skip interpreter discovery for PATH candidate")
            .count(),
        1,
        "{log}"
    );

    // Only the owner permission class applies to an unprivileged file owner.
    // Other-user execute bits must not make this unreadable file stop lookup.
    if unsafe { libc::geteuid() } != 0 {
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o041))
            .expect("make first candidate inaccessible to its owner");
        let output = tino_command()
            .env("PATH", &path)
            .args(["--exec-allow", "/bin/true", "--", "probe"])
            .output()
            .expect("run past inaccessible PATH candidate");
        assert_eq!(
            output.status.code(),
            Some(37),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755))
            .expect("restore missing-interpreter fixture");
    }

    let script = root.join("env-script");
    write_exec_fixture(&script, "#!/usr/bin/env -S PATH=first:second probe\n");
    let output = tino_command()
        .current_dir(&root)
        .arg("--exec-allow")
        .arg(&script)
        .arg("--")
        .arg(&script)
        .output()
        .expect("run env PATH fallback");
    assert_eq!(
        output.status.code(),
        Some(37),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let unrelated = second.join("unrelated");
    write_exec_fixture(&unrelated, "#!/bin/sh\nexit 77\n");
    let output = tino_command()
        .env("PATH", &path)
        .args([
            "--exec-allow",
            "probe",
            "--",
            "/bin/sh",
            "-c",
            "exec \"$1\"",
            "sh",
        ])
        .arg(&unrelated)
        .output()
        .expect("run unlisted program");
    assert_eq!(
        output.status.code(),
        Some(126),
        "PATH fallback must not allow whole directories"
    );
}

#[test]
fn landlock_exec_restrict_auto_allows_relative_shebang_interpreter_from_cwd() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-relative-shebang");
    std::fs::create_dir_all(&root).expect("create relative shebang dir");
    let interpreter = root.join("interp");
    let script = root.join("script");
    std::fs::write(&interpreter, b"#!/bin/sh\nexec /bin/sh \"$@\"\n")
        .expect("write relative shebang interpreter");
    std::fs::write(&script, b"#!interp\necho relative-shebang-ok\n")
        .expect("write relative shebang script");
    for path in [&interpreter, &script] {
        let mut perms = std::fs::metadata(path)
            .expect("stat relative shebang file")
            .permissions();
        perms.set_mode(perms.mode() | 0o755);
        std::fs::set_permissions(path, perms).expect("chmod relative shebang file");
    }

    let output = tino_command()
        .current_dir(&root)
        .args([
            "--exec-allow",
            script.to_str().expect("script path utf-8"),
            "--",
            script.to_str().expect("script path utf-8"),
        ])
        .output()
        .expect("run tino relative shebang exec test");

    assert!(
        output.status.success(),
        "expected relative shebang to succeed under exec restriction: {:?}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "relative-shebang-ok\n"
    );

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn exec_shell_grant_matches_the_launcher_for_plain_and_shebang_scripts() {
    let root = unique_temp_dir("tino-launcher-shell");
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let program = root.join("probe");
    let shell = quoted_canonical_path("/bin/sh");
    for (body, declares_shell) in [
        ("exit 0\n", false),
        ("#!\n", false),
        ("\x7fELF", false),
        ("#!/bin/sh\n", true),
    ] {
        write_exec_fixture(&program, body);
        for main in [program.as_os_str(), std::ffi::OsStr::new("probe")] {
            for explicit in [false, true] {
                let output = tino_command()
                    .env("PATH", &root)
                    .args(["--explain", "--exec-allow"])
                    .arg(if explicit { main } else { empty.as_os_str() })
                    .arg("--")
                    .arg(main)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                let paths = exec_paths(&output.stdout);
                assert_eq!(
                    paths.contains(&shell),
                    explicit || declares_shell || !cfg!(target_env = "musl"),
                    "{main:?}, {body:?}, explicit={explicit}: {paths}"
                );
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn landlock_exec_restrict_preserves_no_shebang_behavior() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-execvp-shell-fallback");
    std::fs::create_dir_all(&root).expect("create execvp fallback dir");
    let script = root.join("script");
    write_exec_fixture(&script, "echo no-shebang-ok\n");

    assert_landlock_preserves_exec_format(&script, Some(b"no-shebang-ok\n"));
    // A static tino can launch an env linked against another libc.
    let launcher = root.join("launcher");
    write_exec_fixture(&launcher, "#!/usr/bin/env ./script\n");
    let native = Command::new(&launcher).current_dir(&root).output().unwrap();
    let restricted = tino_command()
        .current_dir(&root)
        .args(EXEC_POLICY)
        .arg("--")
        .arg(&launcher)
        .output()
        .unwrap();
    assert_eq!(restricted, native);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn landlock_exec_restrict_preserves_exec_failure_for_malformed_elf() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-malformed-elf-shell-fallback");
    std::fs::create_dir_all(&root).expect("create malformed ELF fallback dir");
    let program = root.join("badelf");
    std::fs::write(&program, b"\x7FELFnot really elf\n").expect("write malformed ELF");
    let mut perms = std::fs::metadata(&program)
        .expect("stat malformed ELF")
        .permissions();
    perms.set_mode(perms.mode() | 0o755);
    std::fs::set_permissions(&program, perms).expect("chmod malformed ELF");

    assert_landlock_preserves_exec_format(&program, None);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn landlock_exec_restrict_preserves_exec_failure_for_invalid_static_elf() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-invalid-static-elf-shell-fallback");
    std::fs::create_dir_all(&root).expect("create invalid static ELF fallback dir");
    let program = root.join("badelf");
    let mut bytes = vec![0u8; 120];
    bytes[0..4].copy_from_slice(b"\x7FELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    std::fs::write(&program, bytes).expect("write invalid static ELF");
    let mut perms = std::fs::metadata(&program)
        .expect("stat invalid static ELF")
        .permissions();
    perms.set_mode(perms.mode() | 0o755);
    std::fs::set_permissions(&program, perms).expect("chmod invalid static ELF");

    assert_landlock_preserves_exec_format(&program, None);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn landlock_exec_restrict_preserves_exec_failure_for_non_native_elf() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-non-native-elf-shell-fallback");
    std::fs::create_dir_all(&root).expect("create non-native ELF fallback dir");
    let program = root.join("badelf");
    let mut bytes = vec![0u8; 120];
    bytes[0..4].copy_from_slice(b"\x7FELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0u16.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[64 + 32..64 + 40].copy_from_slice(&1u64.to_le_bytes());
    std::fs::write(&program, bytes).expect("write non-native ELF");
    let mut perms = std::fs::metadata(&program)
        .expect("stat non-native ELF")
        .permissions();
    perms.set_mode(perms.mode() | 0o755);
    std::fs::set_permissions(&program, perms).expect("chmod non-native ELF");

    assert_landlock_preserves_exec_format(&program, None);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn landlock_exec_restrict_preserves_exec_failure_for_invalid_elf_program_headers() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-invalid-elf-phoff-shell-fallback");
    std::fs::create_dir_all(&root).expect("create invalid phoff ELF fallback dir");
    let program = root.join("badelf");
    let mut bytes = vec![0u8; 64];
    bytes[0..4].copy_from_slice(b"\x7FELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    std::fs::write(&program, bytes).expect("write invalid phoff ELF");
    let mut perms = std::fs::metadata(&program)
        .expect("stat invalid phoff ELF")
        .permissions();
    perms.set_mode(perms.mode() | 0o755);
    std::fs::set_permissions(&program, perms).expect("chmod invalid phoff ELF");

    assert_landlock_preserves_exec_format(&program, None);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn landlock_exec_restrict_only_allows_configured_execs() {
    if !landlock_available(EXEC_POLICY) {
        return;
    }

    let root = unique_temp_dir("tino-exec-allow");
    std::fs::create_dir(&root).expect("create executable fixture directory");
    // Give the command a distinct inode even when sh and true are BusyBox applets.
    let program = root.join("true");
    std::fs::copy("/bin/true", &program).expect("copy executable fixture");

    for (allow, expected) in [(false, "126"), (true, "0")] {
        let mut command = tino_command();
        command.args(["--exec-allow", "/bin/sh"]);
        if allow {
            command.arg("--exec-allow").arg(&program);
        }
        let status = command
            .args([
                "--",
                "/bin/sh",
                "-c",
                r#""$1"; test "$?" = "$2" && exit 42"#,
                "sh",
            ])
            .arg(&program)
            .arg(expected)
            .status()
            .expect("run exec allowlist probe");
        assert_eq!(
            status.code(),
            Some(42),
            "allow={allow}, expected nested command to exit {expected}"
        );
    }
    std::fs::remove_dir_all(root).expect("remove executable fixture directory");
}

fn tty_ioctl_status(allow_path: &str) -> ExitStatus {
    let script = r#"import fcntl, os, sys, termios
fd = os.open("/dev/ptmx", os.O_RDWR | os.O_NOCTTY)
try:
    fcntl.ioctl(fd, termios.TIOCGWINSZ, bytes(8))
except PermissionError:
    sys.exit(13)
"#;
    tino_command()
        .args([
            "--device-ioctl-allow",
            allow_path,
            "--",
            "python3",
            "-c",
            script,
        ])
        .status()
        .expect("run device ioctl probe")
}

#[test]
fn landlock_device_ioctl_restrict_allows_configured_paths() {
    if landlock_available(&["--device-ioctl-allow", "/dev/ptmx"]) && python3_available() {
        assert_eq!(tty_ioctl_status("/dev/ptmx").code(), Some(0));
    }
}

#[test]
fn landlock_device_ioctl_restrict_blocks_non_allowlisted_paths() {
    if landlock_available(&["--device-ioctl-allow", "/dev/null"]) && python3_available() {
        assert_eq!(tty_ioctl_status("/dev/null").code(), Some(13));
    }
}

#[test]
fn landlock_signal_scope_allows_same_domain_signals() {
    if !landlock_available(&["--scope-signals"]) {
        return;
    }

    let status = tino_command()
        .args([
            "--scope-signals",
            "--",
            "sh",
            "-c",
            r#"sleep 10 & pid=$!; kill -TERM "$pid"; wait "$pid"; code=$?; test "$code" -eq 143"#,
        ])
        .status()
        .expect("run tino same-domain signal scope test");

    assert!(
        status.success(),
        "expected same-domain signal delivery to succeed, got {status:?}"
    );
}

#[test]
fn landlock_signal_scope_blocks_out_of_domain_signals() {
    if !landlock_available(&["--scope-signals"]) {
        return;
    }

    let mut target = Command::new("sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .args([
            "-c",
            "trap 'exit 0' TERM; printf 'ready\\n'; read token; exit 99",
        ])
        .spawn()
        .expect("spawn out-of-domain signal target");
    // Keep read blocked until SIGTERM; Child::wait otherwise closes stdin.
    let _target_input = target.stdin.take().expect("signal scope target stdin");
    let mut stdout = BufReader::new(target.stdout.take().expect("signal scope target stdout"));
    let mut ready = String::new();
    stdout
        .read_line(&mut ready)
        .expect("read readiness marker for signal scope target");
    assert_eq!(ready.trim_end(), "ready", "unexpected readiness marker");
    drop(stdout);

    let status = tino_command()
        .args([
            "--scope-signals",
            "--",
            "sh",
            "-c",
            r#"kill -TERM "$TARGET_PID" 2>/dev/null || exit 13"#,
        ])
        .env("TARGET_PID", target.id().to_string())
        .status()
        .expect("run tino out-of-domain signal scope test");

    assert_eq!(
        status.code(),
        Some(13),
        "expected out-of-domain signal delivery to fail"
    );
    assert!(
        target
            .try_wait()
            .expect("poll signal scope target")
            .is_none(),
        "expected out-of-domain target to remain alive"
    );

    // SAFETY: target.id() is the live child PID returned by std::process::Child.
    let rc = unsafe { libc::kill(target.id().cast_signed(), libc::SIGTERM) };
    assert_eq!(
        rc,
        0,
        "terminate signal scope target: {}",
        std::io::Error::last_os_error()
    );
    let cleanup = target.wait().expect("wait for signal scope target");
    assert!(
        cleanup.success(),
        "signal scope target cleanup failed: {cleanup:?}"
    );
}

#[test]
fn landlock_abstract_unix_scope_allows_same_domain_connects() {
    if !landlock_available(&["--scope-abstract-unix"]) || !python3_available() {
        return;
    }

    let script = r#"import socket, uuid
name = "\0tino-scope-" + uuid.uuid4().hex
with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
    server.bind(name)
    server.listen(1)
    client.connect(name)
    server.accept()[0].close()
"#;

    let status = tino_command()
        .args(["--scope-abstract-unix", "--", "python3", "-c", script])
        .status()
        .expect("run tino same-domain abstract UNIX scope test");

    assert!(
        status.success(),
        "expected same-domain abstract UNIX connect to succeed, got {status:?}"
    );
}

#[test]
fn landlock_abstract_unix_scope_blocks_out_of_domain_connects() {
    if !landlock_available(&["--scope-abstract-unix"]) || !python3_available() {
        return;
    }

    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener},
    };

    let socket_name = unique_name("tino-abstract-scope");
    let address = SocketAddr::from_abstract_name(&socket_name).expect("abstract socket address");
    let _server = UnixListener::bind_addr(&address).expect("bind out-of-domain listener");
    let connect_script = r#"import socket, sys
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    sock.connect("\0" + sys.argv[1])
except PermissionError:
    sys.exit(13)
else:
    sock.close()
    sys.exit(0)
"#;

    let status = tino_command()
        .args([
            "--scope-abstract-unix",
            "--",
            "python3",
            "-c",
            connect_script,
            &socket_name,
        ])
        .status()
        .expect("run tino out-of-domain abstract UNIX scope test");

    assert_eq!(
        status.code(),
        Some(13),
        "expected out-of-domain abstract UNIX connect to fail"
    );
}

#[test]
fn landlock_denies_writes_outside_allowlist() {
    if !landlock_available(&["--write-restrict"]) {
        return;
    }

    let root = unique_temp_dir("tino-landlock-deny");
    let allowed_dir = root.join("allowed");
    let outside_dir = root.join("outside");
    std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let status = tino_command()
        .args([
            "--write-restrict",
            "--write-allow",
            allowed_dir.to_str().expect("allowed dir utf-8"),
            "--",
            "sh",
            "-c",
            r#"set -e; echo ok > "$ALLOWED/ok"; if (echo denied > "$OUTSIDE/deny") 2>/dev/null; then exit 0; else exit 13; fi"#,
        ])
        .env("ALLOWED", &allowed_dir)
        .env("OUTSIDE", &outside_dir)
        .status()
        .expect("run tino landlock deny test");

    assert_eq!(
        status.code(),
        Some(13),
        "expected write outside allowlist to fail"
    );
    assert!(
        allowed_dir.join("ok").exists(),
        "expected allowlisted file to be created"
    );
    assert!(
        !outside_dir.join("deny").exists(),
        "expected file outside allowlist to be denied"
    );

    let _ = std::fs::remove_dir_all(&root);
}
