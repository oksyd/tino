pub const RUNTIME_ENV: [&str; 6] = [
    "TINO_SUBREAPER",
    "TINO_KILL_PROCESS_GROUP",
    "TINO_VERBOSITY",
    "TINI_SUBREAPER",
    "TINI_KILL_PROCESS_GROUP",
    "TINI_VERBOSITY",
];

pub fn open_pty() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd;

    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty initializes both descriptors on success.
    unsafe {
        assert_eq!(
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            ),
            0
        );
        assert_eq!(libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    }
}

// Shared by the isolated Linux probes. Each test keeps its own syscall rules.
pub mod seccomp {
    use std::{io, os::unix::process::CommandExt, process::Command};

    pub const SYSCALL: libc::sock_filter = load(0);
    pub const ALLOW: libc::sock_filter = action(libc::SECCOMP_RET_ALLOW);
    pub const DENY: libc::sock_filter = action(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);

    pub const fn load(offset: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: offset,
        }
    }

    pub const fn arg(index: u32) -> libc::sock_filter {
        // seccomp_data stores each syscall argument in a 64-bit slot.
        let low_word = if cfg!(target_endian = "big") { 4 } else { 0 };
        load(std::mem::offset_of!(libc::seccomp_data, args) as u32 + 8 * index + low_word)
    }

    pub const fn eq(value: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt,
            jf,
            k: value,
        }
    }

    pub const fn action(value: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: value,
        }
    }

    pub fn install(filter: &mut [libc::sock_filter]) -> io::Result<()> {
        let program = libc::sock_fprog {
            len: filter
                .len()
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidInput)?,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: the kernel copies the filter while both buffers are live.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
                || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) == -1
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub fn restrict<const N: usize>(command: &mut Command, mut filter: [libc::sock_filter; N]) {
        // SAFETY: only the forked launcher installs the filter, without allocation.
        unsafe { command.pre_exec(move || install(&mut filter)) };
    }
}
