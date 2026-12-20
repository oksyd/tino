fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::hint::black_box;
    use std::time::{Duration, Instant};
    use tino::bench_support;

    pub(super) fn run() {
        let cmd = [
            "/opt/app/service",
            r"--port=${SERVICE_PORT:-8900}",
            r"--listen=${LISTEN_HOST:-127.0.0.1}",
            r"--node=${APP_HOME:-/opt/app}/node-${SERVICE_PORT:-8900}",
            r"--meta=$${literal}-${REGION:-${ZONE:-default}}",
            r"--labels=${LABELS:-team=infra,role=service,env=prod}",
        ]
        .map(String::from);
        bench("resolve_command_args_expand_env", || {
            bench_support::resolve_command_args(black_box(&cmd), true)
                .expect("expand env benchmark should succeed")
        });

        let script = br#"#!/usr/bin/env -S python3 -u
print("hello")
"#;
        bench("parse_shebang_interpreter", || {
            bench_support::parse_shebang_interpreter(black_box(script))
        });

        let executable = std::env::current_exe().expect("locate benchmark executable");
        let elf = std::fs::read(executable).expect("read native ELF executable");
        bench("parse_elf_interpreter", || {
            bench_support::parse_elf_interpreter(black_box(&elf))
                .expect("parse native ELF executable")
        });
    }

    fn bench<T>(name: &str, mut f: impl FnMut() -> T) {
        const MIN_SAMPLE_TIME: Duration = Duration::from_millis(200);
        const MAX_ITERS: u64 = 1 << 32;
        let mut iters = 1u64;

        loop {
            let started = Instant::now();
            for _ in 0..iters {
                black_box(f());
            }
            let elapsed = started.elapsed();
            if elapsed >= MIN_SAMPLE_TIME || iters >= MAX_ITERS {
                let nanos_per_iter = elapsed.as_nanos() / u128::from(iters);
                println!("{name}: {nanos_per_iter} ns/iter ({iters} iterations in {elapsed:.3?})");
                break;
            }
            iters *= 2;
        }
    }
}
