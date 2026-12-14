//! Process hardening applied at startup by both binaries.

use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};

/// Keep decrypted secrets out of crash dumps and away from debuggers, like KeePassXC's
/// `Bootstrap::disableCoreDumps()` and `setProcessDumpable(false)`:
///
/// - `RLIMIT_CORE = 0`: the kernel writes no core file for this process.
/// - `PR_SET_DUMPABLE = 0`: core-dump handlers such as systemd-coredump receive nothing, and other
///   non-root processes of the same user can no longer ptrace us or read `/proc/<pid>/mem`.
///
/// Both calls are best effort: a failure must never prevent the application from starting.
pub fn harden_process() {
    let _ = setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) });
    let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
}
