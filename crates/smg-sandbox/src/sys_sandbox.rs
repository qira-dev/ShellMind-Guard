#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
//! Audited low-level OS syscall helpers isolated from the rest of `smg-sandbox`
//! (`Phase 4 / Q87`). Every other module in `smg-sandbox` enforces `#![forbid(unsafe_code)]`
//! (with `#![deny(unsafe_code)]` at the crate root).

/// Queries whether a Unix process ID exists without sending a terminating signal.
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn unix_pid_exists(raw_pid: libc::pid_t) -> bool {
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `raw_pid > 0` is verified above, so `kill(raw_pid, 0)` only queries signal
    // deliverability for a specific positive PID without sending a signal, dereferencing
    // pointers, or mutating process state.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Sends `SIGKILL` to an entire Unix process group (`-pgid`) when `pgid` is strictly positive.
#[cfg(unix)]
pub(crate) fn kill_process_group_sigkill(pgid: i32) {
    if pgid <= 0 {
        return;
    }
    let Some(neg_pgid) = (pgid as libc::pid_t).checked_neg() else {
        return;
    };
    // SAFETY: `pgid > 0` guarantees `neg_pgid < -1` (or `-1` only if `pgid == 1`, which is init
    // and never a child spawned with `.process_group(0)` — we additionally guard `pgid > 1` below).
    // `libc::kill` performs no pointer dereferences and targets only the isolated sandbox PGID.
    if pgid > 1 {
        unsafe {
            let _ = libc::kill(neg_pgid, libc::SIGKILL);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn compute_rlimit_as_bytes(mem_mb: u64) -> Option<libc::rlim_t> {
    let bytes = mem_mb.checked_mul(1024 * 1024)?;
    #[allow(clippy::unnecessary_cast)]
    let max_rlim = libc::rlim_t::MAX as u64;
    Some(bytes.min(max_rlim) as libc::rlim_t)
}

#[cfg(target_os = "linux")]
fn apply_rlimit_as_val(requested: libc::rlim_t) -> std::io::Result<()> {
    let mut cur = libc::rlimit {
        rlim_cur: requested,
        rlim_max: requested,
    };
    // Clamp against any pre-existing container hard limit to avoid EPERM in unprivileged sandboxes.
    // SAFETY: `cur` is a valid, stack-allocated, initialized `libc::rlimit` struct; `getrlimit`
    // is async-signal-safe and writes only to `&mut cur` without heap allocation.
    let get_rc = unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut cur) };
    let capped = if get_rc == 0 && cur.rlim_max != libc::RLIM_INFINITY {
        requested.min(cur.rlim_max)
    } else {
        requested
    };
    let lim = libc::rlimit {
        rlim_cur: capped,
        rlim_max: capped,
    };
    // SAFETY: `lim` is a valid, stack-allocated `libc::rlimit` struct with `rlim_cur <= rlim_max`
    // clamped to any pre-existing hard limit; `setrlimit` is async-signal-safe.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_AS, &lim) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Applies an `RLIMIT_AS` virtual-address-space cap (in MiB) to the calling process on Linux.
#[cfg(unix)]
pub(crate) fn apply_rlimit_as_io(mem_mb: u64) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let requested = compute_rlimit_as_bytes(mem_mb)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        apply_rlimit_as_val(requested)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // XNU/macOS and several BSDs reject `RLIMIT_AS` in forked children with EINVAL;
        // Linux enforces `RLIMIT_AS` + cgroups v2, while macOS isolates via Seatbelt profiles.
        let _ = mem_mb;
        Ok(())
    }
}

/// Registers an async-signal-safe `pre_exec` hook on `cmd` applying `RLIMIT_AS` (`mem_mb` MiB)
/// in the forked child process prior to `execve`.
#[cfg(unix)]
pub(crate) fn configure_pre_exec_rlimit_as(cmd: &mut std::process::Command, mem_mb: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        if let Some(lim_bytes) = compute_rlimit_as_bytes(mem_mb) {
            // SAFETY: The `pre_exec` closure captures only a `Copy` integer (`lim_bytes`) and
            // invokes exclusively async-signal-safe `libc::getrlimit` / `libc::setrlimit` syscalls
            // without heap allocation, mutex locking, or TLS access between `fork` and `execve`.
            unsafe {
                cmd.pre_exec(move || apply_rlimit_as_val(lim_bytes));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, mem_mb);
    }
}

#[cfg(windows)]
pub(crate) mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type WinHandle = *mut core::ffi::c_void;
    type WinBool = i32;
    type WinDword = u32;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: WinDword = 0x0000_0100;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: WinDword = 0x0000_2000;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: WinDword,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: WinDword,
        affinity: usize,
        priority_class: WinDword,
        scheduling_class: WinDword,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    // SAFETY: Exact Win32 ABI declarations linked from `kernel32.dll` for Job Object lifecycle.
    unsafe extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *mut core::ffi::c_void,
            lp_name: *const u16,
        ) -> WinHandle;
        fn SetInformationJobObject(
            h_job: WinHandle,
            job_object_information_class: i32,
            lp_job_object_information: *const core::ffi::c_void,
            cb_job_object_information_length: WinDword,
        ) -> WinBool;
        fn AssignProcessToJobObject(h_job: WinHandle, h_process: WinHandle) -> WinBool;
        fn TerminateJobObject(h_job: WinHandle, u_exit_code: u32) -> WinBool;
        fn CloseHandle(h_object: WinHandle) -> WinBool;
    }

    pub(crate) struct JobHandle(WinHandle);

    // SAFETY: Win32 kernel Job Object handles are thread-safe OS descriptors that can be
    // transferred across threads and terminated/closed from any thread on `Drop`.
    unsafe impl Send for JobHandle {}

    // SAFETY: `JobHandle` exposes no interior mutability; concurrent shared references cannot
    // race on the underlying kernel handle, which is only closed in `Drop::drop(&mut self)`.
    unsafe impl Sync for JobHandle {}

    impl JobHandle {
        pub(crate) fn create_and_assign(
            child: &Child,
            memory_limit_mb: Option<u64>,
        ) -> Option<Self> {
            // SAFETY: Null security attributes and null name create an unnamed Win32 Job Object.
            let h = unsafe { CreateJobObjectW(core::ptr::null_mut(), core::ptr::null()) };
            if h.is_null() {
                return None;
            }
            // SAFETY: `JobObjectExtendedLimitInformation` is a `#[repr(C)]` POD struct for which
            // an all-zero bit pattern is a valid initialized value.
            let mut info: JobObjectExtendedLimitInformation = unsafe { core::mem::zeroed() };
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mb) = memory_limit_mb.filter(|v| *v > 0)
                && let Some(bytes) = (mb as usize).checked_mul(1024 * 1024)
            {
                info.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                info.process_memory_limit = bytes;
            }
            // SAFETY: `h` is a valid open Job Object handle, and `&raw const info` points to a
            // properly aligned, initialized `JobObjectExtendedLimitInformation` matching `size_of`.
            let ok = unsafe {
                SetInformationJobObject(
                    h,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast(),
                    core::mem::size_of::<JobObjectExtendedLimitInformation>() as WinDword,
                )
            };
            if ok == 0 {
                // SAFETY: `h` is a valid open handle not yet wrapped in `Self`; close to avoid leak.
                unsafe {
                    let _ = CloseHandle(h);
                }
                return None;
            }
            let proc_h = child.as_raw_handle() as WinHandle;
            // SAFETY: `h` is a valid Job Object handle and `proc_h` is a live process handle
            // borrowed from `child` for the duration of this call.
            let assigned = unsafe { AssignProcessToJobObject(h, proc_h) };
            if assigned == 0 {
                // SAFETY: `h` is a valid open handle not yet wrapped in `Self`; close on failure.
                unsafe {
                    let _ = CloseHandle(h);
                }
                return None;
            }
            Some(Self(h))
        }
    }

    impl Drop for JobHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a uniquely owned, non-null Win32 Job Object handle; terminating
            // the job and closing the handle in `Drop` releases the kernel resource exactly once.
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
                let _ = CloseHandle(self.0);
            }
        }
    }
}
