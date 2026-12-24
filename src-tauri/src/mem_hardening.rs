//! OS-level process hardening, page locking (`mlock`/`VirtualLock`), filesystem permissions,
//! and Apple backup-exclusion attributes.
//!
//! All platform `unsafe` syscalls are isolated in this module with narrow safety invariants.
//! `pigeon-core` remains strictly `#![forbid(unsafe_code)]`.

use std::fmt;
use std::path::Path;
use std::ptr::NonNull;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Process-level memory protection results recorded at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryHardeningStatus {
    pub core_dump_disabled: bool,
    pub dumpable_disabled: bool,
    pub debugger_attach_blocked: bool,
    pub mlock_supported: bool,
}

/// Complete native security posture reported to the UI via `security_posture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPosture {
    pub ram_encrypted_custody: bool,
    pub kdf_default: String,
    pub core_dump_disabled: bool,
    pub dumpable_disabled: bool,
    pub debugger_attach_blocked: bool,
    pub mlock_supported: bool,
    pub backup_excluded: bool,
    pub keystore_backend: String,
}

impl SecurityPosture {
    pub fn from_status(
        status: MemoryHardeningStatus,
        backup_excluded: bool,
        keystore_backend: &str,
    ) -> Self {
        Self {
            ram_encrypted_custody: true,
            kdf_default: "ARGON2ID".to_string(),
            core_dump_disabled: status.core_dump_disabled,
            dumpable_disabled: status.dumpable_disabled,
            debugger_attach_blocked: status.debugger_attach_blocked,
            mlock_supported: status.mlock_supported,
            backup_excluded,
            keystore_backend: keystore_backend.to_string(),
        }
    }
}

#[cfg(windows)]
mod win_ffi {
    pub const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    pub const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RELEASE: u32 = 0x8000;
    pub const PAGE_READWRITE: u32 = 0x04;

    #[repr(C)]
    pub struct SystemInfo {
        pub dw_oem_id: u32,
        pub dw_page_size: u32,
        pub lp_minimum_application_address: *mut core::ffi::c_void,
        pub lp_maximum_application_address: *mut core::ffi::c_void,
        pub dw_active_processor_mask: usize,
        pub dw_number_of_processors: u32,
        pub dw_processor_type: u32,
        pub dw_allocation_granularity: u32,
        pub w_processor_level: u16,
        pub w_processor_revision: u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn SetErrorMode(uMode: u32) -> u32;
        pub fn GetSystemInfo(lpSystemInfo: *mut SystemInfo);
        pub fn VirtualAlloc(
            lpAddress: *mut core::ffi::c_void,
            dwSize: usize,
            flAllocationType: u32,
            flProtect: u32,
        ) -> *mut core::ffi::c_void;
        pub fn VirtualFree(
            lpAddress: *mut core::ffi::c_void,
            dwSize: usize,
            dwFreeType: u32,
        ) -> i32;
        pub fn VirtualLock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
        pub fn VirtualUnlock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
    }
}

/// Query the host OS memory page size (falling back to 4096 bytes if unavailable).
pub fn os_page_size() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no pointer arguments and returns > 0 on success.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps > 0 {
            return ps as usize;
        }
        4096
    }
    #[cfg(windows)]
    {
        let mut info = std::mem::MaybeUninit::<win_ffi::SystemInfo>::zeroed();
        // SAFETY: `GetSystemInfo` initializes the `SystemInfo` struct.
        unsafe { win_ffi::GetSystemInfo(info.as_mut_ptr()) };
        let ps = unsafe { info.assume_init().dw_page_size } as usize;
        if ps > 0 {
            ps
        } else {
            4096
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        4096
    }
}

/// Apply OS process anti-dump and debugger hardening as early as possible at process startup.
///
/// - Unix: `setrlimit(RLIMIT_CORE, {0, 0})` disables core dumps.
/// - Linux / Android: `prctl(PR_SET_DUMPABLE, 0, ...)` blocks non-root `ptrace` and `/proc/pid/mem`.
/// - macOS / iOS (release builds only, `not(debug_assertions)`): `ptrace(PT_DENY_ATTACH, ...)`
///   blocks debugger attachment while keeping debug/test builds attachable.
/// - Windows: `SetErrorMode` suppresses crash error dialog boxes.
pub fn apply_process_hardening() -> MemoryHardeningStatus {
    let mut status = MemoryHardeningStatus::default();

    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `setrlimit` reads a valid initialized `rlimit` struct for `RLIMIT_CORE`.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) };
        if rc == 0 {
            status.core_dump_disabled = true;
        } else {
            let mut cur = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `getrlimit` initializes `cur`; setting `rlim_cur = 0` keeps `rlim_max` unchanged.
            if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut cur) } == 0 {
                cur.rlim_cur = 0;
                if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &cur) } == 0 {
                    status.core_dump_disabled = true;
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes only integer arguments and sets
        // the calling process's dumpable flag to SUID_DUMP_DISABLE (0).
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        status.dumpable_disabled = rc == 0;
    }

    #[cfg(all(any(target_os = "macos", target_os = "ios"), not(debug_assertions)))]
    {
        // SAFETY: `PT_DENY_ATTACH` takes no pointer dereference and marks the process non-attachable.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        status.debugger_attach_blocked = rc == 0;
    }

    #[cfg(windows)]
    {
        // SAFETY: `SetErrorMode` updates the process error mode bitmask with no pointer arguments.
        unsafe {
            win_ffi::SetErrorMode(
                win_ffi::SEM_FAILCRITICALERRORS | win_ffi::SEM_NOGPFAULTERRORBOX,
            );
        }
    }

    status.mlock_supported = probe_mlock_supported();
    status
}

enum PageBacking {
    /// Zero-length buffer (no OS mapping syscall and no-op drop).
    Empty,
    /// Dedicated OS virtual-memory mapping (`mmap`/`VirtualAlloc`), page-aligned and page-rounded
    /// so `mlock`/`munlock` never shares an OS page with any other allocation.
    Dedicated {
        ptr: NonNull<u8>,
        mapped_len: usize,
    },
    /// Graceful fallback if OS page allocation fails in a heavily restricted environment.
    HeapFallback(Box<[u8]>),
}

/// OS-page-isolated byte buffer pinned in physical RAM via `mmap`+`mlock` (+ `MADV_DONTDUMP` on
/// Linux/Android) or `VirtualAlloc`+`VirtualLock` on Windows. Because every `LockedKeyPage` owns
/// dedicated OS page(s), dropping one page NEVER calls `munlock` on a neighboring allocation.
/// Always zeroizes contents BEFORE unlocking and unmapping on drop.
pub struct LockedKeyPage {
    backing: PageBacking,
    logical_len: usize,
    locked: bool,
}

// SAFETY: `LockedKeyPage` exclusively owns its private OS mapping (or boxed slice) and only
// exposes shared/mutable slice references following standard Rust aliasing rules.
unsafe impl Send for LockedKeyPage {}
unsafe impl Sync for LockedKeyPage {}

fn round_up_to_page(len: usize, page_size: usize) -> Option<usize> {
    if len == 0 {
        return Some(0);
    }
    let max_len = isize::MAX as usize;
    if len > max_len {
        return None;
    }
    let ps = page_size.max(4096);
    let aligned = (len.checked_add(ps - 1)? / ps).checked_mul(ps)?;
    if aligned < len || aligned > max_len {
        return None;
    }
    Some(aligned)
}

impl LockedKeyPage {
    /// Fallibly allocate a zero-initialized `len`-byte buffer on dedicated OS page(s) and pin them
    /// in RAM. Returns `Ok` with an empty zero-syscall buffer when `len == 0`, and `Err` when
    /// `len` exceeds the safe addressable limit (`isize::MAX` after page rounding).
    /// Failure to pin (e.g. restrictive `RLIMIT_MEMLOCK` container) degrades gracefully with
    /// `is_locked() == false` while still zeroizing on drop.
    pub fn try_new(len: usize) -> Result<Self, String> {
        if len == 0 {
            return Ok(Self {
                backing: PageBacking::Empty,
                logical_len: 0,
                locked: false,
            });
        }
        let logical_len = len;
        let mapped_len = round_up_to_page(logical_len, os_page_size())
            .ok_or_else(|| "LockedKeyPage: requested length exceeds safe addressable limit".to_string())?;
        if mapped_len < logical_len || mapped_len > isize::MAX as usize {
            return Err("LockedKeyPage: requested length exceeds safe addressable limit".to_string());
        }
        let mut locked = false;

        #[cfg(unix)]
        {
            // SAFETY: Anonymous private read/write mapping of `mapped_len` bytes (page-rounded);
            // the OS returns zero-filled pages or `MAP_FAILED`.
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    mapped_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if raw != libc::MAP_FAILED && !raw.is_null() {
                // SAFETY: `raw` is a valid non-null, page-aligned allocation of `mapped_len` bytes.
                if unsafe { libc::mlock(raw, mapped_len) } == 0 {
                    locked = true;
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    // SAFETY: `madvise(MADV_DONTDUMP)` is advisory on our dedicated mapping.
                    let _ = unsafe { libc::madvise(raw, mapped_len, libc::MADV_DONTDUMP) };
                }
                let ptr = NonNull::new(raw.cast::<u8>()).expect("mmap returned non-null");
                return Ok(Self {
                    backing: PageBacking::Dedicated { ptr, mapped_len },
                    logical_len,
                    locked,
                });
            }
        }

        #[cfg(windows)]
        {
            // SAFETY: `VirtualAlloc` reserves and commits dedicated zero-filled private pages.
            let raw = unsafe {
                win_ffi::VirtualAlloc(
                    std::ptr::null_mut(),
                    mapped_len,
                    win_ffi::MEM_COMMIT | win_ffi::MEM_RESERVE,
                    win_ffi::PAGE_READWRITE,
                )
            };
            if !raw.is_null() {
                // SAFETY: `raw` is a valid dedicated allocation of `mapped_len` bytes.
                if unsafe { win_ffi::VirtualLock(raw, mapped_len) } != 0 {
                    locked = true;
                }
                let ptr = NonNull::new(raw.cast::<u8>()).expect("VirtualAlloc returned non-null");
                return Ok(Self {
                    backing: PageBacking::Dedicated { ptr, mapped_len },
                    logical_len,
                    locked,
                });
            }
        }

        Ok(Self {
            backing: PageBacking::HeapFallback(vec![0u8; logical_len].into_boxed_slice()),
            logical_len,
            locked: false,
        })
    }

    /// Allocate a zero-initialized `len`-byte buffer on dedicated OS page(s) and pin them in RAM.
    /// Panics if `len` exceeds the safe addressable limit (`isize::MAX` after page rounding).
    pub fn new(len: usize) -> Self {
        Self::try_new(len).expect("LockedKeyPage: requested length exceeds safe addressable limit")
    }

    pub fn as_slice(&self) -> &[u8] {
        match &self.backing {
            PageBacking::Empty => &[],
            PageBacking::Dedicated { ptr, mapped_len } => {
                assert!(
                    self.logical_len <= *mapped_len && *mapped_len <= isize::MAX as usize,
                    "LockedKeyPage invariant violated"
                );
                // SAFETY: `ptr` owns at least `mapped_len >= logical_len` initialized bytes and
                // `mapped_len <= isize::MAX as usize`.
                unsafe { std::slice::from_raw_parts(ptr.as_ptr(), self.logical_len) }
            }
            PageBacking::HeapFallback(buf) => &buf[..self.logical_len],
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match &mut self.backing {
            PageBacking::Empty => &mut [],
            PageBacking::Dedicated { ptr, mapped_len } => {
                assert!(
                    self.logical_len <= *mapped_len && *mapped_len <= isize::MAX as usize,
                    "LockedKeyPage invariant violated"
                );
                // SAFETY: `&mut self` guarantees exclusive access to `logical_len` initialized
                // bytes within `mapped_len <= isize::MAX as usize`.
                unsafe { std::slice::from_raw_parts_mut(ptr.as_ptr(), self.logical_len) }
            }
            PageBacking::HeapFallback(buf) => &mut buf[..self.logical_len],
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedKeyPage {
    fn drop(&mut self) {
        match &mut self.backing {
            PageBacking::Empty => {
                self.locked = false;
            }
            PageBacking::Dedicated { ptr, mapped_len } => {
                assert!(
                    *mapped_len <= isize::MAX as usize,
                    "LockedKeyPage drop invariant violated"
                );
                // Always zeroize the entire OS mapping BEFORE unlocking and unmapping.
                // SAFETY: `&mut self` owns the entire `mapped_len` region exclusively.
                unsafe {
                    std::slice::from_raw_parts_mut(ptr.as_ptr(), *mapped_len).zeroize();
                }
                #[cfg(unix)]
                {
                    if self.locked {
                        // SAFETY: `ptr` and `mapped_len` match the exact dedicated mapping locked in `new`.
                        let _ = unsafe { libc::munlock(ptr.as_ptr().cast::<libc::c_void>(), *mapped_len) };
                        self.locked = false;
                    }
                    // SAFETY: `ptr` and `mapped_len` match the exact `mmap` allocation in `new`.
                    let _ = unsafe { libc::munmap(ptr.as_ptr().cast::<libc::c_void>(), *mapped_len) };
                }
                #[cfg(windows)]
                {
                    if self.locked {
                        // SAFETY: `ptr` and `mapped_len` match the exact dedicated mapping locked in `new`.
                        let _ = unsafe {
                            win_ffi::VirtualUnlock(ptr.as_ptr().cast::<core::ffi::c_void>(), *mapped_len)
                        };
                        self.locked = false;
                    }
                    // SAFETY: `VirtualFree(..., 0, MEM_RELEASE)` releases the exact `VirtualAlloc` region.
                    let _ = unsafe {
                        win_ffi::VirtualFree(
                            ptr.as_ptr().cast::<core::ffi::c_void>(),
                            0,
                            win_ffi::MEM_RELEASE,
                        )
                    };
                }
            }
            PageBacking::HeapFallback(buf) => {
                buf.zeroize();
                self.locked = false;
            }
        }
    }
}

impl fmt::Debug for LockedKeyPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedKeyPage")
            .field("len", &self.logical_len)
            .field("locked", &self.locked)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Probe whether the current process is allowed to lock memory pages via `mlock` / `VirtualLock`.
pub fn probe_mlock_supported() -> bool {
    let mut page = LockedKeyPage::new(64);
    page.as_mut_slice()[0] = 0x5A;
    let ok = page.is_locked() && page.as_slice()[0] == 0x5A;
    drop(page);
    ok
}

/// Enforce owner-only directory permissions (`0700`) on Unix.
pub fn harden_dir_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("设置目录权限 0700 失败 ({}): {e}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Enforce owner-only file permissions (`0600`) on Unix if the file exists.
pub fn harden_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("设置文件权限 0600 失败 ({}): {e}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Mark `path` as excluded from OS cloud/Time Machine backups on Apple platforms using the
/// standard `com.apple.metadata:com_apple_backup_excludeItem` binary plist xattr.
///
/// Returns `true` when the attribute was successfully written (or verified), `false` otherwise.
pub fn exclude_path_from_backup(path: &Path) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        // Canonical Apple binary plist (`bplist00`) encoding of string `"com.apple.backupd"`.
        const APPLE_BACKUP_EXCLUDE_PLIST: [u8; 61] = [
            98, 112, 108, 105, 115, 116, 48, 48, 95, 16, 17, 99, 111, 109, 46, 97, 112, 112, 108,
            101, 46, 98, 97, 99, 107, 117, 112, 100, 8, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0,
            0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 28,
        ];
        const XATTR_NAME: &str = "com.apple.metadata:com_apple_backup_excludeItem";

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let Ok(c_name) = CString::new(XATTR_NAME) else {
            return false;
        };
        // SAFETY: `c_path` and `c_name` are NUL-terminated C strings; `APPLE_BACKUP_EXCLUDE_PLIST`
        // is a valid 61-byte buffer. `position = 0`, `options = 0`.
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                APPLE_BACKUP_EXCLUDE_PLIST.as_ptr().cast::<libc::c_void>(),
                APPLE_BACKUP_EXCLUDE_PLIST.len(),
                0,
                0,
            )
        };
        rc == 0
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = path;
        false
    }
}

/// Apply iOS Data Protection `NSFileProtectionComplete` (`PROTECTION_CLASS_A = 1`) via Darwin
/// `fcntl(fd, F_SETPROTECTIONCLASS, PROTECTION_CLASS_A)` without following symlinks.
///
/// Returns `true` when applied on iOS; silently returns `false` on all other platforms.
pub fn apply_ios_file_protection_complete(path: &Path) -> bool {
    #[cfg(target_os = "ios")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        const F_SETPROTECTIONCLASS: libc::c_int = 64;
        const PROTECTION_CLASS_A: libc::c_int = 1;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is a NUL-terminated C string; `O_NOFOLLOW` prevents symlink traversal.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return false;
        }
        // SAFETY: `fd` is a valid open descriptor owned solely by this function.
        let rc = unsafe { libc::fcntl(fd, F_SETPROTECTIONCLASS, PROTECTION_CLASS_A) };
        unsafe {
            libc::close(fd);
        }
        rc == 0
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = path;
        false
    }
}

/// Upgrade pre-existing SQLite WAL/SHM files and attachment files inside `profile_dir` to
/// iOS `NSFileProtectionComplete` (`PROTECTION_CLASS_A`) without following symlinks.
pub fn apply_ios_file_protection_to_profile_files(profile_dir: &Path) {
    #[cfg(target_os = "ios")]
    {
        fn protect_dir_recursive(dir: &Path) {
            let Ok(meta) = std::fs::symlink_metadata(dir) else {
                return;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return;
            }
            let _ = apply_ios_file_protection_complete(dir);
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(emeta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if emeta.file_type().is_symlink() {
                    continue;
                }
                if emeta.file_type().is_dir() {
                    protect_dir_recursive(&path);
                } else if emeta.file_type().is_file() {
                    let _ = apply_ios_file_protection_complete(&path);
                }
            }
        }

        for name in ["pigeon.db", "pigeon.db-wal", "pigeon.db-shm"] {
            let p = profile_dir.join(name);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    let _ = apply_ios_file_protection_complete(&p);
                }
            }
        }
        let att_dir = profile_dir.join("attachments");
        if att_dir.exists() {
            protect_dir_recursive(&att_dir);
        }
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = profile_dir;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_hardening_disables_core_dumps_and_mlock_page_roundtrips() {
        let status = apply_process_hardening();

        #[cfg(unix)]
        {
            assert!(
                status.core_dump_disabled,
                "expected RLIMIT_CORE=0 on Unix platforms"
            );
            let mut cur = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: `getrlimit` writes into `cur`.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut cur) }, 0);
            assert_eq!(cur.rlim_cur, 0);
        }

        // Debug/test builds must not invoke PT_DENY_ATTACH
        #[cfg(debug_assertions)]
        assert!(!status.debugger_attach_blocked);

        // LockedKeyPage allocates dedicated OS pages (never sharing pages across instances),
        // writes, redacts Debug, and drops cleanly without unlocking neighbor pages.
        let page_size = os_page_size();
        let mut page1 = LockedKeyPage::new(64);
        let mut page2 = LockedKeyPage::new(64);
        let addr1 = page1.as_slice().as_ptr() as usize;
        let addr2 = page2.as_slice().as_ptr() as usize;
        assert_eq!(addr1 % page_size, 0, "page1 must be OS-page-aligned");
        assert_eq!(addr2 % page_size, 0, "page2 must be OS-page-aligned");
        assert_ne!(
            addr1 / page_size,
            addr2 / page_size,
            "consecutive LockedKeyPage allocations must reside on distinct OS pages"
        );
        page1.as_mut_slice()[0..4].copy_from_slice(b"KEYS");
        page2.as_mut_slice()[0..4].copy_from_slice(b"PEER");
        assert_eq!(&page1.as_slice()[0..4], b"KEYS");
        let dbg = format!("{page1:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("KEYS"));
        drop(page1);
        assert_eq!(&page2.as_slice()[0..4], b"PEER");
        drop(page2);
    }

    #[test]
    fn dir_and_file_permissions_and_backup_exclusion_work() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-mem-harden-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        harden_dir_permissions(&dir).unwrap();

        let file = dir.join("secret.bin");
        std::fs::write(&file, b"payload").unwrap();
        harden_file_permissions(&file).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let d_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let f_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(d_mode, 0o700);
            assert_eq!(f_mode, 0o600);
        }

        let excluded = exclude_path_from_backup(&dir);
        #[cfg(target_os = "macos")]
        assert!(excluded, "expected Apple backup-exclusion xattr to succeed on macOS");
        #[cfg(not(target_os = "macos"))]
        let _ = excluded;

        let ios_prot = apply_ios_file_protection_complete(&dir);
        #[cfg(not(target_os = "ios"))]
        assert!(!ios_prot);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_key_page_bounds_and_zero_len_are_sound() {
        assert_eq!(round_up_to_page(0, 4096), Some(0));
        assert_eq!(round_up_to_page(1, 4096), Some(4096));
        assert_eq!(round_up_to_page(4096, 4096), Some(4096));
        assert_eq!(round_up_to_page(4097, 4096), Some(8192));
        assert_eq!(round_up_to_page(usize::MAX, 4096), None);
        assert_eq!(round_up_to_page(isize::MAX as usize, 4096), None);
        assert_eq!(round_up_to_page((isize::MAX as usize) + 1, 4096), None);

        assert!(LockedKeyPage::try_new(usize::MAX).is_err());
        assert!(LockedKeyPage::try_new(isize::MAX as usize).is_err());
        assert!(LockedKeyPage::try_new((isize::MAX as usize) + 1).is_err());

        let mut empty = LockedKeyPage::new(0);
        assert!(empty.as_slice().is_empty());
        assert!(empty.as_mut_slice().is_empty());
        assert!(!empty.is_locked());
        drop(empty);

        let page_size = os_page_size();
        let p1 = LockedKeyPage::try_new(32).unwrap();
        let p2 = LockedKeyPage::try_new(32).unwrap();
        assert_eq!(p1.as_slice().len(), 32);
        assert_ne!(
            (p1.as_slice().as_ptr() as usize) / page_size,
            (p2.as_slice().as_ptr() as usize) / page_size
        );
    }

    #[test]
    #[should_panic(expected = "safe addressable limit")]
    fn locked_key_page_new_rejects_usize_max() {
        let _ = LockedKeyPage::new(usize::MAX);
    }
}
