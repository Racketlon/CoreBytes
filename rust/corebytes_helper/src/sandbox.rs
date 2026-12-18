//! Privileged sandbox state: cgroup v2 resource control.
//!
//! This is the part of the helper that actually touches the OS as root. It
//! manages one cgroup v2 directory per sandbox instance under a configurable
//! base, and applies the bounded resource limits the caller asked for
//! (`memory.max`, `pids.max`, `cpu.max`). It does **not** decide anything - it
//! carries out an already-validated operation from the fixed menu (CLAUDE.md
//! invariants 9, 11) - and it fails closed: any I/O error is surfaced as an
//! error, never a silent success.
//!
//! The base path is injected, not hard-coded, so the operations are unit-tested
//! against a temporary directory (the files written are the same as on a real
//! cgroup2 mount). On a real system the base is a delegated cgroup such as
//! `/sys/fs/cgroup/corebytes.slice`; creating a child directory there is
//! creating the cgroup, and the controller interface files already exist.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use corebytes_schema::helper::{InstanceStatus, ResourceLimits};

/// The cgroup v2 CPU period, in microseconds (the common 100 ms window).
///
/// `cpu.max` is written as `"<quota> <period>"`; the quota is derived from the
/// requested percentage of one core, so 50 % becomes `"50000 100000"`.
const CPU_PERIOD_US: u64 = 100_000;

/// The default delegated cgroup v2 base the helper manages instances under.
///
/// A fixed, structural OS path (like the values in `config/constants.py`): the
/// install creates and delegates this slice to the helper. Overridable at run
/// time with `corebytes-helper --serve --cgroup-root <path>`.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup/corebytes.slice";

/// cgroup v2 interface files that carry **membership** (which processes and
/// sub-cgroups belong to the group). Delegating these to the box owner lets it
/// place its own tasks in the cgroup and nest sub-cgroups.
///
/// The limit files (`memory.max`, `pids.max`, `cpu.max`) are deliberately **not**
/// here: they stay root-owned, so a delegated owner can never raise its own
/// caps. This is the secure cgroup v2 delegation set (kernel docs,
/// Documentation/admin-guide/cgroup-v2 "Delegation").
const DELEGATED_FILES: [&str; 3] = ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];

/// An error carrying out a privileged sandbox operation.
#[derive(Debug)]
pub enum SandboxError {
    /// The operation named an instance that does not exist.
    NotFound,
    /// An I/O error while creating, writing or removing the cgroup.
    Io(io::Error),
    /// The resolved instance path escaped the cgroup base (should be
    /// impossible after validation; refused as defense in depth).
    BadInstancePath,
}

impl From<io::Error> for SandboxError {
    fn from(err: io::Error) -> Self {
        SandboxError::Io(err)
    }
}

/// Manages the cgroup v2 directories backing sandbox instances.
///
/// One directory per instance lives directly under [`Self::cgroup_root`]. The
/// manager holds no in-memory instance list: the directories on disk are the
/// source of truth, so it stays correct across a helper restart.
pub struct SandboxManager {
    cgroup_root: PathBuf,
}

impl SandboxManager {
    /// Build a manager rooted at `cgroup_root`.
    ///
    /// # Arguments
    /// * `cgroup_root` - the delegated cgroup v2 directory instances live under
    ///   (e.g. `/sys/fs/cgroup/corebytes.slice`), or a temp dir in tests.
    ///
    /// # Returns
    /// A [`SandboxManager`].
    pub fn new(cgroup_root: PathBuf) -> Self {
        Self { cgroup_root }
    }

    /// Start an instance: create its cgroup, apply limits, and (optionally)
    /// delegate membership to the box owner.
    ///
    /// # Arguments
    /// * `instance` - the validated instance id.
    /// * `limits` - the bounded resource caps to apply.
    /// * `owner_uid` - if `Some`, delegate the cgroup's membership files to this
    ///   uid so the (unprivileged) box owner can place its own processes in the
    ///   cgroup. The limit files stay root-owned, so the owner can never raise
    ///   its caps. `None` skips delegation.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// [`SandboxError::Io`] if the cgroup cannot be created, a limit cannot be
    /// written, or delegation fails; [`SandboxError::BadInstancePath`] if the id
    /// resolves outside the base.
    pub fn start(
        &self,
        instance: &str,
        limits: &ResourceLimits,
        owner_uid: Option<u32>,
    ) -> Result<(), SandboxError> {
        let dir = self.instance_dir(instance)?;
        fs::create_dir_all(&dir)?;
        self.apply_limits(&dir, limits)?;
        if let Some(uid) = owner_uid {
            self.delegate(&dir, uid)?;
        }
        Ok(())
    }

    /// Delegate a cgroup's membership to `uid`, keeping its limits root-owned.
    ///
    /// Chowns the cgroup directory and only the membership files in
    /// [`DELEGATED_FILES`]; the limit files are never touched. A membership file
    /// that does not exist is skipped (on a real cgroup2 mount they always
    /// exist; tolerating their absence keeps a non-cgroupfs base from erroring).
    ///
    /// # Arguments
    /// * `dir` - the instance's cgroup directory.
    /// * `uid` - the uid to delegate to.
    ///
    /// # Returns
    /// `Ok(())` once the directory and present membership files are re-owned.
    ///
    /// # Errors
    /// [`SandboxError::Io`] if a required chown fails.
    fn delegate(&self, dir: &Path, uid: u32) -> Result<(), SandboxError> {
        crate::auth::chown_to_uid(dir, uid)?;
        for name in DELEGATED_FILES {
            let path = dir.join(name);
            match crate::auth::chown_to_uid(&path, uid) {
                Ok(()) => {}
                // A membership file that is simply not present on this base is
                // not an error; anything else is.
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(SandboxError::Io(err)),
            }
        }
        Ok(())
    }

    /// Attach a process to an existing instance's cgroup.
    ///
    /// Writes `pid` to the instance's `cgroup.procs`. Run as root this migrates
    /// the task into the capped cgroup even across the hierarchy - the cgroup v2
    /// "common ancestor" delegation rule blocks an unprivileged box owner from
    /// pulling a process in from `user.slice`, which is exactly why the move is
    /// done here, in the helper. The dispatch layer has already confirmed the pid
    /// belongs to the requesting uid (invariant 11: validate every argument);
    /// this method does not decide who may be attached, it carries out the move.
    ///
    /// # Arguments
    /// * `instance` - the validated instance id (its cgroup must already exist).
    /// * `pid` - the process id to migrate into the instance's cgroup.
    ///
    /// # Returns
    /// `Ok(())` once the pid is written to `cgroup.procs`.
    ///
    /// # Errors
    /// [`SandboxError::NotFound`] if the instance has no cgroup;
    /// [`SandboxError::Io`] if the write fails (e.g. the pid no longer exists);
    /// [`SandboxError::BadInstancePath`] if the id resolves outside the base.
    pub fn attach(&self, instance: &str, pid: u32) -> Result<(), SandboxError> {
        let dir = self.instance_dir(instance)?;
        if !dir.is_dir() {
            return Err(SandboxError::NotFound);
        }
        // A bare pid written to cgroup.procs migrates exactly that task; children
        // it forks afterwards inherit the cgroup, so placing the box's top
        // process before it execs the app caps the whole resulting tree.
        fs::write(dir.join("cgroup.procs"), pid.to_string())?;
        Ok(())
    }

    /// Adjust the limits on an existing instance.
    ///
    /// # Arguments
    /// * `instance` - the validated instance id.
    /// * `limits` - the new bounded resource caps.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// [`SandboxError::NotFound`] if the instance has no cgroup; otherwise as
    /// [`Self::start`].
    pub fn set_limits(&self, instance: &str, limits: &ResourceLimits) -> Result<(), SandboxError> {
        let dir = self.instance_dir(instance)?;
        if !dir.is_dir() {
            return Err(SandboxError::NotFound);
        }
        self.apply_limits(&dir, limits)
    }

    /// Stop an instance: remove its (empty) cgroup directory.
    ///
    /// # Arguments
    /// * `instance` - the validated instance id.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// [`SandboxError::NotFound`] if the instance has no cgroup;
    /// [`SandboxError::Io`] if removal fails (e.g. tasks still in the cgroup).
    pub fn stop(&self, instance: &str) -> Result<(), SandboxError> {
        let dir = self.instance_dir(instance)?;
        if !dir.exists() {
            return Err(SandboxError::NotFound);
        }
        // A cgroup directory can only be removed once empty of processes; the
        // caller is responsible for having stopped the sandbox's tasks first.
        //
        // On a real cgroup2 mount `rmdir` removes the group together with its
        // kernel interface files. On a plain directory (tests, or a non-cgroup
        // base) the limit files we wrote are ordinary and would block `rmdir`,
        // so clear the ones we created first. The unlink is best-effort: on
        // cgroup2 removing a kernel interface file is refused (EACCES/EPERM)
        // and simply ignored, and the following `rmdir` does the real work.
        for name in ["memory.max", "pids.max", "cpu.max"] {
            let _ = fs::remove_file(dir.join(name));
        }
        fs::remove_dir(&dir)?;
        Ok(())
    }

    /// List the instances the helper currently manages.
    ///
    /// # Returns
    /// One [`InstanceStatus`] per cgroup directory under the base (all reported
    /// as running). An unreadable base yields an empty list.
    pub fn status(&self) -> Vec<InstanceStatus> {
        let mut instances: Vec<InstanceStatus> = match fs::read_dir(&self.cgroup_root) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().is_dir())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .map(|name| InstanceStatus {
                    instance: name,
                    running: true,
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        instances.sort_by(|a, b| a.instance.cmp(&b.instance));
        instances
    }

    /// Resolve the cgroup directory for an instance, refusing a path escape.
    ///
    /// # Arguments
    /// * `instance` - the validated instance id.
    ///
    /// # Returns
    /// `<cgroup_root>/<instance>`.
    ///
    /// # Errors
    /// [`SandboxError::BadInstancePath`] if the joined path's parent is not the
    /// base (defense in depth; the id allowlist already excludes separators).
    fn instance_dir(&self, instance: &str) -> Result<PathBuf, SandboxError> {
        let dir = self.cgroup_root.join(instance);
        if dir.parent() != Some(self.cgroup_root.as_path()) {
            return Err(SandboxError::BadInstancePath);
        }
        Ok(dir)
    }

    /// Write the three limit files into an instance's cgroup directory.
    ///
    /// # Arguments
    /// * `dir` - the instance's cgroup directory.
    /// * `limits` - the bounded caps.
    ///
    /// # Returns
    /// `Ok(())` once all three are written.
    ///
    /// # Errors
    /// [`SandboxError::Io`] on the first failed write.
    fn apply_limits(&self, dir: &Path, limits: &ResourceLimits) -> Result<(), SandboxError> {
        fs::write(dir.join("memory.max"), limits.memory_bytes.to_string())?;
        fs::write(dir.join("pids.max"), limits.pids.to_string())?;
        // quota = percent of one core, in microseconds of the period.
        let quota = u64::from(limits.cpu_percent) * (CPU_PERIOD_US / 100);
        fs::write(dir.join("cpu.max"), format!("{quota} {CPU_PERIOD_US}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(memory_bytes: u64, pids: u32, cpu_percent: u8) -> ResourceLimits {
        ResourceLimits {
            memory_bytes,
            pids,
            cpu_percent,
        }
    }

    #[test]
    fn start_creates_cgroup_and_writes_limits() {
        let tmp = tempdir();
        let mgr = SandboxManager::new(tmp.clone());
        mgr.start("run-01", &caps(1 << 30, 512, 50), None).unwrap();

        let dir = tmp.join("run-01");
        assert!(dir.is_dir());
        assert_eq!(
            fs::read_to_string(dir.join("memory.max")).unwrap(),
            "1073741824"
        );
        assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "512");
        // 50% of one core over a 100ms period.
        assert_eq!(
            fs::read_to_string(dir.join("cpu.max")).unwrap(),
            "50000 100000"
        );
    }

    #[test]
    fn set_limits_requires_an_existing_instance() {
        let tmp = tempdir();
        let mgr = SandboxManager::new(tmp.clone());
        assert!(matches!(
            mgr.set_limits("ghost", &caps(1 << 30, 1, 1)),
            Err(SandboxError::NotFound)
        ));

        mgr.start("run-01", &caps(1 << 30, 10, 10), None).unwrap();
        mgr.set_limits("run-01", &caps(2 << 30, 20, 100)).unwrap();
        let dir = tmp.join("run-01");
        assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "20");
        assert_eq!(
            fs::read_to_string(dir.join("cpu.max")).unwrap(),
            "100000 100000"
        );
    }

    #[test]
    fn stop_removes_the_cgroup() {
        let tmp = tempdir();
        let mgr = SandboxManager::new(tmp.clone());
        mgr.start("run-01", &caps(1 << 30, 1, 1), None).unwrap();
        mgr.stop("run-01").unwrap();
        assert!(!tmp.join("run-01").exists());
        assert!(matches!(mgr.stop("run-01"), Err(SandboxError::NotFound)));
    }

    #[test]
    fn attach_writes_pid_to_an_existing_cgroup() {
        let tmp = tempdir();
        let mgr = SandboxManager::new(tmp.clone());
        // Attaching to an instance that does not exist fails closed.
        assert!(matches!(
            mgr.attach("ghost", 123),
            Err(SandboxError::NotFound)
        ));

        mgr.start("run-01", &caps(1 << 30, 10, 10), None).unwrap();
        mgr.attach("run-01", 4242).unwrap();
        // Off cgroupfs the write lands in a plain file we can read back.
        assert_eq!(
            fs::read_to_string(tmp.join("run-01").join("cgroup.procs")).unwrap(),
            "4242"
        );
    }

    #[test]
    fn status_lists_instances_sorted() {
        let tmp = tempdir();
        let mgr = SandboxManager::new(tmp.clone());
        mgr.start("b-two", &caps(1 << 30, 1, 1), None).unwrap();
        mgr.start("a-one", &caps(1 << 30, 1, 1), None).unwrap();
        let names: Vec<String> = mgr.status().into_iter().map(|s| s.instance).collect();
        assert_eq!(names, vec!["a-one".to_string(), "b-two".to_string()]);
    }

    #[test]
    fn start_with_owner_delegates_membership_not_limits() {
        let tmp = tempdir();
        let mgr = SandboxManager::new(tmp.clone());
        let dir = tmp.join("run-01");
        // Simulate the cgroup2 interface files so delegate() exercises them.
        fs::create_dir_all(&dir).unwrap();
        for name in DELEGATED_FILES {
            fs::write(dir.join(name), b"").unwrap();
        }
        // Delegating to our own uid is a permitted no-op chown off cgroupfs, so
        // this runs green as a normal user; a cross-uid chown is lab-validated.
        let me = crate::auth::effective_uid();
        mgr.start("run-01", &caps(1 << 30, 64, 20), Some(me))
            .unwrap();

        // Limits were still written (and are not part of the delegated set).
        assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "64");
        assert!(!DELEGATED_FILES.contains(&"memory.max"));
    }

    /// Create a unique temp directory for a test (no external crate dependency).
    fn tempdir() -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "corebytes-helper-test-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        base
    }
}
