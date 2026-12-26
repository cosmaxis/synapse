use std::io::{self, Write};

use crate::nix;
use crate::platform;
use crate::state;

/// `synapse status` — platform, Nix, installed packages, update availability.
pub fn run() -> io::Result<()> {
    let mut stdout = io::stdout();
    let cfg = state::config_dir();
    let st = state::read(&cfg)?;
    let nix_status = nix::detect();

    render_status(
        &mut stdout,
        platform::detect_os(),
        platform::detect_arch(),
        &nix_status,
        &st,
    )?;
    if let Some(advice) = nix::advice(&nix_status) {
        eprintln!("\n{advice}");
    }
    Ok(())
}

fn render_status(
    out: &mut impl Write,
    os: platform::OS,
    arch: platform::Arch,
    nix_status: &nix::NixStatus,
    st: &state::State,
) -> io::Result<()> {
    let os_str = match os {
        platform::OS::Mac => "macOS",
        platform::OS::Linux => "Linux",
        platform::OS::Windows => "Windows",
    };
    let arch_str = match arch {
        platform::Arch::X86_64 => "x86_64",
        platform::Arch::Aarch64 => "aarch64",
    };
    writeln!(out, "Platform:  {os_str}/{arch_str}")?;

    match nix_status {
        nix::NixStatus::Supported(v) => writeln!(out, "Nix:       {v} ✓")?,
        nix::NixStatus::TooOld(v) => {
            writeln!(out, "Nix:       {v} (too old — need {}+)", nix::MIN_VERSION)?
        }
        nix::NixStatus::Missing => writeln!(out, "Nix:       not found")?,
    }

    if st.packages.is_empty() {
        writeln!(out, "Packages:  none installed")?;
    } else {
        writeln!(out, "Packages:")?;
        let mut pkgs: Vec<_> = st.packages.iter().collect();
        pkgs.sort_by_key(|(k, _)| *k);
        for (name, rec) in &pkgs {
            writeln!(out, "  {:<14} {}", name, rec.version)?;
        }
    }

    // ponytail: update availability requires network + nix flake metadata;
    // stub until SYN-6 implements update checking
    writeln!(
        out,
        "Updates:   unknown (run `synapse update --all` to check)"
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use tempfile::TempDir;

    struct EnvGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn renders_too_old_nix_using_min_version_constant() {
        let mut buf = Vec::new();
        render_status(
            &mut buf,
            platform::OS::Linux,
            platform::Arch::Aarch64,
            &nix::NixStatus::TooOld(nix::Version {
                major: 2,
                minor: 18,
            }),
            &state::State::default(),
        )
        .unwrap();

        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("Platform:  Linux/aarch64"));
        assert!(output.contains(&format!("need {}+", nix::MIN_VERSION)));
        assert!(output.contains("Packages:  none installed"));
    }

    #[test]
    fn renders_installed_packages_in_sorted_order() {
        let mut st = state::State::default();
        st.set_package("skillshare", "0.20.29");
        st.set_package("herdr", "0.9.0");
        st.set_package("omp", "18.1.21");

        let mut buf = Vec::new();
        render_status(
            &mut buf,
            platform::OS::Mac,
            platform::Arch::Aarch64,
            &nix::NixStatus::Supported(nix::MIN_VERSION),
            &st,
        )
        .unwrap();

        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("Platform:  macOS/aarch64"));
        assert!(output.contains(&format!("Nix:       {} ✓", nix::MIN_VERSION)));
        let idx_h = output.find("herdr").unwrap();
        let idx_o = output.find("omp").unwrap();
        let idx_s = output.find("skillshare").unwrap();
        assert!(
            idx_h < idx_o && idx_o < idx_s,
            "packages not sorted:\n{output}"
        );
    }

    #[test]
    fn status_run_succeeds_without_creating_lock() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let _env = EnvGuard::set("XDG_CONFIG_HOME", dir.path());

        run().unwrap();
        assert!(
            !state::config_dir().join(".lock").exists(),
            "read-only status command must not create a lock file"
        );
    }
}
