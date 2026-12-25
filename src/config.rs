use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum VpnBackend {
    OpenVpn3,
    OpenVpn2,
}

impl VpnBackend {
    pub fn badge(&self) -> &'static str {
        match self {
            VpnBackend::OpenVpn3 => "[v3] ",
            VpnBackend::OpenVpn2 => "[v2] ",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            VpnBackend::OpenVpn3 => "OpenVPN 3",
            VpnBackend::OpenVpn2 => "OpenVPN 2 (Standard)",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            VpnBackend::OpenVpn3 => "openvpn3",
            VpnBackend::OpenVpn2 => "openvpn2",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        let clean = s.trim().to_lowercase();
        match clean.as_str() {
            "openvpn3" | "v3" | "ovpn3" => Some(VpnBackend::OpenVpn3),
            "openvpn2" | "openvpn" | "v2" | "ovpn2" | "legacy" => Some(VpnBackend::OpenVpn2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredConfig {
    pub path: PathBuf,
    pub rel_path: String,
    pub default_backend: VpnBackend,
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub base_dir: PathBuf,
    pub configs_dir: PathBuf,
    pub openvpn_configs_dir: PathBuf,
    pub openvpn3_configs_dir: PathBuf,
    pub run_dir: PathBuf,
    pub db_path: PathBuf,
    pub key_path: PathBuf,
}

impl AppPaths {
    pub fn default_paths() -> Result<Self> {
        let base_dir = dirs::config_dir()
            .context("Could not determine user config directory")?
            .join("ovpn3-tui");

        Ok(Self::from_base(base_dir))
    }

    pub fn from_base(base_dir: PathBuf) -> Self {
        let configs_dir = base_dir.join("configs");
        let openvpn_configs_dir = configs_dir.join("openvpn");
        let openvpn3_configs_dir = configs_dir.join("openvpn3");
        let run_dir = base_dir.join("run");
        let db_path = base_dir.join("ovpn3_tui.db");
        let key_path = base_dir.join(".key");

        Self {
            base_dir,
            configs_dir,
            openvpn_configs_dir,
            openvpn3_configs_dir,
            run_dir,
            db_path,
            key_path,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        if !self.base_dir.exists() {
            fs::create_dir_all(&self.base_dir)
                .with_context(|| format!("Failed to create base dir: {:?}", self.base_dir))?;
        }
        if !self.configs_dir.exists() {
            fs::create_dir_all(&self.configs_dir)
                .with_context(|| format!("Failed to create configs dir: {:?}", self.configs_dir))?;
        }
        if !self.openvpn_configs_dir.exists() {
            fs::create_dir_all(&self.openvpn_configs_dir).with_context(|| {
                format!(
                    "Failed to create openvpn configs dir: {:?}",
                    self.openvpn_configs_dir
                )
            })?;
        }
        if !self.openvpn3_configs_dir.exists() {
            fs::create_dir_all(&self.openvpn3_configs_dir).with_context(|| {
                format!(
                    "Failed to create openvpn3 configs dir: {:?}",
                    self.openvpn3_configs_dir
                )
            })?;
        }
        if !self.run_dir.exists() {
            fs::create_dir_all(&self.run_dir)
                .with_context(|| format!("Failed to create run dir: {:?}", self.run_dir))?;
        }
        Ok(())
    }

    pub fn list_discovered_configs(&self) -> Result<Vec<DiscoveredConfig>> {
        self.ensure_dirs()?;

        let mut configs = Vec::new();
        let entries = fs::read_dir(&self.configs_dir)
            .with_context(|| format!("Failed to read configs dir: {:?}", self.configs_dir))?;

        for entry in entries {
            let entry = entry?;
            let path = entry.path();

            if path.is_file() {
                if is_config_file(&path) {
                    let rel_path = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("unknown")
                        .to_string();

                    let default_backend =
                        detect_backend_from_file_content(&path).unwrap_or(VpnBackend::OpenVpn3);

                    configs.push(DiscoveredConfig {
                        path,
                        rel_path,
                        default_backend,
                    });
                }
            } else if path.is_dir() {
                let dir_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_lowercase();

                // Skip hidden directories or run/build folders
                if dir_name.starts_with('.') {
                    continue;
                }

                let dir_backend = match dir_name.as_str() {
                    "openvpn" | "openvpn2" | "v2" | "legacy" => VpnBackend::OpenVpn2,
                    "openvpn3" | "v3" => VpnBackend::OpenVpn3,
                    _ => VpnBackend::OpenVpn3,
                };

                if let Ok(sub_entries) = fs::read_dir(&path) {
                    for sub_entry in sub_entries.flatten() {
                        let sub_path = sub_entry.path();
                        if sub_path.is_file() && is_config_file(&sub_path) {
                            let file_name = sub_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("unknown");
                            let rel_path = format!("{}/{}", dir_name, file_name);

                            let default_backend =
                                detect_backend_from_file_content(&sub_path).unwrap_or(dir_backend);

                            configs.push(DiscoveredConfig {
                                path: sub_path,
                                rel_path,
                                default_backend,
                            });
                        }
                    }
                }
            }
        }

        configs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(configs)
    }

    pub fn list_config_files(&self) -> Result<Vec<PathBuf>> {
        let discovered = self.list_discovered_configs()?;
        Ok(discovered.into_iter().map(|c| c.path).collect())
    }
}

fn is_config_file(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        ext == "ovpn" || ext == "conf"
    } else {
        false
    }
}

fn detect_backend_from_file_content(path: &Path) -> Option<VpnBackend> {
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines().take(20) {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.starts_with(';') {
                let comment = trimmed.trim_start_matches(['#', ';', ' ']);
                if let Some((k, v)) = comment.split_once(':') {
                    let key = k.trim().to_lowercase();
                    if key == "backend" || key == "ovpn-backend" {
                        if let Some(backend) = VpnBackend::from_str_opt(v.trim()) {
                            return Some(backend);
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn get_profile_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_list_config_files_and_backends() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().join("ovpn3-tui");
        let configs_dir = base_dir.join("configs");
        let paths = AppPaths {
            base_dir: base_dir.clone(),
            configs_dir: configs_dir.clone(),
            openvpn_configs_dir: configs_dir.join("openvpn"),
            openvpn3_configs_dir: configs_dir.join("openvpn3"),
            run_dir: base_dir.join("run"),
            db_path: base_dir.join("test.db"),
            key_path: base_dir.join(".key"),
        };

        paths.ensure_dirs().unwrap();
        assert!(configs_dir.exists());
        assert!(paths.openvpn_configs_dir.exists());
        assert!(paths.openvpn3_configs_dir.exists());
        assert!(paths.run_dir.exists());

        // Create sample files:
        // 1. Root configs -> OpenVPN 3 default
        fs::write(configs_dir.join("office.ovpn"), "# dummy").unwrap();
        // 2. Subfolder openvpn/ -> OpenVPN 2
        fs::write(paths.openvpn_configs_dir.join("server.ovpn"), "# dummy").unwrap();
        // 3. Subfolder openvpn3/ -> OpenVPN 3
        fs::write(paths.openvpn3_configs_dir.join("cloud.conf"), "# dummy").unwrap();
        // 4. File with explicit backend comment
        fs::write(
            configs_dir.join("tagged.ovpn"),
            "# backend: openvpn2\nremote 1.2.3.4",
        )
        .unwrap();
        // 5. Ignored file
        fs::write(configs_dir.join("ignore.txt"), "# dummy").unwrap();

        let configs = paths.list_discovered_configs().unwrap();
        assert_eq!(configs.len(), 4);

        let find = |rel: &str| configs.iter().find(|c| c.rel_path == rel).unwrap();

        assert_eq!(find("office.ovpn").default_backend, VpnBackend::OpenVpn3);
        assert_eq!(
            find("openvpn/server.ovpn").default_backend,
            VpnBackend::OpenVpn2
        );
        assert_eq!(
            find("openvpn3/cloud.conf").default_backend,
            VpnBackend::OpenVpn3
        );
        assert_eq!(find("tagged.ovpn").default_backend, VpnBackend::OpenVpn2);
    }
}
