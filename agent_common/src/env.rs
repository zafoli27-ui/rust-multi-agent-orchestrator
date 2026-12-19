//! Résolution et rechargement explicite de `C:\Agents\.env` indépendamment du répertoire courant
//! (notamment lorsque les bots tournent sous `watchdog_bot` / `C:\WINDOWS\system32`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Résout le dossier racine du workspace `C:\Agents` de manière portable.
pub fn resolve_workspace_dir() -> PathBuf {
    if let Ok(exe_path) = env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        if let Some(target_dir) = exe_dir.parent()
            && let Some(root_dir) = target_dir.parent()
            && (root_dir.join(".env").exists() || root_dir.join("Cargo.toml").exists())
        {
            return root_dir.to_path_buf();
        }
        if exe_dir.join(".env").exists() {
            return exe_dir.to_path_buf();
        }
    }
    if let Some(manifest_parent) = Path::new(env!("CARGO_MANIFEST_DIR")).parent()
        && (manifest_parent.join(".env").exists() || manifest_parent.join("Cargo.toml").exists())
    {
        return manifest_parent.to_path_buf();
    }
    let default_root = PathBuf::from("C:/Agents");
    if default_root.exists() {
        return default_root;
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Résout le chemin exact du fichier `.env` à la racine du workspace même si le processus
/// a été démarré depuis un répertoire courant différent (ex. `C:\WINDOWS\system32` sous `watchdog_bot`).
pub fn resolve_workspace_env_path(workspace_dir: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = vec![workspace_dir.join(".env")];
    if let Some(parent) = workspace_dir.parent() {
        candidates.push(parent.join(".env"));
    }
    if let Ok(exe_path) = env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        candidates.push(exe_dir.join(".env"));
        if let Some(target_dir) = exe_dir.parent()
            && let Some(root_dir) = target_dir.parent()
        {
            candidates.push(root_dir.join(".env"));
        }
    }
    if let Some(manifest_parent) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() {
        candidates.push(manifest_parent.join(".env"));
    }
    candidates.push(PathBuf::from("C:/Agents/.env"));
    candidates.push(PathBuf::from(".env"));
    candidates.push(PathBuf::from("../.env"));

    candidates.into_iter().find(|p| p.is_file())
}

/// Recharge explicitement le `.env` du workspace via `dotenvy::from_path_override`
/// afin que toute mise à jour de configuration soit immédiatement prise en compte.
pub fn reload_workspace_env(workspace_dir: &Path) -> Option<PathBuf> {
    if let Some(path) = resolve_workspace_env_path(workspace_dir) {
        let _ = dotenvy::from_path_override(&path);
        return Some(path);
    }
    let _ = dotenvy::dotenv();
    None
}

/// Lit directement une clé dans un fichier `.env` (gère BOM UTF-8, espaces, guillemets simples/doubles).
/// Ne journalise ni n'affiche jamais la valeur lue.
pub fn read_env_key_from_file(path: &Path, key: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let mut found: Option<String> = None;
    for raw_line in raw.lines() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let val = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        found = if val.is_empty() { None } else { Some(val) };
    }
    found
}

/// Recharge `.env` à la racine du workspace puis lit la clé demandée (priorité au fichier `.env`
/// du workspace, repli sur la variable d'environnement du processus).
pub fn read_workspace_env_var(workspace_dir: &Path, key: &str) -> Option<String> {
    let env_path = reload_workspace_env(workspace_dir);
    let from_file = env_path
        .as_deref()
        .and_then(|p| read_env_key_from_file(p, key));
    if from_file.is_some() {
        return from_file;
    }
    env::var(key)
        .ok()
        .map(|v| {
            v.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string()
        })
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn resolves_and_reads_env_from_workspace_independent_of_cwd() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_ws = env::temp_dir().join(format!("agent_common_env_test_{}", nanos));
        fs::create_dir_all(&tmp_ws).unwrap();
        let env_file = tmp_ws.join(".env");
        fs::write(
            &env_file,
            "\u{feff}# comment\nRX_ATS_WORKER_URL = \"http://192.0.2.50:8890\" \nexport TEST_KEY='hello'\n",
        )
        .unwrap();

        let resolved = resolve_workspace_env_path(&tmp_ws).expect("env path resolved");
        assert_eq!(resolved, env_file);
        assert_eq!(
            read_env_key_from_file(&resolved, "RX_ATS_WORKER_URL").as_deref(),
            Some("http://192.0.2.50:8890")
        );
        assert_eq!(
            read_env_key_from_file(&resolved, "TEST_KEY").as_deref(),
            Some("hello")
        );
        assert_eq!(
            read_workspace_env_var(&tmp_ws, "RX_ATS_WORKER_URL").as_deref(),
            Some("http://192.0.2.50:8890")
        );

        let _ = fs::remove_dir_all(&tmp_ws);
    }
}
