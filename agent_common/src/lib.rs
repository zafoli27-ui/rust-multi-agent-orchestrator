//! Bibliothèque interne partagée du workspace Rust `C:\Agents` :
//! - résolution et rechargement explicite de `C:\Agents\.env` (`resolve_workspace_env_path`, `reload_workspace_env`) ;
//! - extracteur IMAP en lecture seule (`rustls`) des codes OTP ATS (4 à 8 chiffres) depuis `GMAIL_USER` ;
//! - lecteur SQLite en lecture seule (`read_top_job_companies`) de la base `job_agent/memoire/jobs.db`.

pub mod env;
pub mod imap_otp;
pub mod jobs_reader;

pub use env::{
    read_env_key_from_file, read_workspace_env_var, reload_workspace_env, resolve_workspace_dir,
    resolve_workspace_env_path,
};
pub use imap_otp::{
    ImapOtpConfig, OtpCodeMatch, compute_otp_min_timestamp, extract_ats_otp_code,
    fetch_recent_ats_otp_code, install_rustls_crypto_provider,
};
pub use jobs_reader::{
    TopJobLead, job_agent_db_path, read_top_job_companies, read_top_job_companies_from_db,
};
