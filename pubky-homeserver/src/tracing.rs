//!
//! Module to initialize tracing logs.
//!
//! This module is used to initialize tracing logs based on the values defined in the config file.
//! If the config file is not found, it will use default values.
//!
//! This method is used to initialize tracing before the homeserver is started.
//! This way, we don't miss any logs, for example config file loading errors.
//!

use crate::{ConfigToml, PersistentDataDir};
use std::path::Path;
use tracing_subscriber::EnvFilter;

fn read_config_from_file(data_dir: &Path) -> anyhow::Result<ConfigToml> {
    let data_dir = PersistentDataDir::new(data_dir.to_path_buf());
    let config_file_path = data_dir.get_config_file_path();
    let config = ConfigToml::from_file(config_file_path)?;
    Ok(config)
}

/// Initialize tracing logger based on the values defined in the config file.
pub fn init_tracing_logs_with_config_if_set(config: &ConfigToml) -> anyhow::Result<()> {
    let config = match &config.logging {
        Some(config) => config,
        None => return Ok(()),
    };

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        let mut filter = EnvFilter::new("");
        filter = filter.add_directive(config.level.to_owned().into());
        // Add any specific filters
        for filter_str in &config.module_levels {
            filter = filter.add_directive(filter_str.to_owned().into());
        }
        filter
    });
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init()
        .map_err(|e| anyhow::anyhow!("Failed to initialize tracing: {}", e))?;

    Ok(())
}

/// Initialize tracing logger based on the values defined in the config file.
/// If the config file is not found, use default values.
pub fn init_tracing_logs_if_set(data_dir: &Path) -> anyhow::Result<()> {
    let config = match read_config_from_file(data_dir) {
        Ok(config) => config,
        Err(e) => {
            println!("Failed to read config from file: {}", e);
            ConfigToml::default()
        }
    };

    init_tracing_logs_with_config_if_set(&config)
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use pubky_common::{auth::AuthToken, capabilities::Capability, crypto::Keypair};
    use tracing::{subscriber::NoSubscriber, Dispatch};

    use crate::{
        AdminServer, AppContext, ClientIdentityToml, ClientServer, GlobPattern, HttpMethod,
        LimitKeyType, PathLimit, SignupMode,
    };

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn request_logs_have_no_signup_tokens_users_or_client_ips() {
        let client_ip = "203.0.113.7";
        let log_file = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            // The levels in `config.default.toml`.
            .with_env_filter("info,pubky_homeserver=debug,tower_http=debug")
            .with_ansi(false)
            .with_writer(log_file.reopen().unwrap())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // With a single dispatcher, a parallel test that has no subscriber and
        // reaches a log line first turns that line off here too.
        let _second_dispatcher = Dispatch::new(NoSubscriber::default());

        let context = AppContext::test_with_config(|c| {
            c.general.signup_mode = SignupMode::TokenRequired;
            c.drive.icann_client_identity = ClientIdentityToml::HttpHeader {
                header: "X-Real-IP".into(),
                trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            };
            c.drive.rate_limits = vec![PathLimit {
                path: GlobPattern::new("/signup"),
                method: HttpMethod(Method::POST),
                quota: "1r/m".parse().unwrap(),
                key: LimitKeyType::Ip,
                burst: None,
                whitelist: Vec::new(),
            }];
        })
        .await;
        let admin_server = AdminServer::start(context.clone()).await.unwrap();
        let client_server = ClientServer::start(context).await.unwrap();
        let admin = format!("http://{}", admin_server.listen_socket());
        let client = client_server.icann_http_url_string();
        let token = admin_server.create_signup_token().await.unwrap();
        let keypair = Keypair::random();
        let user = keypair.public_key().z32();
        let auth_token = AuthToken::sign(&keypair, vec![Capability::root()]).serialize();

        let signup = format!("{client}/signup?signup_token={token}");
        let file = format!("{client}/storage/{user}/pub/notes.txt");
        let token_list = format!("{admin}/signup_tokens?limit=5&cursor={token}");
        for (method, url, status) in [
            (Method::GET, format!("{client}/signup_tokens/{token}"), 200),
            (Method::POST, signup.clone(), 200),
            // Over the limit of one sign-up a minute.
            (Method::POST, signup, 429),
            (Method::GET, file, 404),
            (Method::GET, token_list, 200),
            // Not a route of the admin server.
            (Method::GET, format!("{admin}/signup_tokens/{token}"), 404),
        ] {
            let response = reqwest::Client::new()
                .request(method, &url)
                .header("X-Real-IP", client_ip)
                .header("X-Admin-Password", "admin")
                .body(auth_token.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{url}");
        }

        let logs = std::fs::read_to_string(log_file.path()).unwrap();
        for leak in [&token, &user, "notes.txt", client_ip] {
            assert!(!logs.contains(leak), "{leak} was logged in:\n{logs}");
        }
        for line in [
            r#"method=GET uri="/signup_tokens/{token}""#,
            r#"method=POST uri="/signup?signup_token=***""#,
            "Rate limit of 1r/m by ip exceeded",
            r#"method=GET uri="/storage/{user_z32}/{*path}""#,
            r#"method=GET uri="/signup_tokens?limit=5&cursor=***""#,
            r#"method=GET uri="unmatched""#,
        ] {
            assert!(logs.contains(line), "{line} is missing in:\n{logs}");
        }
    }
}
