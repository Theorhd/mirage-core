//! `miraged` server binary entrypoint.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use miraged::config::{load_route_table_file, Config};
use miraged::error::DaemonError;
use miraged::hardening;
use miraged::keygen;
use miraged::metrics::Metrics;
use miraged::net_opt::bind_tcp_listener;
use miraged::proxy::{self, SharedRuntime};
use tracing::Level;

const DEFAULT_CONFIG_PATH: &str = "/run/secrets/config.toml";

#[derive(Clone, Copy)]
enum ExportFormat {
    Clash,
    Shadowrocket,
}

enum CliAction {
    Serve {
        config_path: PathBuf,
    },
    CheckConfig {
        config_path: PathBuf,
    },
    Keygen,
    ExportRules {
        format: ExportFormat,
        rules_path: PathBuf,
        fallback_block_quic: bool,
    },
}

fn validate_config_path(path: &OsStr) -> Result<PathBuf, DaemonError> {
    if path.is_empty() || path.as_encoded_bytes().starts_with(b"--") {
        return Err(DaemonError::InvalidArguments);
    }
    Ok(PathBuf::from(path))
}

fn parse_cli() -> Result<CliAction, DaemonError> {
    let mut args = std::env::args_os();
    let _bin = args.next();

    let Some(first) = args.next() else {
        return Ok(CliAction::Serve {
            config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
        });
    };

    if first == "keygen" {
        if args.next().is_some() {
            return Err(DaemonError::InvalidArguments);
        }
        return Ok(CliAction::Keygen);
    }

    if first == "export-rules" {
        let mut format: Option<ExportFormat> = None;
        let mut rules_path: Option<PathBuf> = None;
        let mut fallback_block_quic = false;

        while let Some(arg) = args.next() {
            if arg == "--format" {
                if format.is_some() {
                    return Err(DaemonError::InvalidArguments);
                }
                let Some(val) = args.next() else {
                    return Err(DaemonError::InvalidArguments);
                };
                format = if val == "clash" {
                    Some(ExportFormat::Clash)
                } else if val == "shadowrocket" {
                    Some(ExportFormat::Shadowrocket)
                } else {
                    return Err(DaemonError::InvalidArguments);
                };
            } else if arg == "--rules" {
                if rules_path.is_some() {
                    return Err(DaemonError::InvalidArguments);
                }
                let Some(path) = args.next() else {
                    return Err(DaemonError::InvalidArguments);
                };
                rules_path = Some(validate_config_path(&path)?);
            } else if arg == "--fallback-block-quic" {
                fallback_block_quic = true;
            } else {
                return Err(DaemonError::InvalidArguments);
            }
        }

        let (Some(format), Some(rules_path)) = (format, rules_path) else {
            return Err(DaemonError::InvalidArguments);
        };
        return Ok(CliAction::ExportRules {
            format,
            rules_path,
            fallback_block_quic,
        });
    }

    if first == "--check" {
        let config_path = match args.next() {
            None => PathBuf::from(DEFAULT_CONFIG_PATH),
            Some(flag) if flag == "--config" => {
                let Some(path) = args.next() else {
                    return Err(DaemonError::InvalidArguments);
                };
                if args.next().is_some() {
                    return Err(DaemonError::InvalidArguments);
                }
                validate_config_path(&path)?
            }
            _ => return Err(DaemonError::InvalidArguments),
        };
        return Ok(CliAction::CheckConfig { config_path });
    }

    if first == "--config" {
        let Some(path) = args.next() else {
            return Err(DaemonError::InvalidArguments);
        };
        let config_path = validate_config_path(&path)?;
        match args.next() {
            None => return Ok(CliAction::Serve { config_path }),
            Some(flag) if flag == "--check" && args.next().is_none() => {
                return Ok(CliAction::CheckConfig { config_path });
            }
            _ => return Err(DaemonError::InvalidArguments),
        }
    }

    Err(DaemonError::InvalidArguments)
}

fn init_tracing(unsafe_debug_logging: bool) {
    let max_level = if unsafe_debug_logging {
        Level::DEBUG
    } else {
        Level::WARN
    };

    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(max_level)
        .with_target(false)
        .with_ansi(false)
        .try_init();

    if unsafe_debug_logging {
        tracing::warn!("unsafe_debug_logging enabled: this instance is NOT privacy-safe");
    }
    if hardening::is_running_as_root() {
        tracing::warn!("miraged is running as root (UID 0); prefer an unprivileged account");
    }
}

async fn wait_for_shutdown(
    #[cfg(unix)] mut sigterm: tokio::signal::unix::Signal,
    signal_err: &std::sync::atomic::AtomicBool,
) {
    #[cfg(unix)]
    {
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if res.is_err() {
                    signal_err.store(true, std::sync::atomic::Ordering::Release);
                }
            }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            signal_err.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

#[cfg(unix)]
fn register_sighup_reloader(
    config_path: PathBuf,
    runtime: Arc<SharedRuntime>,
) -> Result<(), DaemonError> {
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|_| DaemonError::SignalHandlerFailed)?;
    tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            let path = config_path.clone();
            let load_res = tokio::task::spawn_blocking(move || Config::from_toml_file(&path)).await;
            match load_res {
                Ok(Ok(new_cfg)) => {
                    if runtime.reload(new_cfg).is_err() {
                        tracing::warn!("configuration reload rejected");
                    }
                }
                _ => {
                    tracing::warn!("configuration reload failed; keeping active config");
                }
            }
        }
    });
    Ok(())
}

async fn run(config_path: PathBuf, config: Config) -> Result<(), DaemonError> {
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| DaemonError::SignalHandlerFailed)?;

    let listener = bind_tcp_listener(config.listen_addr(), config.listen_backlog())
        .map_err(|_| DaemonError::BindFailed)?;

    let runtime = SharedRuntime::new(config)?;
    #[cfg(unix)]
    register_sighup_reloader(config_path, Arc::clone(&runtime))?;
    #[cfg(not(unix))]
    let _ = config_path;

    let metrics = Arc::new(Metrics::new());
    let signal_err = std::sync::atomic::AtomicBool::new(false);

    proxy::run_server_with_reload(
        listener,
        runtime,
        metrics,
        wait_for_shutdown(
            #[cfg(unix)]
            sigterm,
            &signal_err,
        ),
    )
    .await?;

    if signal_err.load(std::sync::atomic::Ordering::Acquire) {
        return Err(DaemonError::SignalHandlerFailed);
    }
    Ok(())
}

fn main() -> ExitCode {
    hardening::install_static_panic_hook();
    if let Err(err) = hardening::disable_core_dumps() {
        eprintln!("miraged: {}", err.as_str());
        return ExitCode::FAILURE;
    }

    let action = match parse_cli() {
        Ok(act) => act,
        Err(err) => {
            eprintln!("miraged: {}", err.as_str());
            return ExitCode::FAILURE;
        }
    };

    match action {
        CliAction::Keygen => {
            if let Err(err) = keygen::run_keygen() {
                eprintln!("miraged: {}", err.as_str());
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        CliAction::ExportRules {
            format,
            rules_path,
            fallback_block_quic,
        } => match load_route_table_file(&rules_path) {
            Ok(table) => {
                let rendered = match format {
                    ExportFormat::Clash => table.export_clash_rules(fallback_block_quic),
                    ExportFormat::Shadowrocket => {
                        table.export_shadowrocket_conf(fallback_block_quic)
                    }
                };
                print!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("miraged: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::CheckConfig { config_path } => match Config::from_toml_file(&config_path) {
            Ok(_) => {
                println!("miraged: configuration valid");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("miraged: {}", err.as_str());
                ExitCode::FAILURE
            }
        },
        CliAction::Serve { config_path } => {
            let config = match Config::from_toml_file(&config_path) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("miraged: {}", err.as_str());
                    return ExitCode::FAILURE;
                }
            };
            init_tracing(config.unsafe_debug_logging());

            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            else {
                eprintln!("miraged: failed to initialize async runtime");
                return ExitCode::FAILURE;
            };

            match rt.block_on(run(config_path, config)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("miraged: {}", err.as_str());
                    ExitCode::FAILURE
                }
            }
        }
    }
}
