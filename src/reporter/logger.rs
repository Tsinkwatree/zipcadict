//! Logging system based on `tracing`.

use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt;

/// Initialize the logging subsystem.
///
/// `level` can be: trace, debug, info, warn, error.
/// Respects the `RUST_LOG` environment variable as an override.
pub fn init(level: String) -> Result<(), Box<dyn std::error::Error>> {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_thread_ids(false)
        .with_file(true)
        .with_line_number(true)
        .try_init()
        .map_err(|e| format!("日志系统初始化失败: {}", e))?;

    Ok(())
}
