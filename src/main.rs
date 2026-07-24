//! zipper — Archive password cracking tool (CLI entry point).
//!
//! Commands:
//!   crack    — run dictionary attack against an archive
//!   info     — display archive encryption metadata
//!   resume   — resume an interrupted cracking session from checkpoint

mod cli;
mod crypto;
mod dict;
mod engine;
mod format;
mod reporter;

use clap::Parser;
use cli::Commands;
use reporter::logger;
use tracing::{error, info};

fn main() -> anyhow::Result<()> {
    let cli = cli::Cli::parse();

    // Set up logging
    if let Err(e) = logger::init("info".to_string()) {
        eprintln!("⚠ 日志初始化失败: {}", e);
    }

    match cli.command {
        Commands::Crack(args) => {
            let config = engine::CrackConfig {
                target: args.target,
                dict: args.dict,
                output: args.output,
                threads: args.threads,
                report_path: args.report,
                checkpoint_path: args.checkpoint,
                no_checkpoint: args.no_checkpoint,
            };
            let outcome = engine::run_crack(config)?;
            print_outcome(outcome);
        }
        Commands::Info(args) => {
            info!("分析压缩包: {}", args.target.display());
            match format::detect_format(&args.target) {
                Ok((fmt, label)) => {
                    println!("格式: {label} ({fmt:?})");
                    println!("文件: {}", args.target.display());
                    println!("（详细加密参数解析将在后续阶段实现）");
                }
                Err(e) => {
                    error!("无法识别格式: {e}");
                    anyhow::bail!("无法识别格式: {e}");
                }
            }
        }
        Commands::Resume(args) => {
            let ckpt = reporter::checkpoint::Checkpoint::load(&args.checkpoint)?;
            info!("从断点恢复: 已尝试 {}/{} 条", ckpt.tried, ckpt.total);
            info!("目标文件: {}", ckpt.target_file);

            let config = engine::CrackConfig {
                target: ckpt.target_file.into(),
                dict: ckpt.dict_file.into(),
                output: args.output,
                threads: None,
                report_path: std::env::current_dir()
                    .unwrap_or_default()
                    .join("report.json"),
                checkpoint_path: Some(args.checkpoint.clone()),
                no_checkpoint: false,
            };
            let outcome = engine::run_crack(config)?;
            print_outcome(outcome);
        }
    }

    Ok(())
}

fn print_outcome(outcome: engine::CrackOutcome) {
    match outcome {
        engine::CrackOutcome::Success {
            password, output_dir, ..
        } => {
            println!("\n✅ 破解成功！");
            println!("密码: {password}");
            println!("输出: {}", output_dir.display());
        }
        engine::CrackOutcome::NotFound { .. } => {
            println!("\n❌ 字典耗尽，未找到密码");
            std::process::exit(1);
        }
    }
}
