//! CLI argument parsing via clap derive.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Archive password cracking tool — supports .7z, .rar (RAR5), .zip (AES)
#[derive(Parser, Debug)]
#[command(
    name = "zipper",
    version = env!("CARGO_PKG_VERSION"),
    about = "压缩包密码破解工具",
    long_about = "支持 .7z、RAR5、ZIP (AES) 格式的字典攻击破解。\n\n\
                  使用方式:\n  zipper crack -t archive.7z -d dict.txt\n  \
                  zipper info -t archive.7z\n  \
                  zipper resume -c archive.7z.zipper.ckpt"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// 破解压缩包密码
    Crack(CrackArgs),
    /// 显示压缩包加密信息（格式、加密算法等）
    Info(InfoArgs),
    /// 从断点文件恢复中断的破解任务
    Resume(ResumeArgs),
}

/// 破解压缩包密码
#[derive(Parser, Debug)]
pub struct CrackArgs {
    /// 目标压缩包路径
    #[arg(short = 't', long, value_name = "FILE")]
    pub target: PathBuf,

    /// 字典文件路径（每行一个密码）
    #[arg(short = 'd', long, value_name = "FILE")]
    pub dict: PathBuf,

    /// 解压输出目录（默认: ./out）
    #[arg(short = 'o', long, default_value = "./out", value_name = "DIR")]
    pub output: PathBuf,

    /// 并行线程数（默认: CPU 核心数）
    #[arg(short = 'j', long, value_name = "N")]
    pub threads: Option<usize>,

    /// 报告输出路径（默认: report.json）
    #[arg(long, default_value = "report.json", value_name = "FILE")]
    pub report: PathBuf,

    /// 断点文件路径（默认: <target>.zipper.ckpt）
    #[arg(short = 'c', long, value_name = "FILE")]
    pub checkpoint: Option<PathBuf>,

    /// 禁用断点续传
    #[arg(long)]
    pub no_checkpoint: bool,
}

/// 显示压缩包加密信息
#[derive(Parser, Debug)]
pub struct InfoArgs {
    /// 目标压缩包路径
    #[arg(short = 't', long, value_name = "FILE")]
    pub target: PathBuf,
}

/// 从断点恢复中断的破解任务
#[derive(Parser, Debug)]
pub struct ResumeArgs {
    /// 断点文件路径
    #[arg(short = 'c', long, value_name = "FILE")]
    pub checkpoint: PathBuf,

    /// 解压输出目录（默认: ./out）
    #[arg(short = 'o', long, default_value = "./out", value_name = "DIR")]
    pub output: PathBuf,
}

/// Common global options (reserved for future use, e.g. --log-level)
#[derive(Parser, Debug)]
pub struct GlobalOpts {
    /// 日志级别: trace, debug, info, warn, error
    #[arg(long, default_value = "info", global = true)]
    pub log_level: String,
}
