//! Main cracking orchestrator.
//!
//! Coordinates the entire cracking workflow:
//! 1. Load dictionary
//! 2. Detect archive format & parse crypto params
//! 3. Check for existing checkpoint (resume support)
//! 4. Run parallel cracking loop via rayon
//! 5. On success: extract and generate report

use crate::dict::loader::load_dict;
use crate::engine::backend::{CpuBackend, CrackBackend};
use crate::engine::progress::CrackProgress;
use crate::format::{detect_format, ArchiveCracker, Format};
use crate::format::{Rar5Cracker, SevenZCracker, ZipCracker};
use crate::reporter::checkpoint::{Checkpoint, CheckpointHandle};
use crate::reporter::report::{AttackReport, AttackResult, CrackSummary};
use rayon::prelude::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::{debug, info, warn};

/// Configuration for a cracking run.
pub struct CrackConfig {
    /// Path to the encrypted archive
    pub target: PathBuf,
    /// Path to the dictionary file
    pub dict: PathBuf,
    /// Directory to extract to on success
    pub output: PathBuf,
    /// Number of worker threads (None = auto)
    pub threads: Option<usize>,
    /// Path for the final report
    pub report_path: PathBuf,
    /// Path for the checkpoint file (None = auto-generate)
    pub checkpoint_path: Option<PathBuf>,
    /// Disable checkpoint support
    pub no_checkpoint: bool,
}

/// Result of a cracking run.
pub enum CrackOutcome {
    /// Password found, archive extracted.
    Success {
        password: String,
        output_dir: PathBuf,
        report: AttackReport,
    },
    /// Dictionary exhausted, password not found.
    NotFound {
        report: AttackReport,
    },
}

/// Run a full cracking operation.
pub fn run_crack(config: CrackConfig) -> Result<CrackOutcome, anyhow::Error> {
    let start_time = Instant::now();

    // ── Step 1: Detect format & create cracker ──────────────
    info!("检测压缩包格式: {}", config.target.display());
    let (format, format_label) = detect_format(&config.target)?;
    let cracker: Box<dyn ArchiveCracker> = match format {
        Format::Zip => Box::new(ZipCracker),
        Format::SevenZ => Box::new(SevenZCracker),
        Format::Rar5 => Box::new(Rar5Cracker),
    };
    info!(
        "检测到格式: {}，使用破解器: {}",
        format_label,
        cracker.format_name()
    );

    // ── Step 2: Parse crypto parameters ─────────────────────
    info!("解析加密参数...");
    let crypto_params = cracker.parse_crypto_params(&config.target)?;
    debug!("加密参数: KDF={:?}, iterations={}", crypto_params.kdf, crypto_params.iterations);

    // ── Step 3: Load dictionary ────────────────────────────
    info!("加载字典: {}", config.dict.display());
    let (mut passwords, dict_stats) = load_dict(&config.dict)?;
    info!(
        "字典加载完成: {} 条密码 (去重后)，长度范围 {:?}",
        dict_stats.total, dict_stats.len_range
    );

    // ── Step 4: Handle checkpoint (resume) ──────────────────
    let checkpoint_path = if config.no_checkpoint {
        None
    } else {
        Some(
            config
                .checkpoint_path
                .clone()
                .unwrap_or_else(|| config.target.with_extension("zipper.ckpt")),
        )
    };

    let mut _start_index: usize = 0;
    if let Some(ref ckpt_path) = checkpoint_path {
        if ckpt_path.exists() {
            if let Ok(saved) = Checkpoint::load(ckpt_path) {
                if saved.target_file == config.target.to_string_lossy()
                    && saved.dict_file == config.dict.to_string_lossy()
                {
                    info!(
                        "发现断点文件，从第 {} / {} 条继续",
                        saved.tried, saved.total
                    );
                    _start_index = saved.tried as usize;
                    // Skip already-tried passwords
                    if _start_index > 0 && _start_index < passwords.len() {
                        passwords.drain(.._start_index);
                    }
                } else {
                    warn!("断点文件不匹配当前任务，忽略");
                }
            }
        }
    }

    let total_passwords = dict_stats.total;

    // ── Step 5: Set up rayon thread pool ────────────────────
    if let Some(threads) = config.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global()
            .map_err(|e| anyhow::anyhow!("无法设置线程池: {}", e))?;
        info!("并行线程数: {}", threads);
    } else {
        info!(
            "使用默认线程数: {}",
            rayon::current_num_threads()
        );
    }

    // ── Step 6: Parallel crack loop ─────────────────────────
    let backend = CpuBackend;
    info!("使用后端: {}，开始破解", backend.name());

    let progress = CrackProgress::new(total_passwords);
    let found = Arc::new(AtomicBool::new(false));
    let result_password: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // Checkpoint handle (periodic save)
    let ckpt_handle = if let Some(ref ckpt_path) = checkpoint_path {
        Some(Arc::new(CheckpointHandle::new(ckpt_path.clone())))
    } else {
        None
    };

    const CHUNK_SIZE: usize = 1000; // passwords per rayon task
    const CHECKPOINT_INTERVAL: u64 = 10_000; // save checkpoint every N passwords

    let _chunk_count = (passwords.len() + CHUNK_SIZE - 1) / CHUNK_SIZE;

    passwords
        .par_chunks(CHUNK_SIZE)
        .enumerate()
        .try_for_each(|(_chunk_idx, chunk)| {
            // Early exit if another worker found the password
            if found.load(Ordering::Relaxed) {
                return None;
            }

            let result = backend.batch_verify(cracker.as_ref(), &crypto_params, chunk);

            let chunk_tried = chunk.len() as u64;
            progress.inc(chunk_tried);

            // Periodic checkpoint save
            if let Some(ref ckpt) = ckpt_handle {
                let tried = progress.tried();
                if tried % CHECKPOINT_INTERVAL < chunk_tried
                    || tried >= total_passwords
                {
                    let ckpt_data = Checkpoint {
                        target_file: config.target.to_string_lossy().into_owned(),
                        dict_file: config.dict.to_string_lossy().into_owned(),
                        total: total_passwords,
                        tried,
                        timestamp: chrono::Local::now().to_rfc3339(),
                    };
                    let _ = ckpt.save(&ckpt_data);
                }
            }

            if let Some(pwd) = result {
                found.store(true, Ordering::Relaxed);
                *result_password.lock().unwrap() = Some(pwd);
                return None; // signal rayon to stop
            }

            Some(())
        });

    let elapsed = start_time.elapsed();

    // ── Step 7: Process result ─────────────────────────────
    let tried_count = progress.tried();
    let speed = if elapsed.as_secs_f64() > 0.0 {
        tried_count as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };

    // Clean up checkpoint on success
    if let Some(ref ckpt_path) = checkpoint_path {
        let _ = std::fs::remove_file(ckpt_path);
    }

    // Extract the password value; the MutexGuard temporary is dropped at `;`
    let found_password = result_password.lock().unwrap().take();

    if let Some(password) = found_password {
        progress.finish();
        info!("✅ 密码找到: {}", password);

        // Extract
        info!("解压到: {}", config.output.display());
        std::fs::create_dir_all(&config.output)?;
        cracker.extract(&config.target, &password, &config.output)?;

        let report = AttackReport {
            target_file: config.target.to_string_lossy().into_owned(),
            format: cracker.format_name().to_string(),
            dict_file: config.dict.to_string_lossy().into_owned(),
            dict_stats,
            start_time: chrono::Local::now()
                .checked_sub_signed(chrono::Duration::from_std(elapsed).unwrap_or_default())
                .map(|t| t.to_rfc3339())
                .unwrap_or_default(),
            end_time: chrono::Local::now().to_rfc3339(),
            elapsed_secs: elapsed.as_secs_f64(),
            summary: CrackSummary {
                tried_passwords: tried_count,
                total_passwords,
                speed_pwd_per_sec: speed,
            },
            result: AttackResult::Success {
                password: password.clone(),
                output_dir: config.output.to_string_lossy().into_owned(),
            },
        };

        // Save report
        report.save(&config.report_path)?;
        info!("报告已保存: {}", config.report_path.display());

        Ok(CrackOutcome::Success {
            password,
            output_dir: config.output,
            report,
        })
    } else {
        progress.finish_exhausted();
        info!("❌ 字典耗尽，未找到密码");

        let report = AttackReport {
            target_file: config.target.to_string_lossy().into_owned(),
            format: cracker.format_name().to_string(),
            dict_file: config.dict.to_string_lossy().into_owned(),
            dict_stats,
            start_time: chrono::Local::now()
                .checked_sub_signed(chrono::Duration::from_std(elapsed).unwrap_or_default())
                .map(|t| t.to_rfc3339())
                .unwrap_or_default(),
            end_time: chrono::Local::now().to_rfc3339(),
            elapsed_secs: elapsed.as_secs_f64(),
            summary: CrackSummary {
                tried_passwords: tried_count,
                total_passwords,
                speed_pwd_per_sec: speed,
            },
            result: AttackResult::NotFound,
        };

        report.save(&config.report_path)?;
        info!("报告已保存: {}", config.report_path.display());

        Ok(CrackOutcome::NotFound { report })
    }
}
