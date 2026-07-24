## 方案设计文档

### 一、项目结构

```
zipper/
├── Cargo.toml
├── src/
│   ├── main.rs                    # CLI 入口 (clap)
│   ├── lib.rs                     # 库根
│   ├── cli.rs                     # 参数定义
│   ├── engine/
│   │   ├── mod.rs                 # 引擎接口
│   │   ├── orchestrator.rs        # 主调度器 (rayon 并行)
│   │   ├── progress.rs            # 进度跟踪 (indicatif)
│   │   └── backend.rs             # Backend trait (预留 GPU)
│   ├── format/
│   │   ├── mod.rs                 # ArchiveFormat trait
│   │   ├── zip_crack.rs           # ZIP AES-256
│   │   ├── sevenz_crack.rs        # 7z AES-256
│   │   └── rar5_crack.rs          # RAR5 PBKDF2+AES (按计划)
│   ├── crypto/
│   │   ├── mod.rs
│   │   ├── kdf.rs                 # 密钥派生 (SHA-256/PBKDF2)
│   │   └── verify.rs              # 密码验证逻辑
│   ├── dict/
│   │   ├── mod.rs
│   │   └── loader.rs              # 字典加载 + 去重
│   └── reporter/
│       ├── mod.rs
│       ├── logger.rs              # 日志系统 (tracing)
│       ├── checkpoint.rs          # 断点续传
│       └── report.rs              # 结果报告 (JSON + 人类可读)
├── tests/
│   ├── zip_tests.rs
│   ├── sevenz_tests.rs
│   └── common.rs                  # 测试辅助
└── reports/                       # 运行时生成
```

### 二、核心 trait 设计

#### 2.1 格式抽象层

```rust
/// 加密参数 (所有格式统一)
struct CryptoParams {
    salt: Vec<u8>,          // 盐值
    iv: Vec<u8>,            // 初始化向量
    ciphertext: Vec<u8>,    // 待解密的密文块
    verify_data: Vec<u8>,   // 校验数据 (解密后对比用)
    iterations: u32,        // KDF 迭代次数
    kdf_type: KdfType,      // SHA-256 还是 PBKDF2
}

/// 每种格式实现这个
trait ArchiveCracker: Send + Sync {
    /// 从文件头提取加密参数 (不做解密)
    fn parse_crypto_params(&self, path: &Path)
        -> Result<CryptoParams>;

    /// 用密码验证 (只做 KDF + 解密首块 + 校验)
    fn try_password(&self, params: &CryptoParams, password: &[u8])
        -> bool;

    /// 验证通过后，用密码完整解压
    fn extract(&self, path: &Path, password: &str, output: &Path)
        -> Result<()>;
}
```

**关键设计：两阶段分离。** `try_password` 极轻量，只验证不下磁盘，跑在热路径上；`extract` 只在命中后调用一次。这样并行效率最高。

#### 2.2 后端抽象 (GPU 预留)

```rust
/// 目前只有 CpuBackend，以后加 CudaBackend
trait CrackBackend: Send + Sync {
    fn batch_verify(
        &self,
        cracker: &dyn ArchiveCracker,
        params: &CryptoParams,
        passwords: &[String],
    ) -> Option<String>;
}
```

#### 2.3 格式检测

```rust
/// 自动识别压缩包类型
fn detect_format(path: &Path) -> Result<Box<dyn ArchiveCracker>> {
    // 读魔数判断:
    //   37 7A BC AF 27 1C → 7z
    //   52 61 72 21 1A 07 01 00 → RAR5
    //   50 4B 03 04 → ZIP (再读加密标识)
}
```

### 三、7z 破解链路（详细）

你的测试文件 `zipper_7z_LZMA2_512_文件名加密.7z` 的破解流程：

```
┌───────────────────────────────────────────────────────┐
│ 1. 解析 7z 头                                          │
│    - 定位 PackedStreamsInfo                           │
│    - 提取 Salt (16 bytes from CRC)                    │
│    - 提取 IV (16 bytes from PackedStreamsInfo)        │
│    - 读取 iteration count                             │
│    - 定位 EncodedHeader 加密数据                       │
├───────────────────────────────────────────────────────┤
│ 2. 每条密码:                                           │
│    password → UTF-16LE 编码                            │
│    → SHA-256(密码) 迭代 N 次                           │
│    → 前 32 bytes 作为 AES-256 密钥                     │
│    → AES-256-CBC 解密 EncodedHeader 首块              │
│    → 校验解密后是否是合法 7z 头部 (01 04 开头)          │
│    → 命中则跳到第 3 步                                 │
├───────────────────────────────────────────────────────┤
│ 3. 用该密码完整解压                                     │
│    → 重建完整头部 → 调用 decompress 逻辑                │
│    → 输出文件                                          │
└───────────────────────────────────────────────────────┘
```

### 四、并行引擎设计

```
                    ┌─────────────┐
                    │  Dict Loader  │
                    │  (去重 + 统计) │
                    └──────┬───────┘
                           │ passwords: Vec<String>
           ┌───────────────▼────────────────┐
           │        WorkQueue (rayon)        │
           │   chunk_size = 1000 passwords   │
           └───────────────┬────────────────┘
                           │
        ┌──────────────────┼──────────────────┐
        ▼                  ▼                  ▼
   Worker 1           Worker 2          Worker N
   try_password()     try_password()    try_password()
        │                  │                  │
        └──────────┬───────┴──────────────────┘
                   │
            命中则 broadcast 停止
            所有 worker 退出
                   │
                   ▼
            extract() 完整解压
                   │
                   ▼
            Reporter 输出报告
```

**进度跟踪 (checkpoint)：**

```
每 10,000 条 → 写入 checkpoint 文件
格式: { "tried": 52341, "total": 1000000, "last_pos": 52341 }

重启时: 读 checkpoint → 从 last_pos 继续
```

### 五、CLI 接口设计

```bash
# 基本用法
zipper crack -t target.7z -d dict.txt

# 完整参数
zipper crack \
  -t target.7z \               # 压缩包路径
  -d dict.txt \                # 字典路径
  -o ./output \                # 解压输出目录 (默认 ./out)
  -j 16 \                      # 线程数 (默认 CPU 核数)
  --log-level info \           # 日志级别
  --report report.json \       # 报告保存路径
  --checkpoint resume.ckpt \   # 指定断点文件
  --no-checkpoint              # 禁用断点续传

# 查看进度
zipper status                  # 读取 checkpoint 显示进度

# 恢复中断任务
zipper resume -c resume.ckpt   # 从断点继续

# 列出压缩包信息
zipper info -t target.7z       # 显示加密参数摘要
```

### 六、关键依赖 (Cargo.toml)

| crate                            | 用途                 | 为什么选它                      |
| -------------------------------- | ------------------ | -------------------------- |
| `clap` v4                        | CLI 参数             | 生态标准                       |
| `rayon`                          | 并行引擎               | 零成本抽象并行，比手写 thread pool 干净 |
| `indicatif`                      | 进度条                | 终端实时进度 + ETA               |
| `tracing` + `tracing-subscriber` | 日志                 | 结构化日志，比 log 强，支持 json/fmt  |
| `aes` + `cbc`                    | AES-256-CBC        | RustCrypto 官方 crate，性能经过验证 |
| `sha2`                           | SHA-256            | 密钥派生                       |
| `pbkdf2`                         | PBKDF2-HMAC-SHA256 | RAR5 密钥派生                  |
| `hmac`                           | HMAC               | PBKDF2 依赖                  |
| `hex`                            | 编解码                | 日志输出                       |
| `sevenz-rust`                    | 7z 解析              | 读头部，提取加密参数                 |
| `zip` + `aes` feature            | ZIP 解析             | 读 ZIP AES 加密头部             |
| `serde` + `serde_json`           | 报告/断点              | JSON 序列化                   |
| `memchr`                         | 字典搜索               | SIMD 加速字符串搜索               |

### 七、分阶段计划

| 阶段          | 内容                                  | 预计          |
| ----------- | ----------------------------------- | ----------- |
| **Phase 1** | 项目骨架：CLI、日志、进度条、报告、断点框架             | 先搭建         |
| **Phase 2** | ZIP AES-256 破解：格式解析 + KDF + 验证 + 解压 | 先用你的 zip 测试 |
| **Phase 3** | 7z 破解：格式解析 + KDF + 验证 + 解压          | 核心目标        |
| **Phase 4** | 并行引擎调优 + 集成测试                       | 性能验证        |
| **Phase 5** | RAR5 破解                             | 按你计划延后      |

### 八、关于你的测试文件

```
zipper_zip_Deflate_AES256.zip     → ZIP 传统容器，Deflate 压缩，AES-256 加密
zipper_zip_XZ_AES256.zip          → ZIP 容器，XZ 压缩，AES-256 加密
zipper_7z_LZMA_512_文件名加密.7z   → 7z，LZMA，512MB 固实块，文件名加密
zipper_7z_LZMA2_512_文件名不加密.7z → 7z，LZMA2，512MB 固实块，文件名不加密
zipper_7z_LZMA2_512_文件名加密.7z   → 7z，LZMA2，512MB 固实块，文件名加密
```

ZIP AES-256 是标准算法，直接就能做。7z 需要处理文件名加密与否的区别——文件名加密意味着 `EncodedHeader` 也加密了，解析头部需要先解密部分数据。

---

## 总结

方案的核心思路：

1. **Trait 抽象** — 格式和后端各自解耦，加新格式新后端不改引擎
2. **验证与解压分离** — 热路径极轻量，只在 CPU 上跑 KDF + 解密首块
3. **断点续传** — 支持中断恢复，不怕跑一半崩溃
4. **先 ZIP 再 7z** — 用简单格式验证引擎设计，再攻克 7z 的细
