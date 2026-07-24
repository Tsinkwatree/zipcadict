声明：全部的rust代码均由ai生成。请勿将本工具用于任何未授权的攻击或非法用途。

# 本地部署

**技术栈**: Rust 1.97, cargo, clap, rayon, indicatif, tracing, aes/cbc/sha2/pbkdf2, sevenz-rust, zip (v2)

克隆代码到本地后，然后在终端中进入项目文件夹，运行`cargo build --release`，然后进入`./taget/release`即可找到二进制文件

# 快速开始

## 基本用法

```plaintext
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

## 输出

默认直接执行`zipper crack -t target.7z -d dict.txt`，对于非`.rar`格式的压缩包会自动解压并产生out输出文件夹以及report.json报告，此外否则需要手动解压

![](./doc/img/zipper_rar.png)
![](./doc/img/zipper_7z.png)

对于`zipper`命令不识别，请注意一下方面：

1. 使用该二进制文件的实际名称(个人习惯直接命名为“zipper”)
2. 直接使用绝对路径或相对路径。对于windows,还应该注意后缀名

如下面示例（debian13）：
![](./doc/img/zipper_7z_debian.png)

# 其他

- `zipper_file`文件夹提供了一些测试用例文件
- `doc/2026-07-23.md`为ai的记忆文件，仅供参考
- ai无git提交记录
- 只使用cpu，gpu加速不计划但预留了trait
- 具体方案设计详见`doc/Solution design document.md`