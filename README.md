# cangjie-fuzz

针对 `cjc` 的 fuzz 与健壮性测试框架，用于定期复查。只支持 Linux x64。

分两类，详见下文「套件分类」：

- **Fuzz（向解析器/反序列化器喂畸形或随机输入，找崩溃）**：`cjo`（变异 `.cjo` 反序列化输入）、`unit`（libFuzzer + ASan 测 `FileUtil`）、`rand`（随机生成合法程序 + 选项 + 编辑 + 故障的差分测试）。
- **健壮性回归测试（不是 fuzz）**：`fault`（文件系统故障注入）、`cli`（特殊路径名）、`root`（根目录输出/导入）。这几组是对 driver 已知高危点的固定用例回归，`recheck.sh` 默认不跑，用 `REGRESSION=1` 单独跑。

## 使用

```bash
./recheck.sh
```

它会更新到最新 nightly SDK 和 main 源码，跑 fuzz 套件（默认 `cjo,unit,rand`），报告写到 `results/<时间>.md`。
退出码：`0` 没有新问题，`1` 有新问题，`2` 环境问题。可以直接接 CI 或定时任务。

依赖：`gcc`、`clang++`（含 `libclang-rt-*-dev`）、`python3`（3.12 以上）。访问 GitCode 时会使用环境变量 `GC_TOKEN`。

| 需求 | 命令 |
|---|---|
| 用本地编译的 SDK 和源码 | `./setup.sh --sdk <SDK 目录> --src <cangjie_compiler 目录>`，然后 `python3 cjfuzz.py run` |
| 只跑一组 | `python3 cjfuzz.py run --suite cjo --time 300` |
| 修复后验证 | `python3 cjfuzz.py replay results/<时间>.json --sig <签名片段>` |
| 调整总时长 | `SECONDS_TOTAL=3600 ./recheck.sh`（默认 900 秒） |
| 跑健壮性回归（fault/cli/root） | `REGRESSION=1 ./recheck.sh`；`root` 会在 `/` 下短暂创建文件，只在容器里用 |
| 自定义套件 | `SUITES=cjo ./recheck.sh`，或 `python3 cjfuzz.py run --suite cjo,rand` |

## 套件分类

| 组 | 类别 | 一句话 |
|---|---|---|
| `cjo` | fuzz | 变异 `.cjo` 反序列化输入，找崩溃/挂起 |
| `unit` | fuzz | libFuzzer + ASan 测 `FileUtil` 纯函数 |
| `rand` | fuzz（差分） | 随机合法程序 + 选项 + 编辑 + 故障，比对输出 |
| `fault` | 健壮性回归 | 对一次编译的每个文件操作注入故障 |
| `cli` | 健壮性回归 | 特殊字符的路径名 |
| `root` | 健壮性回归 | 输出到 `/`、从 `/` 导入 |

`recheck.sh` 默认只跑 fuzz 套件（`cjo,unit,rand`）。健壮性回归（`fault,cli,root`）是对 driver 已知高危点的固定用例，和 fuzz 分开，用 `REGRESSION=1 ./recheck.sh` 跑。

## 各组做法

| 组 | 做法 | 判错依据 |
|---|---|---|
| `cjo` | 用真实标准库 `.cjo` 做种子，按 FlatBuffers schema 解码成树后做结构保持的变异（删字段、改引用索引/枚举值/长度、整段替换、字节翻转、截断），重新编码喂给 `cjc --import-path` 编译 | 不崩溃、不挂起；畸形输入应报 `.cjo` 损坏类诊断并正常退出 |
| `fault` | 先记录一次编译的全部文件操作和子进程启动，再逐个让它们失败、插入信号或在删除后替换成符号链接 | 见下表 |
| `cli` | 在工程目录、输出名、`--output-dir`、`--save-temps` 里放特殊字符 | 与普通名字的退出码、产物列表一致 |
| `rand` | 每个用例随机组合源码、编译选项、目录名、改源码后重编，再随机注入 0 到 2 个故障 | 程序输出与预期一致；出错后去掉故障重编能成功；其余同 `fault` |
| `unit` | libFuzzer + ASan + UBSan 测 `FileUtil`、`ResponseFilePolicy` 的纯函数 | 不崩溃，且满足 `PROP` 写明的性质 |
| `root` | 输出到 `/`、从 `/` 导入 | 编译成功 |

| 签名前缀 | 含义 |
|---|---|
| `silent-failure` | 返回 0，但产物缺失、为空或内容不同 |
| `silent-error` | 返回非 0，但没有任何提示 |
| `outside-modified` / `source-modified` | 改动了工程外的文件 / 源文件 |
| `temp-leftover` | 残留临时目录 |
| `crash` / `hang` | 崩溃 / 超时 |
| `cjo\|<症状>\|<触发>` | 变异 `.cjo` 的发现。症状：`segv`/`abort`/`stack overflow`/`internal error`/`hang`/`outside modified`。触发：缩减后仍需要的结构改动（字段类名 + 动作） |
| `combo` | 没有注入故障，仅由选项组合触发的问题。签名里是缩减后仍需要的选项 |
| `bad-recovery` | 出错的那次编译之后，正常重编仍失败或结果不对（通常是缓存被写坏） |
| `rc-mismatch` / `tree-mismatch` | 换成特殊名字后，退出码 / 产物列表不同 |

## 固定用例和随机用例

- `fault` 是固定用例，编译器没改时结果不会变。适合在 driver、`FileUtil` 改动后，修完 issue 后或发版前跑。
- `cjo` 和 `rand` 每次都不同，适合定期跑，时间越长覆盖越多：`SECONDS_TOTAL=3600 ./recheck.sh`。`cjo` 的崩溃本身是确定的（同一变异必崩），随机的只是每次探索到的字段组合。
- 报告里有种子，`--seed <种子>` 会按相同顺序生成相同用例。单个问题用 `replay` 复现更快。
- 发现问题后会自动去掉无关的选项、代码和故障，报告里给出的是缩减后的命令。
- 已知的选项组合问题会尽量避开，免得每次都撞上同一个。

## 维护基线

`known_issues.json` 用正则匹配签名，报告据此分成三类：

- **NEW**：新问题。人工确认后加一条，提了 issue 就更新 `issue` 字段。
- **still present**：已知，仍存在。
- **not seen**：已知，但这次没出现。先用 `replay` 拿旧结果确认（默认试 30 次，因为标了 intermittent 的问题与线程时序有关），修好了就删掉这条，之后再出现会重新报为 NEW。

偶发问题可以在条目里加 `repro`（从结果 JSON 复制），没出现时框架会自动并发补测 30 次再下结论，参考 K10（它在机器有负载时更容易出现）。

`rand` 和 `cjo` 找到的问题要在条目里加 `repro`（结果 JSON 里的 `repro` 字段，是结构化变异描述，不是二进制样本），否则无法判断是否已修复，会列在 not checked。`cjo` 的 K17–K21 是按症状归类的伞形条目，各挂一个最小 `repro`，`issue` 字段指向上游对应 issue。

某组没跑完时，它的已知问题会列在 **not checked**，不会被误判为已修复，这时应加大 `SECONDS_TOTAL`。

## 扩展

- 新编译场景：在 `cjfuzz.py` 的 `SCENARIOS` 加一行。
- 新故障：在 `ACTIONS` 加动作；要拦截新的系统函数时改 `hooks/fi.c`。
- `cjo` 的种子包：在 `cjo_seeds.py` 的 `SEEDS` 加一对「库源码 + 使用它的程序」；变异器和崩溃识别在 `cjo.py`，schema 解码器在 `fbs.py`，崩溃回溯预载在 `hooks/crash.c`。schema 取自 SDK 的 `schema/CjoFormat.fbs`，`setup.sh` 会复制到 `build/schema/`。
- 新编译选项：`gen.py` 的 `OPTIONS`，同一行里的互斥。新源码：在 `gen.py` 加 `t_` 开头的函数并放进 `TEMPLATES`，返回代码和预期输出。
- 新特殊字符或位置：`PIECES`、`POSITIONS`。
- 新纯函数：在 `unit/fuzz_fileutil.cpp` 加 `PROP`。

## 注意

- 修 `CacheCopy`（K03）时不要只加“失败就返回错误”：普通编译没有 `.cached` 目录，这一步每次都失败，那样会让所有普通编译报错。应先限定只在增量编译时执行（见 #2286）。
- `fault` 只影响 cjc 自身：cjc 启动子进程时会去掉 `LD_PRELOAD`，`opt`、`llc`、链接器内部的失败不在覆盖范围内。
- `rand` 的源码模板比较简单，只能顺带发现少量误编译和前端崩溃。Windows 和 macOS 不在覆盖范围内。
- `--dump-*`、`--profile-compile-*` 的输出只用于调试，写失败不报告。
