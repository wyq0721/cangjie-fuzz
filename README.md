# cangjie-fuzz

针对 `cjc` 的 driver 模块和 `FileUtil` 的健壮性测试框架，用于定期复查。只支持 Linux x64。

## 使用

```bash
./recheck.sh
```

它会更新到最新 nightly SDK 和 main 源码，跑完所有测试，报告写到 `results/<时间>.md`。
退出码：`0` 没有新问题，`1` 有新问题，`2` 环境问题。可以直接接 CI 或定时任务。

依赖：`gcc`、`clang++`（含 `libclang-rt-*-dev`）、`python3`（3.12 以上）。访问 GitCode 时会使用环境变量 `GC_TOKEN`。

| 需求 | 命令 |
|---|---|
| 用本地编译的 SDK 和源码 | `./setup.sh --sdk <SDK 目录> --src <cangjie_compiler 目录>`，然后 `python3 cjfuzz.py run` |
| 只跑一组 | `python3 cjfuzz.py run --suite fault --time 300` |
| 修复后验证 | `python3 cjfuzz.py replay results/<时间>.json --sig <签名片段>` |
| 调整总时长 | `SECONDS_TOTAL=3600 ./recheck.sh`（默认 900 秒） |
| 加上根目录检查 | `SUITES=fault,cli,unit,root ./recheck.sh`，会在 `/` 下短暂创建文件，只在容器里用 |

## 测试分组

| 组 | 做法 | 判错依据 |
|---|---|---|
| `fault` | 先记录一次编译的全部文件操作和子进程启动，再逐个让它们失败、插入信号或在删除后替换成符号链接 | 见下表 |
| `cli` | 在工程目录、输出名、`--output-dir`、`--save-temps` 里放特殊字符 | 与普通名字的退出码、产物列表一致 |
| `unit` | libFuzzer + ASan + UBSan 测 `FileUtil`、`ResponseFilePolicy` 的纯函数 | 不崩溃，且满足 `PROP` 写明的性质 |
| `root` | 输出到 `/`、从 `/` 导入 | 编译成功 |

| 签名前缀 | 含义 |
|---|---|
| `silent-failure` | 返回 0，但产物缺失、为空或内容不同 |
| `silent-error` | 返回非 0，但没有任何提示 |
| `outside-modified` / `source-modified` | 改动了工程外的文件 / 源文件 |
| `temp-leftover` | 残留临时目录 |
| `crash` / `hang` | 崩溃 / 超时 |
| `rc-mismatch` / `tree-mismatch` | 换成特殊名字后，退出码 / 产物列表不同 |

## 维护基线

`known_issues.json` 用正则匹配签名，报告据此分成三类：

- **NEW**：新问题。人工确认后加一条，提了 issue 就更新 `issue` 字段。
- **still present**：已知，仍存在。
- **not seen**：已知，但这次没出现。先用 `replay` 拿旧结果确认（默认试 30 次，因为标了 intermittent 的问题与线程时序有关），修好了就删掉这条，之后再出现会重新报为 NEW。

偶发问题可以在条目里加 `repro`（从结果 JSON 复制），没出现时框架会自动并发补测 30 次再下结论，参考 K10（它在机器有负载时更容易出现）。

某组没跑完时，它的已知问题会列在 **not checked**，不会被误判为已修复，这时应加大 `SECONDS_TOTAL`。

## 扩展

- 新编译场景：在 `cjfuzz.py` 的 `SCENARIOS` 加一行。
- 新故障：在 `ACTIONS` 加动作；要拦截新的系统函数时改 `hooks/fi.c`。
- 新特殊字符或位置：`PIECES`、`POSITIONS`。
- 新纯函数：在 `unit/fuzz_fileutil.cpp` 加 `PROP`。

## 注意

- 修 `CacheCopy`（K03）时不要只加“失败就返回错误”：普通编译没有 `.cached` 目录，这一步每次都失败，那样会让所有普通编译报错。应先限定只在增量编译时执行（见 #2286）。
- `fault` 只影响 cjc 自身：cjc 启动子进程时会去掉 `LD_PRELOAD`，`opt`、`llc`、链接器内部的失败不在覆盖范围内。
- 误编译、前端崩溃、Windows 和 macOS 不在覆盖范围内。
