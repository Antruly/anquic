<div align="center">

# anhttp1

### 用 AnLang 实现的零拷贝 HTTP/1.1 消息头解析器与 chunked 解码器

**严格遵循 RFC 9112 的请求/响应头解析、body framing 判定与 chunked 解码，使用调用方复用的缓冲区 —— 不包含 socket、I/O 或事件循环。**

[![MIT License](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![CI](https://github.com/Antruly/anhttp1/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Antruly/anhttp1/actions/workflows/ci.yml)
[![AnLang](https://img.shields.io/badge/AnLang-1-22d3ee?style=flat-square)](https://github.com/Antruly/AnLang)
[![Status](https://img.shields.io/badge/status-pre--1.0%20%C2%B7%20in%20development-orange?style=flat-square)](#当前状态)

[English](README.md) · **简体中文**

[概述](#概述) · [快速开始](#快速开始) · [API](#api) · [合规性](#合规性) · [基准测试](#基准测试) · [文档](#文档)

</div>

> [!NOTE]
> anhttp1 只做解析器，不做服务器也不做传输层。它读取不可变字节切片，把零拷贝头部
> span 写入调用方传入的 `std.vec`（`u32`），返回 `parse_result`；除 span 向量扩容外
> 不分配内存。

## 概述

anhttp1 用一个小型、无第三方依赖的 AnLang 代码库实现 RFC 9112 消息头语法：

- **请求与响应**：请求行、状态行、头部字段、body framing（`Content-Length`、
  `Transfer-Encoding`、Host、HEAD/CONNECT/1xx/204/304 规则）一遍完成。
- **默认严格**：拒绝裸 LF/CR、obs-fold、冒号前空白、非 token 头名、非法头值字节、
  冲突或非法 `Content-Length`、HTTP/1.0 中的 `Transfer-Encoding`、缺失/重复 Host、
  CL+TE 冲突等。
- **对齐 llhttp 合规性**：功能基准是 **verilith-http 0.1.0 严格模式**（7117 条差分
  记录），并额外与 **llhttp 9.5.0 严格模式** 对拍（6700 条记录）。所有 llhttp
  差异都归入 `docs/COMPLIANCE.md` 记录的 11 类 RFC 白名单。
- **Chunked 解码器**：与 verilith-http `CState` 一致的 22 状态严格状态机，包含
  chunk 扩展、trailers、64 位上溢拒绝、逐字节切分不变性，以及完整标准 chunked
  body 的快速路径（批量 `vec.copy_within_u32` 搬移）。
- **SIMD 友好**：u8x32 向量掩码解析头名/头值，融合的 32 字节头行快速路径，
  framing 头名使用 64 位无分支比较；不常见形状自动回退到完整标量解析器。
- **零拷贝 span**：头名/头值保存为调用方 `std.vec` 中的 `[name_off, name_len,
  value_off, value_len]`，`str.slice` 直接返回输入缓冲区视图。

## 快速开始

要求：AnLang 工具链（`anlangc` + 标准库）。Makefile 默认使用本机工作区快照，
可覆盖：

```sh
make check                 # 静态检查
make build                 # 构建 build/anhttp1 与 build/logic_test（--cpu native）
make test                  # logic、vectors、verilith 差分、split、llhttp 差分
make build-bench           # pico（-O3 与 -O3 -march=native）、verilith、anhttp1
make bench                 # 五列交替基准
```

工具链覆盖：

```make
ANLANGC ?= /home/zwy/projects/anhttp1-refs/toolchain/anlangc
ANLANG_STD ?= /home/zwy/projects/anhttp1-refs/toolchain/std
CC ?= clang
CPU ?= native
PICO_DIR ?= /home/zwy/projects/anhttp1-refs/picohttpparser
LLHTTP_DIR ?= /home/zwy/projects/anhttp1-refs/llhttp/gen
```

verdict CLI（`build/anhttp1`）从 stdin 读取二进制记录流，供各测试脚本调用：

```sh
printf 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n' | build/anhttp1
```

## API

源码位于 [`src/`](src)：`model.anl`（类型/常量/访问器）、`scan.anl`（字符类与
SIMD 掩码）、`parse.anl`、`api.anl`、`chunked.anl`、`stream.anl`、
`sha256.anl`（测试 CLI）与 `main.anl`（测试 CLI）。

### request / response 解析

```anl
(import "../src/api.anl"
  (only parse_request parse_request_with parse_response parse_response_with))
(import "../src/model.anl"
  (only parse_result parse_options default_options
        status_partial status_complete status_error
        body_empty body_length body_chunked body_close
        header_count header_name header_value))

(let h (vec.new_u32 (const u64 400)))          ; 可跨请求复用的头部 span 表
(let buf "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello")
(let r (call parse_request buf h))

;; r.status: 0=Partial，1=Complete，2=Error；r.err 为 0 或 ERR_*
(if (eq (get r status) (call status_complete))
  (do
    (println (str.slice buf (get r method_off) (get r method_len))) ; POST
    (println (get r head_len))                                      ; 65
    (println (get r body_kind))                                     ; 1 (BODY_LENGTH)
    (println (get r body_len))                                      ; 5
    (println (get r header_count))                                  ; 2
    (println (call header_name buf h (const u64 0)))                ; Host
    (println (call header_value buf h (const u64 0))))              ; example.com
  (do))
(drop r)
(vec.free_u32 h)
```

函数签名：

```text
(fn parse_request        (buf string) (hdrs i64)                    (ret parse_result) (effects alloc))
(fn parse_request_with   (buf string) (hdrs i64) (opts parse_options) (ret parse_result) (effects alloc))
(fn parse_response       (buf string) (hdrs i64) (head bool) (connect bool) (ret parse_result) (effects alloc))
(fn parse_response_with  (buf string) (hdrs i64) (max_headers u64) (head bool) (connect bool)
                                                                     (ret parse_result) (effects alloc))
```

`hdrs` 由调用方用 `(vec.new_u32 cap)` 创建，每次解析开头 `vec.clear_u32`；每条头
写入 4 个 `u32`：`[name_off, name_len, value_off, value_len]`。访问器
`header_name buf hdrs i` 与 `header_value buf hdrs i` 返回零拷贝 `str.slice` 视图。

`parse_result` 字段：`status`、`err`、`method_off`、`method_len`、`target_off`、
`target_len`、`reason_off`、`reason_len`、`minor_version`、`http_status`、
`head_len`、`body_kind`、`body_len`、`header_count`。

错误码（9–13 的 `error_is_framing()` 为 true）：

| 常量 | 数值 | 含义 |
| --- | ---: | --- |
| `err_method` | 1 | method 不是 token + 单个 SP |
| `err_target` | 2 | target 为空/含非法字节/后接非单个 SP |
| `err_version` | 3 | 非 `HTTP/1.<digit>` |
| `err_status` | 4 | 状态码非 3 位数字或 reason 非法 |
| `err_newline` | 5 | 裸 LF/CR，行未以 CRLF 结束 |
| `err_header_name` | 6 | 头名空/非 tchar/冒号前空白/obs-fold |
| `err_header_value` | 7 | 头值含非法字节 |
| `err_too_many_headers` | 8 | 超过 `max_headers` |
| `err_content_length` | 9 | CL 非法/重复不一致/超长 |
| `err_transfer_encoding` | 10 | TE 非法、多行、chunked 缺失/重复/非最后 |
| `err_content_length_and_transfer_encoding` | 11 | CL 与 TE 同时出现 |
| `err_transfer_encoding_http10` | 12 | HTTP/1.0 带 TE |
| `err_host` | 13 | HTTP/1.1 缺 Host 或 Host 重复 |
| `err_chunked` | 14 | chunked body 畸形（解码器 status=2） |

`parse_request`/`parse_response` 默认 `max_headers=100`、`last_len=0`。
`parse_request_with` 的 `parse_options { last_len, max_headers }` 中，非零
`last_len` 是 verilith 兼容的增量恢复提示。

### Chunked 解码器

```anl
(import "../src/chunked.anl"
  (only chunked_new chunked_keeping_trailers chunked_decode
        chunked_free chunked_in_data))
(import "../src/model.anl" (only chunked_result))

(let dec (call chunked_new))                 ; 或 (call chunked_keeping_trailers)
(let body (vec.new_u32 (const u64 8192)))    ; 每个 u32 元素表示一字节 (0..255)
;; 将编码后的字节装入 body 后：
(let r (call chunked_decode dec body len))
;; r.status: 0=More，1=Done，2=Invalid；r.out=解码字节数；
;; Done 时 r.rest=body 后未消费字节数
(call chunked_free dec)
```

解码器在 u32 字节缓冲前部原地解码，严格状态机与 verilith-http 22 个状态一致，
支持 chunk 扩展、trailers、64 位上溢拒绝与逐字节切分一致。`chunked_keeping_trailers`
在 trailer 段起点停止（pico `consume_trailer=0` 语义）。

### 增量 / 切分输入

1. `parse_request_with` + `last_len`：与 verilith `request_resume` 一致，只在新字节
   中出现 `CRLFCRLF` 时才真正解析。
2. `src/stream.anl`：`stream_new`、`stream_feed_request`、`stream_feed_response`、
   `stream_bytes`、`stream_free`；任意切分后最终判定与一次性解析一致。

## 合规性

功能基准：**verilith-http 0.1.0 严格模式**；对拍基准：**llhttp 9.5.0 严格模式**。

- `tests/vectors.py`：117 条手工期望向量。
- `tests/logic_test.anl`：AnLang 单元断言（API、framing、chunked、SHA-256）。
- `tests/diff_test.py`：7117 条记录对拍 verilith-http；287 条权威对齐差异，
  0 条意外差异。
- `tests/split_test.py`：1233 个头流切分、2206 条 `last_len`、7110 组 chunked 切分。
- `tests/llhttp_diff.py` + `tests/llhttp/llhttp_oracle.c`：6700 条记录对拍
  llhttp 9.5.0：5854 条完全一致，**846 条白名单差异**，0 条意外差异。

11 类已文档化的 llhttp-vs-RFC 白名单（计数与 RFC 条款详见
[`docs/COMPLIANCE.md`](docs/COMPLIANCE.md)）：

| 类别 | 数量 | llhttp 与 anhttp1/RFC 的差异 |
| --- | ---: | --- |
| `method_unknown` | 455 | llhttp 仅接受内置方法表；anhttp1 接受任意 tchar 扩展方法（RFC 9110 9.1） |
| `host_validation` | 147 | llhttp 不强制 Host 存在/唯一；anhttp1 强制（RFC 9112 3.2） |
| `request_line_whitespace` | 89 | llhttp 按空白切分并接受 HTTP/0.9；anhttp1 要求严格 ABNF（RFC 9112 3） |
| `te_http10` | 89 | llhttp 接受 HTTP/1.0 的 TE；anhttp1 拒绝（RFC 9112 6.1/6.3） |
| `leading_line_lenience` | 31 | llhttp 接受前导裸 LF/响应空行；anhttp1 只跳过 CRLF 空行（RFC 9112 2.2） |
| `version_strict` | 21 | llhttp 只接受 1.0/1.1；anhttp1 按 DIGIT.DIGIT（RFC 9112 2.3） |
| `version_extra_accept` | 7 | llhttp 接受 HTTP/2.0 与 HTTP/0.9；anhttp1 限制为 HTTP/1.x（RFC 9112 2.3） |
| `chunk_ext_bws` | 3 | llhttp 拒绝 chunk 扩展 BWS；anhttp1 接受语法允许的 BWS（RFC 9112 7.1.1） |
| `early_header_conflict` | 2 | llhttp 提前报 CL+TE；anhttp1 在头部束完成前报 Partial（RFC 9112 2.1） |
| `duplicate_cl` | 1 | llhttp 拒绝相同重复 CL；anhttp1 接受相同值（RFC 9112 6.3） |
| `te_empty_elements` | 1 | llhttp 拒绝 TE 空元素；anhttp1 按 RFC 忽略（RFC 9110 5.6.1.2） |

## 基准测试

完整协议、编译参数、原始数据、callgrind 指令级分析与限制说明见
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)。摘要（中位 / 最小 ns/请求；`taskset -c 0`；
3 × 15 轮交替共 45 个样本，与 BENCHMARKS.md 同一轮测量更新）：

<!-- BENCH_TABLE_START -->
数值为 3 × 15 轮交替测量（每个工具/消息 45 个样本）的中位数 / 最小值 ns/请求，`taskset -c 0`；编译参数见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。

| 消息 | 字节 | pico -O3 ns | pico -O3 -march=native ns | verilith ns | anhttp1 --cpu native ns | anhttp1 --cpu baseline ns | anhttp1 MB/s | pico_native / anhttp1 | verilith / anhttp1 | 第一步 | 第二步 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| minimal_get | 37 | 18.1 / 16.7 | 20.4 / 20.1 | 28.9 / 27.9 | 15.6 / 15.2 | 16.9 / 16.4 | 2372.8 | 1.31x | 1.85x | 通过 | 未通过 |
| browser_req | 1245 | 342.4 / 338.4 | 214.9 / 213.7 | 198.3 / 195.7 | 150.9 / 150.1 | 180.2 / 178.9 | 8248.0 | 1.42x | 1.31x | 通过 | 未通过 |
| big_100_headers | 7572 | 1863.5 / 1833.8 | 1191.4 / 1164.0 | 1106.0 / 1094.9 | 804.0 / 791.4 | 1119.7 / 1105.8 | 9418.5 | 1.48x | 1.38x | 通过 | 未通过 |
| post_cl | 1205 | 69.7 / 67.9 | 62.5 / 61.3 | 66.6 / 64.7 | 49.5 / 48.8 | 60.7 / 60.3 | 24321.1 | 1.26x | 1.35x | 通过 | 未通过 |
| chunked_req | 4404 | 68.7 / 67.2 | 67.3 / 65.8 | 72.3 / 70.8 | 46.9 / 45.9 | 58.2 / 57.6 | 93889.8 | 1.43x | 1.54x | 通过 | 未通过 |
| response_reason | 440 | 145.2 / 141.4 | 131.2 / 128.0 | 121.2 / 119.1 | 94.5 / 93.2 | 118.7 / 117.7 | 4656.5 | 1.39x | 1.28x | 通过 | 未通过 |
| chunked_decode_4k | 4229 | 169.3 / 165.9 | 169.0 / 164.3 | 403.8 / 394.9 | 389.7 / 382.1 | 453.1 / 441.1 | 10851.8 | 0.43x | 1.04x | 未通过 | 未通过 |
<!-- BENCH_TABLE_END -->

## 文档

- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) — llhttp oracle 构建、白名单类别及 RFC 引用。
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — 基准协议、完整结果、指令分析与原语缺口。
- [`CONTRIBUTING.md`](CONTRIBUTING.md)、[`GOVERNANCE.md`](GOVERNANCE.md)、
  [`SECURITY.md`](SECURITY.md)、[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)、
  [`DISCLAIMER.md`](DISCLAIMER.md)、[`AGENTS.md`](AGENTS.md)、
  [`CHANGELOG.md`](CHANGELOG.md)、[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

## 当前状态

Pre-1.0，活跃开发中。解析、framing、chunked 解码与差分测试在 Linux x86_64 和
固定 AnLang 工具链快照上全部通过。已知限制与缺失的编译器原语见
`docs/BENCHMARKS.md` 与 `README.md` 的说明。

## License

[MIT](LICENSE) © 2026 zhuweiye。见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)：llhttp、picohttpparser 与
verilith-http 仅作为开发期参考/对拍工具，不随仓库分发。
