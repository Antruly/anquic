<div align="center">

# anquic

### 纯 AnLang 编写的 sans-IO QUIC v1 协议库（密码与 TLS 经 OpenSSL 3.5 FFI）

**RFC 9000 包/帧/连接状态机、RFC 9001 密钥调度与包保护、RFC 9002 丢包恢复 —— 仅处理内存中的 datagram，无 socket、无 I/O、无事件循环。**

[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![CI](https://github.com/Antruly/anquic/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Antruly/anquic/actions/workflows/ci.yml)
[![AnLang](https://img.shields.io/badge/AnLang-1-22d3ee?style=flat-square)](https://github.com/Antruly/AnLang)
[![Status](https://img.shields.io/badge/status-pre--1.0%20%C2%B7%20in%20development-orange?style=flat-square)](#status)

[English](README.md) · **简体中文**

[概览](#概览) · [快速开始](#快速开始) · [API](#api) · [合规与差分](#合规与差分) · [基准](#基准) · [文档](#文档)

</div>

> [!NOTE]
> anquic 是协议库，不是服务器，也不是传输层实现。它通过 sans-IO 连接句柄
> 接收和产出完整的 QUIC datagram 字节串；UDP/socket/事件循环由调用方负责。
> TLS 1.3 与所有密码学运算均由 OpenSSL 3.5（`libssl`/`libcrypto`）经 AnLang
> 的 C FFI 完成，AnLang 内不自写任何密码算法。

## 概览

- **包层**（`src/wire.anl`、`src/aead.anl`）：1/2/4/8 字节变长整数（最大
  62 位）、长包头（Initial / 0-RTT / Handshake / Retry）、短包头、Version
  Negotiation、Retry 完整性标签、Stateless Reset 令牌识别、coalesced
  packets、AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 包保护、AES-ECB /
  ChaCha20 包头保护、包号编解码，以及 RFC 9001 密钥调度
  （HKDF-Extract/Expand-Label、`quic key`/`iv`/`hp`/`ku`、Key Update）。
- **帧层**（`src/frame.anl`）：PADDING、PING、ACK/ACK-ECN、RESET_STREAM、
  STOP_SENDING、CRYPTO、NEW_TOKEN、STREAM（OFF/LEN/FIN）、MAX_DATA、
  MAX_STREAM_DATA、MAX_STREAMS、DATA_BLOCKED、STREAM_DATA_BLOCKED、
  STREAMS_BLOCKED、NEW_CONNECTION_ID、RETIRE_CONNECTION_ID、
  PATH_CHALLENGE、PATH_RESPONSE、CONNECTION_CLOSE（传输/应用）、
  HANDSHAKE_DONE 的解析与序列化；加密级别帧规则与错误码分类。
- **连接与流**（`src/conn.anl`、`src/stream.anl`、`src/interval.anl`）：
  客户端/服务端 sans-IO 握手、传输参数编解码与校验、流状态、乱序重组、
  流控、ACK 生成/处理、RFC 9002 丢包检测/PTO、拥塞窗口、空闲超时、
  closing/draining、事件队列。
- **OpenSSL TLS 1.3**（`src/tls.anl`、`ffi/`）：使用 OpenSSL 3.5 的 QUIC
  TLS API（`SSL_set_quic_tls_cbs` 等），通过 `ffi/anquic_ossl.anlbind` 与
  `ffi/anquic_bridge.c` 桥接；CRYPTO 帧数据喂给 OpenSSL，TLS 事件回传
  AnLang。
- **严格且有验证**：RFC 9001 Appendix A 向量逐字节断言；帧/传输参数/包头/
  连接级行为与 ngtcp2 1.28.0 做差分对拍，所有差异均在
  [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) 中分类并给出 RFC 引用。

## 快速开始

依赖：AnLang 工具链（`anlangc` + 标准库）、`clang`、GNU Make、Python 3 与
OpenSSL 3.5 构建产物。开发参考物（ngtcp2、OpenSSL、valk）不随仓库分发；
Makefile 默认指向工作区路径，可覆盖：

```sh
make check                 # AnLang 静态检查（源码与测试）
make build                 # build/anquic 与测试二进制
make test                  # logic、vectors、conn、split、fuzz、ngtcp2 差分
make diff-test             # 仅帧/传输参数/包头差分
make session-test          # ngtcp2 会话与 1-RTT 错误码差分
make split-test            # 仅 split-invariance
make fuzz-test             # 对抗性包/序列 fuzz
make bench                 # ngtcp2/anquic 交替基准
make lib                   # 生成 build/libanquic.so 与 include/anquic.h（C ABI）
make capi-test             # C ABI ctypes 测试 + C11 头文件 smoke
make capi-bench            # C ABI 微基准二进制
```

工具链与参考路径覆盖：

```make
ANLANGC ?= /home/zwy/projects/http3-refs/toolchain/anlangc
ANLANG_STD ?= /home/zwy/projects/http3-refs/toolchain/std
OPENSSL_DIR ?= /home/zwy/projects/http3-refs/openssl35
NGTCP2_DIR ?= /home/zwy/projects/http3-refs/ngtcp2
NGTCP2_BUILD ?= $(NGTCP2_DIR)/build-ng
CC ?= clang
```

当 ngtcp2 oracle 二进制不可用时，`tests/diff_test.py` 与
`tests/session_diff.py` 会打印 skip 而不是失败。

## API

源码在 [`src/`](src)：`const.anl`（常量）、`util.anl`（字节缓冲、变长整数、
hex）、`aead.anl`（OpenSSL AEAD/HKDF/HP）、`wire.anl`（包头、封包、开包、
Version Negotiation、Retry、Reset、传输参数）、`frame.anl`（全部帧）、
`stream.anl` + `interval.anl`（流与重组）、`conn.anl`（连接状态机）、
`tls.anl`（OpenSSL QUIC TLS 回调桥）、`state_off*.anl`（连接缓冲布局）、
`main.anl`（CLI 横幅）。

### 连接句柄（sans-IO）

```anl
(import "../src/conn.anl"
  (only conn_new config_client config_server conn_recv conn_send conn_expiry
        conn_handshake_complete conn_handshake_confirmed stream_write
        stream_read stream_fin conn_error_code conn_close_app conn_event_pop
        conn_free conn_config))

;; 在同一进程中创建客户端与服务端端点
(let now (const u64 1000))
(let cli (call conn_new (call config_client "h3") now))
(let srv (call conn_new (call config_server "tests/certs/server.crt"
                          "tests/certs/server.key") now))

;; 交换 datagram：conn_send 空闲时返回 ""
(let d (call conn_send cli now))
(let er (call conn_recv srv d (const u64 0) (str.len d) now))

;; 在 stream 0 上写应用数据
(let ok (call stream_write cli (const u64 0) "hello quic" (const bool true)))
;; ... 双向泵送 datagram ...
(let data (call stream_read srv (const u64 0) (const u64 4096)))
(let fin (call stream_fin srv (const u64 0)))

;; 定时器与关闭
(let deadline (call conn_expiry cli))
(call conn_close_app cli (const u64 42))
(call conn_free cli)
(call conn_free srv)
```

主要接口：

- `conn_new(cfg, now)`：`config_client(alpn)`、
  `config_client_verify(sni, alpn, ca_file)`、
  `config_server(cert_file, key_file)`；返回句柄（`i64`）。
- `conn_recv(h, datagram, off, len, now) -> u64`：喂入一个完整 QUIC
  datagram；返回 0 或 RFC 9000 §20.1 传输错误码（如 7 帧编码、10 协议违规、
  3 流控、4 流数量限制），事件入队。
- `conn_send(h, now) -> string`：产出下一个待发送 datagram，空闲返回 `""`。
- `conn_expiry(h) -> u64`：最近定时器到期时间（纳秒；空闲/PTO/丢包/关闭），
  关闭后为 0。
- `stream_write(h, sid, data, fin) -> bool`、
  `stream_read(h, sid, max) -> string`、`stream_fin(h, sid) -> bool`。
- `conn_event_pop(h) -> conn_event`（字段 `has`、`kind`、`code`、
  `stream_id`、`data`；事件类型：1 握手、2 流数据、3 流 FIN、5
  关闭/错误/draining、6 reset、7 stop sending、8 new token、9 path
  response、10 handshake done、11 version negotiation）。
- `conn_handshake_complete(h)`、`conn_handshake_confirmed(h)`、
  `conn_is_closed(h)`、`conn_is_closing(h)`、`conn_error_code(h)`、
  `conn_local_cid(h)`、`conn_peer_cid(h)`、`conn_peer_params(h)`、
  `conn_path_challenge(h, data8)`、`conn_tx_key_update(h)`、
  `conn_close_app(h, code)`、`close(h, code)`、`conn_free(h)`。

### 底层 API

不依赖连接句柄的接口也可单独使用：

```anl
(import "../src/wire.anl"
  (only pkt_parse pkt_parse_long pkt_parse_short pkt_open_buf pkt_open_basic
        seal_short seal_long vn_build retry_build reset_build tp_decode))
(import "../src/frame.anl"
  (only frame_parse frame_put_stream frame_put_ack_header frame_put_ack_range
        frame_allowed frame_ack_eliciting))
(import "../src/aead.anl"
  (only cipher_initial cipher_init_from_secret cipher_init_from_secret_str
        cipher_seal_payload cipher_open_payload cipher_hp_mask
        hkdf_extract hkdf_expand_label cipher_update_inplace))
```

`pkt_parse`/`pkt_open_buf` 完成包头解析、去包头保护、包号恢复与 AEAD 解密；
`seal_short`/`seal_long` 完成组包、加密与包头保护；`frame_parse` 解析单帧并
返回 `frame_info`（`ok`、`err`、`ftype`、`next`、`ack_eliciting` 及帧字段）；
`frame_put_*` 将帧序列化到 `bytes` 缓冲。


### C ABI 共享库

`make lib` 生成 `build/libanquic.so` 与公开头文件
[`include/anquic.h`](include/anquic.h)，供 C/C++ 消费者（例如 libuvcpp /
HttpArena 的 QUIC/H3 层）使用。导出 95 个 `anq_*` 函数，覆盖变长整数/包头/
Version Negotiation/Retry 编解码、帧解析/构建与 ACK range、包保护/包头保护/
HKDF（复用持久化 OpenSSL cipher 上下文），以及 sans-IO 连接/TLS 句柄
（datagram 喂入/轮询、定时器、流、事件、CID、traffic secret 与服务端 ALPN
配置/协商结果查询）：

```c
#include "anquic.h"
anq_conn c = anq_conn_new_client(now_ns, (const uint8_t *)"h3", 2, NULL, 0,
                                 NULL, 0, 0);
int64_t n = anq_conn_send(c, now_ns, out, out_cap);
anq_conn_free(c);
```

构建使用 `anlangc ffi-emit-llvm` 加 `clang -fPIC -shared`，与 bridge/shim 及
工作区 OpenSSL 3.5 静态库一起链接（shim 的 AES-NI/GCM 快路径符号不在
`libcrypto.so.3` 的动态导出表中）；因此 `ldd` 仅显示 `libm`/`libc`，且
`ffi/anquic_capi.map` 仅导出 `anq_*`。句柄为单线程；AnLang runtime 全局分配器
无锁，多线程需外部加锁或每线程 `dlopen`/`dlmopen`。所有权、错误码、线程安全、
集成缺口（非 ngtcp2 drop-in、配置/peer 参数缺口与 caller buffer 拷贝口径）
及 C ABI 微基准表（非 HttpArena 结果）见
[`docs/C_API.md`](docs/C_API.md)。

## 合规与差分

参考行为来自 ngtcp2 1.28.0（`libngtcp2` + `libngtcp2_crypto_ossl`）与
OpenSSL 3.5.9。所有差异均在 [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) 中
分类并附 RFC 引用。

- `tests/vectors_test.anl` — **51** 条断言：RFC 9001 Appendix A.1–A.5 逐字节
  向量；AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305 的 AEAD/HP/Key Update
  往返与篡改拒绝。
- `tests/logic_test.anl` — **103** 条断言：RFC 9000 varint/PN 示例、ngtcp2
  STREAM/ACK/包号向量、帧/TP 校验、流重组、区间合并。
- `tests/conn_test.anl` — **30** 条断言：进程内 OpenSSL TLS 握手、双向流
  传输、丢包恢复、closing/draining、Version Negotiation 抗放大、Stateless
  Reset 检测。
- `tests/split_test.anl` — **5** 条断言：1/7/13/64/1200 字节切分下的双向握手
  与流数据一致性。
- `tests/fuzz_test.anl` — 2500 个随机/变异对抗 datagram + 80 轮对抗握手序列。
- `tests/capi_smoke.py` + `tests/capi_smoke.c` — 通过
  `build/libanquic.so` 的 **531** 条 C ABI 断言（varint/包头/帧/RFC 9001
  A.1–A.5 与三种密码套件/HP/包/session、服务端 ALPN 匹配/不匹配/旧行为及协商
  结果查询、buffer-too-small/size-query 与无效句柄），并复跑 **440** 帧、**500** 包头及 **132** 个 session_diff 1-RTT
  帧 payload 用例与 `build/oracle_tool` 字段一致；另含 C11 头文件 smoke。
- `tests/diff_test.py` — 对 ngtcp2：440 帧、314 传输参数、500 包头用例，
  0 个未归类差异；13 类已分类差异。
- `tests/session_diff.py` — ngtcp2 进程内完整 TLS 握手与双向 STREAM 交换，
  加 132 个合成的 1-RTT 帧包：122 个 RFC 9000 错误码完全一致，10 个已分类
  差异（DATAGRAM 扩展、非最短帧类型错误码优先级、空 NEW_TOKEN 优先级），
  0 个未归类差异。

已知范围限制（0-RTT、服务端 Retry/Stateless Reset 生成、接收侧 Key Update、
连接迁移、DATAGRAM 帧等）见 [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md)。

## 基准

完整负载定义、编译参数、中位数/最小值、目标达成情况与瓶颈分析见
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)。口径：`taskset -c 0`、内部
warmup、3 遍 × 15 轮交替（每配置 45 个样本）、中位/min、`/usr/bin/time`
记录最大 RSS。主机：Intel Core Ultra 5 125H，clang 18.1.3，OpenSSL 3.5.9，
ngtcp2 1.28.0-DEV。

<!-- BENCH_TABLE_START -->
口径：`taskset -c 0`、内部 warmup、3 遍 × 15 轮交替（45 样本），中位 / 最小
值，`/usr/bin/time` 记录最大 RSS。主机 Intel Core Ultra 5 125H（无 AVX-512
标志），clang 18.1.3，OpenSSL 3.5.9，ngtcp2 1.28.0-DEV。比值 > 1.0 表示
anquic 更快（ns 负载为 ngtcp2/anquic，MB/s 负载为 anquic/ngtcp2）。第一阶段
目标 ≥1.2×，第二阶段 ≥1.3×；新增 wall 目标 ≥2.0×/≥2.2×。

第五轮 3×15 结果（UTC 2026-12-21T11:06:34Z–11:06:53Z，共享主机 load average
6.70/6.11/5.76 → 6.83/6.17/5.79）：

| 负载 | 单位 | ngtcp2 native | anquic native | ngtcp2 O3 | anquic baseline | anquic/native-ngtcp2 | 第一阶段 | 第二阶段 | wall ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| pkt_parse_1rtt | ns/pkt | 223.68 / 202.32 | 77.79 / 71.21 | 228.21 / 198.92 | 79.86 / 72.01 | 2.88x | 通过 | 通过 | 是 |
| pkt_build_1rtt | ns/pkt | 176.86 / 160.02 | 56.07 / 49.51 | 178.40 / 159.82 | 54.73 / 48.65 | 3.15x | 通过 | 通过 | 是 |
| frame_parse_stream | ns/frame | 20.80 / 17.58 | 7.88 / 6.81 | 23.07 / 20.20 | 7.98 / 6.52 | 2.64x | 通过 | 通过 | 是 |
| initial_handshake | ns/op | 964.36 / 868.44 | 634.02 / 560.59 | 965.91 / 872.17 | 634.93 / 560.39 | 1.52x | 通过 | 通过 | 否 |
| hkdf_expand_label | ns/op | 1649.17 / 1482.74 | 202.25 / 183.57 | 1655.20 / 1492.12 | 203.47 / 184.25 | 8.15x | 通过 | 通过 | 是 |
| stream_reassembly | MB/s | 8159.16 / 5384.83 | 21305.23 / 14237.66 | 8201.87 / 5709.07 | 21750.89 / 15137.16 | 2.61x | 通过 | 通过 | 是 |
| ack_process | ns/op | 2171.27 / 1943.40 | 584.22 / 524.78 | 2150.81 / 1926.36 | 580.67 / 522.59 | 3.72x | 通过 | 通过 | 是 |
| session_throughput | MB/s | 1201.43 / 729.12 | 1854.81 / 1009.33 | 1188.92 / 643.28 | 1897.45 / 955.40 | 1.54x | 通过 | 通过 | 否 |
| 最大 RSS | KiB | 9960 | 9736 | 9960 | 9688 | — | — | — | — |

全部八项均达第一阶段（≥1.2×）与第二阶段（≥1.3×），最大 RSS 低于 ngtcp2。
六项达到 wall ≥2.2×（`pkt_parse_1rtt`、`pkt_build_1rtt`、
`frame_parse_stream`、`hkdf_expand_label`、`stream_reassembly`、
`ack_process`）。`initial_handshake`（1.52×）与 `session_throughput`
（1.54×）仍低于 2×：两者与 ngtcp2 共用同一 OpenSSL 128-bit VAES
`aesni_gcm_encrypt/decrypt` 核心（anquic 6260/6006 Ir/op 中 5230/4807
Ir/op，ngtcp2 9742.7/9352.1 Ir/op），且本机无 AVX-512VL，OpenSSL 3.5 的
256-bit VAES/VPCLMUL GCM 路径不可用。第五轮优化覆盖 2 字节 PN/64 字节 GCM
负载快路径、流重组 buffer 免清零、区间/流槽位改用内联 `bytes` u64 原语；
完整表、callgrind 证据（含 stream Ir 说明）、核心开销下限诊断与未达目标分析
见 [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)。
<!-- BENCH_TABLE_END -->

valk 参考物（`/home/zwy/projects/http3-refs/valk`）仅包含 `lib/src` 与
`tests/src` 源码子集，缺少构建脚本/工具链/可执行文件，因此无法构建
`bench_valk`；其源码与 `tests/src/quic.valk` 仅作为设计与测试向量参考，
不声称任何 valk 基准数字。

## 文档

- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) — 差分 oracle、向量覆盖、差异
  分类与范围限制。
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — 基准协议、结果、目标状态、
  瓶颈与缺失原语。
- [`docs/C_API.md`](docs/C_API.md) — C ABI 共享库、所有权、错误码、OpenSSL
  链接、线程安全、集成缺口与 C ABI 微基准。
- [`CONTRIBUTING.md`](CONTRIBUTING.md)、[`GOVERNANCE.md`](GOVERNANCE.md)、
  [`SECURITY.md`](SECURITY.md)、[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)、
  [`DISCLAIMER.md`](DISCLAIMER.md)、[`AGENTS.md`](AGENTS.md)、
  [`CHANGELOG.md`](CHANGELOG.md)、
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

## 状态

Pre-1.0，持续开发中。在当前 AnLang 工具链快照与 Linux x86_64 上，sans-IO
握手、流/流控、包/帧层、OpenSSL FFI 桥、RFC 9001 向量与 ngtcp2 差分套件均
通过；第一阶段性能目标（全部负载 ≥1.2× ngtcp2，见 `docs/BENCHMARKS.md`）与
第二阶段（≥1.3×）均已在全部八项负载上达成。第五轮 3×15 结果中八项有六项
达到 wall ≥2.2×，RSS 低于 ngtcp2（9736 vs 9960 KiB）；`initial_handshake`/
`session_throughput` 仍为 1.52×/1.54×，原因是两者与 ngtcp2 共用同一
OpenSSL 128-bit VAES AES-GCM 核心且本机无 AVX-512VL（OpenSSL 256-bit VAES
路径不可用），详见 [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) 的硬证据。
C ABI 共享库（`make lib`）、`make capi-test` 测试与 `make capi-bench` 微基准
同样通过，详见 [`docs/C_API.md`](docs/C_API.md)。

## 许可证

[MIT](LICENSE) © 2026 zhuweiye。参见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)：ngtcp2、valk 与 OpenSSL
仅作为外部开发参考或运行期依赖，不随本仓库分发。
