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
make udp-test              # 真实 UDP 回环握手/多流/关闭（含丢包代理）
make bench-features        # 全功能基准（ANQ-1..5）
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
HttpArena 的 QUIC/H3 层）使用。导出 170 个 `anq_*` 函数，覆盖变长整数/包头/
Version Negotiation/Retry 编解码、帧解析/构建与 ACK range、包保护/包头保护/
HKDF（复用持久化 OpenSSL cipher 上下文），以及 sans-IO 连接/TLS 句柄
（datagram 喂入/轮询、定时器、流、事件、CID、traffic secret、服务端 ALPN
配置/协商结果查询、0-RTT/会话恢复、Retry、Stateless Reset、Key Update、
迁移/路径验证、恢复/CC/ECN/PMTU/pacing、QUIC v2、DATAGRAM 与可配置传输参数）：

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

- `tests/vectors_test.anl` — **64** 条断言：RFC 9001 Appendix A.1–A.5 逐字节
  向量；AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305 的 AEAD/HP/Key Update
  往返与篡改拒绝。
- `tests/logic_test.anl` — **103** 条断言：RFC 9000 varint/PN 示例、ngtcp2
  STREAM/ACK/包号向量、帧/TP 校验、流重组、区间合并。
- `tests/conn_test.anl` — **30** 条断言：进程内 OpenSSL TLS 握手、双向流
  传输、丢包恢复、closing/draining、Version Negotiation 抗放大、Stateless
  Reset 检测。
- `tests/feature_test.anl` — **158** 条断言：0-RTT/会话恢复（接受与拒绝）、
  Retry、Stateless Reset 生成/检测、收发 Key Update、CID 轮换/迁移/路径验证/
  Preferred Address/NAT rebinding、丢包恢复/NewReno/CUBIC/PTO、ECN、PMTU、
  pacing、QUIC v2 与 version_information、DATAGRAM、可配置传输参数、流控
  （MAX_STREAMS/STOP_SENDING/RESET_STREAM）、closing/draining 与 PTO 丢包重传。
- `tests/udp_harness.c` + `tests/udp_harness.sh`（`make udp-test`）— 基于公开
  C ABI 的真实 UDP 回环传输：QUIC v1/TLS 1.3 握手、5 条并发 GET/POST 流及
  响应校验、连接关闭；直连与每第 7 个 datagram 丢弃的代理各跑一遍（丢包下
  5/5 响应经重传交付）。在修复重复包 ACK 与丢弃层 in-flight 记账后连续
  20/20 次丢包运行通过。
- `tests/split_test.anl` — **5** 条断言：1/7/13/64/1200 字节切分下的双向握手
  与流数据一致性。
- `tests/fuzz_test.anl` — 2500 个随机/变异对抗 datagram + 80 轮对抗握手序列。
- `tests/capi_smoke.py` + `tests/capi_smoke.c` — 通过
  `build/libanquic.so` 的 **594** 条 C ABI 断言（varint/包头/帧/RFC 9001
  A.1–A.5 与三种密码套件/HP/包/session、服务端 ALPN 匹配/不匹配/旧行为及协商
  结果查询、ANQ-1..4 导出与事件类型、buffer-too-small/size-query 与无效句柄），
  并复跑 **440** 帧、**500** 包头及 **132** 个 session_diff 1-RTT 帧 payload
  用例与 `build/oracle_tool` 字段一致；另含 C11 头文件 smoke。
- `tests/diff_test.py` — 对 ngtcp2：440 帧、314 传输参数、500 包头用例，
  0 个未归类差异；11 类已分类差异。
- `tests/session_diff.py` — ngtcp2 进程内完整 TLS 握手与双向 STREAM 交换，
  加 132 个合成的 1-RTT 帧包：130 个 RFC 9000 错误码完全一致，2 个已分类
  差异（非最短帧类型错误码优先级、空 NEW_TOKEN 优先级），0 个未归类差异。

已实现扩展块（ANQ-1..4：0-RTT/会话恢复、Retry、Stateless Reset 生成、收发
Key Update、CID/迁移/路径验证/Preferred Address、恢复/CC/ECN/PMTU/pacing、
QUIC v2、DATAGRAM、可配置 TP、流控）及其剩余边界见
[`docs/COMPLIANCE.md`](docs/COMPLIANCE.md)。本环境没有独立的 ngtcp2/curl
HTTP/3 网络互操作端点（curl 8.5.0 未启用 HTTP/3；工作区 ngtcp2 仅构建库），
因此传输层证据为真实 UDP 回环 harness 加 ngtcp2 进程内 session 差分。

## 基准

完整负载定义、编译参数、中位数/最小值、目标达成情况与瓶颈分析见
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)。口径：`taskset -c 0`、内部
warmup、3 遍 × 15 轮交替（每配置 45 个样本）、中位/min、`/usr/bin/time`
记录最大 RSS。主机：Intel Core Ultra 5 125H，clang 18.1.3，OpenSSL 3.5.9，
ngtcp2 1.28.0-DEV。既有八项负载与口径未改动；`make bench-features` 用相同
口径测量 ANQ-1..5 全功能负载。

<!-- BENCH_TABLE_START -->
口径：`taskset -c 0`、内部 warmup、3 遍 × 15 轮交替（45 样本），中位 / 最小
值，`/usr/bin/time` 记录最大 RSS。主机 Intel Core Ultra 5 125H（无 AVX-512
标志），clang 18.1.3，OpenSSL 3.5.9，ngtcp2 1.28.0-DEV。比值 > 1.0 表示
anquic 更快（ns 负载为 ngtcp2/anquic，MB/s 负载为 anquic/ngtcp2）。第一阶段
目标 ≥1.2×，第二阶段 ≥1.3×；新增 wall 目标 ≥2.0×/≥2.2×。C ABI 共享库
（`make lib`）、`make capi-test`、`make capi-bench` 微基准与 `make udp-test`
均通过，见 [`docs/C_API.md`](docs/C_API.md)。

第六轮 3×15 结果（功能完整树，UTC 2026-12-21，共享主机 load average
7.34/7.41/7.43 → 7.10/7.35/7.41；负载与口径未改动）：

| 负载 | 单位 | ngtcp2 native | anquic native | ngtcp2 O3 | anquic baseline | anquic/native-ngtcp2 | 第一阶段 | 第二阶段 | wall ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| pkt_parse_1rtt | ns/pkt | 215.62 / 181.18 | 73.42 / 62.21 | 209.53 / 175.86 | 75.27 / 62.45 | 2.94x | 通过 | 通过 | 是 |
| pkt_build_1rtt | ns/pkt | 170.88 / 139.40 | 52.21 / 43.53 | 172.20 / 140.86 | 51.31 / 42.88 | 3.27x | 通过 | 通过 | 是 |
| frame_parse_stream | ns/frame | 19.89 / 15.03 | 8.25 / 7.20 | 21.86 / 17.81 | 8.47 / 6.94 | 2.41x | 通过 | 通过 | 是 |
| initial_handshake | ns/op | 912.74 / 756.58 | 584.21 / 488.95 | 906.70 / 773.45 | 592.62 / 489.82 | 1.56x | 通过 | 通过 | 否 |
| hkdf_expand_label | ns/op | 1568.54 / 1302.71 | 192.19 / 158.98 | 1554.55 / 1301.96 | 192.67 / 160.56 | 8.16x | 通过 | 通过 | 是 |
| stream_reassembly | MB/s | 8792.41 / 5722.17 | 22984.65 / 15490.23 | 8700.33 / 6061.99 | 23705.38 / 19933.77 | 2.61x | 通过 | 通过 | 是 |
| ack_process | ns/op | 2041.73 / 1713.44 | 548.97 / 457.69 | 2017.27 / 1726.41 | 555.11 / 456.66 | 3.72x | 通过 | 通过 | 是 |
| session_throughput | MB/s | 1277.33 / 735.59 | 2002.62 / 1203.14 | 1259.57 / 682.19 | 2012.04 / 1229.71 | 1.57x | 通过 | 通过 | 否 |
| 最大 RSS | KiB | 9816 | 9732 | 9820 | 9756 | — | — | — | — |

全部八项均达第一阶段（≥1.2×）与第二阶段（≥1.3×），最大 RSS 低于 ngtcp2。
六项达到 wall ≥2.2×（`pkt_parse_1rtt`、`pkt_build_1rtt`、
`frame_parse_stream`、`hkdf_expand_label`、`stream_reassembly`、
`ack_process`）。`initial_handshake`（1.56×）与 `session_throughput`
（1.57×）仍低于 2×：两者与 ngtcp2 共用同一 OpenSSL 128-bit VAES
`aesni_gcm_encrypt/decrypt` 核心，且本机无 AVX-512VL，OpenSSL 3.5 的
256-bit VAES/VPCLMUL GCM 路径不可用；完整表、callgrind 证据、核心开销下限
诊断与未达目标分析见 [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)。

全功能 3×15 结果（`make bench-features`，主机 load 7.70/7.40/7.42 →
7.54/7.38/7.41，RSS 23920 KiB；无 ngtcp2 对照）：

| 负载 | 单位 | 中位 / 最小 |
| --- | --- | ---: |
| handshake_1rtt | ns/op | 2786480.70 / 2446540.45 |
| zero_rtt_resume | ns/op | 1406272.80 / 1183548.40 |
| pkt_protect_large (4096 B) | ns/op | 1904.30 / 1543.94 |
| multistream_burst (8×256 KiB) | MB/s | 59.77 / 40.40 |
| loss_recovery_round | ns/op | 2864447.60 / 2293558.20 |
| migration_cid_round | ns/op | 2874123.00 / 2316929.30 |
| datagram_roundtrip | ns/op | 14337.51 / 12457.75 |
| retry_handshake | ns/op | 2914105.80 / 2531106.00 |
| key_update_round | ns/op | 2802594.80 / 2403604.20 |

负载定义、callgrind Ir/unit 与口径说明见
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)（流重组由 `stream_reassembly`
覆盖，小包保护由 `pkt_*_1rtt` 覆盖）。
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
第二阶段（≥1.3×）均已在全部八项负载上达成。第六轮 3×15 结果中八项有六项
达到 wall ≥2.2×，RSS 低于 ngtcp2（9732 vs 9816 KiB）；`initial_handshake`/
`session_throughput` 仍为 1.56×/1.57×，原因是两者与 ngtcp2 共用同一
OpenSSL 128-bit VAES AES-GCM 核心且本机无 AVX-512VL（OpenSSL 256-bit VAES
路径不可用），详见 [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) 的硬证据。
全功能（0-RTT/会话恢复、Retry、Stateless Reset、Key Update、CID/迁移/路径
验证、恢复/CC/ECN/PMTU/pacing、QUIC v2、DATAGRAM、TP 配置、流控）由
`tests/feature_test.anl`、C ABI（`make lib`、`make capi-test`）与真实 UDP
回环 harness（`make udp-test`）覆盖，并由 `make bench-features` 基准测试；
详见 [`docs/C_API.md`](docs/C_API.md) 与 [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md)。

## 许可证

[MIT](LICENSE) © 2026 zhuweiye。参见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)：ngtcp2、valk 与 OpenSSL
仅作为外部开发参考或运行期依赖，不随本仓库分发。
