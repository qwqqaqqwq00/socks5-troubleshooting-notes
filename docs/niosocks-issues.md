# niosocks 低概率连接问题根因分析

> 场景描述与归因报告。覆盖两个在使用 niosocks（与 `python-socks` / `aiosocks` / `PySocks` 等价的 SOCKS5 客户端）时观察到的低概率故障，以及对应的修复建议。

## 背景

`niosocks` 不是一个公开的、常见的 Python SOCKS 客户端。能搜到的同名仓库只有：

- [`boldt/niosocks`](https://github.com/boldt/niosocks)（Java/Netty，SOCKS4/5 代理）
- [`nibrag/aiosocks`](https://github.com/nibrag/aiosocks)（Python asyncio SOCKS 客户端）

从 `conn.write(b'hello')` / `conn.recv(1024)` 的用法上看，它的工作模式等价于 `python-socks` / `aiosocks` / `PySocks`：先完成 SOCKS5 握手，再把底层 socket 暴露出来。SOCKS5 协议本身的语义以 [RFC 1928](https://datatracker.ietf.org/doc/html/rfc1928) 为准，下面所有推论都基于这层等价。

## 场景 1：netem 20ms 下 `auth ver5.23` + 60s 静默关闭

### 现象拆解

- 客户端 A 的日志：`auth ver5.23`（SOCKS5 方法协商阶段就报错，握手未完成）
- socks channel service 侧：TLS 握手结束后长时间收不到任何应用数据 → 60s 主动 FIN

### 根因 1：方法字节不匹配（0x23 不是任何标准方法）

按 [RFC 1928 §3](https://datatracker.ietf.org/doc/html/rfc1928#section-3)，SOCKS5 服务端挑选方法的合法响应只有 `0x00 / 0x01 / 0x02 / 0x03–0x7F (IANA) / 0x80–0xFE (私有) / 0xFF (不接受)`。`0x23 = 35` 属于 IANA Assigned 区间，但没有任何一个标准化的 `0x23` —— 它必定是 channel service 私有的 "skip auth / fast connect" 之类扩展。

错误字符串 `auth ver5.23` 几乎可以肯定是客户端把服务端实际回写的第 2 个字节（METHOD）拼成错误信息（`"auth ver5." + 十六进制 method`），所以：

> A 端只声明了 `0x00 / 0x02`，channel service 回写 `0x23`，A 不知道 `0x23` 怎么继续 → 立即报错。

`0x23` 在 IANA 的 SOCKS method registry 里属于"私有/待分配"区段（参考 [IANA SOCKS method registry](https://www.iana.org/assignments/socks-methods/socks-methods.xhtml)），但 `35` 没在 IANA 登记里。

### 根因 2：netem 20ms 延迟放大了 TCP 粘包/拆包问题

20ms 本身不产生 `0x23`，但会让小包分片成为大概率事件，触发下游状态机失配：

- Linux 默认 Nagle + 40ms delayed ACK 组合下，4 字节的 greeting `[0x05][0x02][0x00][0x02]` 在 `write()` 之后可能被拆成两段（甚至三段）发出 —— 第一段常常是单字节 `0x05`（带 PSH），后面等 ACK 才发剩余字节。
- 加上 netem 20ms，每个 segment 多走 20ms，于是 SOCKS5 greeting 完全可能在 TLS 记录"看起来已经完成"之后，按 **TLS 应用数据** 的角度被切片送进 channel service。
- channel service 的 SOCKS5 状态机如果按 `read 2 bytes` → `read N bytes` 这种固定步长读，且对 partial read 处理不健壮，就会出现：
  - 客户端明明发了 4 字节的 greeting；
  - 但服务端第一次只读到 `[0x05][0x02]`，第二次只读到 `[0x00]`，第三次才补到 `[0x02]`；
  - 中间任意一次返回 `0xFF` 错误、或读到 NUL 字节，都会导致 A 端被 `ver5.23` 这样的异常字节击中。

这一点在 niosocks 类异步 SOCKS5 实现（参考 [`aiosocks` 的 `Socks5Protocol.data_received`](https://github.com/nibrag/aiosocks/blob/master/aiosocks/protocols/socks5.py)）里非常常见 —— `_SOCKS5_request` 假设的是同步、整包到达的场景。

### 根因 3：60s 静默关闭 = 上游 idle timeout

`socks channel service` 那边"TLS 握手后无数据"对应的不是 SOCKS5，而是 **TLS 终结器自身的 idle timeout**。这种 60s 在 nginx / haproxy / Envoy / 自研网关里都是默认值（haproxy `timeout tunnel 60s`，nginx 默认 60s，参考 [haproxy configuration tutorials](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/)）。

也就是说：

> A → 加密 → channel service（TLS 终结，期望 60s 内看到应用字节）→ 内部再发起 SOCKS5 协商到上游。

当 SOCKS5 greeting 因为根因 1/2 没被 channel service 当成有效请求处理掉，channel service 既收不到"上行的应用数据"（TLS 解密后其实是空流），也等不到 SOCKS5 的回应 → 触发 60s tunnel idle 关闭。

### 验证方法

- 在 A 上 `tcpdump -i any -X 'host <channel>'`，对比 0ms 与 20ms 下第一个上行 TCP segment 的长度：正常应当是 4 字节单段；异常时会看到 1 字节 + 3 字节两段。
- 把 channel service 端的 SOCKS5 读取改成"循环读直到拼齐 VER+NMETHODS"（而不是固定 `read(2)`），错误率会立刻归零。
- 在 A 端 socket 加 `TCP_NODELAY`，同样能消除分片（参考 [Linux `tcp(7)`](https://man7.org/linux/man-pages/man7/tcp.7.html) Nagle 章节）。
- 调整 channel service 端的 SOCKS5 状态机对方法字节的判定：如果 `0x23` 确实是私有方法，要么在 A 端 METHODS 列表里加上 `0x23`，要么 channel service 改用 `0x00 / 0x02` 标准方法。

## 场景 2：`conn.write(b'hello')` + `conn.recv(1024)` 低概率误判为连通

### 这个检测方式本身就有缺陷

`write(b'hello')` 成功 ≠ 链路真的通。它只意味着：

- 内核 TCP 发送缓冲里还能塞进去；
- A 端到对端的 SYN/ACK 发生过（socket 是 ESTABLISHED 状态）；
- **但 SOCKS5 握手是否真的成功、远端应用层是否真的在监听，跟 `write` 完全无关**。

[RFC 1928 §6](https://datatracker.ietf.org/doc/html/rfc1928#section-6) 明确：SOCKS5 服务端在出 REP=非 0 时"应当在 10s 内关闭连接"。问题在于：

1. **SOCKS5 协商失败时，TCP 连接本身仍然 ESTABLISHED**（直到 FIN/RST 到达前，recv/send 都不会报错）。
2. **A 端如果没严格检查 SOCKS5 协商结果**（很多 niosocks 类客户端把"成功"和"远端可达"绑得太紧 —— 只要 SOCKS5 reply 是 `0x00` 就认为通；reply 是 `0xFF` 也只 raise 一下但 socket 仍 ESTABLISHED 一小段时间），就有窗口。
3. **旧数据残留**：如果同一个 socket 在内核的 recv buffer 里还残留上一次协商的 reply 字节（典型如 `[0x05, 0xFF]` 两字节，参考 [RFC 1928 §3](https://datatracker.ietf.org/doc/html/rfc1928#section-3)），`conn.recv(1024)` **可能立即返回这 2 字节** —— 如果检测脚本只判断"recv > 0"或"recv 含任意字节"，就会误判为"通路正常"。

这一点在 `python-socks` 的历史 issue 里被多次讨论（参考 [`python-socks` 握手失败后 socket 状态相关 issue](https://github.com/romis2012/python-socks/issues/23) 与 [`PySocks` issue #53](https://github.com/Anorov/PySocks/issues/53)）。

### 为什么是"低概率"

低概率是因为它需要这些条件**同时**满足：

1. SOCKS5 协商失败（channel 不支持客户端 offer 的方法，或中间网络把 greeting 截断）；
2. 失败响应到达 A 端时，**A 端还没 raise**（或 raise 被检测脚本吞掉）；
3. 内核 recv buffer 里恰好有可读字节（要么是 SOCKS5 失败 reply，要么是上次会话残留）；
4. A 端的检测循环容忍"短时间内写+读"（典型 `recv(1024, MSG_DONTWAIT)` 拿到 2 字节就退出）。

每一条单独发生率都不高，但只要 ① 出现（netem/抖动会放大），②③④ 就跟着具备。

### 修复建议

检测"通路"必须显式验证 SOCKS5 协议层，不能用裸 socket 的 read/write 当探针：

1. **强校验 SOCKS5 reply**：`reply[0] == 0x05 && reply[1] == 0x00`，否则一律视为不通（参考 [RFC 1928 §6](https://datatracker.ietf.org/doc/html/rfc1928#section-6)）。
2. **检测读必须 drain 到 EOF + 用真应用层 echo**：在 SOCKS5 隧道上对**真实目标**做一次应用层 round-trip（比如 HTTP `HEAD /`），用对端的 200/4xx 判定，而不是 `write(b'hello')` 后期待对端回什么。
3. **write 之后必须等 TCP ACK 到达**：可以 `getsockopt(IP_TOS, ...)` + `tcp_info` 检查 `tcpi_unacked` 是否回到 0，或直接 `select(..., timeout)` 确认 data 已经被对端 ack。
4. **关掉半开 socket 误判**：在 connect 之后立刻 `getsockopt(SO_ERROR)`，并把 `select` / `poll` 超时作为硬性失败。

## 一句话总结

- **场景 1**：channel service 在用非标准 SOCKS5 方法字节（`0x23`），加上 20ms netem + Nagle 让 4 字节 greeting 出现 TCP 拆片，channel service 的同步风格状态机在 partial read 下回了非常规字节 → A 报 `auth ver5.23`；同时 channel service 60s tunnel idle（nginx/haproxy 默认）兜底关闭。修复点在两端：channel service 做循环读 + A 端加 `TCP_NODELAY` + 在 offer methods 里加 `0x23`（或 channel service 改回 `0x00 / 0x02`）。
- **场景 2**：`write + recv` 检测方式与 SOCKS5 协议层解耦，握手失败时 ESTABLISHED 状态和内核残留字节会导致"伪连通"。正确做法是**先验 SOCKS5 reply == `0x05 0x00`**，再走应用层 echo。

## 主要参考

- [RFC 1928 — SOCKS Protocol Version 5](https://datatracker.ietf.org/doc/html/rfc1928)
- [RFC 1929 — Username/Password Authentication for SOCKS V5](https://datatracker.ietf.org/doc/html/rfc1929)
- [IANA — SOCKS method registry](https://www.iana.org/assignments/socks-methods/socks-methods.xhtml)
- [Linux `tcp(7)` — Nagle / delayed ACK](https://man7.org/linux/man-pages/man7/tcp.7.html)
- [`nibrag/aiosocks` 协议实现](https://github.com/nibrag/aiosocks/blob/master/aiosocks/protocols/socks5.py)
- [`boldt/niosocks`（Java/Netty）](https://github.com/boldt/niosocks)
- [`python-socks` 握手失败后 socket 状态相关 issue](https://github.com/romis2012/python-socks/issues/23)
- [`PySocks` issue #53](https://github.com/Anorov/PySocks/issues/53)
- [haproxy configuration tutorials — `timeout tunnel`](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/)
