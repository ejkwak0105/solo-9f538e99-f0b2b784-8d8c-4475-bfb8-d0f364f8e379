# 设备首次登记双栈竞速演练

设备首次登记时，IPv6 可能已连上 TCP、TLS 握手却迟迟未完成。本演练按
Happy-Eyeballs 思路实现设备端登记逻辑，并用 FastAPI 提供本地样例云端：

1. 先拨 **IPv6**；
2. **250ms** 内 IPv6 未通过 TLS 身份校验 → 并行发起 **IPv4** 拨号；
3. IPv6 **提前失败** → 立即拨 IPv4；
4. 自首次拨号起至多等 **2s**，只用**首条通过校验**的连接发**一次**登记
   POST，取消其余尝试、关闭未选中的连接；
5. 两路都未通过校验 → **不发送**登记；
6. 收到完整回执前断线，或开始发送起 **2s** 仍无完整回执 → **结果未知**，
   绝不换路重发。

拨号使用真实 IPv4（`AF_INET`）/ IPv6（`AF_INET6`）套接字；样例云端与
设备端同进程，TLS 证书在启动时现场生成（自签 CA + 正常/名称不符两张
服务器证书，设备端强制证书链与主机名校验）。

## 启动

### Docker Compose（推荐）

```bash
docker compose up --build
```

### 本地

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

打开 <http://localhost:8000/docs>，在 `POST /register` 中填写设备编号，
并分别设置两路样例端的 TLS 握手延时、证书名称不符、收齐登记后断开。

## 请求参数（POST /register）

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `device_id` | `dev-0001` | 设备编号 |
| `ipv6_handshake_delay_ms` | 0 | IPv6 样例端 TLS 握手延时（毫秒） |
| `ipv4_handshake_delay_ms` | 0 | IPv4 样例端 TLS 握手延时（毫秒） |
| `ipv6_cert_mismatch` | false | IPv6 样例端使用名称不符的证书 |
| `ipv4_cert_mismatch` | false | IPv4 样例端使用名称不符的证书 |
| `ipv6_disconnect_after_receipt` | false | IPv6 样例端收齐登记后断开（不回执） |
| `ipv4_disconnect_after_receipt` | false | IPv4 样例端收齐登记后断开（不回执） |

## 返回字段

| 字段 | 说明 |
| --- | --- |
| `attempts[].start_ms` | 各路相对首次拨号的起始毫秒数（未发起为 null） |
| `attempts[].dial` / `attempts[].handshake` | 各路拨号 / 握手结果（`ok`、`fail: …`、`cancelled`、`not_attempted`） |
| `winner_family` | 胜出地址族（`ipv6` / `ipv4` / null） |
| `registration` | 登记结果：`success` / `not_sent` / `unknown`（结果未知） |
| `server_received_total` | 样例端实收的本次登记次数（按 `run_id` 统计，验证只发一次） |
| `server_received_by_family` | 实收次数按地址族拆分 |

## 典型演练场景

| 场景 | 参数 | 预期 |
| --- | --- | --- |
| 正常 | 全默认 | IPv6 直通，IPv4 不发起，`success`，实收 1 次 |
| IPv6 握手慢 | `ipv6_handshake_delay_ms=800` | 250ms 处并行拨 IPv4，IPv4 胜出，IPv6 被取消 |
| IPv6 证书名称不符 | `ipv6_cert_mismatch=true` | IPv6 立即失败、立即拨 IPv4，IPv4 胜出 |
| 两路证书都不符 | 两个 `cert_mismatch=true` | `not_sent`，实收 0 次 |
| 胜出后断线 | `ipv6_handshake_delay_ms=800` + `ipv4_disconnect_after_receipt=true` | IPv4 胜出但无回执，`unknown`，实收 1 次，**不重发** |
| 两路握手都超窗 | 两路延时均 `3000` | 2s 校验窗口耗尽，`not_sent`，实收 0 次 |

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SAMPLE_PORT` | `9443` | 样例云端监听端口（两族同端口、独立套接字） |
| `V6_TARGET` / `V4_TARGET` | `::1` / `127.0.0.1` | 设备端拨号目标地址 |
| `BIND_V6` / `BIND_V4` | `::` / `0.0.0.0` | 样例云端绑定地址 |

> 若运行环境完全无 IPv6，IPv6 监听/拨号会立即失败，演练自动退化为
> 「IPv6 提前失败 → 立即拨 IPv4」路径，接口照常返回。
