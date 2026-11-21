# 设备首次登记双栈竞速演练（SNI 虚拟主机路由）

设备首次登记时，IPv6 可能已连上 TCP、TLS 握手却迟迟未完成。本演练按
Happy-Eyeballs 思路实现设备端登记逻辑，并用 FastAPI 提供本地样例云端。
样例云端在**同一个双栈监听**上按 **TLS SNI** 选择证书与登记处理器，
支持在同一端口上发布多个服务名，并为每个服务名分别声明 IPv4 / IPv6
可用性。

设备端规则：

1. 先拨 **IPv6**；
2. **250ms** 内 IPv6 未通过 TLS 身份校验 → 并行发起 **IPv4** 拨号；
3. IPv6 **提前失败** → 立即拨 IPv4；
4. 自首次拨号起至多等 **2s**，只用**首条通过校验**的连接发**一次**登记
   POST，取消其余尝试、关闭未选中的连接；
5. 两路都未通过校验 → **不发送**登记；
6. 收到完整回执前断线，或开始发送起 **2s** 仍无完整回执 → **结果未知**，
   绝不换路重发。

SNI 与证书校验均使用**本次选择的服务名**；登记请求的 HTTP `Host`
必须与该服务名一致。样例端只接受 `Host` 与 SNI 一致的请求，不一致的
请求返回 `421`，且**不计入**实收次数。

拨号使用真实 IPv4（`AF_INET`）/ IPv6（`AF_INET6`）套接字；样例云端与
设备端同进程，TLS 证书在启动时现场生成（自签 CA，按服务名签发服务器
证书，另备一张名称不符的证书用于故障注入）。设备端强制证书链与主机名
校验。

## 启动

### Docker Compose（推荐）

```bash
docker compose up --build
```

打开 <http://localhost:8000/docs>。

### 本地

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## 使用流程（/docs）

1. 先 `POST /routes` **原子提交**完整路由表（至少两个服务名，各自的
   `ipv4` / `ipv6` 可用性）。任意一项校验失败时整次提交被拒绝，路由
   **版本号不变**。
2. 再 `POST /register`，用 `service_name` 选择要登记的服务名。

启动时有一份种子路由（第 1 版）：`device-reg.example.com` 与
`fleet-reg.example.com`，均双栈可用。`POST /routes` 会整体替换它。

### POST /routes

```json
{
  "services": [
    {"service_name": "device-reg.example.com", "ipv4": true,  "ipv6": true},
    {"service_name": "fleet-reg.example.com",  "ipv4": true,  "ipv6": false}
  ]
}
```

返回新快照：

```json
{
  "route_version": 2,
  "generation": 2,
  "services": [
    {"service_name": "device-reg.example.com", "ipv4": true, "ipv6": true},
    {"service_name": "fleet-reg.example.com",  "ipv4": true, "ipv6": false}
  ]
}
```

校验规则：服务名必须是完整主机名（大小写与末尾点会归一化）、不得重复；
`ipv4` / `ipv6` 必须是布尔值；至少一项、最多 8 项。校验失败返回 `422`，
响应中带当前未变化的 `route_version`。

`GET /routes` 查看当前版本与内容。

### POST /register

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `service_name` | 路由表中字典序第一个 | 本次选择的服务名（SNI 与 Host） |
| `device_id` | `dev-0001` | 设备编号 |
| `ipv6_handshake_delay_ms` | 0 | IPv6 样例端 TLS 握手延时（毫秒） |
| `ipv4_handshake_delay_ms` | 0 | IPv4 样例端 TLS 握手延时（毫秒） |
| `ipv6_cert_mismatch` | false | IPv6 样例端使用名称不符的证书 |
| `ipv4_cert_mismatch` | false | IPv4 样例端使用名称不符的证书 |
| `ipv6_disconnect_after_receipt` | false | IPv6 样例端收齐登记后断开（不回执） |
| `ipv4_disconnect_after_receipt` | false | IPv4 样例端收齐登记后断开（不回执） |
| `host_header_override` | null | 故障注入：故意让 HTTP Host 与 SNI 不一致 |

未在路由表中发布的服务名返回 `404`，不会发起拨号。

## 返回字段

| 字段 | 说明 |
| --- | --- |
| `service_name` / `available_families` | 本次选择的服务名与该版本声明的可用地址族 |
| `attempts[].start_ms` | 各路相对首次拨号的起始毫秒数（未发起为 null） |
| `attempts[].available` | 该族在此路由版本中是否可用（不可用则不拨号） |
| `attempts[].dial` / `attempts[].handshake` | 拨号 / 握手结果（`ok`、`fail: …`、`cancelled`、`not_attempted`） |
| `winner_family` | 胜出地址族（`ipv6` / `ipv4` / null） |
| `registration` | `success` / `rejected` / `not_sent` / `unknown` |
| `route_version` / `route_generation` | 回执中的路由版本（**握手开始时**固定的快照） |
| `served_service` | 回执中样例端声明的**实际服务** |
| `server_received_total` | 样例端实收的本次登记次数（按 `run_id` 统计，验证只发一次） |
| `server_received_by_family` | 实收次数按地址族拆分（`{"ipv4": n, "ipv6": m}`） |
| `server_rejected_this_run` | 本次被拒绝、未计入实收的请求及原因 |
| `route_version_at_request` | `/register` 请求进入时读取到的路由版本 |

当登记被样例端拒绝（HTTP 4xx，例如 Host 与 SNI 不一致）时，
`registration` 为 `rejected`，实收次数为 0。

## 路由版本语义

- 每次成功的 `POST /routes` 生成一个新的单调递增版本号与不可变快照。
- 连接在**开始处理（即握手开始）时**固定快照；发布新路由后，正在握手
  的连接继续使用旧版本选择证书、判定可用性并登记，**下一次握手**才读取
  新版本。
- 提交校验未通过时，版本号与现有路由都不变。

## 典型演练场景

| 场景 | 参数 | 预期 |
| --- | --- | --- |
| 正常 | 全默认 | IPv6 直通，IPv4 不发起，`success`，实收 1 次 |
| 选择另一个服务名 | `service_name=fleet-reg.example.com` | 该服务名自己的证书，`served_service` 与之一致 |
| 服务仅 IPv4 | `POST /routes` 设 `ipv6=false` | 不拨 IPv6，IPv4 直通，实收 1 次 |
| 服务两族都不可用 | 两项都 `false` | `not_sent`，两路都不拨号，实收 0 次 |
| IPv6 握手慢 | `ipv6_handshake_delay_ms=800` | 250ms 处并行拨 IPv4，IPv4 胜出，IPv6 被取消 |
| IPv6 证书名称不符 | `ipv6_cert_mismatch=true` | IPv6 立即失败、立即拨 IPv4，IPv4 胜出 |
| 两路证书都不符 | 两个 `cert_mismatch=true` | `not_sent`，实收 0 次 |
| 胜出后断线 | `ipv6_handshake_delay_ms=800` + `ipv4_disconnect_after_receipt=true` | IPv4 胜出但无回执，`unknown`，实收 1 次，**不重发** |
| Host 与 SNI 不一致 | `host_header_override=other.example.com` | 样例端 `421`，`rejected`，实收 0 次 |
| 两路握手都超窗 | 两路延时均 `3000` | 2s 校验窗口耗尽，`not_sent`，实收 0 次 |

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SAMPLE_PORT` | `9443` | 样例云端双栈监听端口（IPv4/IPv6 同一套接字） |
| `V6_TARGET` / `V4_TARGET` | `::1` / `127.0.0.1` | 设备端拨号目标地址 |
| `BIND_V6` / `BIND_V4` | `::` / `0.0.0.0` | 样例云端绑定地址（双栈绑定失败时按族分别监听） |

> 若运行环境完全无 IPv6，IPv6 监听/拨号会立即失败，演练自动退化为
> 「IPv6 提前失败 → 立即拨 IPv4」路径，接口照常返回。

## 自测

```bash
python3 -m tests.selftest
```

直接启动样例云端，用原始 TLS 套接字核对：同端口双栈监听上的 SNI 证书
选择、按服务名/地址族的可用性、Host 与 SNI 一致性拒绝且不计入、在途
握手固定旧版本、提交校验失败版本号不变。

## 项目结构

```
app/certs.py         演练 CA，按服务名签发证书
app/routes.py        带版本快照的路由表（原子提交）
app/sample_server.py 同端口双栈监听 + SNI 证书/处理器选择
app/client.py        设备端 Happy-Eyeballs 竞速与一次性登记
app/main.py          FastAPI：POST /routes、POST /register 等
tests/selftest.py    端到端自测
```
