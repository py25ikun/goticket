# gotickets 座位区域票价查询（纯协议实现）

从 `gotickets.com` 的 HAR 抓包还原出的**最短纯协议链路**：不启动浏览器、不执行对方 JS、
不需要 Akamai/Cloudflare 传感器环境，从事件页一直到「买 N 张票时各座位区域的价格区间」。

完整逆向分析与实测数据见 [ANALYSIS.md](ANALYSIS.md) 和 [TEST_RESULTS.md](TEST_RESULTS.md)。

---

## 1. 一句话结论

全站 203 条 HAR 请求里，真正承载票价数据的只有 **2 个接口 + 1 次本地计算**：

```
GET  /rest/events/issue-challenge?eventId={id}   ->  初始 JWT
本地  SHA-256(salt + n) == challenge              ->  botDetectionToken
POST /rest/events/{id}/listings                   ->  全部 listings + 场馆区域配置
```

“选购票数” **不是请求参数**：`listings` 一次返回全部在售票，前端按每条 listing 的
`validSplitQuantities` 在本地过滤。因此拿到一份快照后，1 张、2 张、N 张的视图都能
离线派生，不需要重复请求。

---

## 2. 文件清单

| 文件 | 作用 |
|---|---|
| `goticket.py` | 核心库：JWT 解码、PoW 求解、token 构造、 listings 请求、票数过滤、区域聚合、三种 transport |
| `example.py` | 最简演示：单票数查询 |
| `run_tlsfp_chain.py` | 完整链路测试：首页 → 订票页 → 挑战 → 快照 → 派生 1/2 张，保存 JSON |
| `test_offline.py` | **离线回归测试**：用 HAR 原始 JWT/token 样本校验协议还原，8 个用例 |
| `prices_q1.json` | 实测：买 1 张时的全部区域票价 |
| `prices_q2.json` | 实测：买 2 张时的全部区域票价 |
| `listings_snapshot.json` | 实测：一次 listings 的原始响应（15 条 listing） |
| `ANALYSIS.md` | 逆向分析：HAR 链路、JS chunk 还原、挑战算法、字段含义 |
| `TEST_RESULTS.md` | 测试结论：链路状态、1/2 张对比、关键发现与风险点 |

---

## 3. 依赖与安装

核心库只需要 Python 3.9+ 标准库。按 transport 选择：

```bash
# 方案 A：自建 tlsfp 指纹库（推荐，能过 Cloudflare HTML 层）
pip install -e D:/pythonProject/tlsfp/python
# 需 tlsfp-server.exe，默认从 tlsfp/bin/ 自动查找

# 方案 B：curl_cffi（pip install curl_cffi）
# 方案 C：requests（pip install requests）
```

本项目核心逻辑（挑战求解、token 构造、聚合）**不依赖任何第三方库**，
只有发网络请求时才需要 A/B/C 之一。

---

## 4. 快速开始

### 4.1 最简查询（默认 curl_cffi transport）

```python
from goticket import GoticketClient

EVENT_URL = (
    "https://gotickets.com/tickets/1835677/"
    "new-york-city-ballet-george-balanchine-s-the-nutcracker-tickets/"
    "david-h-koch-theater-new-york-ny-12-19-2026"
)

with GoticketClient() as client:
    result = client.get_section_prices(EVENT_URL, quantity=2)
    for section in result.sections:
        print(section.section, section.all_in_price_min, section.all_in_price_max)
```

### 4.2 用自建 tlsfp 指纹库跑完整链路

```python
with GoticketClient(use_tlsfp=True, fingerprint="edge158") as client:
    client.home()                       # ① 首页（可选，仅建会话）
    client.event_page(EVENT_URL)        # ② 订票页（可选）
    payload = client.get_listings_raw(EVENT_URL)   # ③ 挑战 + listings
```

### 4.3 同一快照派生多个票数（推荐）

```python
from goticket import build_ticket_prices

payload = client.get_listings_raw(EVENT_URL)   # 只请求一次
q1 = build_ticket_prices(payload, EVENT_URL, quantity=1)
q2 = build_ticket_prices(payload, EVENT_URL, quantity=2)
```

这样做的原因：现货是实时变动的；分两次请求会引入「两次之间库存变化」这个不可控变量，
导致无法判断差异究竟来自票数还是来自库存。详见 [ANALYSIS.md](ANALYSIS.md) 第 6 节。

---

## 5. 挑战（bot detection）原理

### 5.1 服务端下发什么

`GET /rest/events/issue-challenge?eventId=1835677` 返回一个 JWT，payload 解出：

```json
{
  "sub": "bot-detection",
  "challenge": "127c26f8d7fc995ba1de4761137f54bdbbe066e197ab5c90d0e25ac35837ae6f",
  "salt": "2404be0de9a61ecd9d2bf30f9132556f",
  "signature": "f7f700bd...",
  "algorithm": "SHA-256",
  "maxNumber": 150000,
  "nonce": "b5d14614-b61c-49c2-9a11-11c199edbfc9",
  "timestamp": "1797665833533",
  "expiresAt": 1797665863533,
  "eventId": "1835677"
}
```

JWT 只是把参数打包下发，本地**不验签**。

### 5.2 浏览器做什么

前端 chunk `1wyeqz7bq1v5o.js` 里的逻辑等价于：

```javascript
for (let h = 0; h <= maxNumber; h++) {
    const digest = await crypto.subtle.digest(
        algorithm.toUpperCase(), new TextEncoder().encode(salt + h));
    if (hex(digest) === challenge) {
        return { number: h, took: Date.now() - start };
    }
}
return btoa(JSON.stringify({
    detectionResults: JSON.stringify({ number: h, took: ... }),
    initialJWT: jwt
}));
```

这是一个**工作量证明**：找整数 `n` 使 `sha256(salt + n)` 等于目标哈希。
不是签名、不是加密、不需要浏览器环境，用 `hashlib` 直接算即可。

HAR 样本：`maxNumber=150000`，浏览器算出 `n=138477`，本地纯算复现同一个数，耗时约 0.1 秒。

### 5.3 为什么不用补环境

finnair 项目的 Akamai 传感器依赖 canvas/WebGL/字体指纹，必须补 JS 环境；
gotickets 的挑战是服务端下发 `challenge/salt` 的标准 WebCrypto PoW，
没有渲染级指纹采集，所以 **iv8 / Node 环境全部不需要**，纯算最快最稳。

### 5.4 token 结构（双层 JSON）

```
botDetectionToken = base64(
    '{"detectionResults":"{\\"number\\":138477,\\"took\\":829}",'
    '"initialJWT":"<原始 JWT>"}'
)
```

`detectionResults` 是 JSON **字符串**而非对象，必须 `json.dumps` 两次；
外层 `initialJWT` 原样回传，`took` 只是耗时统计，服务端不校验具体值。

---

## 6. 票数与区域聚合

| 字段 | 含义 |
|---|---|
| `displayPrice` | 票面价 |
| `serviceFee` | 服务费 |
| `allInPrice` | 含税总价 = displayPrice + serviceFee，页面显示 "Prices include all fees" |
| `validSplitQuantities` | 该 listing 允许的购买张数（服务端下发，本地据此过滤） |
| `sectionId` | 座位区域 ID；`venueConfiguration.sections` 给出规范名 |
| `section` | listing 自己的区域名，可能大小写不同或带子区名（如 SECOND RING CENTER） |

聚合按 `sectionId` 分组，输出该区域在指定票数下的 `display/allIn` 价格区间、
可用 listing 数、最便宜的 listing id/row。原始区域名保存在 `section_names` 字段里，
避免规范化时丢信息。

---

## 7. Transport 对比（实测）

| Transport | 首页 HTML | REST 挑战/票价 |
|---|---|---|
| `tlsfp:edge158`（自建指纹库） | **200**（142 KB） | 200 |
| `curl_cffi:chrome` | 403 | 200 |
| `requests` | 403 | 200 |

Cloudflare 的 HTML 层看 TLS 指纹；REST 接口只做应用层 PoW，不挑 transport。
需要完整链路（含首页/订票页）时用 tlsfp，只取票价数据时三者皆可。

tlsfp 响应默认带 `Content-Encoding: br`，适配器显式发送 `Accept-Encoding: identity`
绕开解压依赖。

---

## 8. 测试

```bash
# 离线回归（无需网络，8 个用例，约 0.1s）
python -m unittest test_offline -v

# 完整链路（需网络 + tlsfp）
python run_tlsfp_chain.py

# 最简演示（需网络）
python example.py
```

`test_offline.py` 使用 HAR 里提取的原始 JWT 与 token 作为固定样本，
验证：JWT 解码 → PoW 解出 138477 → token 结构 → 票数过滤 → 区域聚合。
每次改动核心库都建议先跑它。

---

## 9. 注意事项

- `listings_snapshot.json` / `prices_q*.json` 是 **2026-12-19** 的实测快照，
  演出当天库存实时变化，重跑脚本会覆盖它们，数值大概率不同。
- JWT 有 `expiresAt`（样本中约 5 分钟），但每次请求都重新 `issue-challenge`，
  不会用到过期 token。
- 只做票价读取，不涉及下单/支付。
- 样本事件：`1835677`，New York City Ballet - George Balanchine's The Nutcracker，
  2026-12-19 14:00，David H. Koch Theater。
