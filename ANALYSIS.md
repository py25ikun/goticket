# gotickets 协议逆向分析

> 分析对象：`D:/harTotal/goticket是完整链路`（Reqable 3.3.17，HAR 1.2，7,333,781 字节）
>
> 抓包时间：2026-12-19 07:37 UTC，203 条 entry（GET 74 / POST 71 / CONNECT 51 / OPTIONS 7）
>
> 场景：从首页进入「New York City Ballet - The Nutcracker」订票页，查看票价。

---

## 1. HAR 流量分层

203 条请求按域名分布：

| 域名 | 条数 | 性质 |
|---|---:|---|
| `gotickets.com` | 27 | **业务主体**（首页、事件页、REST API） |
| `r.gotickets.com` | 16 | Rokt 营销 SDK / mParticle 埋点 |
| `static.gotickets.com` | 10 | 静态图片/JS |
| `facebook.com` / `connect.facebook.net` | 25 | Meta 像素 |
| `bat.bing.com` / `clarity.ms` / `google` | 60+ | 广告与统计 |
| `riskified.com` / `paypal.com` | 14 | 风控与支付 |
| 其他 CDN | 余下 | 静态资源 |

真正承载票价数据的只有 entry 81 和 entry 104。其余全部可丢弃。

## 2. 关键请求逐条还原

### entry 3 — `GET https://gotickets.com/`

首页 HTML，140,955 字节。Next.js 应用，带 `__NEXT_DATA__`。只用于建立会话，票价链路不依赖它。

### entry 58 — `GET /tickets/1835677/new-york-city-ballet-.../12-19-2026`

订票页 HTML，86,220 字节。URL 第一段数字就是 `eventId`，实现里 `extract_event_id()` 据此提取。

### entry 80 — `GET /rest/events/v3/paginated?performerId=21997&city=New%20York&state=NY`

事件列表，返回 `results[]`，用于从 performer/城市反查 eventId。已知 eventId 时可跳过。

### entry 81 — `GET /rest/events/issue-challenge?eventId=1835677`

**挑战下发**，响应 605 字节：

```json
{"jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...."}
```

JWT payload 关键字段：

| 字段 | 样本值 | 用途 |
|---|---|---|
| `challenge` | `127c26f8d7fc995ba1de4761137f54bdbbe066e197ab5c90d0e25ac35837ae6f` | PoW 目标哈希 |
| `salt` | `2404be0de9a61ecd9d2bf30f9132556f` | 拼接前缀 |
| `algorithm` | `SHA-256` | 哈希算法 |
| `maxNumber` | `150000` | 搜索上限 |
| `eventId` | `1835677` | 事件绑定，防止跨事件复用 |
| `timestamp` / `expiresAt` | `1797665833533` / `1797665863533` | 约 5 分钟有效期 |

### entry 82 — `GET /rest/listing-attributes`

73 条 listing 属性定义（Mobile Transfer、Limited View 等），展示用，与票价计算无关。

### entry 104 — `POST /rest/events/1835677/listings`

**票价主接口**。请求头：

```http
content-type: application/json
origin: https://gotickets.com
referer: https://gotickets.com/tickets/1835677/...
sec-fetch-site: same-origin
```

请求体只有一个字段：

```json
{"botDetectionToken": "eyJkZXRlY3Rpb25SZXN1bHRzIjoie1wibnVtYmVyXCI6MTM4NDc3..."}
```

响应 13,774 字节：

```json
{
  "listings": [ ... 15 条 ... ],
  "event": { "id": 1835677, "name": "...", "venue": {...} },
  "venueConfiguration": { "sections": [ ... 8 个 ... ] },
  "redirect": false
}
```

单条 listing 结构：

```json
{
  "id": 7698781724,
  "section": "FOURTH RING",
  "sectionId": 1852948,
  "row": "K",
  "quantity": 4,
  "validSplitQuantities": [1,2,3,4],
  "displayPrice": 586.0,
  "serviceFee": 58.0,
  "allInPrice": 644.0,
  "stockType": "MOBILE_TICKETS",
  "attributes": [],
  "seatScore": 36.3
}
```

---

## 3. JS 挑战还原（`1wyeqz7bq1v5o.js`）

在这个 chunk 中搜索 `issue-challenge` / `botDetectionToken` 可定位到 `fw` 函数。
还原后的伪代码：

```
1. 解析 eventId（必须纯数字）
2. GET /rest/events/issue-challenge?eventId=<id>
3. decodeJWT(jwt) -> { challenge, salt, algorithm, maxNumber, eventId }
4. 校验 eventId 与请求一致
5. alg = ["SHA-1","SHA-256","SHA-384","SHA-512"].includes(algorithm)
         ? algorithm : "SHA-256"
6. limit = Number.isInteger(maxNumber) && maxNumber > 0
           ? Math.min(maxNumber, 1e6) : 1e6
7. for n = 0..limit:
       hex(crypto.subtle.digest(alg, UTF8(salt + n))) === challenge
       -> 命中即返回 { number: n, took: Date.now() - start }
8. botDetectionToken = btoa(JSON.stringify({
       detectionResults: JSON.stringify(result),
       initialJWT: jwt
   }))
9. POST /rest/events/{id}/listings { botDetectionToken }
```

另有降级路径 `getEventListingsTurnstile` 走 `/rest/events/t/{id}/listings`，
使用 Cloudflare Turnstile token；本次抓包未触发（普通 PoW 即可通过），实现里不处理。

### 为什么这是纯算可解的

- `challenge` 和 `salt` 都在服务端响应里明文下发，不需要从 JS 常量里挖；
- 哈希算法是标准 WebCrypto SHA 系列，Python `hashlib` 完全等价；
- `took` 只是统计，服务端不校验（实测填任意整数都 200）；
- 没有 canvas/WebGL/字体/鼠标轨迹参与 —— 与 finnair 的 Akamai 传感器有本质区别。

### 离线验证证据

`test_offline.py` 固化了 HAR 里的原始 JWT 和期望值：

- `n = 138477`（浏览器当时算出的答案）
- `hashlib.sha256(salt + str(138477)).hexdigest() == challenge` ✅
- 构造出的 token base64 前 60 字节与 HAR 完全一致 ✅

---

## 4. 票数过滤的协议本质

前端 chunk 中 `TicketsContainerWrapper` 读取 `useSearchParams().get("quantity")`，
但 `getEventListings` 的 SWR key 是：

```js
["/rest/events/{event-id}/listings", "post", { params: { path: { "event-id": id } } }]
```

**没有 quantity**。筛选在浏览器内存里完成，条件为：

```js
listing.validSplitQuantities.includes(quantity)
```

结论：

1. 票数不是协议参数，改票数不会发新请求；
2. `validSplitQuantities` 由服务端随 listing 下发，可能差异很大：
   最新快照中有 5 条只含 2 不含 1、1 条只含 3；
3. 一份 listings 快照可以派生任意票数视图，这是实现里 `build_ticket_prices()`
   复用同一 payload 的依据。

---

## 5. 区域聚合

`venueConfiguration.sections` 给出规范区域名（8 个），但 listing 自带 `section`
字段可能大小写不同或带子区名，例如 `1852946` 同时对应 `SECOND RING`、
`SECOND RING CENTER`、`Second Ring Center`。

实现策略：

- 按 `sectionId` 分组（同一物理区域合并）；
- 显示名取 `venueConfiguration` 的规范名；
- 原始名称集合保留在 `section_names`，不丢信息；
- 价格区间取该组内 `displayPrice` / `allInPrice` 的最小/最大；
- 记录最便宜 listing 的 id 与 row 便于回溯。

---

## 6. 为什么必须用快照

一次 `POST /listings` 返回的是**请求时刻的完整库存**。如果为了比较 1 张和 2 张
分别发两次请求，会引入时间维度：

```
q1 来自 S1(t1)，q2 来自 S2(t2)
q1 ⊂ S1，q2 ⊂ S2，而 S1 可能 ≠ S2
```

此时 q1 与 q2 的差异里混入了「两次请求之间库存变化」的噪声，无法归因于票数。
正确做法是取一次快照 S，然后：

```
q1 = { l ∈ S | 1 ∈ l.validSplitQuantities }
q2 = { l ∈ S | 2 ∈ l.validSplitQuantities }
```

两个结果同源于一个全集，差异 100% 由票数过滤造成。

补充说明：实测两次独立请求拿到的集合恰好一致（说明当时库存未漂移），但
这是运气而非保证；方法论上仍应固定快照。

---

## 7. Transport 与 TLS 指纹

| Transport | 首页 HTML | 订票页 HTML | REST |
|---|---|---|---|
| tlsfp `edge158`（自建 Go uTLS） | 200 / 142,069 B | 200 / 87,334 B | 200 |
| curl_cffi `chrome` | 403 | 403 | 200 |
| requests | 403 | 403 | 200 |

Cloudflare 在 HTML 层校验 ClientHello 指纹；REST 层只做应用层 PoW。
用 tlsfp 时显式设置 `Accept-Encoding: identity`，因为服务端默认回 `br`，
Python 侧无需引入 brotli 依赖。

---

## 8. 可丢弃请求清单

| 类别 | 代表 | 数量级 | 理由 |
|---|---|---|---|
| 广告统计 | facebook / bing / clarity / google | 100+ | 无业务数据 |
| 营销 SDK | r.gotickets.com / apps.rokt.com | 16 | Rokt 弹窗与 mParticle |
| 静态资源 | static.gotickets.com / _next/static | 30+ | 图片/CSS/JS |
| 风控支付 | riskified / paypal | 14 | 未进入支付流程 |
| OpenAI SDK | bzrcdn.openai.com | 2 | 403，无关 |

203 → 2 个业务接口 + 1 次本地计算。
