# 测试结论

> 测试时间：2026-12-19 16:16–16:35 GMT+8
>
> 环境：Windows / Python 3.13.12 / tlsfp edge158 / curl_cffi / requests
>
> 事件：`1835677` — New York City Ballet - George Balanchine's The Nutcracker
>
> 演出时间：2026-12-19 14:00，David H. Koch Theater, New York

---

## 1. 测试总览

| 测试项 | 结果 | 说明 |
|---|---|---|
| 离线回归 `python -m unittest test_offline -v` | ✅ 8/8 通过，0.1s | 不联网，用 HAR 原始样本校验 |
| 自建 tlsfp 完整链路 `python run_tlsfp_chain.py` | ✅ 全 200 | 首页 → 订票页 → 挑战 → 票价 |
| curl_cffi transport | ✅ 票价 200，首页 403 | REST 可用 |
| requests transport | ✅ 票价 200，首页 403 | REST 可用 |
| HAR 挑战样本复现 | ✅ `n=138477` 一致 | 纯 hashlib |

---

## 2. 离线回归用例明细

```
test_01_decode_jwt_payload ............ ok   JWT payload 五个字段全对
test_02_solve_challenge_matches_browser ok   纯算解出 138477
test_03_build_bot_token_structure ..... ok   双层 JSON + base64 结构一致
test_04_unsupported_algorithm ......... ok   非法算法正确报错
test_extract_event_id ................. ok   URL/数字/query 三种输入
test_aggregate_quantity_filter ........ ok   1/2/4 张过滤边界
test_aggregate_price_ranges ........... ok   区间/规范名/最便宜 listing
test_snapshot_counts .................. ok   真实快照 15→9/13 条
```

固定样本来自 HAR：

- JWT challenge：`127c26f8d7fc995ba1de4761137f54bdbbe066e197ab5c90d0e25ac35837ae6f`
- salt：`2404be0de9a61ecd9d2bf30f9132556f`
- maxNumber：`150000`
- 浏览器解出的 `number`：`138477`，`took`：`829`
- botDetectionToken 长度：888 字节

---

## 3. 完整链路状态（tlsfp edge158）

```
① 首页          HTTP 200   body=142,069 bytes
② 订票页        HTTP 200   body=87,334 bytes
③ 挑战+票价      HTTP 200   raw_listings=15
④ 派生 1 张      4 个区域 / 9 条 listing
⑤ 派生 2 张      4 个区域 / 13 条 listing
```

注意 ③ 只有**一次** challenge 请求和**一次** listings 请求；1 张和 2 张是同一份
快照的本地过滤结果。原始响应保存在 `listings_snapshot.json`（20,220 字节）。

---

## 4. 票价实测结果

### 4.1 买 1 张（9 条可用 listing，4 个区域）

| sectionId | 区域 | listing 数 | 票面价区间 | 全包价区间 |
|---:|---|---:|---:|---:|
| 1852948 | Fourth Ring | 2 | 229–586 | **252–644** |
| 1852946 | Second Ring | 2 | 340–1065 | 374–1171 |
| 1852944 | Orchestra | 4 | 377–961 | 415–1057 |
| 1852947 | Third Ring | 1 | 799–799 | 878–878 |

全网最低：**252 USD** @ Fourth Ring，listing `8186710601`，row C。

### 4.2 买 2 张（13 条可用 listing，4 个区域）

| sectionId | 区域 | listing 数 | 票面价区间 | 全包价区间 |
|---:|---|---:|---:|---:|
| 1852944 | Orchestra | 7 | 340–961 | **374–1057** |
| 1852946 | Second Ring | 3 | 340–1065 | 374–1171 |
| 1852947 | Third Ring | 2 | 343–799 | 377–878 |
| 1852948 | Fourth Ring | 1 | 586–586 | 644–644 |

全网最低：**374 USD** @ Orchestra，listing `8134420982`，row U。

---

## 5. 1 张 vs 2 张对比分析

| 指标 | 1 张 | 2 张 | 变化 |
|---|---:|---:|---:|
| 可用 listing | 9 | 13 | +4 |
| 覆盖区域 | 4 | 4 | 不变 |
| 全网最低全包价 | 252 | 374 | **+122（+48%）** |

### 共同区域最低价变化

| 区域 | 1 张 | 2 张 | 差额 | 原因 |
|---|---:|---:|---:|---|
| Orchestra | 415 | 374 | **−41** | 出现 2 张专用低价 listing（340/374、396/436、430/473） |
| Second Ring | 374 | 374 | 0 | 同一条 listing 两种票数都支持 |
| Third Ring | 878 | 377 | **−501** | 出现 2 张专用的 `THIRD RING CENTER` 343/377 |
| Fourth Ring | 252 | 644 | **+392** | 252 那条只允许买 1 张，2 张时只剩 586/644 |

### 关键发现

1. **2 张的 listing 反而更多（13 > 9）**：raw 15 条中有 5 条
   `validSplitQuantities` 含 2 不含 1，1 条只含 3。这是服务端按票务规则下发的，
   不是客户端计算的结果。
2. **最低价上涨 48% 是结构性现象**：不是「买两张单价更贵」，而是
   1 张池里那条 252 的票根本不允许拆成 2 张买；2 张池里有自己的低价票（Orchestra 374），
   只是恰好比 252 高很多。
3. **部分区域 2 张反而更便宜**：Third Ring 从 878 降到 377，Orchestra 从 415 降到 374，
   因为对应区域出现了仅支持 2 张的新 listing。所以「多买一定更贵」不成立。
4. **服务费约 10%**：`allInPrice ≈ displayPrice × 1.1`（229→252、340→374、586→644），
   与页面提示 “Prices include all fees” 一致。
5. **区域名不统一**：同一 `sectionId` 下存在大小写和子区名混用
   （`FOURTH RING` / `Fourth Ring`、`SECOND RING CENTER`），实现用规范名展示、
   原始名保留在 `section_names`，避免信息丢失。

---

## 6. 稳定性与风险点

| 项 | 结论 |
|---|---|
| JWT 有效期 | 样本 `expiresAt` 约 5 分钟后；实现每次重新 `issue-challenge`，不受影响 |
| 挑战上限 | 样本 `maxNumber=150000`，本地约 0.1s；前端上限 1e6，Python 也同 |
| 库存漂移 | 现货实时变化，`prices_q*.json` 只是某一时刻快照，重跑会覆盖 |
| 快照方法 | 两次独立请求拿到的集合实测恰好一致，但方法论上仍应固定快照 |
| HTML 层 | 当前 IP 下 requests/curl_cffi 首页 403；tlsfp edge158 可过 |
| 下单流程 | 未涉及；本实现只读取票价，不创建订单 |

---

## 7. 复现命令

```bash
cd D:/pythonProject/gotickets

# 1) 离线回归（无网络）
python -m unittest test_offline -v

# 2) 完整链路（需 tlsfp）
python run_tlsfp_chain.py

# 3) 最简演示
python example.py
```
