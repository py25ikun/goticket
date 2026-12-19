"""
Gotickets 座位区域票价查询 —— Python 纯协议最短链路实现。

HAR 来源：D:/harTotal/goticket是完整链路（Reqable 3.3.17，203 条请求）

从 HAR 还原出的最短链路只有 3 个网络请求（首页/事件页可省略）：

    ① GET  https://gotickets.com/rest/events/issue-challenge?eventId={event_id}
           -> 返回初始 JWT，payload 内含 challenge / salt / algorithm / maxNumber

    ② 本地纯算 JS 挑战（对应前端 chunk 1wyeqz7bq1v5o.js 的 fw/solve 逻辑）：
           查找 n ∈ [0, maxNumber]，使 hash(algorithm, salt + n) == challenge
           -> 生成 botDetectionToken = base64(JSON.stringify({
                  detectionResults: JSON.stringify({number: n, took: ms}),
                  initialJWT: jwt
              }))

    ③ POST https://gotickets.com/rest/events/{event_id}/listings
           body: {"botDetectionToken": "..."}
           -> 返回 listings / event / venueConfiguration

“选择购买票数”在前端只是用 URL ?quantity= 对 listings 做本地过滤
（validSplitQuantities 包含所选票数即可），不会触发新的网络请求。
本模块把这个过滤与座位区域聚合直接做在协议结果上。

与 finnair 的 Akamai 补环境不同：Gotickets 的挑战是标准 WebCrypto SHA 系列
工作量证明，challenge/salt 由服务端下发，不需要 iv8、不需要 canvas/字体指纹，
纯 hashlib 即可复现，速度比 JS 环境执行快两个数量级。
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import time
import zlib
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

BASE_URL = "https://gotickets.com"

UA_EDGE_159 = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0"
)

CHUNK_UA = '"Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'

# ---------------------------------------------------------------------------
# HAR 原始样本（Reqable 抓包 2026-12-19 07:37 UTC，用于离线回归测试）
#
# 来源：D:/harTotal/goticket是完整链路
#   - entry[81] GET  /rest/events/issue-challenge?eventId=1835677 -> jwt
#   - entry[104] POST /rest/events/1835677/listings 的 botDetectionToken
#
# 这些常量让 test_offline.py 在没有网络的情况下也能验证：
#   decode_jwt_payload / solve_challenge / build_bot_detection_token 与原站一致。
# ---------------------------------------------------------------------------

HAR_SAMPLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJib3QtZGV0ZWN0aW9uIiwiY2hhbGxlbmdlIjoiMTI3YzI2ZjhkN2ZjOTk1YmExZGU0NzYxMTM3ZjU0YmRiYmUwNjZlMTk3YWI1YzkwZDBlMjVhYzM1ODM3YWU2ZiIsInNhbHQiOiIyNDA0YmUwZGU5YTYxZWNkOWQyYmYzMGY5MTMyNTU2ZiIsInNpZ25hdHVyZSI6ImY3ZjcwMGJkYTRjZTEzNThkNDZkOTZmN2RmNjNhMTAxNDdjYjBmZDViY2FlNmQwNmJkMGIwMWM4OWE0ZmFkNTAiLCJhbGdvcml0aG0iOiJTSEEtMjU2IiwibWF4TnVtYmVyIjoxNTAwMDAsIm5vbmNlIjoiYjVkMTQ2MTQtYjYxYy00OWMyLTlhMTEtMTFjMTk5ZWRiZmM5IiwidGltZXN0YW1wIjoiMTc5NzY2NTgzMzUzMyIsImV4cGlyZXNBdCI6MTc5NzY2NTg2MzUzMywiZXZlbnRJZCI6IjE4MzU2NzcifQ."
    "N_FzL4PnR0A5FcunTHy-5Sz64EvtGvcJmuy012mZQas"
)

HAR_SAMPLE_EXPECTED = {
    # JWT payload 解出的挑战参数
    "challenge": "127c26f8d7fc995ba1de4761137f54bdbbe066e197ab5c90d0e25ac35837ae6f",
    "salt": "2404be0de9a61ecd9d2bf30f9132556f",
    "algorithm": "SHA-256",
    "maxNumber": 150000,
    "eventId": "1835677",
    # 浏览器实际解出的工作量证明答案（entry[104] 的 detectionResults）
    "detection_number": 138477,
    "detection_took_ms": 829,
    # botDetectionToken base64 解码后的结构（took 是耗时，不参与校验）
    "token_head": "eyJkZXRlY3Rpb25SZXN1bHRzIjoie1wibnVtYmVyXCI6MTM4NDc3LFwidG9v",
}


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def decode_jwt_payload(jwt: str) -> Dict[str, Any]:
    """解 JWT payload（不验签，payload 由服务端明文下发）。"""
    parts = jwt.split(".")
    if len(parts) < 2:
        raise ValueError("invalid JWT: missing payload segment")
    seg = parts[1]
    seg += "=" * (-len(seg) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise ValueError(f"invalid JWT payload: {exc}") from exc


def extract_event_id(value: Any) -> str:
    """从 eventId / 事件页 URL / 事件页 HTML 中提取数字事件 ID。"""
    text = str(value).strip()

    if text.isdigit():
        return text

    m = re.search(r"/tickets/(\d+)", text)
    if m:
        return m.group(1)

    query = parse_qs(urlparse(text).query)
    for key in ("eventId", "event_id", "event-id"):
        if query.get(key):
            return query[key][0]

    m = re.search(r'["\']?eventId["\']?\s*[:=]\s*["\']?(\d+)', text)
    if m:
        return m.group(1)

    raise ValueError(f"cannot extract eventId from: {text!r}")


def solve_challenge(jwt: str, *, max_attempts: Optional[int] = None) -> Dict[str, int]:
    """纯算还原前端 bot challenge（工作量证明）。

    逆向来源：gotickets.com/_next/static/immutable/chunks/1wyeqz7bq1v5o.js
    中 getEventListings 的 fw 函数，原逻辑（minify 后变量名已还原为可读形式）：

        const { challenge, salt, algorithm, maxNumber } = decodeJWT(issueJWT);
        const alg = allowedAlgorithms.has(algorithm) ? algorithm : "SHA-256";
        const limit = Number.isInteger(maxNumber) && maxNumber > 0
            ? Math.min(maxNumber, 1e6) : 1e6;
        for (let h = 0; h <= limit; h++) {
            const digest = await crypto.subtle.digest(
                alg.toUpperCase(), new TextEncoder().encode(salt + h));
            if (hex(digest) === challenge) return { number: h, took: Date.now() - start };
        }

    要点：
      1. 不是加密签名，是「找使哈希等于目标值的整数」——纯算可解，无需浏览器；
      2. 拼接顺序是 salt + n（字符串），不是 n + salt；
      3. digest 输出为十六进制小写字符串，与 JWT 里的 challenge 直接比较；
      4. algorithm 白名单 SHA-1/SHA-256/SHA-384/SHA-512，缺省 SHA-256；
      5. maxNumber 前端也会被压到 1e6，避免服务端下发超大值卡死页面；
      6. took 只是浏览器上报的耗时统计，服务端不在意具体数值（实测任意值均通过）。

    实测：HAR 样本 maxNumber=150000，n=138477，本地 hashlib 求解约 0.1 秒。
    """
    payload = decode_jwt_payload(jwt)
    challenge = str(payload.get("challenge") or "").lower()
    salt = payload.get("salt")
    if not challenge or not isinstance(salt, str):
        raise ValueError("challenge JWT missing challenge/salt")

    algorithm = str(payload.get("algorithm") or "SHA-256")
    hash_name = algorithm.lower().replace("-", "")
    if hash_name not in hashlib.algorithms_available:
        raise ValueError(f"unsupported challenge algorithm: {algorithm}")

    cfg_max = payload.get("maxNumber")
    try:
        limit = int(cfg_max) if cfg_max is not None else 1_000_000
    except (TypeError, ValueError):
        limit = 1_000_000
    if limit <= 0:
        limit = 1_000_000
    # 前端同样把上限压到 1e6
    limit = min(limit, 1_000_000)
    if max_attempts is not None:
        limit = min(limit, int(max_attempts))

    started = time.perf_counter()
    digest = hashlib.new(hash_name)
    for number in range(limit + 1):
        digest = hashlib.new(hash_name, f"{salt}{number}".encode("utf-8"))
        if digest.hexdigest() == challenge:
            return {
                "number": number,
                "took": int((time.perf_counter() - started) * 1000),
            }

    raise RuntimeError(f"unable to solve bot challenge within {limit} attempts")


def build_bot_detection_token(jwt: str, detection: Dict[str, int]) -> str:
    """构造 botDetectionToken，字段与前端 JSON.stringify 完全一致（无空格）。

    前端原句：
        return btoa(JSON.stringify({
            detectionResults: JSON.stringify(o),
            initialJWT: jwt
        }));

    结构注意（容易踩坑）：
      - detectionResults 本身是一个「JSON 字符串」，而非对象，需要双层 json.dumps；
      - initialJWT 是 issue-challenge 原样返回的完整 JWT，不重新编码；
      - 外层整体再做一次 base64（btoa = 标准 base64，非 urlsafe）。

    HAR 实测 token 长度 888 字节，解码后形如：
        {"detectionResults":"{\\"number\\":138477,\\"took\\":829}",
         "initialJWT":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."}
    """
    obj = {
        "detectionResults": json.dumps(detection, separators=(",", ":")),
        "initialJWT": jwt,
    }
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------

@dataclass
class SectionPrice:
    """一个座位区域（sectionId）在指定票数下的价格区间。"""
    section_id: Optional[int]
    section: str
    section_names: List[str] = field(default_factory=list)
    listing_count: int = 0
    display_price_min: float = 0.0
    display_price_max: float = 0.0
    all_in_price_min: float = 0.0
    all_in_price_max: float = 0.0
    valid_quantities: List[int] = field(default_factory=list)
    cheapest_listing_id: Optional[int] = None
    cheapest_row: str = ""
    cheapest_all_in_price: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TicketPrices:
    """一次票价查询的完整结果。"""
    event_id: str
    event_name: str = ""
    event_time: str = ""
    venue_name: str = ""
    quantity: Optional[int] = None
    currency: str = "USD"
    sections: List[SectionPrice] = field(default_factory=list)
    listings: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["sections"] = [s.to_dict() for s in self.sections]
        return data


# ---------------------------------------------------------------------------
# 聚合
# ---------------------------------------------------------------------------

def build_ticket_prices(
    payload: Dict[str, Any],
    event: Any,
    *,
    quantity: Optional[int] = None,
) -> TicketPrices:
    """把一次 listings 响应构造成 TicketPrices；quantity 可多次传入复用同一快照。"""
    listings, sections = aggregate_section_prices(payload, quantity=quantity)
    event_info = payload.get("event") or {}
    venue = event_info.get("venue") or {}
    return TicketPrices(
        event_id=str(event_info.get("id") or extract_event_id(event)),
        event_name=str(event_info.get("name") or ""),
        event_time=str(event_info.get("eventTimeLocal") or ""),
        venue_name=str(venue.get("name") or ""),
        quantity=int(quantity) if quantity is not None else None,
        currency=str(event_info.get("currency") or "USD"),
        sections=sections,
        listings=listings,
        raw=payload,
    )


def aggregate_section_prices(
    payload: Dict[str, Any],
    *,
    quantity: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], List[SectionPrice]]:
    """把 listings 按票数过滤，并按座位区域聚合价格区间。

    为什么票数在本地过滤（关键协议结论）：
      前端 chunk 中 getEventListings 的调用是
          useSWR(["/rest/events/{event-id}/listings","post",{params}])
      params 只有 path.event-id，没有 quantity；URL 上的 ?quantity=N 只被
      TicketsContainerWrapper 读取用于提示文案，筛选发生在浏览器内存里，
      判断条件是 listing.validSplitQuantities 是否包含 N。
      => 协议层「选票数」不是请求参数，所以同一份 listings 快照可以
         派生任意票数视图，且不会额外产生请求。

    字段说明：
      - displayPrice    票面价（不含费）
      - serviceFee      服务费
      - allInPrice      = displayPrice + serviceFee，页面标注 "Prices include all fees"
      - validSplitQuantities  该 listing 允许拆分成几张一起买（服务端下发）
      - sectionId       座位区域 ID；venueConfiguration.sections 给出规范名，
                        但 listing.section 可能大小写/子区名称不同，故两者都保留

    聚合规则：按 sectionId 分组，取 display/allIn 的最小最大值形成区间，
    并保留 cheapest listing 的 id/row 便于回溯。
    """
    listings = list(payload.get("listings") or [])

    if quantity is not None:
        qty = int(quantity)
        listings = [
            item for item in listings
            if qty in (item.get("validSplitQuantities") or [])
        ]

    vc = payload.get("venueConfiguration") or {}
    canonical_names = {
        int(section["id"]): str(section.get("name") or "")
        for section in (vc.get("sections") or [])
        if section.get("id") is not None
    }

    grouped: Dict[Tuple[Optional[int], str], List[Dict[str, Any]]] = defaultdict(list)
    for item in listings:
        sid = item.get("sectionId")
        sid = int(sid) if sid is not None else None
        name = canonical_names.get(sid) or str(item.get("section") or sid)
        grouped[(sid, name)].append(item)

    sections: List[SectionPrice] = []
    for (sid, name), items in grouped.items():
        display = [float(x["displayPrice"]) for x in items if x.get("displayPrice") is not None]
        all_in = [float(x["allInPrice"]) for x in items if x.get("allInPrice") is not None]
        valid_q = sorted({
            int(q) for x in items for q in (x.get("validSplitQuantities") or [])
        })
        raw_names = sorted({str(x.get("section") or "") for x in items if x.get("section")})
        cheapest = min(items, key=lambda x: float(x.get("allInPrice") or 1e18)) if items else None
        sections.append(SectionPrice(
            section_id=sid,
            section=name,
            section_names=raw_names,
            listing_count=len(items),
            display_price_min=min(display) if display else 0.0,
            display_price_max=max(display) if display else 0.0,
            all_in_price_min=min(all_in) if all_in else 0.0,
            all_in_price_max=max(all_in) if all_in else 0.0,
            valid_quantities=valid_q,
            cheapest_listing_id=cheapest.get("id") if cheapest else None,
            cheapest_row=str(cheapest.get("row") or "") if cheapest else "",
            cheapest_all_in_price=float(cheapest["allInPrice"]) if cheapest and cheapest.get("allInPrice") is not None else None,
        ))

    sections.sort(key=lambda s: (s.all_in_price_min, s.section))
    return listings, sections


# ---------------------------------------------------------------------------
# 自建指纹库（tlsfp）传输适配器
# ---------------------------------------------------------------------------

class _TLSFPResponse:
    """把 tlsfp 的响应适配成 requests 风格，供现有客户端代码复用。"""

    def __init__(self, resp: Any):
        self.status_code = int(resp.status or 0)
        self.headers: Dict[str, str] = dict(resp.headers or {})
        body = resp.body or b""
        encoding = str(self.headers.get("Content-Encoding") or "").lower()
        if encoding == "br":
            try:
                import brotli  # type: ignore
                body = brotli.decompress(body)
            except Exception:
                pass
        elif encoding == "gzip":
            try:
                body = gzip.decompress(body)
            except Exception:
                pass
        elif encoding == "deflate":
            try:
                body = zlib.decompress(body)
            except Exception:
                pass
        self.content = body
        self.text = body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class _TLSFPTransport:
    """用自建 tlsfp 指纹库发请求。

    显式发送 Accept-Encoding: identity，避免 Cloudflare 返回 br 后
    Python 侧还需要额外解码；tlsfp 仍负责真实浏览器 TLS ClientHello
    （edge158 / chrome158 / firefox161）+ HTTP/2 指纹。
    """

    def __init__(self, fingerprint: str, timeout: int):
        from tlsfp import Client  # 延迟导入，未安装时不影响其他 transport

        self.fingerprint = fingerprint
        self._client = Client(fingerprint=fingerprint, timeout=timeout)
        self._client.start()

    @staticmethod
    def _headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        merged = dict(headers or {})
        merged.setdefault("Accept-Encoding", "identity")
        return merged

    def get(self, url: str, headers: Optional[Dict[str, str]] = None, timeout: Optional[int] = None):
        return _TLSFPResponse(self._client.get(url, headers=self._headers(headers)))

    def post(self, url: str, headers: Optional[Dict[str, str]] = None,
             json: Any = None, timeout: Optional[int] = None):
        from json import dumps as _dumps
        body = _dumps(json, separators=(",", ":")) if json is not None else ""
        return _TLSFPResponse(self._client.post(url, body=body, headers=self._headers(headers)))

    def close(self) -> None:
        try:
            self._client.stop()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------

class GoticketClient:
    """Gotickets 票价纯协议客户端。

    transport 三选一：
        - use_tlsfp=True：工作区自建 tlsfp 指纹库（Go uTLS 逐字节复刻
          edge158 / chrome158 / firefox161 的 ClientHello + HTTP/2）；
        - use_curl=True（默认）：curl_cffi 的 chrome 指纹；
        - 否则回退 requests。

    业务接口本身只做应用层 SHA-256 PoW，三种 transport 均可通行。
    """

    def __init__(
        self,
        *,
        impersonate: Optional[str] = "chrome",
        use_curl: bool = True,
        use_tlsfp: bool = False,
        fingerprint: str = "edge158",
        timeout: int = 20,
        user_agent: str = UA_EDGE_159,
        referer: Optional[str] = None,
    ):
        self.timeout = timeout
        self.user_agent = user_agent
        self.referer = referer
        self.transport = "requests"

        if use_tlsfp:
            self._session = _TLSFPTransport(fingerprint=fingerprint, timeout=timeout)
            self.transport = f"tlsfp:{fingerprint}"
        elif use_curl:
            try:
                from curl_cffi.requests import Session  # type: ignore
                self._session = Session(impersonate=impersonate)  # type: ignore[arg-type]
                self.transport = f"curl_cffi:{impersonate}"
            except Exception:
                import requests
                self._session = requests.Session()
        else:
            import requests
            self._session = requests.Session()

    # ---------- 底层 ----------

    def _api_headers(self, referer: str) -> Dict[str, str]:
        return {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Content-Type": "application/json",
            "Origin": BASE_URL,
            "Referer": referer,
            "sec-ch-ua": CHUNK_UA,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
        }

    def _doc_headers(self) -> Dict[str, str]:
        return {
            "User-Agent": self.user_agent,
            "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
                       "image/avif,image/webp,image/apng,*/*;q=0.8"),
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "sec-fetch-dest": "document",
        }

    def home(self):
        """可选：GET 首页。HAR 中它是会话起点，但票价链路不依赖它。"""
        return self._session.get(BASE_URL + "/", headers=self._doc_headers(), timeout=self.timeout)

    def event_page(self, event: Any):
        """可选：GET 订票页。传入 URL 或仅传 eventId。"""
        url = event if str(event).startswith("http") else f"{BASE_URL}/tickets/{extract_event_id(event)}/"
        return self._session.get(str(url), headers=self._doc_headers(), timeout=self.timeout)

    # ---------- 核心链路 ----------

    def _issue_jwt(self, event_id: str, referer: str) -> str:
        url = f"{BASE_URL}/rest/events/issue-challenge?eventId={event_id}"
        resp = self._session.get(url, headers=self._api_headers(referer), timeout=self.timeout)
        if resp.status_code != 200:
            raise RuntimeError(f"issue-challenge failed: HTTP {resp.status_code} {resp.text[:200]}")
        jwt = resp.json().get("jwt")
        if not jwt:
            raise RuntimeError("issue-challenge response has no jwt")
        payload = decode_jwt_payload(jwt)
        jwt_event = str(payload.get("eventId") or "")
        if jwt_event and jwt_event != event_id:
            raise RuntimeError(f"challenge eventId mismatch: {jwt_event} != {event_id}")
        return jwt

    def get_listings_raw(self, event: Any, *, retries: int = 1) -> Dict[str, Any]:
        """执行 ① GET challenge -> ② 本地求解 -> ③ POST listings。"""
        event_id = extract_event_id(event)
        if self.referer:
            referer = self.referer
        elif str(event).startswith("http"):
            referer = str(event)
        else:
            referer = f"{BASE_URL}/tickets/{event_id}/"

        url = f"{BASE_URL}/rest/events/{event_id}/listings"
        last_error: Optional[Exception] = None
        for attempt in range(retries + 1):
            jwt = self._issue_jwt(event_id, referer)
            detection = solve_challenge(jwt)
            token = build_bot_detection_token(jwt, detection)
            resp = self._session.post(
                url,
                headers=self._api_headers(referer),
                json={"botDetectionToken": token},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                return resp.json()
            last_error = RuntimeError(
                f"listings failed: HTTP {resp.status_code} {resp.text[:200]}"
            )
            if resp.status_code not in (403, 429):
                break
        raise last_error or RuntimeError("listings failed")

    def get_section_prices(
        self,
        event: Any,
        *,
        quantity: Optional[int] = None,
        retries: int = 1,
    ) -> TicketPrices:
        """查询座位区域票价；quantity 为“购买票数”（本地过滤）。"""
        payload = self.get_listings_raw(event, retries=retries)
        return build_ticket_prices(payload, event, quantity=quantity)

    # 兼容别名
    get_prices = get_section_prices
    fetch_prices = get_section_prices

    def close(self) -> None:
        try:
            self._session.close()
        except Exception:
            pass

    def __enter__(self) -> "GoticketClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


__all__ = [
    "GoticketClient",
    "TicketPrices",
    "SectionPrice",
    "decode_jwt_payload",
    "extract_event_id",
    "solve_challenge",
    "build_bot_detection_token",
    "aggregate_section_prices",
    "build_ticket_prices",
    "HAR_SAMPLE_JWT",
    "HAR_SAMPLE_EXPECTED",
]
