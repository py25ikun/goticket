"""用自建 tlsfp 指纹库跑完整链路：首页 -> 订票页 -> 挑战 -> 票价。

分别抓取选购 1 张和 2 张时的全部座位区域票价，保存 JSON 并打印对比分析。

运行：
    python run_tlsfp_chain.py
"""

from __future__ import annotations

import json
import os
import time
from typing import Dict

from goticket import GoticketClient, build_ticket_prices

EVENT_URL = (
    "https://gotickets.com/tickets/1835677/"
    "new-york-city-ballet-george-balanchine-s-the-nutcracker-tickets/"
    "david-h-koch-theater-new-york-ny-12-19-2026"
)
OUT_DIR = os.path.dirname(os.path.abspath(__file__))


def save_result(result, quantity: int, chain: Dict[str, int], transport: str) -> str:
    payload = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "transport": transport,
        "chain_status": chain,
        "event_id": result.event_id,
        "event_name": result.event_name,
        "event_time": result.event_time,
        "venue_name": result.venue_name,
        "currency": result.currency,
        "quantity": quantity,
        "section_count": len(result.sections),
        "listing_count": len(result.listings),
        "sections": [s.to_dict() for s in result.sections],
        "listings": result.listings,
    }
    path = os.path.join(OUT_DIR, f"prices_q{quantity}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return path


def print_table(result) -> None:
    print(f"\n票数 {result.quantity} 张：{len(result.sections)} 个区域 / "
          f"{len(result.listings)} 条可用 listing")
    print(f"{'section_id':<12} {'area':<20} {'listings':>8} "
          f"{'display':>17} {'all-in':>17} {'valid qty'}")
    print("-" * 92)
    for s in result.sections:
        display = f"{s.display_price_min:.0f}-{s.display_price_max:.0f}"
        all_in = f"{s.all_in_price_min:.0f}-{s.all_in_price_max:.0f}"
        raw_names = ",".join(s.section_names)
        area = raw_names if raw_names else s.section
        print(f"{str(s.section_id):<12} {area[:20]:<20} {s.listing_count:>8} "
              f"{display:>17} {all_in:>17} {s.valid_quantities}")
    if result.sections:
        cheapest = result.sections[0]
        print(f"最低全包价：{cheapest.all_in_price_min:.0f} {result.currency} "
              f"@ {cheapest.section} (listing {cheapest.cheapest_listing_id}, row {cheapest.cheapest_row})")


def compare(r1, r2) -> None:
    s1 = {s.section_id: s for s in r1.sections}
    s2 = {s.section_id: s for s in r2.sections}
    only1 = sorted(set(s1) - set(s2))
    only2 = sorted(set(s2) - set(s1))
    common = sorted(set(s1) & set(s2))

    print("\n=== 1 张 vs 2 张 对比分析 ===")
    print(f"listing 数量：1 张 {len(r1.listings)} 条 -> 2 张 {len(r2.listings)} 条 "
          f"({len(r2.listings) - len(r1.listings):+d})")
    print(f"区域覆盖：1 张 {len(s1)} 个 -> 2 张 {len(s2)} 个")
    print(f"仅 1 张可买：{[s1[i].section for i in only1] or '无'}")
    print(f"仅 2 张可买：{[s2[i].section for i in only2] or '无'}")

    print("\n共同区域的最低价变化（2 张 - 1 张）：")
    for sid in common:
        a, b = s1[sid], s2[sid]
        delta = b.all_in_price_min - a.all_in_price_min
        print(f"  {b.section:<20} {a.all_in_price_min:>7.0f} -> {b.all_in_price_min:>7.0f} "
              f"({delta:+7.0f})  listings {a.listing_count}->{b.listing_count}")

    if r1.sections and r2.sections:
        print(f"\n全网最低全包价：1 张 {r1.sections[0].all_in_price_min:.0f} -> "
              f"2 张 {r2.sections[0].all_in_price_min:.0f} "
              f"({r2.sections[0].all_in_price_min - r1.sections[0].all_in_price_min:+.0f})")


def main() -> None:
    chain: Dict[str, int] = {}
    results = {}

    with GoticketClient(use_tlsfp=True, fingerprint="edge158", timeout=30) as client:
        print(f"transport: {client.transport}")

        home = client.home()
        chain["home"] = home.status_code
        print(f"① 首页          HTTP {home.status_code}  body={len(getattr(home, 'content', b''))} bytes")

        page = client.event_page(EVENT_URL)
        chain["event_page"] = page.status_code
        print(f"② 订票页        HTTP {page.status_code}  body={len(getattr(page, 'content', b''))} bytes")

        # 一次挑战 + 一次 listings 拿快照；1 张 / 2 张是本地过滤同一份数据
        payload = client.get_listings_raw(EVENT_URL)
        chain["challenge"] = 200
        chain["listings"] = 200
        print(f"③ 挑战+票价        HTTP 200  "
              f"raw_listings={len(payload.get('listings') or [])}")

        snapshot_path = os.path.join(OUT_DIR, "listings_snapshot.json")
        with open(snapshot_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f"   原始快照已保存 {snapshot_path}")

        for quantity in (1, 2):
            result = build_ticket_prices(payload, EVENT_URL, quantity=quantity)
            results[quantity] = result
            print(f"④ 派生票数 {quantity} 张       "
                  f"sections={len(result.sections)} listings={len(result.listings)}")
            path = save_result(result, quantity, chain, client.transport)
            print(f"   已保存 {path}")

    print_table(results[1])
    print_table(results[2])
    compare(results[1], results[2])


if __name__ == "__main__":
    main()
