"""Gotickets 最短链路演示：票数 -> 座位区域票价。

运行：
    python example.py
"""

from goticket import GoticketClient

# HAR 中的订票页 URL；也可以直接传 "1835677"
EVENT_URL = (
    "https://gotickets.com/tickets/1835677/"
    "new-york-city-ballet-george-balanchine-s-the-nutcracker-tickets/"
    "david-h-koch-theater-new-york-ny-12-19-2026"
)


def main() -> None:
    quantity = 2  # 想买的票数

    with GoticketClient() as client:
        print(f"transport: {client.transport}")
        result = client.get_section_prices(EVENT_URL, quantity=quantity)

        print(f"event   : {result.event_name}")
        print(f"time    : {result.event_time}")
        print(f"venue   : {result.venue_name}")
        print(f"quantity: {result.quantity}")
        print(f"listings after filter: {len(result.listings)}")
        print()
        print(f"{'section':<24} {'listings':>8} {'display':>16} {'all-in':>16} {'valid qty'}")
        print("-" * 82)
        for s in result.sections:
            display = f"{s.display_price_min:.2f}-{s.display_price_max:.2f}"
            all_in = f"{s.all_in_price_min:.2f}-{s.all_in_price_max:.2f}"
            print(
                f"{s.section[:24]:<24} {s.listing_count:>8} "
                f"{display:>16} {all_in:>16} {s.valid_quantities}"
            )

        print()
        print("cheapest section:", result.sections[0].to_dict() if result.sections else None)


if __name__ == "__main__":
    main()
