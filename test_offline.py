"""离线回归测试：不联网，用 HAR 原始样本校验协议还原是否正确。

运行：
    python -m unittest test_offline -v

覆盖：
    1. JWT payload 解码（challenge / salt / algorithm / maxNumber / eventId）
    2. PoW 求解必须得到浏览器当时算出的 138477
    3. botDetectionToken 的双层 JSON + base64 结构与 HAR 一致
    4. extract_event_id 对 URL / 纯数字 / query 的处理
    5. 票数过滤（validSplitQuantities）与座位区域聚合逻辑
    6. 随仓库附带的 listings 快照数据一致性（若文件存在）

这些测试不依赖 tlsfp / curl_cffi / requests，只依赖标准库。
"""

from __future__ import annotations

import base64
import json
import os
import unittest

from goticket import (
    HAR_SAMPLE_EXPECTED as E,
    HAR_SAMPLE_JWT,
    aggregate_section_prices,
    build_bot_detection_token,
    decode_jwt_payload,
    extract_event_id,
    solve_challenge,
)

HERE = os.path.dirname(os.path.abspath(__file__))


def _synthetic_payload() -> dict:
    """构造最小 listings 响应，覆盖票数过滤的边界情况。"""
    def listing(lid, section_id, name, all_in, quantities):
        return {
            "id": lid,
            "sectionId": section_id,
            "section": name,
            "displayPrice": round(all_in / 1.1, 2),
            "serviceFee": round(all_in - all_in / 1.1, 2),
            "allInPrice": all_in,
            "validSplitQuantities": quantities,
            "row": "A",
        }

    return {
        "listings": [
            listing(1, 100, "Orchestra", 374.0, [1, 2, 3]),
            listing(2, 100, "orchestra", 500.0, [2]),          # 仅 2 张可买
            listing(3, 100, "Orchestra", 620.0, [4]),          # 仅 4 张可买
            listing(4, 200, "Fourth Ring", 252.0, [1]),        # 仅 1 张可买
            listing(5, 200, "Fourth Ring", 644.0, [1, 2, 3, 4]),
            listing(6, 300, "Third Ring", 377.0, [2]),         # 仅 2 张可买
        ],
        "venueConfiguration": {
            "sections": [
                {"id": 100, "name": "Orchestra"},
                {"id": 200, "name": "Fourth Ring"},
                {"id": 300, "name": "Third Ring"},
            ]
        },
    }


class TestChallenge(unittest.TestCase):
    """用 HAR 原始 JWT 验证挑战还原链路。"""

    def test_01_decode_jwt_payload(self):
        payload = decode_jwt_payload(HAR_SAMPLE_JWT)
        self.assertEqual(payload["challenge"], E["challenge"])
        self.assertEqual(payload["salt"], E["salt"])
        self.assertEqual(payload["algorithm"], E["algorithm"])
        self.assertEqual(payload["maxNumber"], E["maxNumber"])
        self.assertEqual(str(payload["eventId"]), E["eventId"])

    def test_02_solve_challenge_matches_browser(self):
        # 浏览器在 HAR 里算的是 138477；纯 Python 必须算出同一个数
        detection = solve_challenge(HAR_SAMPLE_JWT)
        self.assertEqual(detection["number"], E["detection_number"])
        self.assertGreaterEqual(detection["took"], 0)

    def test_03_build_bot_token_structure(self):
        detection = {"number": E["detection_number"], "took": 123}
        token = build_bot_detection_token(HAR_SAMPLE_JWT, detection)
        self.assertTrue(token.startswith(E["token_head"]))
        decoded = json.loads(base64.b64decode(token).decode("utf-8"))
        self.assertEqual(list(decoded.keys()), ["detectionResults", "initialJWT"])
        self.assertEqual(decoded["initialJWT"], HAR_SAMPLE_JWT)
        inner = json.loads(decoded["detectionResults"])
        self.assertEqual(inner["number"], E["detection_number"])
        self.assertEqual(inner["took"], 123)
        # 前端 JSON.stringify 无空格；base64 后长度与 HAR 同级
        self.assertLess(abs(len(token) - 888), 20)

    def test_04_unsupported_algorithm(self):
        bad_jwt = HAR_SAMPLE_JWT
        # 用一个不存在的算法名构造 payload，确认会拒绝
        header, payload, sig = bad_jwt.split(".")
        obj = json.loads(base64.urlsafe_b64decode(payload + "=="))
        obj["algorithm"] = "NOT-A-HASH"
        new_payload = base64.urlsafe_b64encode(
            json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
        with self.assertRaises(ValueError):
            solve_challenge(".".join([header, new_payload, sig]))


class TestHelpers(unittest.TestCase):

    def test_extract_event_id(self):
        self.assertEqual(extract_event_id("1835677"), "1835677")
        url = "https://gotickets.com/tickets/1835677/some-slug-12-19-2026"
        self.assertEqual(extract_event_id(url), "1835677")
        self.assertEqual(extract_event_id(url + "?quantity=2"), "1835677")
        self.assertEqual(extract_event_id("https://gotickets.com/rest/events/issue-challenge?eventId=42"), "42")

    def test_aggregate_quantity_filter(self):
        payload = _synthetic_payload()

        all_listings, all_sections = aggregate_section_prices(payload)
        self.assertEqual(len(all_listings), 6)
        self.assertEqual(len(all_sections), 3)

        q1, s1 = aggregate_section_prices(payload, quantity=1)
        self.assertEqual([l["id"] for l in q1], [1, 4, 5])
        self.assertEqual(len(s1), 2)  # Third Ring 没有 1 张的票

        q2, s2 = aggregate_section_prices(payload, quantity=2)
        self.assertEqual([l["id"] for l in q2], [1, 2, 5, 6])
        self.assertEqual(len(s2), 3)

        q4, s4 = aggregate_section_prices(payload, quantity=4)
        self.assertEqual([l["id"] for l in q4], [3, 5])

    def test_aggregate_price_ranges_and_canonical_names(self):
        payload = _synthetic_payload()
        _, sections = aggregate_section_prices(payload, quantity=2)
        by_id = {s.section_id: s for s in sections}

        # 100 号区有 listing 1(374) 和 2(500)，规范名取 venueConfiguration
        self.assertEqual(by_id[100].section, "Orchestra")
        self.assertEqual(by_id[100].section_names, ["Orchestra", "orchestra"])
        self.assertEqual(by_id[100].listing_count, 2)
        self.assertEqual(by_id[100].all_in_price_min, 374.0)
        self.assertEqual(by_id[100].all_in_price_max, 500.0)
        self.assertEqual(by_id[100].cheapest_listing_id, 1)

        # 同一 sectionId 下大小写不同的 listing 合并为一个区域
        self.assertNotIn(300, [s.section_id for s in aggregate_section_prices(payload, quantity=1)[1]])


class TestSnapshotConsistency(unittest.TestCase):
    """校验随仓库附带的真实快照（文件缺失则跳过）。"""

    def test_snapshot_counts(self):
        path = os.path.join(HERE, "listings_snapshot.json")
        if not os.path.exists(path):
            self.skipTest("listings_snapshot.json not present")
        with open(path, encoding="utf-8") as f:
            payload = json.load(f)

        raw = payload.get("listings") or []
        self.assertEqual(len(raw), 15)

        q1, s1 = aggregate_section_prices(payload, quantity=1)
        q2, s2 = aggregate_section_prices(payload, quantity=2)
        self.assertEqual(len(q1), 9)
        self.assertEqual(len(q2), 13)
        self.assertEqual(len(s1), 4)
        self.assertEqual(len(s2), 4)

        # 快照里应有 5 条「仅 2 张可买」的 listing
        only2 = [l for l in raw if 2 in l["validSplitQuantities"] and 1 not in l["validSplitQuantities"]]
        self.assertEqual(len(only2), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
