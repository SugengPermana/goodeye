"""Bangun goodseye/data/wilayah.json dari API publik wilayah.id.

Sumber: https://wilayah.id/api (data kode wilayah Kemendagri: 38 provinsi,
514 kabupaten/kota, ~7.200 kecamatan). Jalankan ulang bila data wilayah berubah:

    python scripts/build_wilayah.py
"""
from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

BASE = "https://wilayah.id/api"
OUT = Path(__file__).resolve().parent.parent / "goodseye" / "data" / "wilayah.json"


def get_json(client: httpx.Client, url: str) -> list[dict]:
    for attempt in range(3):
        try:
            r = client.get(url, timeout=20)
            r.raise_for_status()
            return r.json().get("data", [])
        except Exception as exc:  # noqa: BLE001
            if attempt == 2:
                raise RuntimeError(f"gagal mengambil {url}: {exc}") from exc
    return []


def strip_code(code: str) -> str:
    return code.replace(".", "")


def main() -> int:
    provinces: dict[str, str] = {}
    regencies: dict[str, str] = {}
    districts: dict[str, str] = {}
    with httpx.Client(headers={"User-Agent": "GoodsEye-wilayah-builder/1.0"}) as client:
        for row in get_json(client, f"{BASE}/provinces.json"):
            provinces[strip_code(row["code"])] = row["name"].strip()
        print(f"provinsi: {len(provinces)}", file=sys.stderr)

        regency_codes: list[str] = []
        for pcode in provinces:
            for row in get_json(client, f"{BASE}/regencies/{pcode}.json"):
                regencies[strip_code(row["code"])] = row["name"].strip()
                regency_codes.append(row["code"].strip())
        print(f"kabupaten/kota: {len(regencies)}", file=sys.stderr)

        def fetch_districts(rcode: str) -> list[tuple[str, str]]:
            with httpx.Client(headers={"User-Agent": "GoodsEye-wilayah-builder/1.0"}) as c:
                rows = get_json(c, f"{BASE}/districts/{rcode}.json")
            return [(strip_code(row["code"]), row["name"].strip()) for row in rows]

        with ThreadPoolExecutor(max_workers=12) as pool:
            for rows in pool.map(fetch_districts, regency_codes):
                for code, name in rows:
                    districts[code] = name
        print(f"kecamatan: {len(districts)}", file=sys.stderr)

    payload = {
        "source": "https://wilayah.id/api (kode wilayah Kemendagri)",
        "provinces": dict(sorted(provinces.items())),
        "regencies": dict(sorted(regencies.items())),
        "districts": dict(sorted(districts.items())),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"ditulis: {OUT} ({OUT.stat().st_size} bytes)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
