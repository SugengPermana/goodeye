"""Pengujian analisis NIK offline (modul, API, dan job scan)."""
from __future__ import annotations

import json
import time
from datetime import date

import pytest

REF = date(2026, 12, 26)


def test_parse_nik_valid_cases_and_name_source():
    from goodseye.modules.osint import nik

    r = nik.parse_nik("3201011505900001", name="Budi Santoso", reference_date=REF)
    assert r["valid"] is True and r["errors"] == [] and r["warnings"] == []
    assert r["name"] == "Budi Santoso" and r["name_source"] == "input"
    assert r["gender"] == "Laki-laki" and r["birth_date"] == "1990-05-15" and r["age"] == 36
    assert r["province"] == {"code": "32", "name": "Jawa Barat"}
    assert r["regency"] == {"code": "3201", "name": "Kabupaten Bogor"}
    assert r["district"] == {"code": "320101", "name": "Cibinong"}
    assert r["serial"] == "0001" and r["birth_year_rule"] == "19yy"

    # perempuan: tanggal + 40; tanpa nama -> name_source null
    f = nik.parse_nik("3201015508900002", reference_date=REF)
    assert f["valid"] is True and f["gender"] == "Perempuan" and f["birth_date"] == "1990-08-15"
    assert f["name"] == "" and f["name_source"] is None
    assert f["age"] == 36

    # format dengan titik/strip dibersihkan
    spaced = nik.parse_nik("32.01.01-150590-0001", reference_date=REF)
    assert spaced["nik"] == "3201011505900001" and spaced["valid"] is True

    # perempuan tanggal 41 -> tanggal 1
    f41 = nik.parse_nik("3201014101900001", reference_date=REF)
    assert f41["valid"] is True and f41["gender"] == "Perempuan" and f41["birth_date"] == "1990-01-01"

    # inferensi abad 20yy vs 19yy
    y20 = nik.parse_nik("3201010101200001", reference_date=REF)
    assert y20["birth_date"] == "2020-01-01" and y20["age"] == 6 and y20["birth_year_rule"] == "20yy"
    y19 = nik.parse_nik("3201010101300001", reference_date=REF)
    assert y19["birth_date"] == "1930-01-01" and y19["age"] == 96 and y19["birth_year_rule"] == "19yy"

    # usia belum bertambah sebelum ulang tahun
    before = nik.parse_nik("3201011505900001", reference_date=date(2026, 5, 14))
    on_day = nik.parse_nik("3201011505900001", reference_date=date(2026, 5, 15))
    assert before["age"] == 35 and on_day["age"] == 36

    # region lain
    bandung = nik.parse_nik("3273010101850003", reference_date=REF)
    assert bandung["province"]["name"] == "Jawa Barat"
    assert bandung["regency"]["name"] == "Kota Bandung"
    assert bandung["district"]["name"] == "Sukasari"
    surabaya = nik.parse_nik("3578015007920004", reference_date=REF)
    assert surabaya["province"]["name"] == "Jawa Timur"
    assert surabaya["regency"]["name"] == "Kota Surabaya"
    assert surabaya["district"]["name"] == "Karang Pilang"
    jakarta = nik.parse_nik("3171010101900005", reference_date=REF)
    assert jakarta["province"] == {"code": "31", "name": "DKI Jakarta"}
    assert jakarta["regency"]["name"] == "Kota Administrasi Jakarta Pusat"
    assert jakarta["district"]["name"] == "Gambir"


def test_parse_nik_invalid_and_warnings():
    from goodseye.modules.osint import nik

    empty = nik.parse_nik("")
    assert empty["valid"] is False and "NIK kosong." in empty["errors"]
    alpha = nik.parse_nik("abc")
    assert alpha["valid"] is False and "hanya boleh berisi 16 digit angka" in alpha["errors"][0]
    short = nik.parse_nik("123")
    assert short["valid"] is False and "Panjang NIK harus 16 digit" in short["errors"][0]
    assert short["name_source"] is None and short["province"] is None

    bad_prov = nik.parse_nik("9901010101900001", reference_date=REF)
    assert bad_prov["valid"] is False and any("provinsi '99'" in e for e in bad_prov["errors"])
    assert bad_prov["province"] is None

    bad_reg = nik.parse_nik("3299010101900001", reference_date=REF)
    assert bad_reg["valid"] is False and any("kabupaten/kota '3299'" in e for e in bad_reg["errors"])
    assert bad_reg["province"] is not None and bad_reg["regency"] is None

    bad_dist = nik.parse_nik("3201990101900001", reference_date=REF)
    assert bad_dist["valid"] is False and any("kecamatan '320199'" in e for e in bad_dist["errors"])
    assert bad_dist["regency"] is not None and bad_dist["district"] is None

    bad_day = nik.parse_nik("3201010005900001", reference_date=REF)
    assert bad_day["valid"] is False and "Tanggal lahir tidak valid" in bad_day["errors"][0]
    assert bad_day["birth_date"] is None and bad_day["age"] is None

    bad_month = nik.parse_nik("3201010113900001", reference_date=REF)
    assert bad_month["valid"] is False and "Bulan lahir tidak valid" in bad_month["errors"][0]

    bad_cal = nik.parse_nik("3201013002900001", reference_date=REF)
    assert bad_cal["valid"] is False and "tidak ada di kalender" in bad_cal["errors"][0]

    future = nik.parse_nik("3201011505260001", reference_date=date(2026, 1, 1))
    assert future["valid"] is False and "masa depan" in future["errors"][0]

    bad_female_day = nik.parse_nik("3201019901900001", reference_date=REF)
    assert bad_female_day["valid"] is False and bad_female_day["gender"] == "Perempuan"

    serial0 = nik.parse_nik("3201010101900000", reference_date=REF)
    assert serial0["valid"] is True and serial0["warnings"] and "0000" in serial0["warnings"][0]

    old = nik.parse_nik("3201010101000001", reference_date=date(2123, 1, 1))
    assert old["valid"] is True and old["age"] == 123 and any("Usia tidak wajar" in w for w in old["warnings"])


def test_parse_input_text_and_file(tmp_path):
    from goodseye.modules.osint import nik

    assert nik.looks_like_nik("3201011505900001") is True
    assert nik.looks_like_nik("32.01.01-150590-0001") is True
    assert nik.looks_like_nik("12345") is False

    assert nik.parse_input_item("3201011505900001,Budi Santoso") == ("3201011505900001", "Budi Santoso")
    assert nik.parse_input_item("Budi Santoso;3201011505900001") == ("3201011505900001", "Budi Santoso")
    assert nik.parse_input_item("3201011505900001") == ("3201011505900001", "")
    assert nik.parse_input_item({"nik": "3201011505900001", "nama": "Siti"}) == ("3201011505900001", "Siti")
    assert nik.parse_input_item({"NIK": "3201011505900001", "name": "Label"}) == ("3201011505900001", "Label")
    assert nik.parse_input_item(["3201011505900001", "Budi Santoso"]) == ("3201011505900001", "Budi Santoso")
    assert nik.parse_input_item(("Budi Santoso", "3201011505900001")) == ("3201011505900001", "Budi Santoso")
    assert nik.parse_input_item("") == ("", "")

    text = "\ufeffnik,nama\n# komentar\n\n3201011505900001,Budi Santoso\n3201015508900002;Siti Aminah\n3201010101900003\n"
    parsed = nik.parse_nik_text(text)
    assert parsed == [
        ("3201011505900001", "Budi Santoso"),
        ("3201015508900002", "Siti Aminah"),
        ("3201010101900003", ""),
    ]
    assert nik.parse_nik_text("") == []

    csv_file = tmp_path / "data.csv"
    csv_file.write_text("nik,nama\n3201011505900001,Budi Santoso\n3201015508900002,Siti Aminah\n", encoding="utf-8")
    assert nik.parse_nik_file(str(csv_file)) == [
        ("3201011505900001", "Budi Santoso"),
        ("3201015508900002", "Siti Aminah"),
    ]

    tsv_file = tmp_path / "data.tsv"
    tsv_file.write_text("NIK\tNama\n3201011505900001\tBudi\n", encoding="utf-8")
    assert nik.parse_nik_file(str(tsv_file)) == [("3201011505900001", "Budi")]

    json_file = tmp_path / "data.json"
    json_file.write_text(json.dumps({"items": [{"nik": "3201011505900001", "name": "Budi"}, "3201015508900002,Siti"]}), encoding="utf-8")
    assert nik.parse_nik_file(str(json_file)) == [("3201011505900001", "Budi"), ("3201015508900002", "Siti")]

    txt_file = tmp_path / "data.txt"
    txt_file.write_text("3201011505900001\n", encoding="utf-8")
    assert nik.parse_nik_file(str(txt_file)) == [("3201011505900001", "")]


def test_batch_summary_exports_and_regions():
    from goodseye.modules.osint import nik

    items = [
        "3201011505900001,Budi Santoso",
        "3201015508900002,Siti Aminah",
        "3201010101900003",
        "3201011505900001,Duplikat",
        "3578015007920004,Rina Kartika",
        "12345,Rusak",
    ]
    batch = nik.scan_nik_batch(items, reference_date=REF)
    assert batch["total"] == 6 and batch["valid"] == 5 and batch["invalid"] == 1 and batch["duplicates"] == 1
    assert batch["gender"] == {"Laki-laki": 3, "Perempuan": 2}
    assert batch["by_province"] == {"Jawa Barat": 4, "Jawa Timur": 1}
    assert batch["disclaimer"] == nik.DISCLAIMER
    third = batch["results"][2]
    assert third["name"] == "" and third["name_source"] is None and third["valid"] is True
    assert batch["results"][0]["name_source"] == "input"
    assert batch["results"][4]["name_source"] == "input"

    csv_text = nik.export_csv(batch["results"])
    assert csv_text.splitlines()[0].startswith("nik,nama_input,valid,gender")
    assert "Budi Santoso" in csv_text and "Rusak" in csv_text and len(csv_text.splitlines()) == 7
    js = json.loads(nik.export_json(batch))
    assert js["total"] == 6 and js["results"][0]["nik"] == "3201011505900001"

    text = nik.format_nik_text(batch["results"][0])
    assert "VALID" in text and "Budi Santoso" in text and "Cibinong" in text and "Laki-laki" in text
    invalid_text = nik.format_nik_text(batch["results"][-1])
    assert "TIDAK VALID" in invalid_text and "✗" in invalid_text

    assert nik.wilayah_stats() == {"provinces": 38, "regencies": 514, "districts": 7285}
    assert nik.search_regions("") == []
    cibinong = nik.search_regions("Cibinong", limit=10)
    assert cibinong and cibinong[0]["level"] == "kecamatan" and cibinong[0]["name"] == "Cibinong"
    assert cibinong[0]["regency"] == "Kabupaten Bogor"
    assert any(r["name"] == "Jawa Barat" and r["level"] == "provinsi" for r in nik.search_regions("jawa barat"))
    assert len(nik.search_regions("bandung", limit=2)) == 2


def test_nik_api_endpoints_and_scan_job(auth_client):
    c = auth_client["client"]
    h = {"X-CSRF-Token": auth_client["csrf"]}

    # parse
    r = c.post("/api/nik/parse", json={"nik": "3201011505900001", "nama": "Budi Santoso", "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["result"]["valid"] is True and body["result"]["age"] == 36
    assert body["result"]["name_source"] == "input" and body["disclaimer"] == "Nama pemilik NIK tidak dapat diverifikasi dari sumber publik. Data yang ditampilkan berasal dari struktur NIK (kode wilayah Kemendagri, tanggal lahir, jenis kelamin) dan label nama yang Anda masukkan sendiri."

    r = c.post("/api/nik/parse", json={"nik": "3201010101900003", "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200 and r.json()["result"]["name_source"] is None
    assert c.post("/api/nik/parse", json={}, headers=h).status_code == 400
    bad = c.post("/api/nik/parse", json={"nik": "3201011505900001", "reference_date": "26-12-2026"}, headers=h)
    assert bad.status_code == 400 and "YYYY-MM-DD" in bad.json()["error"]

    # tanpa CSRF ditolak
    assert c.post("/api/nik/parse", json={"nik": "3201011505900001"}).status_code == 403

    # scan via teks multi-baris
    text = "3201011505900001,Budi Santoso\n3201015508900002,Siti Aminah\n3201010101900003"
    r = c.post("/api/nik/scan", json={"text": text, "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200
    batch = r.json()["batch"]
    assert batch["total"] == 3 and batch["valid"] == 3 and batch["by_province"] == {"Jawa Barat": 3}
    assert batch["gender"] == {"Laki-laki": 2, "Perempuan": 1}

    # variasi payload: items list + single nik
    r = c.post("/api/nik/scan", json={"items": ["3201011505900001,Budi", {"nik": "3578015007920004", "name": "Rina"}], "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200 and r.json()["batch"]["valid"] == 2
    r = c.post("/api/nik/scan", json={"nik": "3171010101900005", "name": "Label", "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200 and r.json()["batch"]["results"][0]["name_source"] == "input"
    assert c.post("/api/nik/scan", json={}, headers=h).status_code == 400
    assert c.post("/api/nik/scan", json={"text": "3201011505900001", "reference_date": "salah"}, headers=h).status_code == 400

    # regions
    r = c.get("/api/nik/regions", params={"q": "Cibinong", "limit": 5})
    body = r.json()
    assert r.status_code == 200 and body["ok"] is True and body["stats"] == {"provinces": 38, "regencies": 514, "districts": 7285}
    assert body["regions"] and body["regions"][0]["name"] == "Cibinong"
    assert c.get("/api/nik/regions").json()["regions"] == []

    # ekspor langsung
    r = c.post("/api/nik/export", json={"format": "csv", "text": text, "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.headers["content-type"].startswith("text/csv")
    assert "Budi Santoso" in r.text and "nama_input" in r.text
    r = c.post("/api/nik/export", json={"format": "json", "items": ["3201011505900001,Budi"], "reference_date": "2026-12-26"}, headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.json()["total"] == 1 and r.json()["results"][0]["name"] == "Budi"
    assert c.post("/api/nik/export", json={"format": "xml", "text": text}, headers=h).status_code == 400
    assert c.post("/api/nik/export", json={"format": "csv"}, headers=h).status_code == 400

    # simpan sebagai scan (profile nik-scan) -> job offline selesai
    r = c.post(
        "/api/scans",
        json={"profile": "nik-scan", "nik_items": ["3201011505900001,Budi Santoso", "3201015508900002,Siti Aminah", "3201010101900003"]},
        headers=h,
    )
    assert r.status_code == 201
    created = r.json()
    scan_id = created["id"]
    assert created["scan"]["profile"] == "nik-scan" and created["scan"]["target"] == "NIK ×3"

    deadline = time.time() + 15
    detail = None
    while time.time() < deadline:
        d = c.get(f"/api/scans/{scan_id}").json()["scan"]
        if d["status"] not in ("queued", "running"):
            detail = d
            break
        time.sleep(0.05)
    assert detail is not None and detail["status"] == "done", detail
    assert detail["has_nik_result"] is True and "nik_result" in detail
    assert detail["nik_result"]["total"] == 3 and detail["findings_count"] == 1
    assert detail["assets_count"] == 3
    assert "_nik_result" not in detail["options"]

    assets = c.get(f"/api/scans/{scan_id}/assets").json()["assets"]
    assert len(assets) == 3 and all(a["kind"] == "nik" for a in assets)
    assert assets[0]["meta"]["name_source"] in ("input", None, "")
    findings = c.get(f"/api/scans/{scan_id}/findings").json()["findings"]
    assert len(findings) == 1 and findings[0]["module"] == "osint/nik" and findings[0]["severity"] == "info"
    logs = c.get(f"/api/scans/{scan_id}/logs").json()
    assert logs["status"] == "done" and any("NIK" in line for line in logs["lines"])

    # ekspor berdasarkan scan_id tersimpan
    r = c.post("/api/nik/export", json={"format": "json", "scan_id": scan_id}, headers=h)
    assert r.status_code == 200 and r.json()["total"] == 3
    r = c.post("/api/nik/export", json={"format": "csv", "scan_id": scan_id}, headers=h)
    assert r.status_code == 200 and "Siti Aminah" in r.text
    assert c.post("/api/nik/export", json={"format": "csv", "scan_id": 99999}, headers=h).status_code == 404

    # riwayat scan & detail aman
    scans = c.get("/api/scans", params={"profile": "nik-scan"}).json()
    assert scans["total"] == 1 and scans["scans"][0]["id"] == scan_id
