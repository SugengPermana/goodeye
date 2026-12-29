"""Analisis NIK (Nomor Induk Kependudukan) — offline, struktural, lawful.

PENTING:
- Modul ini TIDAK melakukan lookup nama pemilik NIK. Data nama↔NIK hanya ada
  di Dukcapil dan tidak tersedia lewat API publik yang sah. Integrasi ke
  layanan "cek NIK" berbasis data bocoran tidak disediakan.
- Yang bisa dilakukan secara offline dari 16 digit NIK:
  kode wilayah (provinsi/kabupaten-kota/kecamatan), tanggal lahir, jenis
  kelamin (perempuan = tanggal + 40), usia, dan nomor urut.
- Field ``name`` adalah label yang DIKETIK PENGGUNA sendiri (mis. dari daftar
  internal yang sah), bukan hasil pencarian identitas.
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterable

from ... import config

DISCLAIMER = (
    "Nama pemilik NIK tidak dapat diverifikasi dari sumber publik. Data yang "
    "ditampilkan berasal dari struktur NIK (kode wilayah Kemendagri, tanggal "
    "lahir, jenis kelamin) dan label nama yang Anda masukkan sendiri."
)

_WIB = timezone(timedelta(hours=7))
_WILAYAH_CACHE: dict[str, Any] | None = None
_SEPARATORS_RE = re.compile(r"[\s.\-]")
_LINE_SPLIT_RE = re.compile(r"\s*[,;|\t]\s*")


def load_wilayah() -> dict[str, dict[str, str]]:
    """Muat tabel kode wilayah Kemendagri (38 provinsi, 514 kab/kota, 7285 kecamatan)."""
    global _WILAYAH_CACHE
    if _WILAYAH_CACHE is None:
        path = config.package_data("wilayah.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        _WILAYAH_CACHE = {
            "provinces": data.get("provinces", {}),
            "regencies": data.get("regencies", {}),
            "districts": data.get("districts", {}),
        }
    return _WILAYAH_CACHE


def clean_nik(value: Any) -> str:
    """Buang spasi/titik/strip yang biasa dipakai saat menulis NIK."""
    return _SEPARATORS_RE.sub("", str(value or "").strip())


def _today_wib() -> date:
    return datetime.now(_WIB).date()


def _empty_result(raw: Any, name: str = "") -> dict[str, Any]:
    return {
        "nik": str(raw or "").strip(),
        "name": name or "",
        "name_source": "input" if name else None,
        "valid": False,
        "errors": [],
        "warnings": [],
        "gender": None,
        "birth_date": None,
        "age": None,
        "province": None,
        "regency": None,
        "district": None,
        "serial": None,
    }


def parse_nik(nik: Any, *, name: str = "", reference_date: date | None = None) -> dict[str, Any]:
    """Parse & validasi struktur NIK. Tidak pernah melakukan request jaringan."""
    ref = reference_date or _today_wib()
    result = _empty_result(nik, name)
    cleaned = clean_nik(nik)
    result["nik"] = cleaned or str(nik or "").strip()
    errors: list[str] = result["errors"]
    warnings: list[str] = result["warnings"]

    if not cleaned:
        errors.append("NIK kosong.")
        return result
    if not cleaned.isdigit():
        errors.append("NIK hanya boleh berisi 16 digit angka.")
        return result
    if len(cleaned) != 16:
        errors.append(f"Panjang NIK harus 16 digit (diberikan {len(cleaned)} digit).")
        return result

    wilayah = load_wilayah()
    province_code = cleaned[0:2]
    regency_code = cleaned[0:4]
    district_code = cleaned[0:6]
    serial = cleaned[12:16]
    result["serial"] = serial

    prov_name = wilayah["provinces"].get(province_code)
    if prov_name:
        result["province"] = {"code": province_code, "name": prov_name}
    else:
        errors.append(f"Kode provinsi '{province_code}' tidak dikenal.")

    reg_name = wilayah["regencies"].get(regency_code)
    if reg_name:
        result["regency"] = {"code": regency_code, "name": reg_name}
    elif prov_name:
        errors.append(f"Kode kabupaten/kota '{regency_code}' tidak dikenal.")

    dist_name = wilayah["districts"].get(district_code)
    if dist_name:
        result["district"] = {"code": district_code, "name": dist_name}
    elif reg_name:
        errors.append(f"Kode kecamatan '{district_code}' tidak dikenal.")

    # --- tanggal lahir & jenis kelamin ---
    day_raw = int(cleaned[6:8])
    female = day_raw > 40
    day = day_raw - 40 if female else day_raw
    month = int(cleaned[8:10])
    yy = int(cleaned[10:12])
    result["gender"] = "Perempuan" if female else "Laki-laki"

    # inferensi abad: 20yy bila tidak melewati tahun berjalan, selain itu 19yy
    year = 2000 + yy if 2000 + yy <= ref.year else 1900 + yy
    result["birth_year_rule"] = "20yy" if year >= 2000 else "19yy"

    date_ok = True
    if not (1 <= day <= 31):
        errors.append(f"Tanggal lahir tidak valid (tanggal {day_raw}).")
        date_ok = False
    if not (1 <= month <= 12):
        errors.append(f"Bulan lahir tidak valid ({month:02d}).")
        date_ok = False
    birth: date | None = None
    if date_ok:
        try:
            birth = date(year, month, day)
        except ValueError:
            errors.append(f"Tanggal lahir tidak ada di kalender: {day:02d}-{month:02d}-{year}.")
            date_ok = False
    if birth is not None:
        if birth > ref:
            errors.append(f"Tanggal lahir {birth.isoformat()} berada di masa depan.")
            birth = None
        else:
            result["birth_date"] = birth.isoformat()
            age = ref.year - birth.year - ((ref.month, ref.day) < (birth.month, birth.day))
            result["age"] = int(age)
            if age > 120:
                warnings.append(f"Usia tidak wajar ({age} tahun) — periksa kembali digit tahun lahir.")

    if serial == "0000":
        warnings.append("Nomor urut 0000 umumnya tidak diterbitkan; periksa kembali NIK.")
    elif serial.isdigit() and int(serial) > 9999:
        warnings.append("Nomor urut di luar rentang 0001–9999.")

    result["valid"] = len(errors) == 0
    return result


# --------------------------------------------------------------------------
# Parsing batch (NIK + nama)
# --------------------------------------------------------------------------
def looks_like_nik(value: Any) -> bool:
    cleaned = clean_nik(value)
    return cleaned.isdigit() and len(cleaned) == 16


def parse_input_item(item: Any) -> tuple[str, str]:
    """Terima 'NIK', 'NIK,Nama', 'Nama,NIK', atau dict {nik, nama/name}.

    Return (nik, nama). Nama dianggap label dari pengguna.
    """
    if isinstance(item, dict):
        nik = item.get("nik") or item.get("NIK") or item.get("no_nik") or ""
        name = item.get("nama") or item.get("name") or item.get("label") or ""
        return str(nik).strip(), str(name).strip()
    if isinstance(item, (list, tuple)):
        parts = [str(p).strip() for p in item if str(p).strip()]
    else:
        text = str(item or "").strip()
        if not text:
            return "", ""
        parts = [p.strip() for p in _LINE_SPLIT_RE.split(text) if p.strip()]
    if not parts:
        return "", ""
    nik, name = "", ""
    for part in parts:
        if not nik and (looks_like_nik(part) or clean_nik(part).isdigit()):
            nik = part
        elif not name:
            name = part
    if not nik and len(parts) == 1:
        nik = parts[0]
        if name == nik:
            name = ""
    return nik, name


def _is_header_row(parts: list[str]) -> bool:
    lowered = {p.strip().lower() for p in parts}
    has_nik = bool(lowered & {"nik", "no_nik", "no nik", "nomor nik", "no. nik"})
    has_name = bool(lowered & {"nama", "name", "nama lengkap", "label"})
    return has_nik and (has_name or len(parts) == 1)


def parse_nik_text(text: str) -> list[tuple[str, str]]:
    """Parse teks multi-baris: satu NIK per baris atau 'NIK,Nama' / 'Nama,NIK'."""
    items: list[tuple[str, str]] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in _LINE_SPLIT_RE.split(line) if p.strip()]
        if _is_header_row(parts):
            continue
        nik, name = parse_input_item(line)
        if nik or name:
            items.append((nik, name))
    return items


def parse_nik_file(path: str) -> list[tuple[str, str]]:
    """Baca CSV/TSV/TXT berisi NIK dan (opsional) nama."""
    from pathlib import Path

    p = Path(path)
    text = p.read_text(encoding="utf-8-sig", errors="replace")
    if p.suffix.lower() == ".json":
        data = json.loads(text)
        rows = data if isinstance(data, list) else data.get("items") or data.get("results") or []
        return [parse_input_item(r) for r in rows]
    if p.suffix.lower() in (".csv", ".tsv"):
        sample = text[:4096]
        delimiter = "\t" if p.suffix.lower() == ".tsv" else ","
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            delimiter = dialect.delimiter
        except csv.Error:
            pass
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        rows = list(reader)
        items: list[tuple[str, str]] = []
        for idx, row in enumerate(rows):
            cells = [c.strip() for c in row if c.strip()]
            if not cells:
                continue
            if idx == 0 and _is_header_row(cells):
                continue
            nik, name = parse_input_item(cells if len(cells) > 1 else cells[0])
            if nik or name:
                items.append((nik, name))
        return items
    return parse_nik_text(text)


def scan_nik_batch(items: Iterable[Any], *, reference_date: date | None = None) -> dict[str, Any]:
    """Scan banyak NIK sekaligus; nama (bila ada) hanya label dari input."""
    pairs: list[tuple[str, str]] = []
    for item in items:
        nik, name = parse_input_item(item)
        if nik or name:
            pairs.append((nik, name))
    results = [parse_nik(nik, name=name, reference_date=reference_date) for nik, name in pairs]
    by_province: dict[str, int] = {}
    gender_count = {"Laki-laki": 0, "Perempuan": 0}
    valid = 0
    for r in results:
        if r["valid"]:
            valid += 1
        if r.get("province"):
            by_province[r["province"]["name"]] = by_province.get(r["province"]["name"], 0) + 1
        if r.get("gender") and r["valid"]:
            gender_count[r["gender"]] += 1
    return {
        "total": len(results),
        "valid": valid,
        "invalid": len(results) - valid,
        "duplicates": _count_duplicates(results),
        "gender": gender_count,
        "by_province": dict(sorted(by_province.items(), key=lambda kv: (-kv[1], kv[0]))),
        "results": results,
        "disclaimer": DISCLAIMER,
    }


def _count_duplicates(results: list[dict]) -> int:
    seen: set[str] = set()
    dup = 0
    for r in results:
        nik = r.get("nik") or ""
        if nik in seen:
            dup += 1
        seen.add(nik)
    return dup


def export_csv(results: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "nik", "nama_input", "valid", "gender", "birth_date", "age",
        "province_code", "province", "regency_code", "regency",
        "district_code", "district", "serial", "errors", "warnings",
    ])
    for r in results:
        writer.writerow([
            r.get("nik", ""),
            r.get("name", ""),
            "ya" if r.get("valid") else "tidak",
            r.get("gender") or "",
            r.get("birth_date") or "",
            r.get("age") if r.get("age") is not None else "",
            (r.get("province") or {}).get("code", ""),
            (r.get("province") or {}).get("name", ""),
            (r.get("regency") or {}).get("code", ""),
            (r.get("regency") or {}).get("name", ""),
            (r.get("district") or {}).get("code", ""),
            (r.get("district") or {}).get("name", ""),
            r.get("serial") or "",
            "; ".join(r.get("errors") or []),
            "; ".join(r.get("warnings") or []),
        ])
    return buf.getvalue()


def export_json(batch: dict[str, Any]) -> str:
    return json.dumps(batch, ensure_ascii=False, indent=2)


# --------------------------------------------------------------------------
# Pencarian kode wilayah (bukan pencarian orang)
# --------------------------------------------------------------------------
def search_regions(query: str, limit: int = 50) -> list[dict[str, str]]:
    q = (query or "").strip().lower()
    if not q:
        return []
    wilayah = load_wilayah()
    out: list[dict[str, str]] = []
    for code, name in wilayah["provinces"].items():
        if q in name.lower() or code.startswith(q):
            out.append({"code": code, "name": name, "level": "provinsi"})
    for code, name in wilayah["regencies"].items():
        if len(out) >= limit:
            break
        if q in name.lower():
            prov = wilayah["provinces"].get(code[:2], "")
            out.append({"code": code, "name": name, "level": "kabupaten/kota", "province": prov})
    for code, name in wilayah["districts"].items():
        if len(out) >= limit:
            break
        if q in name.lower():
            reg = wilayah["regencies"].get(code[:4], "")
            out.append({"code": code, "name": name, "level": "kecamatan", "regency": reg})
    return out[:limit]


def wilayah_stats() -> dict[str, int]:
    w = load_wilayah()
    return {"provinces": len(w["provinces"]), "regencies": len(w["regencies"]), "districts": len(w["districts"])}


def format_nik_text(r: dict[str, Any]) -> str:
    """Ringkasan manusiawi untuk output CLI."""
    lines = []
    label = f" ({r['name']})" if r.get("name") else ""
    lines.append(f"NIK {r.get('nik','')}{label} — {'VALID' if r.get('valid') else 'TIDAK VALID'}")
    if r.get("errors"):
        for e in r["errors"]:
            lines.append(f"  ✗ {e}")
    if r.get("warnings"):
        for w in r["warnings"]:
            lines.append(f"  ! {w}")
    if r.get("province"):
        lines.append(f"  Provinsi      : {r['province']['name']} ({r['province']['code']})")
    if r.get("regency"):
        lines.append(f"  Kabupaten/Kota: {r['regency']['name']} ({r['regency']['code']})")
    if r.get("district"):
        lines.append(f"  Kecamatan     : {r['district']['name']} ({r['district']['code']})")
    if r.get("gender"):
        lines.append(f"  Jenis kelamin : {r['gender']}")
    if r.get("birth_date"):
        lines.append(f"  Tanggal lahir : {r['birth_date']} (usia {r['age']} tahun)")
    if r.get("serial"):
        lines.append(f"  Nomor urut    : {r['serial']}")
    return "\n".join(lines)
