"""Pengujian modul source: SAST, secret scanning, dan SCA (OSV.dev dimock)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

FAKE_GHP = "ghp_" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"
FAKE_AWS = "AKIA" + "Z7QW3RT5YU7IOP2X"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# SAST
# ---------------------------------------------------------------------------
def test_rule_packs_and_detect_language():
    from goodseye.modules.source import scan_repo

    packs, errors = scan_repo.load_rule_packs()
    assert errors == []
    assert {"php", "javascript", "typescript", "golang", "python"} <= set(packs)
    for lang, pack in packs.items():
        assert pack["language"] == lang and pack["rules"], lang
        for rule in pack["rules"]:
            assert rule["id"] and rule["title"] and rule["severity"] in ("info", "low", "medium", "high", "critical")
            assert rule["_rx"] is not None

    assert scan_repo.detect_language("app.py", packs) == "python"
    assert scan_repo.detect_language("web/index.php", packs) == "php"
    assert scan_repo.detect_language("src/main.go", packs) == "golang"
    assert scan_repo.detect_language("src/app.js", packs) in ("javascript", "typescript")
    assert scan_repo.detect_language("README.md", packs) is None
    assert scan_repo.detect_language("tanpa-ekstensi", packs) is None
    # filter bahasa
    assert scan_repo.detect_language("app.py", packs, selected={"php"}) is None

    missing, missing_err = scan_repo.load_rule_packs("/tidak/ada/rules")
    assert missing == {} and missing_err and "tidak ditemukan" in missing_err[0]


def test_scan_text_content_rules_and_exclusions():
    from goodseye.modules.source import scan_repo

    packs, _ = scan_repo.load_rule_packs()

    code = (
        "import os, subprocess, yaml\n"
        "def f(user_input, cmd, db):\n"
        "    eval(user_input)\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    os.system(cmd)\n"
        "    return yaml.load(user_input)\n"
        "def g(uid, cur):\n"
        '    cur.execute(f"SELECT * FROM users WHERE id={uid}")\n'
        "def aman(data):\n"
        "    return yaml.safe_load(data)\n"
    )
    matches = scan_repo.scan_text_content(code, "app.py", packs)
    rule_ids = {m["rule_id"] for m in matches}
    assert {"py-eval-exec", "py-subprocess-shell-true", "py-os-system", "py-yaml-load", "py-sql-fstring"} <= rule_ids
    eval_match = next(m for m in matches if m["rule_id"] == "py-eval-exec")
    assert eval_match["file"] == "app.py" and eval_match["line"] == 3
    assert eval_match["language"] == "python" and eval_match["severity"] == "high"
    assert eval_match["cwe"] == "CWE-95" and eval_match["remediation"]
    assert "eval(" in eval_match["snippet"] and eval_match["column"] >= 1
    # yaml.load dengan Loader aman tidak dianggap temuan, safe_load juga tidak
    safe = scan_repo.scan_text_content("yaml.load(data, Loader=yaml.SafeLoader)\nyaml.safe_load(data)\n", "a.py", packs)
    assert all(m["rule_id"] != "py-yaml-load" for m in safe)
    # bahasa dari ekstensi; file non-kode tidak menghasilkan apa pun
    assert scan_repo.scan_text_content(code, "notes.txt", packs) == []
    assert scan_repo.scan_text_content("", "app.py", packs) == []


def test_sast_findings_shape(tmp_path):
    from goodseye.modules.source import scan_repo

    packs, _ = scan_repo.load_rule_packs()
    f = _write(tmp_path / "vuln.py", "def f(x):\n    return eval(x)\n")
    matches = scan_repo.scan_file(f, packs)
    assert len(matches) == 1
    findings = scan_repo.sast_findings(matches, str(tmp_path))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.module == "source/sast/python"
    assert finding.severity == "high" and finding.cwe == "CWE-95"
    assert "vuln.py:2" in finding.name
    d = finding.to_dict()
    assert d["meta"]["rule_id"] == "py-eval-exec" and d["meta"]["file"] == "vuln.py"


# ---------------------------------------------------------------------------
# Secret scanning
# ---------------------------------------------------------------------------
def test_secret_detection_masking_and_placeholders():
    from goodseye.modules.osint import github_secrets

    text = (
        f'GITHUB_TOKEN = "{FAKE_GHP}"\n'
        f'aws_access_key_id = "{FAKE_AWS}"\n'
        'placeholder = "AKIAIOSFODNN7EXAMPLE"\n'
        'password = "changeme"\n'
    )
    raw_matches = github_secrets.scan_text_raw(text, source="config.py", location="config.py")
    types = {m["secret_type"] for m in raw_matches}
    assert "github_token" in types and "aws_access_key" in types
    assert all("_raw" in m for m in raw_matches)
    # allowlist & placeholder diabaikan
    assert not any(m["_raw"] == "AKIAIOSFODNN7EXAMPLE" for m in raw_matches)
    assert not any(m["_raw"] == "changeme" for m in raw_matches)

    public = github_secrets.scan_text(text, source="config.py", location="config.py")
    assert public and all("_raw" not in m for m in public)
    dumped = json.dumps(public)
    assert FAKE_GHP not in dumped and FAKE_AWS not in dumped
    token_match = next(m for m in public if m["secret_type"] == "github_token")
    assert token_match["masked"].startswith("ghp_") and "…" in token_match["masked"]
    assert token_match["location"] == "config.py:1" and token_match["line"] == 1
    assert token_match["severity"] == "high" and token_match["entropy"] > 3.0
    assert token_match["context"] and FAKE_GHP not in token_match["context"]

    assert github_secrets.mask_secret("") == ""
    assert github_secrets.mask_secret("abc") == "•••"
    assert github_secrets.mask_secret("1234567890") == "••••••••"
    assert github_secrets.mask_secret("01234567891") == "0123…7891"
    assert "…" in github_secrets.mask_secret(FAKE_GHP)
    assert github_secrets.shannon_entropy("aaaaaaaa") < github_secrets.shannon_entropy("aB3$xY9!zQ")
    assert github_secrets.scan_text("") == []

    findings = github_secrets.matches_to_findings(public, "repo", module="source/secrets")
    assert len(findings) == len(public)
    assert all(f.module == "source/secrets" for f in findings)
    assert all(FAKE_GHP not in f.evidence and FAKE_AWS not in f.evidence for f in findings)


def test_scan_repository_secrets_working_tree_and_findings(tmp_path):
    from goodseye.modules.source import secrets

    _write(tmp_path / "config.py", f'GITHUB_TOKEN = "{FAKE_GHP}"\n')
    _write(tmp_path / "sub" / "keys.txt", f"AWS_KEY={FAKE_AWS}\n")
    _write(tmp_path / "bersih.py", "print('halo dunia')\n")
    _write(tmp_path / "node_modules" / "vendor.js", f'const t = "{FAKE_GHP}";\n')

    report = secrets.scan_repository_secrets(tmp_path, include_history=True)
    assert report["errors"] == [] and report["commits_scanned"] == 0
    assert report["files_scanned"] >= 2
    assert len(report["matches"]) >= 2
    assert FAKE_GHP not in json.dumps(report) and FAKE_AWS not in json.dumps(report)
    # node_modules dikecualikan secara default
    assert not any("node_modules" in m["location"] for m in report["matches"])

    findings = secrets.secret_findings(report["matches"], "repo-lokal")
    assert findings and all(f.module == "source/secrets" for f in findings)
    assert all(f.target == "repo-lokal" for f in findings)
    assert all(FAKE_GHP not in f.evidence for f in findings)

    missing = secrets.scan_repository_secrets(tmp_path / "tidak-ada")
    assert missing["matches"] == [] and missing["errors"]
    assert secrets.secret_findings([], "x") == []


# ---------------------------------------------------------------------------
# Parser manifest SCA
# ---------------------------------------------------------------------------
def test_sca_constraint_and_manifest_parsers(tmp_path):
    from goodseye.modules.source import sca_osv

    c2v = sca_osv.constraint_to_version
    assert c2v("^1.2.3") == "1.2.3"
    assert c2v("~2.0") == "2.0.0"
    assert c2v(">=1.24.0,<2") == "1.24.0"
    assert c2v("==2.25.1") == "2.25.1"
    assert c2v("1.2.3-beta.1") == "1.2.3-beta.1"
    assert c2v("v1.2.3") == "1.2.3"
    assert c2v("1.2.x") == "1.2.0"
    assert c2v("*") is None and c2v("latest") is None and c2v("") is None and c2v(None) is None
    assert c2v("workspace:*") is None and c2v("https://x.test/y.tgz") is None

    req = _write(
        tmp_path / "requirements.txt",
        "# komentar\n"
        "requests==2.25.1\n"
        'Flask>=2.0,<3 ; python_version >= "3.8"\n'
        "urllib3[socks]==1.26.5\n"
        "-r other.txt\n"
        "git+https://github.com/x/y.git\n"
        "my-pkg @ https://example.com/pkg.whl\n"
        "django~=3.2.0\n",
    )
    assert sca_osv.parse_requirements_txt(req) == [
        {"name": "requests", "version": "2.25.1", "ecosystem": "PyPI"},
        {"name": "flask", "version": "2.0.0", "ecosystem": "PyPI"},
        {"name": "urllib3", "version": "1.26.5", "ecosystem": "PyPI"},
        {"name": "django", "version": "3.2.0", "ecosystem": "PyPI"},
    ]

    pkg = _write(
        tmp_path / "package.json",
        json.dumps(
            {
                "dependencies": {"lodash": "^4.17.20", "local": "file:../x", "ws": "workspace:*", "gitdep": "github:u/r"},
                "devDependencies": {"jest": "~29.0.0"},
            }
        ),
    )
    assert sca_osv.parse_package_json(pkg) == [
        {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        {"name": "jest", "version": "29.0.0", "ecosystem": "npm"},
    ]

    lock3 = _write(
        tmp_path / "package-lock.json",
        json.dumps(
            {
                "name": "x",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "x"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/a/node_modules/b": {"version": "1.0.0"},
                    "node_modules/link": {"link": True, "resolved": "../link"},
                },
            }
        ),
    )
    assert sca_osv.parse_package_lock(lock3) == [
        {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        {"name": "b", "version": "1.0.0", "ecosystem": "npm"},
    ]

    gomod = _write(
        tmp_path / "go.mod",
        "module example.com/m\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n"
        "\tgolang.org/x/crypto v0.1.0 // indirect\n)\nrequire github.com/pkg/errors v0.9.1\n",
    )
    assert sca_osv.parse_go_mod(gomod) == [
        {"name": "github.com/gin-gonic/gin", "version": "v1.9.0", "ecosystem": "Go"},
        {"name": "golang.org/x/crypto", "version": "v0.1.0", "ecosystem": "Go"},
        {"name": "github.com/pkg/errors", "version": "v0.9.1", "ecosystem": "Go"},
    ]

    pyproject = _write(
        tmp_path / "pyproject.toml",
        '[project]\nname="x"\ndependencies=["requests==2.31.0", "click>=8.0"]\n'
        '[project.optional-dependencies]\ndev=["pytest==7.4.0"]\n',
    )
    assert sca_osv.parse_pyproject_toml(pyproject) == [
        {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
        {"name": "click", "version": "8.0.0", "ecosystem": "PyPI"},
        {"name": "pytest", "version": "7.4.0", "ecosystem": "PyPI"},
    ]

    pipfile = _write(
        tmp_path / "Pipfile.lock",
        json.dumps({"default": {"requests": {"version": "==2.25.1"}}, "develop": {"pytest": {"version": "==7.4.0"}}}),
    )
    assert sca_osv.parse_pipfile_lock(pipfile) == [
        {"name": "requests", "version": "2.25.1", "ecosystem": "PyPI"},
        {"name": "pytest", "version": "7.4.0", "ecosystem": "PyPI"},
    ]

    # parser lain: yarn, pnpm, poetry, composer, go.sum
    yarn = _write(
        tmp_path / "yarn.lock",
        '# yarn lockfile v1\n\n"lodash@^4.17.20":\n  version "4.17.20"\n\n"@scope/pkg@^1.2.3":\n  version "1.2.5"\n',
    )
    assert sca_osv.parse_yarn_lock(yarn) == [
        {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        {"name": "@scope/pkg", "version": "1.2.5", "ecosystem": "npm"},
    ]
    pnpm = _write(
        tmp_path / "pnpm-lock.yaml",
        "lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.20:\n    resolution: {integrity: sha512-x}\n"
        "  /@scope/pkg@1.2.5:\n    resolution: {integrity: sha512-y}\n",
    )
    pnpm_items = sca_osv.parse_pnpm_lock(pnpm)
    assert {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"} in pnpm_items
    assert any(i["name"] == "@scope/pkg" and i["version"] == "1.2.5" for i in pnpm_items)

    poetry = _write(
        tmp_path / "poetry.lock",
        '[[package]]\nname = "requests"\nversion = "2.25.1"\n\n[[package]]\nname = "urllib3"\nversion = "1.26.5"\n',
    )
    assert sca_osv.parse_poetry_lock(poetry) == [
        {"name": "requests", "version": "2.25.1", "ecosystem": "PyPI"},
        {"name": "urllib3", "version": "1.26.5", "ecosystem": "PyPI"},
    ]

    composer_lock = _write(
        tmp_path / "composer.lock",
        json.dumps({"packages": [{"name": "monolog/monolog", "version": "2.9.1"}], "packages-dev": [{"name": "phpunit/phpunit", "version": "9.6.0"}]}),
    )
    comp = sca_osv.parse_composer_lock(composer_lock)
    assert {"name": "monolog/monolog", "version": "2.9.1", "ecosystem": "Packagist"} in comp
    assert any(i["name"] == "phpunit/phpunit" for i in comp)

    composer_json = _write(
        tmp_path / "composer.json",
        json.dumps({"require": {"php": ">=8.1", "guzzlehttp/guzzle": "^7.8"}, "require-dev": {"phpunit/phpunit": "^10.0"}}),
    )
    cj = sca_osv.parse_composer_json(composer_json)
    assert {"name": "guzzlehttp/guzzle", "version": "7.8.0", "ecosystem": "Packagist"} in cj
    assert all(i["name"] != "php" for i in cj)

    gosum = _write(
        tmp_path / "go.sum",
        "github.com/gin-gonic/gin v1.9.0 h1:abc=\n"
        "github.com/gin-gonic/gin v1.9.0/go.mod h1:def=\n",
    )
    assert sca_osv.parse_go_sum(gosum) == [{"name": "github.com/gin-gonic/gin", "version": "v1.9.0", "ecosystem": "Go"}]

    # file manifest tunggal lewat parse_manifest_file
    assert sca_osv.parse_manifest_file(req)[0]["name"] == "requests"
    assert sca_osv.parse_manifest_file(tmp_path / "bukan-manifest.xyz") == []


def test_collect_packages_walks_directory(tmp_path):
    from goodseye.modules.source import sca_osv

    _write(tmp_path / "requirements.txt", "requests==2.25.1\nflask==2.0.0\n")
    _write(tmp_path / "api" / "requirements-dev.txt", "requests==2.25.1\npytest==7.4.0\n")
    _write(tmp_path / "web" / "package.json", json.dumps({"dependencies": {"lodash": "^4.17.20"}}))
    _write(tmp_path / "node_modules" / "x" / "package.json", json.dumps({"dependencies": {"diabaikan": "^1.0.0"}}))

    collected = sca_osv.collect_packages(tmp_path)
    assert collected["errors"] == []
    files = {m["file"] for m in collected["manifests"]}
    assert files == {"requirements.txt", "api/requirements-dev.txt", "web/package.json"}
    names = [(p["name"], p["ecosystem"], p["manifest"]) for p in collected["packages"]]
    # duplikat requests lintas manifest di-dedupe
    assert sum(1 for n in names if n[0] == "requests") == 1
    assert ("lodash", "npm", "web/package.json") in names
    assert all(n[0] != "diabaikan" for n in names)
    assert sca_osv.collect_packages(tmp_path / "tidak-ada")["errors"]


# ---------------------------------------------------------------------------
# OSV (MockTransport; tidak ada jaringan nyata)
# ---------------------------------------------------------------------------
def _osv_transport(seen: dict | None = None) -> httpx.MockTransport:
    calls: list[str] = []
    if seen is not None:
        seen["calls"] = calls

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.method == "POST" and request.url.path == "/v1/querybatch":
            payload = json.loads(request.content.decode("utf-8"))
            results = []
            for q in payload.get("queries", []):
                if q["package"]["name"] == "requests":
                    results.append({"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-2021-1"}]})
                else:
                    results.append({})
            return httpx.Response(200, json={"results": results})
        if request.method == "GET" and request.url.path == "/v1/vulns/GHSA-aaaa":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-aaaa",
                    "aliases": ["CVE-2023-0001"],
                    "summary": "Requests rentan contoh",
                    "details": "Detail panjang advisory contoh.",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                    "affected": [
                        {
                            "package": {"name": "requests", "ecosystem": "PyPI"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}],
                        }
                    ],
                    "references": [{"url": "https://example.test/advisory/GHSA-aaaa"}],
                    "database_specific": {"cwe_ids": ["CWE-400"]},
                },
            )
        if request.method == "GET" and request.url.path == "/v1/vulns/PYSEC-2021-1":
            return httpx.Response(200, json={"id": "PYSEC-2021-1", "summary": "Advisory kedua", "database_specific": {"severity": "moderate"}})
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


def test_cvss_and_normalize_vuln():
    from goodseye.modules.source import sca_osv

    score = sca_osv.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == pytest.approx(9.8, abs=0.05)
    low = sca_osv.cvss3_base_score("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert low is not None and 0 < low < 4
    assert sca_osv.cvss3_base_score("bukan vektor") is None
    assert sca_osv.score_to_severity(9.8) == "critical"
    assert sca_osv.score_to_severity(7.5) == "high"
    assert sca_osv.score_to_severity(5.0) == "medium"
    assert sca_osv.score_to_severity(2.0) == "low"
    assert sca_osv.score_to_severity(None) == "medium"
    assert sca_osv.score_to_severity(0) == "info"

    raw = {
        "id": "OSV-1",
        "aliases": ["CVE-2024-9999"],
        "summary": "S" * 400,
        "details": "D" * 4000,
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {"package": {"name": "pkg-a"}, "ranges": [{"events": [{"fixed": "1.2.4"}]}]},
            {"package": {"name": "pkg-b"}, "ranges": [{"events": [{"fixed": "9.9.9"}]}]},
        ],
        "references": [{"url": "https://a.test/1"}, {"url": "https://a.test/1"}, {"type": "WEB"}],
        "database_specific": {"cwe_ids": ["CWE-89", "CWE-20"]},
    }
    norm = sca_osv.normalize_vuln(raw, package_name="pkg-a")
    assert norm["id"] == "OSV-1" and norm["cves"] == ["CVE-2024-9999"]
    assert norm["severity"] == "critical" and norm["cvss"] == pytest.approx(9.8, abs=0.05)
    assert norm["fixed_versions"] == ["1.2.4"]
    assert norm["references"] == ["https://a.test/1"]
    assert len(norm["summary"]) == 300 and len(norm["details"]) == 3000
    assert norm["cwe_ids"] == ["CWE-89", "CWE-20"]

    no_cvss = sca_osv.normalize_vuln({"id": "GHSA-x", "database_specific": {"severity": "moderate"}})
    assert no_cvss["severity"] == "medium" and no_cvss["cvss"] is None


def test_query_osv_with_mock_transport():
    from goodseye.modules.source import sca_osv

    seen: dict = {}
    transport = _osv_transport(seen)
    packages = [
        {"name": "requests", "version": "2.25.1", "ecosystem": "PyPI", "manifest": "requirements.txt"},
        {"name": "aman", "version": "1.0.0", "ecosystem": "npm", "manifest": "package.json"},
    ]
    result = asyncio.run(sca_osv.query_osv(packages, transport=transport, api_base="https://osv.test"))
    assert result["ok"] is True and result["error"] == "" and result["queried"] == 2
    assert result["api_base"] == "https://osv.test"
    assert len(result["results"]) == 1
    hit = result["results"][0]
    assert hit["name"] == "requests" and hit["manifest"] == "requirements.txt"
    vulns = hit["vulnerabilities"]
    assert [v["id"] for v in vulns] == ["GHSA-aaaa", "PYSEC-2021-1"]  # urut CVSS desc
    assert vulns[0]["severity"] == "critical" and vulns[0]["fixed_versions"] == ["2.31.0"]
    assert vulns[1]["severity"] == "medium"
    assert "POST /v1/querybatch" in seen["calls"]
    assert "GET /v1/vulns/GHSA-aaaa" in seen["calls"] and "GET /v1/vulns/PYSEC-2021-1" in seen["calls"]

    # paket kosong tidak memanggil jaringan
    empty_seen: dict = {}
    empty = asyncio.run(sca_osv.query_osv([], transport=_osv_transport(empty_seen)))
    assert empty["ok"] is True and empty["queried"] == 0 and empty["results"] == []
    assert empty_seen["calls"] == []

    # fetch_details=False tidak mengambil detail advisory
    seen2: dict = {}
    nodetail = asyncio.run(sca_osv.query_osv(packages, transport=_osv_transport(seen2), fetch_details=False))
    assert nodetail["ok"] is True and nodetail["results"]
    assert all(not c.startswith("GET ") for c in seen2["calls"])
    assert nodetail["results"][0]["vulnerabilities"][0]["id"] == "GHSA-aaaa"


def test_query_osv_network_error_handled():
    from goodseye.modules.source import sca_osv

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("koneksi ditolak", request=request)

    res = asyncio.run(
        sca_osv.query_osv(
            [{"name": "x", "version": "1.0.0", "ecosystem": "PyPI"}],
            transport=httpx.MockTransport(boom),
        )
    )
    assert res["ok"] is False and "OSV.dev tidak dapat dihubungi" in res["error"] and res["results"] == []

    def server_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="down")

    res2 = asyncio.run(
        sca_osv.query_osv(
            [{"name": "x", "version": "1.0.0", "ecosystem": "PyPI"}],
            transport=httpx.MockTransport(server_error),
        )
    )
    assert res2["ok"] is False and res2["error"] and res2["results"] == []


def test_scan_manifests_and_sca_findings(tmp_path):
    from goodseye.modules.source import sca_osv

    _write(tmp_path / "requirements.txt", "requests==2.25.1\nflask==2.0.0\n")
    _write(tmp_path / "web" / "package.json", json.dumps({"dependencies": {"lodash": "^4.17.20"}}))

    report = asyncio.run(
        sca_osv.scan_manifests(tmp_path, transport=_osv_transport(), query=True, api_base="https://osv.test")
    )
    assert report["ok"] is True and report["error"] == ""
    assert report["package_count"] == 3 and len(report["manifests"]) == 2
    assert report["query"]["queried"] == 3 and "results" not in report["query"]
    assert len(report["results"]) == 1

    findings = sca_osv.sca_findings(report, "repo-x")
    assert len(findings) == 2
    f0 = findings[0]
    assert f0.module == "source/sca" and f0.severity == "critical" and f0.confidence == "high"
    assert f0.cwe == "CWE-400" and f0.target == "repo-x"
    assert "requests 2.25.1" in f0.name and "GHSA-aaaa" in f0.name
    assert "2.31.0" in f0.remediation and "Manifest: requirements.txt" in f0.evidence
    assert f0.meta["vuln_id"] == "GHSA-aaaa" and f0.meta["fixed_versions"] == ["2.31.0"]
    f1 = findings[1]
    assert f1.severity == "medium" and "Pantau advisory" in f1.remediation and f1.cwe == "CWE-1104"

    # query=False tidak menyentuh jaringan
    offline = asyncio.run(sca_osv.scan_manifests(tmp_path, query=False))
    assert offline["ok"] is True and offline["query"] is None and offline["results"] == []
    assert sca_osv.sca_findings(offline, "x") == []
    # file bukan manifest
    empty = asyncio.run(sca_osv.scan_manifests(_write(tmp_path / "catatan.txt", "halo\n"), query=False))
    assert empty["package_count"] == 0 and empty["manifests"] == []


# ---------------------------------------------------------------------------
# scan_repo end-to-end (mock OSV)
# ---------------------------------------------------------------------------
def test_scan_repo_end_to_end_with_mock_osv(tmp_path):
    from goodseye.modules.source import scan_repo

    repo = tmp_path / "repo"
    _write(
        repo / "app.py",
        "import subprocess\n\n"
        "def jalankan(user_input, cmd):\n"
        "    eval(user_input)\n"
        "    subprocess.run(cmd, shell=True)\n",
    )
    _write(repo / "config.py", f'GITHUB_TOKEN = "{FAKE_GHP}"\n')
    _write(repo / "requirements.txt", "requests==2.25.1\nflask==2.0.0\n")
    _write(repo / "web" / "package.json", json.dumps({"dependencies": {"lodash": "^4.17.20"}}))
    _write(repo / "node_modules" / "x" / "evil.py", "eval(x)\n")

    seen: dict = {}
    logs: list[str] = []
    report = asyncio.run(
        scan_repo.scan_repo(
            repo,
            include_history=False,
            transport=_osv_transport(seen),
            log=logs.append,
        )
    )
    assert report["errors"] == [] and report["truncated"] is False
    assert report["languages"] == {"python": 2}
    assert report["files_scanned"] == 2
    rule_ids = {m["rule_id"] for m in report["matches"]}
    assert {"py-eval-exec", "py-subprocess-shell-true"} <= rule_ids
    assert all(not m["file"].startswith("node_modules") for m in report["matches"])
    assert len(report["secret_matches"]) == 1
    assert report["secret_matches"][0]["secret_type"] == "github_token"
    assert FAKE_GHP not in json.dumps(report, default=str)

    sca = report["sca"]
    assert sca["ok"] is True and sca["package_count"] == 3
    assert any(r["name"] == "requests" for r in sca["results"])

    modules = {f.module for f in report["findings"]}
    assert {"source/sast/python", "source/secrets", "source/sca"} <= modules
    assert len(report["findings"]) == 2 + 1 + 2
    assert any("SAST:" in line for line in logs) and any("source scan selesai" in line for line in logs)

    # serialisasi JSON aman
    as_dict = scan_repo.report_to_dict(report)
    encoded = json.dumps(as_dict)
    assert '"findings"' in encoded and '"module": "source/sca"' in encoded

    # filter bahasa: hanya javascript → file python tidak dipindai SAST
    only_js = asyncio.run(scan_repo.scan_repo(repo, languages=["javascript"], include_secrets=False, include_sca=False))
    assert only_js["files_scanned"] == 0 and only_js["matches"] == [] and only_js["secret_matches"] == []

    # osv_query=False dan lolos dari error jaringan
    offline = asyncio.run(scan_repo.scan_repo(repo, include_secrets=False, osv_query=False))
    assert offline["sca"]["ok"] is True and offline["sca"]["results"] == []
    assert offline["errors"] == []


def test_scan_repo_single_manifest_and_missing_path(tmp_path):
    from goodseye.modules.source import scan_repo

    req = _write(tmp_path / "requirements.txt", "requests==2.25.1\n")
    rep = asyncio.run(scan_repo.scan_repo(req, include_secrets=False, include_sca=True, include_history=False, transport=_osv_transport()))
    assert rep["files_scanned"] == 0 and rep["sca"]["package_count"] == 1
    assert rep["sca"]["results"] and any(f.module == "source/sca" for f in rep["findings"])

    missing = asyncio.run(scan_repo.scan_repo(tmp_path / "tidak-ada", include_history=False))
    assert missing["files_scanned"] == 0 and missing["errors"] and "tidak ditemukan" in missing["errors"][0]

    # helper URL/persistensi
    assert scan_repo.extract_owner_repo("https://github.com/geng/goods-eye.git") == ("geng", "goods-eye")
    assert scan_repo.extract_owner_repo("github.com/geng/repo") == ("geng", "repo")
    assert scan_repo.extract_owner_repo("https://gitlab.com/a/b") is None
    row_id = scan_repo.persist_code_scan(None, str(tmp_path), "python", 3, [{"x": 1}])
    assert row_id > 0
