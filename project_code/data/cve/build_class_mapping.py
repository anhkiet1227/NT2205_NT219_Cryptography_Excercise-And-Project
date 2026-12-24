"""
Map the 10 AES weakness classes -> CWE (OWASP A04:2025) -> CVEs verified on NVD.

The CVE picks below were chosen by reading the NVD descriptions in the local cache
(data/cve/raw). This script re-reads the cache, so the CWE, CVSS, date and description
written to aes_class_cve_mapping.json come from NVD, not from this file. A pick that is
missing from the cache stops the build. Where the NVD CWE differs from the class CWE
the reason is written in cwe_note.

Usage: python project_code/data/cve/build_class_mapping.py
(run fetch_nvd_cves.py first; it also fetches every CVE listed here by ID)
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

CLASSES = [
    {"class_id": 0, "name": "Secure AES-GCM (no weakness)", "cwe_primary": [], "owasp_a04_related_cwes": [],
     "cves": [], "note_vi": "Lớp đối chứng an toàn, không gắn CVE."},
    {"class_id": 1, "name": "AES-ECB pattern leakage", "cwe_primary": ["CWE-327"], "owasp_a04_related_cwes": ["CWE-327", "CWE-326"],
     "cves": [
         ("CVE-2020-11500", "Zoom dùng AES-ECB cho audio/video: cùng khối rõ cho cùng khối mã."),
         ("CVE-2022-28382", "Ổ Verbatim mã hóa AES-ECB, lộ cấu trúc dữ liệu."),
         ("CVE-2002-1697", "VTun dùng ECB: cùng khối rõ cho cùng khối mã."),
     ]},
    {"class_id": 2, "name": "AES-CBC static / all-zero IV", "cwe_primary": ["CWE-329", "CWE-1204"], "owasp_a04_related_cwes": ["CWE-329", "CWE-323", "CWE-330", "CWE-326"],
     "cves": [
         ("CVE-2025-0714", "MobaXterm dùng IV toàn byte 0 khi mã hóa mật khẩu."),
         ("CVE-2023-48056", "PyPinkSign dùng IV tĩnh cho AES-CBC."),
         ("CVE-2025-1241", "GoAnywhere MFT dùng IV tĩnh."),
     ]},
    {"class_id": 3, "name": "AES-CBC predictable / sequential IV", "cwe_primary": ["CWE-329"], "owasp_a04_related_cwes": ["CWE-329", "CWE-330", "CWE-326"],
     "cves": [
         ("CVE-2022-46397", "FD.io VPP sinh IV dự đoán được cho CBC."),
         ("CVE-2011-3389", "BEAST: IV của bản ghi TLS 1.0 CBC dự đoán được (khối mã trước)."),
     ]},
    {"class_id": 4, "name": "AES-CBC padding oracle (distinct errors)", "cwe_primary": ["CWE-209", "CWE-203"], "owasp_a04_related_cwes": ["CWE-327", "CWE-1240"],
     "cves": [
         ("CVE-2010-3332", "ASP.NET trả lỗi padding khác nhau (padding oracle)."),
         ("CVE-2016-2107", "OpenSSL AES-NI CBC padding oracle.",
          "NVD gắn CWE-200/CWE-310 (lộ thông tin, nhóm lỗi mật mã), cùng bản chất padding oracle."),
         ("CVE-2026-29146", "Apache Tomcat EncryptInterceptor là padding oracle."),
     ]},
    {"class_id": 5, "name": "CBC MAC-then-encrypt timing oracle (Lucky13-like)", "cwe_primary": ["CWE-208", "CWE-385", "CWE-203"], "owasp_a04_related_cwes": ["CWE-327"],
     "cves": [
         ("CVE-2013-0169", "Lucky Thirteen: thời gian xử lý MAC phụ thuộc padding.",
          "NVD gắn CWE-310 (nhóm lỗi mật mã cũ), cơ chế là kênh kề thời gian."),
         ("CVE-2018-10844", "GnuTLS HMAC-SHA-256 bị tấn công kiểu Lucky Thirteen."),
         ("CVE-2026-32935", "phpseclib: padding oracle qua thời gian khi dùng AES-CBC."),
     ]},
    {"class_id": 6, "name": "AES-GCM nonce reuse", "cwe_primary": ["CWE-323"], "owasp_a04_related_cwes": ["CWE-323", "CWE-329"],
     "cves": [
         ("CVE-2026-81019", "wolfProvider sinh nonce GCM một lần, không tăng theo bản ghi."),
         ("CVE-2026-59099", "Apereo CAS dùng lại IV AES-GCM suốt vòng đời server."),
         ("CVE-2016-0270", "IBM Domino dùng lại nonce AES-GCM trong TLS.",
          "NVD gắn CWE-200 (lộ thông tin), nguyên nhân là dùng lại nonce GCM."),
     ]},
    {"class_id": 7, "name": "AES-CTR keystream reuse", "cwe_primary": ["CWE-323"], "owasp_a04_related_cwes": ["CWE-323", "CWE-330"],
     "cves": [
         ("CVE-2023-22912", "MediaWiki CheckUser dùng AES-CTR với nonce lặp lại."),
         ("CVE-2026-56369", "ImageMagick dùng lại nonce AES-CTR."),
         ("CVE-2017-13077", "KRACK: cài lại khóa làm reset bộ đếm/nonce, lặp keystream."),
     ]},
    {"class_id": 8, "name": "AES-GCM short / truncated tag accepted", "cwe_primary": ["CWE-347", "CWE-354"], "owasp_a04_related_cwes": ["CWE-327", "CWE-328"],
     "cves": [
         ("CVE-2023-37464", "cjose lấy độ dài tag từ chính tag nhận được (chấp nhận tag ngắn)."),
         ("CVE-2026-32313", "xmlseclibs không kiểm tra độ dài tag AES-GCM.",
          "NVD gắn CWE-354 (kiểm tra integrity sai), ngoài danh sách A04 nhưng đúng lỗi tag."),
         ("CVE-2025-54887", "Ruby jwe: tag xác thực có thể brute-force (tag bị cắt ngắn).",
          "NVD gắn CWE-354 (kiểm tra integrity sai), ngoài danh sách A04 nhưng đúng lỗi tag."),
     ]},
    {"class_id": 9, "name": "Weak key derivation / low-entropy key", "cwe_primary": ["CWE-916", "CWE-321", "CWE-326"], "owasp_a04_related_cwes": ["CWE-916", "CWE-321", "CWE-326", "CWE-327", "CWE-759", "CWE-760", "CWE-331"],
     "cves": [
         ("CVE-2026-118991", "CallBackery đệm mật khẩu thành khóa AES, không salt, không KDF."),
         ("CVE-2026-8881", "Securly dùng EVP_BytesToKey MD5 một vòng để tạo khóa AES.",
          "NVD ghi NVD-CWE-noinfo (chưa gắn CWE); mô tả là KDF yếu, tương ứng CWE-916."),
         ("CVE-2020-13777", "GnuTLS mã hóa session ticket bằng khóa toàn 0 trước khi xoay khóa."),
     ]},
    {"class_id": 10, "name": "Unauthenticated AES-CBC (bit-flip malleability)", "cwe_primary": ["CWE-353", "CWE-345"], "owasp_a04_related_cwes": ["CWE-327", "CWE-347"],
     "cves": [
         ("CVE-2025-30156", "Ceph CephX mã hóa ticket bằng AES-128-CBC không xác thực."),
         ("CVE-2025-68931", "Jervis dùng AES/CBC/PKCS5Padding không xác thực, bị sửa ciphertext."),
         ("CVE-2026-149853", "Perl Cookie mã hóa không xác thực, client sửa được giá trị.",
          "NVD gắn CWE-649 (dựa vào obfuscation/mã hóa không kiểm tra integrity)."),
     ]},
]


def load_cache():
    recs = {}
    for p in sorted((HERE / "raw").glob("nvd_*.json.gz")):
        for v in json.loads(gzip.decompress(p.read_bytes())).get("vulnerabilities", []):
            recs[v["cve"]["id"]] = v["cve"]
    return recs


def cvss(m):
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for x in m.get(k, []) or []:
            d = x.get("cvssData", {})
            return d.get("baseScore"), d.get("baseSeverity") or x.get("baseSeverity", ""), d.get("vectorString", "")
    return None, "", ""


def main():
    owasp = json.loads((HERE / "owasp_a04_2025_cwes.json").read_text())
    a04 = {c["id"] for c in owasp["cwes"]}
    recs = load_cache()
    out = []
    for cls in CLASSES:
        bad = set(cls["owasp_a04_related_cwes"]) - a04
        assert not bad, f"class {cls['class_id']}: {bad} not in A04:2025"
        entries = []
        for pick in cls["cves"]:
            cid, why = pick[0], pick[1]
            if cid not in recs:
                raise SystemExit(f"{cid} not in NVD cache: run fetch_nvd_cves.py first")
            c = recs[cid]
            score, sev, vec = cvss(c.get("metrics", {}))
            e = {
                "cve_id": cid,
                "link": f"https://nvd.nist.gov/vuln/detail/{cid}",
                "nvd_cwes": sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])}),
                "cvss_score": score, "cvss_severity": sev, "cvss_vector": vec,
                "published": c.get("published", "")[:10],
                "nvd_description": " ".join(next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "").split())[:400],
                "why_fits_vi": why,
            }
            if len(pick) > 2:
                e["cwe_note"] = pick[2]
            entries.append(e)
        out.append({k: v for k, v in cls.items() if k != "cves"} | {"cves": entries})
    doc = {
        "owasp_category": "OWASP A04:2025 Cryptographic Failures (A02:2021 cũ)",
        "owasp_source": owasp["source_markdown"],
        "verified_against": "NVD CVE API 2.0 (cache data/cve/raw, see manifest.json)",
        "classes": out,
    }
    (HERE / "aes_class_cve_mapping.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for c in out:
        print(c["class_id"], c["name"], [(e["cve_id"], e["nvd_cwes"], e["cvss_score"]) for e in c["cves"]])


if __name__ == "__main__":
    main()
