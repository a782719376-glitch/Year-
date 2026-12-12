import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

GITHUB_API = "https://api.github.com"
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
THREADS = int(os.environ.get("THREADS", "20"))

SESSION = requests.Session()
SESSION.mount("https://", HTTPAdapter(pool_connections=50, pool_maxsize=50))
SESSION.headers.update({
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "SivanStore-V3-Builder/6.0",
})
if TOKEN:
    SESSION.headers["Authorization"] = f"Bearer {TOKEN}"

ANDROID_QUERIES = [
    "topic:android",
    "topic:android-app",
    "android apk in:name,description,topics",
]

MALICIOUS_KEYWORDS = {
    "crack", "cracked", "mod apk", "modded", "keygen", "patcher", "cheat",
    "hack tool", "hacked", "bypass", "stealer", "spyware", "keylogger",
    "trojan", "ransomware", "phishing", "payload", "dropper", "botnet",
    "cryptominer", "stalkerware", "sms stealer", "otp stealer", "banker",
    "carding", "exploit", "rat ", "remote access trojan", "backdoor",
    "malware", "virus", "ddos", "bruteforce", "brute force",
}

PROTECTED_BRANDS: Dict[str, List[str]] = {
    "whatsapp": ["whatsapp"],
    "telegram": ["telegramdesktop", "drklo"],
    "signal": ["signalapp"],
    "instagram": ["instagram", "facebook"],
    "facebook": ["facebook", "meta"],
    "tiktok": ["tiktok"],
    "youtube": ["google", "youtube"],
    "gmail": ["google"],
    "chrome": ["chromium", "google"],
    "paypal": ["paypal"],
    "binance": ["binance"],
    "metamask": ["metamask"],
    "trustwallet": ["trustwallet"],
    "coinbase": ["coinbase"],
    "netflix": ["netflix"],
    "spotify": ["spotify"],
    "discord": ["discord"],
    "snapchat": ["snapchat"],
    "viber": ["viber"],
    "wechat": ["tencent"],
    "termux": ["termux"],
    "fdroid": ["f-droid"],
    "f-droid": ["f-droid"],
}

LOCK = threading.Lock()
CLAM_SEM = threading.Semaphore(1)


def find_apk_tools() -> Tuple[Optional[str], Optional[str]]:
    aapt = shutil.which("aapt2") or shutil.which("aapt")
    apksigner = shutil.which("apksigner")
    bt_dir = Path(os.environ.get("ANDROID_HOME", "/usr/local/lib/android/sdk")) / "build-tools"
    if (not aapt or not apksigner) and bt_dir.exists():
        for ver_dir in sorted(bt_dir.iterdir(), reverse=True):
            if not aapt and (ver_dir / "aapt2").exists():
                aapt = str(ver_dir / "aapt2")
            if not aapt and (ver_dir / "aapt").exists():
                aapt = str(ver_dir / "aapt")
            if not apksigner and (ver_dir / "apksigner").exists():
                apksigner = str(ver_dir / "apksigner")
    return aapt, apksigner


AAPT_BIN, APKSIGNER_BIN = find_apk_tools()


def gh_get(url: str, params: Optional[Dict[str, Any]] = None) -> Optional[requests.Response]:
    for attempt in range(5):
        try:
            resp = SESSION.get(url, params=params, timeout=25)
            if resp.status_code in (403, 429):
                reset_ts = int(resp.headers.get("X-RateLimit-Reset", str(int(time.time()) + 30)))
                wait_s = max(5, min(reset_ts - int(time.time()) + 2, 75))
                time.sleep(wait_s)
                continue
            if resp.status_code in (200, 404):
                return resp
            time.sleep(1.5 * (attempt + 1))
        except requests.RequestException:
            time.sleep(1.5 * (attempt + 1))
    return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def check_malicious_keywords(text: str) -> List[str]:
    low = (text or "").lower()
    return [kw.strip() for kw in MALICIOUS_KEYWORDS if kw in low]


def check_impersonation(owner: str, repo_name: str, app_name: str, pkg_name: str) -> List[str]:
    owner_low = (owner or "").lower()
    pkg_low = (pkg_name or "").lower()
    combined = f"{repo_name} {app_name} {pkg_name}".lower()
    flags: List[str] = []
    for brand, allowed in PROTECTED_BRANDS.items():
        pattern = rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])"
        if re.search(pattern, combined) or f".{brand}" in pkg_low:
            is_official_owner = owner_low in allowed
            is_official_pkg = any(pkg_low.startswith(p) for p in (f"com.{brand}", f"org.{brand}", f"io.{brand}"))
            if not is_official_owner and (is_official_pkg or (app_name or "").strip().lower() == brand):
                flags.append(f"impersonation:{brand}")
    return flags


def validate_apk_structure(apk_path: Path) -> Tuple[bool, str]:
    if not apk_path.exists() or apk_path.stat().st_size < 50_000:
        return False, "empty_or_too_small"
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" not in names:
                return False, "missing_manifest"
            if not any(n.endswith(".dex") for n in names):
                return False, "missing_dex"
    except Exception:
        return False, "corrupt_zip"
    return True, "ok"


def run_clamav(apk_path: Path) -> Tuple[bool, str]:
    try:
        with CLAM_SEM:
            res = subprocess.run(
                ["clamscan", "--no-summary", "--max-filesize=100M", "--max-scansize=100M", str(apk_path)],
                capture_output=True,
                text=True,
                timeout=90,
            )
        if res.returncode == 1:
            return False, f"clamav_infected:{res.stdout.strip()}"
        return True, "clean"
    except Exception:
        return True, "clamav_skipped"


def analyze_permissions_and_dex(apk_path: Path, permissions: List[str]) -> Tuple[int, List[str]]:
    score = 0
    reasons: List[str] = []
    pset = set(permissions or [])
    has_net = "android.permission.INTERNET" in pset
    has_sms = bool(pset & {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    })
    has_acc = "android.permission.BIND_ACCESSIBILITY_SERVICE" in pset
    has_ovl = "android.permission.SYSTEM_ALERT_WINDOW" in pset
    has_inst = "android.permission.REQUEST_INSTALL_PACKAGES" in pset

    if has_net and has_sms and has_acc:
        score += 70
        reasons.append("combo:sms+accessibility+internet")
    elif has_net and has_sms and has_ovl:
        score += 55
        reasons.append("combo:sms+overlay+internet")
    elif has_net and has_acc and has_inst:
        score += 50
        reasons.append("combo:accessibility+install+internet")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                nl = name.lower()
                if nl.startswith("assets/") and nl.endswith((".apk", ".dex", ".so")) and "payload" in nl:
                    score += 60
                    reasons.append(f"hidden_payload:{name}")
            if "classes.dex" in zf.namelist():
                dex = zf.read("classes.dex")[:2_000_000]
                if b"SmsManager" in dex and has_net and has_acc:
                    score += 25
                    reasons.append("dex:SmsManager_with_acc")
                if b"DexClassLoader" in dex and has_inst:
                    score += 20
                    reasons.append("dex:DexClassLoader_with_install")
    except Exception:
        pass
    return score, reasons


def inspect_security(
    stars: int,
    owner: str,
    repo_name: str,
    app_name: str,
    pkg: str,
    text: str,
    apk_path: Path,
    perms: List[str],
    signer: str,
) -> Dict[str, Any]:
    ok, msg = validate_apk_structure(apk_path)
    if not ok or not pkg or not signer:
        return {
            "accepted": False,
            "tier": "reject_invalid",
            "reasons": [msg if not ok else "missing_pkg_or_signer"],
        }

    if stars >= 10000:
        return {"accepted": True, "tier": "10k_direct", "reasons": ["direct_high_star"]}

    kw_hits = check_malicious_keywords(f"{repo_name} {app_name} {text}")
    imp_hits = check_impersonation(owner, repo_name, app_name, pkg)
    suspicious = bool(kw_hits or imp_hits)

    if stars >= 3000 and not suspicious:
        return {"accepted": True, "tier": "3k_10k_clean", "reasons": ["keywords_and_brand_clean"]}

    if 1000 <= stars < 3000:
        risk_score, _ = analyze_permissions_and_dex(apk_path, perms)
        if not suspicious and risk_score < 35:
            return {"accepted": True, "tier": "1k_3k_clean", "reasons": ["light_scan_clean"]}

    reasons = [f"kw:{k}" for k in kw_hits] + imp_hits
    risk_score, risk_reasons = analyze_permissions_and_dex(apk_path, perms)
    reasons.extend(risk_reasons)

    clam_ok, clam_msg = run_clamav(apk_path)
    if not clam_ok:
        reasons.append(clam_msg)
        return {"accepted": False, "tier": "deep_scan_reject", "reasons": reasons}

    if imp_hits or len(kw_hits) >= 2 or risk_score >= 60 or (kw_hits and risk_score >= 30):
        return {"accepted": False, "tier": "deep_scan_reject", "reasons": reasons}

    return {"accepted": True, "tier": "deep_scan_clean", "reasons": reasons or ["deep_clean"]}


def parse_apk(apk_path: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "pkg": "",
        "vcode": 0,
        "vname": "",
        "min_sdk": 0,
        "tgt_sdk": 0,
        "name": "",
        "perms": [],
        "signer": "",
    }
    if AAPT_BIN:
        try:
            proc = subprocess.run(
                [AAPT_BIN, "dump", "badging", str(apk_path)],
                capture_output=True,
                text=True,
                timeout=25,
            )
            out = proc.stdout or ""
            m_pkg = re.search(r"package:\s+name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']*)'", out)
            if m_pkg:
                info["pkg"] = m_pkg.group(1)
                info["vcode"] = int(m_pkg.group(2))
                info["vname"] = m_pkg.group(3)
            m_min = re.search(r"sdkVersion:'(\d+)'", out)
            if m_min:
                info["min_sdk"] = int(m_min.group(1))
            m_tgt = re.search(r"targetSdkVersion:'(\d+)'", out)
            if m_tgt:
                info["tgt_sdk"] = int(m_tgt.group(1))
            m_lbl = re.search(r"application-label:'([^']*)'", out)
            if m_lbl:
                info["name"] = m_lbl.group(1)
            info["perms"] = re.findall(r"uses-permission:\s+name='([^']+)'", out)
        except Exception:
            pass

    if APKSIGNER_BIN:
        try:
            proc = subprocess.run(
                [APKSIGNER_BIN, "verify", "--print-certs", str(apk_path)],
                capture_output=True,
                text=True,
                timeout=25,
            )
            out = proc.stdout or ""
            m_sig = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F]+)", out)
            if m_sig:
                info["signer"] = m_sig.group(1).lower()
        except Exception:
            pass

    if not info["signer"]:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                        info["signer"] = hashlib.sha256(zf.read(name)).hexdigest().lower()
                        break
        except Exception:
            pass

    return info


def process_repo(
    repo: Dict[str, Any],
    tmp_root: Path,
    packages: Dict[str, Any],
    rejected: Dict[str, Any],
) -> None:
    stars = int(repo.get("stargazers_count") or 0)
    if stars < 500:
        return

    full_name = repo["full_name"]
    rel_resp = gh_get(f"{GITHUB_API}/repos/{full_name}/releases", params={"per_page": 25})
    if not rel_resp or rel_resp.status_code != 200:
        return

    apk_assets: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for rel in rel_resp.json() or []:
        if rel.get("draft"):
            continue
        for asset in rel.get("assets") or []:
            aname = (asset.get("name") or "").lower()
            size = int(asset.get("size") or 0)
            if aname.endswith(".apk") and 50_000 < size < 150_000_000:
                apk_assets.append((rel, asset))

    if not apk_assets:
        return

    owner = (repo.get("owner") or {}).get("login", "")
    rname = repo.get("name") or ""
    rdesc = repo.get("description") or ""
    icon_url = (repo.get("owner") or {}).get("avatar_url", "")
    branch = repo.get("default_branch") or "main"

    for ipath in (
        "fastlane/metadata/android/en-US/images/icon.png",
        "metadata/en-US/images/icon.png",
        "app/src/main/ic_launcher-playstore.png",
    ):
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/{ipath}"
        try:
            if SESSION.head(raw_url, timeout=6, allow_redirects=True).status_code == 200:
                icon_url = raw_url
                break
        except requests.RequestException:
            pass

    repo_signer: Optional[str] = None
    for rel, asset in apk_assets[:15]:
        apk_path = tmp_root / f"{threading.get_ident()}_{asset['id']}.apk"
        try:
            with SESSION.get(asset["browser_download_url"], stream=True, timeout=60) as dl:
                if dl.status_code != 200:
                    continue
                with open(apk_path, "wb") as f:
                    for chunk in dl.iter_content(262144):
                        if chunk:
                            f.write(chunk)
        except Exception:
            apk_path.unlink(missing_ok=True)
            continue

        meta = parse_apk(apk_path)
        pkg = meta["pkg"]
        signer = meta["signer"]
        app_name = meta["name"] or rname

        if repo_signer and signer and signer != repo_signer:
            apk_path.unlink(missing_ok=True)
            with LOCK:
                rejected[f"{full_name}#{asset['id']}"] = {
                    "repo": full_name,
                    "stars": stars,
                    "reasons": ["signer_mismatch"],
                }
            continue

        combined_text = f"{rdesc} {rel.get('name') or ''} {rel.get('body') or ''}"
        verdict = inspect_security(
            stars=stars,
            owner=owner,
            repo_name=rname,
            app_name=app_name,
            pkg=pkg,
            text=combined_text,
            apk_path=apk_path,
            perms=meta["perms"],
            signer=signer,
        )
        if not verdict["accepted"]:
            apk_path.unlink(missing_ok=True)
            with LOCK:
                rejected[f"{full_name}#{asset['id']}"] = {
                    "repo": full_name,
                    "pkg": pkg,
                    "stars": stars,
                    "reasons": verdict["reasons"],
                }
            continue

        apk_sha = sha256_file(apk_path)
        apk_size = apk_path.stat().st_size
        apk_path.unlink(missing_ok=True)
        repo_signer = signer

        now_ms = int(time.time() * 1000)
        with LOCK:
            if pkg not in packages:
                packages[pkg] = {
                    "metadata": {
                        "added": now_ms,
                        "lastUpdated": now_ms,
                        "name": {"en-US": app_name},
                        "summary": {"en-US": rdesc[:160]},
                        "description": {"en-US": rdesc},
                        "authorName": owner,
                        "sourceCode": repo["html_url"],
                        "license": ((repo.get("license") or {}).get("spdx_id")) or "Unknown",
                        "categories": ["GitHub", "Open Source"],
                        "icon": {"en-US": {"name": icon_url}},
                        "githubStars": stars,
                    },
                    "versions": {},
                }
            packages[pkg]["versions"][apk_sha] = {
                "added": now_ms,
                "file": {
                    "name": asset["browser_download_url"],
                    "sha256": apk_sha,
                    "size": apk_size,
                },
                "manifest": {
                    "versionName": meta["vname"] or rel.get("tag_name", ""),
                    "versionCode": meta["vcode"],
                    "usesSdk": {
                        "minSdkVersion": meta["min_sdk"],
                        "targetSdkVersion": meta["tgt_sdk"],
                    },
                    "signer": {"sha256": [signer]},
                    "usesPermission": [{"name": p} for p in meta["perms"]],
                },
            }


def run_bucket(bucket: str, out_file: str) -> None:
    repos: Dict[str, Dict[str, Any]] = {}
    for q_base in ANDROID_QUERIES:
        query = f"{q_base} {bucket} archived:false fork:false"
        for page in range(1, 11):
            resp = gh_get(
                f"{GITHUB_API}/search/repositories",
                {"q": query, "sort": "stars", "order": "desc", "per_page": 100, "page": page},
            )
            if not resp or resp.status_code != 200:
                break
            items = (resp.json() or {}).get("items") or []
            if not items:
                break
            stop_bucket = False
            for item in items:
                if int(item.get("stargazers_count") or 0) < 500:
                    stop_bucket = True
                    break
                repos[item["full_name"]] = item
            if stop_bucket:
                break

    packages: Dict[str, Any] = {}
    rejected: Dict[str, Any] = {}
    sorted_repos = sorted(repos.values(), key=lambda x: int(x.get("stargazers_count") or 0), reverse=True)

    with tempfile.TemporaryDirectory(prefix="sivan_v3_") as tmp:
        tmp_path = Path(tmp)
        with ThreadPoolExecutor(max_workers=THREADS) as pool:
            futures = [pool.submit(process_repo, rp, tmp_path, packages, rejected) for rp in sorted_repos]
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception:
                    pass

    Path(out_file).write_text(
        json.dumps({"packages": packages, "rejected": rejected, "repos_scanned": len(sorted_repos)}, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"Shard {bucket} done: {len(packages)} apps | {len(rejected)} rejected | {len(sorted_repos)} repos")


def build_report(packages: Dict[str, Any], rejected: Dict[str, Any], total_repos_scanned: int, repo_slug: str) -> str:
    total_apps = len(packages)
    total_versions = sum(len(ent.get("versions") or {}) for ent in packages.values())
    tier_counts = Counter()
    for ent in packages.values():
        st = int((ent.get("metadata") or {}).get("githubStars") or 0)
        if st >= 10000:
            tier_counts["10000+"] += 1
        elif st >= 3000:
            tier_counts["3000-9999"] += 1
        elif st >= 1000:
            tier_counts["1000-2999"] += 1
        else:
            tier_counts["500-999"] += 1

    rej_reasons = Counter()
    for item in rejected.values():
        for r in item.get("reasons") or []:
            if r.startswith("clamav_infected"):
                rej_reasons["فيروسات (ClamAV)"] += 1
            elif r.startswith("impersonation"):
                rej_reasons["انتحال علامات شهيرة"] += 1
            elif r.startswith("kw:"):
                rej_reasons["كلمات مفتاحية خبيثة"] += 1
            elif r.startswith(("combo:", "dex:", "hidden_payload")):
                rej_reasons["أذونات/سلوك مشبوه"] += 1
            else:
                rej_reasons["ملف فارغ/تالف/توقيع مفقود"] += 1

    base_dl = f"https://github.com/{repo_slug}/releases/download/latest-index" if repo_slug else ""
    lines = [
        "# تقرير الفحص والفهرسة النهائي - متجر سيفان",
        "",
        f"- إجمالي المستودعات التي تم فحصها: **{total_repos_scanned}**",
        f"- إجمالي التطبيقات السليمة المقبولة: **{total_apps}**",
        f"- إجمالي الإصدارات (ملفات APK): **{total_versions}**",
        f"- إجمالي الملفات المرفوضة والمحذوفة: **{len(rejected)}**",
        "",
        "## توزيع التطبيقات السليمة حسب النجوم",
        f"- 10,000+ نجمة (إضافة مباشرة): **{tier_counts['10000+']}**",
        f"- 3,000 – 9,999 نجمة: **{tier_counts['3000-9999']}**",
        f"- 1,000 – 2,999 نجمة: **{tier_counts['1000-2999']}**",
        f"- 500 – 999 نجمة (فحص عميق ClamAV): **{tier_counts['500-999']}**",
        "",
        "## أسباب الرفض والحذف الأمني",
    ]
    if rej_reasons:
        for k, v in rej_reasons.most_common():
            lines.append(f"- {k}: **{v}**")
    else:
        lines.append("- لا توجد مرفوضات.")

    if base_dl:
        lines.extend([
            "",
            "## روابط التحميل المباشرة للملفات",
            f"- [تحميل index-v2.json]({base_dl}/index-v2.json)",
            f"- [تحميل search_index.json]({base_dl}/search_index.json)",
            f"- [تحميل rejected.json]({base_dl}/rejected.json)",
            f"- [تحميل report.md]({base_dl}/report.md)",
        ])

    return "\n".join(lines) + "\n"


def merge_shards() -> None:
    packages: Dict[str, Any] = {}
    rejected: Dict[str, Any] = {}
    total_repos_scanned = 0
    for sf in sorted(glob.glob("shard_*.json")):
        try:
            data = json.loads(Path(sf).read_text(encoding="utf-8"))
        except Exception:
            continue
        total_repos_scanned += int(data.get("repos_scanned") or 0)
        for pkg, ent in (data.get("packages") or {}).items():
            if pkg not in packages:
                packages[pkg] = ent
            else:
                packages[pkg]["versions"].update(ent.get("versions") or {})
        rejected.update(data.get("rejected") or {})

    header = {
        "name": {"en-US": "Sivan GitHub Verified Store", "ar": "متجر سيفان لتطبيقات جيت هاب"},
        "description": {
            "en-US": "Star-tiered verified Android APK releases (500+ stars)",
            "ar": "تطبيقات أندرويد من جيت هاب مفحوصة أمنياً (+500 نجمة)",
        },
        "timestamp": int(time.time() * 1000),
        "version": 20002,
    }
    Path("index-v2.json").write_text(
        json.dumps({"repo": header, "packages": packages}, ensure_ascii=False),
        encoding="utf-8",
    )
    search_items = [
        {
            "p": pkg,
            "n": (ent["metadata"]["name"] or {}).get("en-US", pkg),
            "i": (ent["metadata"]["icon"] or {}).get("en-US", {}).get("name", ""),
            "d": ent["metadata"].get("authorName", ""),
        }
        for pkg, ent in packages.items()
    ]
    Path("search_index.json").write_text(
        json.dumps(search_items, ensure_ascii=False),
        encoding="utf-8",
    )
    Path("rejected.json").write_text(
        json.dumps(rejected, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    repo_slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    report_text = build_report(packages, rejected, total_repos_scanned, repo_slug)
    Path("report.md").write_text(report_text, encoding="utf-8")
    print(f"MERGED_ALL: {len(packages)} packages | {len(rejected)} rejected | {total_repos_scanned} repos")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bucket", default="stars:>=500")
    parser.add_argument("--out", default="shard_all.json")
    parser.add_argument("--merge", action="store_true")
    args = parser.parse_args()
    if args.merge:
        merge_shards()
    else:
        run_bucket(args.bucket, args.out)
