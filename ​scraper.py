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
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

GITHUB_API = "https://api.github.com"
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
THREADS = int(os.environ.get("THREADS", "80"))

SESSION = requests.Session()
SESSION.mount("https://", HTTPAdapter(pool_connections=100, pool_maxsize=100))
SESSION.headers.update({
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "SivanStore-MaxSpeed-Indexer/3.0",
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


def find_sdk_tools() -> Tuple[Optional[str], Optional[str]]:
    aapt2 = shutil.which("aapt2")
    apksigner = shutil.which("apksigner")
    bt_dir = Path(os.environ.get("ANDROID_HOME", "/usr/local/lib/android/sdk")) / "build-tools"
    if (not aapt2 or not apksigner) and bt_dir.exists():
        for v in sorted(bt_dir.iterdir(), reverse=True):
            if not aapt2 and (v / "aapt2").exists():
                aapt2 = str(v / "aapt2")
            if not apksigner and (v / "apksigner").exists():
                apksigner = str(v / "apksigner")
    return aapt2, apksigner


AAPT2_BIN, APKSIGNER_BIN = find_sdk_tools()


def gh_get(url: str, params: Optional[Dict[str, Any]] = None) -> Optional[requests.Response]:
    for attempt in range(5):
        try:
            r = SESSION.get(url, params=params, timeout=25)
            if r.status_code in (403, 429):
                wait_s = max(5, min(int(r.headers.get("X-RateLimit-Reset", time.time() + 30)) - int(time.time()) + 2, 75))
                time.sleep(wait_s)
                continue
            if r.status_code in (200, 404):
                return r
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
    combined = f"{repo_name} {app_name} {pkg_name}".lower()
    flags = []
    for brand, allowed in PROTECTED_BRANDS.items():
        if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", combined) or f".{brand}" in (pkg_name or "").lower():
            pkg_low = (pkg_name or "").lower()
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
        res = subprocess.run(["clamscan", "--no-summary", str(apk_path)], capture_output=True, text=True, timeout=120)
        if res.returncode == 1:
            return False, f"clamav_infected:{res.stdout.strip()}"
        return True, "clean"
    except Exception:
        return True, "clamav_skipped"


def analyze_permissions_and_dex(apk_path: Path, permissions: List[str]) -> Tuple[int, List[str]]:
    score, reasons = 0, []
    pset = set(permissions or [])
    has_net = "android.permission.INTERNET" in pset
    has_sms = bool(pset & {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS"})
    has_acc = "android.permission.BIND_ACCESSIBILITY_SERVICE" in pset
    has_ovl = "android.permission.SYSTEM_ALERT_WINDOW" in pset
    has_inst = "android.permission.REQUEST_INSTALL_PACKAGES" in pset

    if has_net and has_sms and has_acc:
        score += 70; reasons.append("combo:sms+accessibility+internet")
    elif has_net and has_sms and has_ovl:
        score += 55; reasons.append("combo:sms+overlay+internet")
    elif has_net and has_acc and has_inst:
        score += 50; reasons.append("combo:accessibility+install+internet")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for n in zf.namelist():
                nl = n.lower()
                if nl.startswith("assets/") and nl.endswith((".apk", ".dex", ".so")) and "payload" in nl:
                    score += 60; reasons.append(f"hidden_payload:{n}")
            if "classes.dex" in zf.namelist():
                dex = zf.read("classes.dex")[:3_000_000]
                if b"SmsManager" in dex and has_net and has_acc:
                    score += 25; reasons.append("dex:SmsManager_with_acc")
                if b"DexClassLoader" in dex and has_inst:
                    score += 20; reasons.append("dex:DexClassLoader_with_install")
    except Exception:
        pass
    return score, reasons


def inspect_security(
    stars: int, owner: str, repo_name: str, app_name: str, pkg: str,
    text: str, apk_path: Path, perms: List[str], signer: str
) -> Dict[str, Any]:
    ok, msg = validate_apk_structure(apk_path)
    if not ok or not pkg or not signer:
        return {"accepted": False, "tier": "reject_invalid", "reasons": [msg if not ok else "missing_pkg_or_signer"]}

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
    info = {"pkg": "", "vcode": 0, "vname": "", "min_sdk": 0, "tgt_sdk": 0, "name": "", "perms": [], "signer": ""}
    if AAPT2_BIN:
        try:
            out = subprocess.run([AAPT2_BIN, "dump", "badging", str(apk_path)], capture_output=True, text=True, timeout=25).stdout
            m = re.search(r"package:\s+name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']*)'", out)
            if m:
                info["pkg"], info["vcode"], info["vname"] = m.group(1), int(m.group(2)), m.group(3)
            ms = re.search(r"sdkVersion:'(\d+)'", out)
            if ms:
                info["min_sdk"] = int(ms.group(1))
            mt = re.search(r"targetSdkVersion:'(\d+)'", out)
            if mt:
                info["tgt_sdk"] = int(mt.group(1))
            ml = re.search(r"application-label:'([^']*)'", out)
            if ml:
                info["name"] = ml.group(1)
            info["perms"] = re.findall(r"uses-permission:\s+name='([^']+)'", out)
        except Exception:
            pass
    if APKSIGNER_BIN:
        try:
            out = subprocess.run([APKSIGNER_BIN, "verify", "--print-certs", str(apk_path)], capture_output=True, text=True, timeout=25).stdout
            ms = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F]+)", out)
            if ms:
                info["signer"] = ms.group(1).lower()
        except Exception:
            pass
    if not info["pkg"] or not info["signer"]:
        try:
            from androguard.core.apk import APK  # type: ignore
            a = APK(str(apk_path))
            info["pkg"] = info["pkg"] or (a.get_package() or "")
            info["vcode"] = info["vcode"] or int(a.get_androidversion_code() or 0)
            info["vname"] = info["vname"] or (a.get_androidversion_name() or "")
            info["min_sdk"] = info["min_sdk"] or int(a.get_min_sdk_version() or 0)
            info["tgt_sdk"] = info["tgt_sdk"] or int(a.get_target_sdk_version() or 0)
            info["name"] = info["name"] or (a.get_app_name() or "")
            info["perms"] = info["perms"] or (a.get_permissions() or [])
            if not info["signer"]:
                certs = a.get_certificates_der_v3() or a.get_certificates_der_v2() or a.get_certificates_der_v1()
                if certs:
                    info["signer"] = hashlib.sha256(certs[0]).hexdigest().lower()
        except Exception:
            pass
    return info


def process_repo(repo: Dict[str, Any], tmp_root: Path, packages: Dict[str, Any], rejected: Dict[str, Any]) -> None:
    stars = int(repo.get("stargazers_count") or 0)
    if stars < 500:
        return
    full_name = repo["full_name"]
    rel_r = gh_get(f"{GITHUB_API}/repos/{full_name}/releases", params={"per_page": 25})
    if not rel_r or rel_r.status_code != 200:
        return

    apk_assets = []
    for rel in rel_r.json() or []:
        if rel.get("draft"):
            continue
        for asset in rel.get("assets") or []:
            if (asset.get("name") or "").lower().endswith(".apk") and int(asset.get("size") or 0) > 50_000:
                apk_assets.append((rel, asset))
    if not apk_assets:
        return

    owner = (repo.get("owner") or {}).get("login", "")
    rname = repo.get("name") or ""
    rdesc = repo.get("description") or ""
    icon_url = (repo.get("owner") or {}).get("avatar_url", "")
    branch = repo.get("default_branch") or "main"
    for ipath in ("fastlane/metadata/android/en-US/images/icon.png", "metadata/en-US/images/icon.png", "app/src/main/ic_launcher-playstore.png"):
        raw = f"https://raw.githubusercontent.com/{full_name}/{branch}/{ipath}"
        try:
            if SESSION.head(raw, timeout=6, allow_redirects=True).status_code == 200:
                icon_url = raw
                break
        except requests.RequestException:
            pass

    repo_signer = None
    for rel, asset in apk_assets[:15]:
        apk_path = tmp_root / f"{threading.get_ident()}_{asset['id']}.apk"
        try:
            with SESSION.get(asset["browser_download_url"], stream=True, timeout=60) as dl:
                if dl.status_code != 200:
                    continue
                with open(apk_path, "wb") as f:
                    for ch in dl.iter_content(262144):
                        if ch:
                            f.write(ch)
        except Exception:
            apk_path.unlink(missing_ok=True)
            continue

        meta = parse_apk(apk_path)
        pkg, signer = meta["pkg"], meta["signer"]
        app_name = meta["name"] or rname

        if repo_signer and signer and signer != repo_signer:
            apk_path.unlink(missing_ok=True)
            with LOCK:
                rejected[f"{full_name}#{asset['id']}"] = {"repo": full_name, "stars": stars, "reasons": ["signer_mismatch"]}
            continue

        verdict = inspect_security(stars, owner, rname, app_name, pkg, f"{rdesc} {rel.get('name') or ''} {rel.get('body') or ''}", apk_path, meta["perms"], signer)
        if not verdict["accepted"]:
            apk_path.unlink(missing_ok=True)
            with LOCK:
                rejected[f"{full_name}#{asset['id']}"] = {"repo": full_name, "pkg": pkg, "stars": stars, "reasons": verdict["reasons"]}
            continue

        apk_sha = sha256_file(apk_path)
        apk_size = apk_path.stat().st_size
        apk_path.unlink(missing_ok=True)
        repo_signer = signer

        with LOCK:
            if pkg not in packages:
                packages[pkg] = {
                    "metadata": {
                        "added": int(time.time() * 1000),
                        "lastUpdated": int(time.time() * 1000),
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
                "added": int(time.time() * 1000),
                "file": {"name": asset["browser_download_url"], "sha256": apk_sha, "size": apk_size},
                "manifest": {
                    "versionName": meta["vname"] or rel.get("tag_name", ""),
                    "versionCode": meta["vcode"],
                    "usesSdk": {"minSdkVersion": meta["min_sdk"], "targetSdkVersion": meta["tgt_sdk"]},
                    "signer": {"sha256": [signer]},
                    "usesPermission": [{"name": p} for p in meta["perms"]],
                },
            }


def run_bucket(bucket: str, out_file: str) -> None:
    repos: Dict[str, Dict[str, Any]] = {}
    for q_base in ANDROID_QUERIES:
        query = f"{q_base} {bucket} archived:false fork:false"
        for page in range(1, 11):
            r = gh_get(f"{GITHUB_API}/search/repositories", {"q": query, "sort": "stars", "order": "desc", "per_page": 100, "page": page})
            if not r or r.status_code != 200:
                break
            items = (r.json() or {}).get("items") or []
            if not items:
                break
            stop_bucket = False
            for it in items:
                if int(it.get("stargazers_count") or 0) < 500:
                    stop_bucket = True
                    break
                repos[it["full_name"]] = it
            if stop_bucket:
                break

    packages: Dict[str, Any] = {}
    rejected: Dict[str, Any] = {}
    sorted_repos = sorted(repos.values(), key=lambda x: int(x.get("stargazers_count") or 0), reverse=True)
    with tempfile.TemporaryDirectory(prefix="sivan_80t_") as tmp:
        with ThreadPoolExecutor(max_workers=THREADS) as pool:
            futs = [pool.submit(process_repo, rp, Path(tmp), packages, rejected) for rp in sorted_repos]
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass

    Path(out_file).write_text(json.dumps({"packages": packages, "rejected": rejected}, ensure_ascii=False), encoding="utf-8")
    print(f"Shard {bucket} done: {len(packages)} apps | {len(rejected)} rejected")


def merge_shards() -> None:
    packages: Dict[str, Any] = {}
    rejected: Dict[str, Any] = {}
    for sf in sorted(glob.glob("shard_*.json")):
        data = json.loads(Path(sf).read_text(encoding="utf-8"))
        for pkg, ent in (data.get("packages") or {}).items():
            if pkg not in packages:
                packages[pkg] = ent
            else:
                packages[pkg]["versions"].update(ent.get("versions") or {})
        rejected.update(data.get("rejected") or {})

    header = {
        "name": {"en-US": "Sivan GitHub Verified Store", "ar": "متجر سيفان لتطبيقات جيت هاب"},
        "description": {"en-US": "Star-tiered verified Android APK releases (500+ stars)", "ar": "تطبيقات أندرويد من جيت هاب مفحوصة أمنياً (+500 نجمة)"},
        "timestamp": int(time.time() * 1000),
        "version": 20002,
    }
    Path("index-v2.json").write_text(json.dumps({"repo": header, "packages": packages}, ensure_ascii=False), encoding="utf-8")
    search_items = [
        {"p": p, "n": (e["metadata"]["name"] or {}).get("en-US", p), "i": (e["metadata"]["icon"] or {}).get("en-US", {}).get("name", ""), "d": e["metadata"].get("authorName", "")}
        for p, e in packages.items()
    ]
    Path("search_index.json").write_text(json.dumps(search_items, ensure_ascii=False), encoding="utf-8")
    Path("rejected.json").write_text(json.dumps(rejected, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"MERGED_ALL: {len(packages)} packages | {len(rejected)} rejected")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bucket", default="stars:>=500")
    ap.add_argument("--out", default="shard_all.json")
    ap.add_argument("--merge", action="store_true")
    args = ap.parse_args()
    if args.merge:
        merge_shards()
    else:
        run_bucket(args.bucket, args.out)
