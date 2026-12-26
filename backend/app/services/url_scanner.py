import asyncio
import base64
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

from app.models.url_scan import UrlScanResponse

ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_PATH, override=True)

SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".click", ".zip")
PHISHING_KEYWORDS = (
    "login",
    "verify",
    "kyc",
    "bank",
    "update",
    "sbi",
    "hdfc",
    "paypal",
    "free-gift",
)
BRAND_KEYWORDS = {"sbi", "hdfc", "icici", "jio", "paytm", "gov", "irctc", "uidai"}
OFFICIAL_TRUSTED_DOMAINS = (
    "onlinesbi.sbi",
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "jio.com",
    "paytm.com",
    "irctc.co.in",
    "uidai.gov.in",
    "google.com",
)


def _is_official_trusted_domain(hostname: str) -> bool:
    host = (hostname or "").lower().rstrip(".")
    return any(host == domain or host.endswith(f".{domain}") for domain in OFFICIAL_TRUSTED_DOMAINS)

GEMINI_MODELS = ("gemini-3.5-flash-lite", "gemini-3.5-flash")


def gemini_endpoint(model: str) -> str:
    return f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) ShieldAI/0.1 Safari/537.36"
)


def _extract_gemini_json(payload: dict[str, Any], source: str) -> dict[str, Any] | None:
    candidates = payload.get("candidates") or []
    if not candidates:
        feedback = payload.get("promptFeedback")
        print(f"[ShieldAI][Gemini][{source}] Empty candidates. promptFeedback={feedback}", flush=True)
        return None

    parts = candidates[0].get("content", {}).get("parts") or []
    text_parts = [p.get("text", "") for p in parts if p.get("text") and not p.get("thought")]
    if not text_parts:
        text_parts = [p.get("text", "") for p in parts if p.get("text")]
    raw_text = "\n".join(text_parts).strip()
    if not raw_text:
        finish_reason = candidates[0].get("finishReason")
        print(f"[ShieldAI][Gemini][{source}] Empty text content. finishReason={finish_reason}", flush=True)
        return None

    # Strip optional markdown code fences if the model wraps JSON
    if raw_text.startswith("```"):
        raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text, flags=re.IGNORECASE)
        raw_text = re.sub(r"\s*```$", "", raw_text)

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        print(
            f"[ShieldAI][Gemini][{source}] JSON parse failed: {exc}. Raw snippet={raw_text[:400]!r}",
            flush=True,
        )
        return None

    if not isinstance(parsed, dict):
        print(f"[ShieldAI][Gemini][{source}] Unexpected JSON type: {type(parsed).__name__}", flush=True)
        return None
    return parsed


def normalize_url(raw_url: str) -> str:
    """Normalize and validate an input URL, allowing omitted http/https schemes."""
    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("Please enter a URL to scan.")

    if any(ch.isspace() for ch in candidate):
        raise ValueError("URL must not contain whitespace characters.")

    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Invalid URL: missing a valid domain or IP address.")

    if not _is_ip_address(hostname) and hostname.lower() != "localhost" and "." not in hostname:
        raise ValueError("Invalid URL: domain name must include a top-level domain (e.g., .com).")

    return candidate


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_private_or_local_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
    except ValueError:
        return False


def _make_check(
    name: str,
    status: str,
    points: int,
    detail: str,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,  # "pass" | "warning" | "fail"
        "points": points,
        "detail": detail,
    }


def run_heuristic_checks(url: str) -> tuple[list[dict[str, Any]], list[str], int]:
    """Run lexical and structural phishing heuristics on the normalized URL."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    full_lower = url.lower()

    checks: list[dict[str, Any]] = []
    red_flags: list[str] = []
    score = 0

    # 1. HTTPS usage
    if scheme == "https":
        checks.append(_make_check("HTTPS Encryption", "pass", 0, "Uses encrypted HTTPS transport."))
    else:
        pts = 12
        score += pts
        msg = "URL uses unencrypted HTTP instead of HTTPS."
        red_flags.append(msg)
        checks.append(_make_check("HTTPS Encryption", "warning", pts, msg))

    # 2. Raw IP address in host
    if _is_ip_address(hostname):
        pts = 30
        score += pts
        msg = f"Host uses a raw IP address ({hostname}) instead of a registered domain."
        red_flags.append(msg)
        checks.append(_make_check("Raw IP Address Host", "fail", pts, msg))
    else:
        checks.append(_make_check("Raw IP Address Host", "pass", 0, "Uses a domain name rather than a raw IP."))

    # 3. Punycode / IDN homograph indicator
    if "xn--" in hostname or "xn--" in netloc.lower():
        pts = 25
        score += pts
        msg = "URL authority contains punycode (xn--), which can disguise lookalike characters."
        red_flags.append(msg)
        checks.append(_make_check("Punycode / Homograph", "fail", pts, msg))
    else:
        checks.append(_make_check("Punycode / Homograph", "pass", 0, "No punycode (xn--) labels detected."))

    # 4. @ symbol trick
    before_path = url.split("://", 1)[-1].split("/", 1)[0]
    if "@" in netloc or "@" in before_path:
        pts = 25
        score += pts
        msg = "Contains '@' before the path, a trick used to obscure the true destination host."
        red_flags.append(msg)
        checks.append(_make_check("@ Symbol Trick", "fail", pts, msg))
    else:
        checks.append(_make_check("@ Symbol Trick", "pass", 0, "No '@' host obfuscation detected."))

    # 5. URL length
    url_len = len(url)
    if url_len > 120:
        pts = 15
        score += pts
        msg = f"Very long URL ({url_len} characters), often used to hide malicious parameters."
        red_flags.append(msg)
        checks.append(_make_check("URL Length", "fail", pts, msg))
    elif url_len > 75:
        pts = 8
        score += pts
        msg = f"Long URL ({url_len} characters); inspect query parameters carefully."
        red_flags.append(msg)
        checks.append(_make_check("URL Length", "warning", pts, msg))
    else:
        checks.append(_make_check("URL Length", "pass", 0, f"Normal length ({url_len} characters)."))

    # 6. Excessive subdomains
    if _is_ip_address(hostname):
        checks.append(_make_check("Subdomain Depth", "pass", 0, "Not applicable to raw IP hosts."))
    else:
        labels = [lbl for lbl in hostname.split(".") if lbl]
        if labels and labels[0] == "www":
            labels = labels[1:]
        subdomain_count = max(0, len(labels) - 2)
        if subdomain_count >= 4:
            pts = 15
            score += pts
            msg = f"Excessive subdomains detected ({subdomain_count} levels)."
            red_flags.append(msg)
            checks.append(_make_check("Subdomain Depth", "fail", pts, msg))
        elif subdomain_count >= 2:
            pts = 10
            score += pts
            msg = f"Multiple subdomains detected ({subdomain_count} levels)."
            red_flags.append(msg)
            checks.append(_make_check("Subdomain Depth", "warning", pts, msg))
        else:
            checks.append(_make_check("Subdomain Depth", "pass", 0, f"Normal subdomain depth ({subdomain_count})."))

    # 7. Excessive hyphens
    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        pts = 15
        score += pts
        msg = f"Domain contains excessive hyphens ({hyphen_count}), common in spoofed brands."
        red_flags.append(msg)
        checks.append(_make_check("Domain Hyphens", "fail", pts, msg))
    elif hyphen_count == 2:
        pts = 8
        score += pts
        msg = f"Domain contains multiple hyphens ({hyphen_count})."
        red_flags.append(msg)
        checks.append(_make_check("Domain Hyphens", "warning", pts, msg))
    else:
        checks.append(_make_check("Domain Hyphens", "pass", 0, f"Low hyphen count ({hyphen_count})."))

    # 8. Suspicious TLD
    matched_tld = next((tld for tld in SUSPICIOUS_TLDS if hostname.endswith(tld)), None)
    if matched_tld:
        pts = 20
        score += pts
        msg = f"Uses high-risk TLD ({matched_tld}) frequently abused for phishing."
        red_flags.append(msg)
        checks.append(_make_check("Suspicious TLD", "fail", pts, msg))
    else:
        checks.append(_make_check("Suspicious TLD", "pass", 0, "TLD is not on the high-risk watchlist."))

    # 9. Phishing keywords (skip brand-name keywords on verified official root domains)
    is_official = _is_official_trusted_domain(hostname)
    matched_keywords = []
    for kw in PHISHING_KEYWORDS:
        if is_official and kw in BRAND_KEYWORDS:
            continue
        if kw in full_lower:
            # Avoid partial false positive when keyword is inside normal unrelated tokens only for short words
            if len(kw) <= 3:
                if re.search(rf"(^|[^a-z0-9]){re.escape(kw)}([^a-z0-9]|$)", hostname + " " + path_and_query):
                    matched_keywords.append(kw)
            else:
                matched_keywords.append(kw)

    if matched_keywords:
        pts = min(35, len(matched_keywords) * 10)
        score += pts
        status = "fail" if len(matched_keywords) >= 2 else "warning"
        kw_list = ", ".join(matched_keywords)
        msg = f"Contains phishing-related keywords: {kw_list}."
        red_flags.append(msg)
        checks.append(_make_check("Phishing Keywords", status, pts, msg))
    else:
        detail = (
            f"Verified official domain ({hostname}); brand keywords exempted."
            if is_official
            else "No common phishing keywords found."
        )
        checks.append(_make_check("Phishing Keywords", "pass", 0, detail))

    return checks, red_flags, score


async def inspect_redirects(url: str) -> tuple[str, int, str | None]:
    """Safely follow HTTP redirects with a short timeout without downloading full bodies."""
    hostname = urlparse(url).hostname or ""
    if _is_private_or_local_host(hostname):
        return url, 0, "Skipped live redirect check for private/local network address."

    timeout = httpx.Timeout(5.0)
    headers = {"User-Agent": USER_AGENT}
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=10,
            timeout=timeout,
            headers=headers,
        ) as client:
            response = await client.head(url)
            if response.status_code in {403, 405, 501}:
                async with client.stream("GET", url) as stream_resp:
                    return str(stream_resp.url), len(stream_resp.history), None
            return str(response.url), len(response.history), None
    except httpx.TooManyRedirects:
        return url, 10, "Exceeded maximum redirect limit (10 hops)."
    except httpx.TimeoutException:
        return url, 0, "Redirect check timed out after 5 seconds."
    except httpx.RequestError:
        return url, 0, "Domain could not be reached for live redirect inspection."
    except Exception:
        return url, 0, "Redirect inspection unavailable for this URL."


def _encode_vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


async def check_virustotal(url: str) -> dict[str, Any]:
    """Query VirusTotal API v3 for URL reputation; submit if not found (404)."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "unconfigured",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "total_engines": 0,
            "message": "VIRUSTOTAL_API_KEY is not configured in backend/.env.",
        }

    url_id = _encode_vt_url_id(url)
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    timeout = httpx.Timeout(8.0)

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)

            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {}) or {}
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                harmless = int(stats.get("harmless", 0))
                undetected = int(stats.get("undetected", 0))
                timeout_count = int(stats.get("timeout", 0))
                total = malicious + suspicious + harmless + undetected + timeout_count
                return {
                    "status": "completed",
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "total_engines": total,
                    "message": (
                        f"{malicious} malicious and {suspicious} suspicious detections "
                        f"out of {total} engines."
                    ),
                }

            if resp.status_code == 404:
                submit_resp = await client.post(
                    "https://www.virustotal.com/api/v3/urls",
                    headers=headers,
                    data={"url": url},
                )
                if submit_resp.status_code in {200, 202}:
                    analysis_id = submit_resp.json().get("data", {}).get("id")
                    return {
                        "status": "pending",
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 0,
                        "total_engines": 0,
                        "analysis_id": analysis_id,
                        "message": "URL was not in VirusTotal yet and has been submitted for analysis (pending).",
                    }
                return {
                    "status": "error",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "total_engines": 0,
                    "message": f"VirusTotal submission returned HTTP {submit_resp.status_code}.",
                }

            if resp.status_code == 429:
                return {
                    "status": "rate_limited",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "total_engines": 0,
                    "message": "VirusTotal API rate limit reached. Try again shortly.",
                }

            if resp.status_code in {401, 403}:
                return {
                    "status": "error",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "total_engines": 0,
                    "message": "VirusTotal rejected the API key (check VIRUSTOTAL_API_KEY).",
                }

            return {
                "status": "error",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "total_engines": 0,
                "message": f"VirusTotal lookup returned HTTP {resp.status_code}.",
            }
    except httpx.TimeoutException:
        return {
            "status": "error",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "total_engines": 0,
            "message": "VirusTotal API request timed out.",
        }
    except Exception:
        return {
            "status": "error",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "total_engines": 0,
            "message": "Unable to reach VirusTotal API right now.",
        }


def _calculate_score(
    heuristic_score: int,
    vt: dict[str, Any],
    redirect_count: int,
    original_url: str,
    final_url: str,
    red_flags: list[str],
) -> tuple[int, str]:
    total = heuristic_score

    malicious = int(vt.get("malicious", 0) or 0)
    suspicious = int(vt.get("suspicious", 0) or 0)
    if malicious >= 5:
        total += 70
        red_flags.append(f"VirusTotal flagged this URL as malicious across {malicious} security engines.")
    elif malicious >= 2:
        total += 50
        red_flags.append(f"VirusTotal reported {malicious} malicious detections.")
    elif malicious == 1:
        total += 35
        red_flags.append("VirusTotal reported 1 malicious detection.")

    if suspicious > 0:
        total += min(25, suspicious * 10)
        red_flags.append(f"VirusTotal reported {suspicious} suspicious detection(s).")

    if redirect_count >= 3:
        total += 8
        red_flags.append(f"Multiple redirects detected ({redirect_count} hops).")

    if original_url.lower().startswith("https://") and final_url.lower().startswith("http://"):
        total += 15
        red_flags.append("Redirect downgraded the connection from HTTPS to unencrypted HTTP.")

    risk_score = max(0, min(100, total))
    if risk_score <= 30:
        verdict = "Safe"
    elif risk_score <= 65:
        verdict = "Suspicious"
    else:
        verdict = "High Risk"

    return risk_score, verdict


def _rule_based_explanation(
    url: str,
    verdict: str,
    risk_score: int,
    red_flags: list[str],
    vt: dict[str, Any],
) -> tuple[str, list[str]]:
    flag_count = len(red_flags)
    vt_status = vt.get("status")
    vt_note = ""
    if vt_status == "completed":
        vt_note = (
            f" VirusTotal reported {vt.get('malicious', 0)} malicious and "
            f"{vt.get('suspicious', 0)} suspicious engines."
        )
    elif vt_status == "pending":
        vt_note = " VirusTotal analysis is currently pending."

    if verdict == "High Risk":
        summary = (
            f"This URL scored {risk_score}/100 (High Risk) with {flag_count} warning signal(s) "
            f"commonly seen in phishing or credential-theft links.{vt_note} "
            "Avoid opening it or entering any personal information."
        )
        actions = [
            "Do not open the link, download files, or enter passwords, OTPs, or banking details.",
            "Visit the official website directly by typing its known address or using its official app.",
            "If you received this link via SMS, email, or chat, block the sender and report it as phishing.",
        ]
    elif verdict == "Suspicious":
        summary = (
            f"This URL scored {risk_score}/100 (Suspicious) and triggered {flag_count} "
            f"risk indicator(s) that warrant caution.{vt_note} "
            "Verify the sender and domain spelling before interacting with it."
        )
        actions = [
            "Double-check the exact domain spelling against the organization's official website.",
            "Avoid logging in or submitting payment details unless you independently confirm the link is genuine.",
            "Re-check the URL later if VirusTotal analysis is still pending or contact the sender through a trusted channel.",
        ]
    else:
        summary = (
            f"This URL scored {risk_score}/100 (Safe) with no major phishing heuristics detected"
            f" ({flag_count} flag(s)).{vt_note} As always, verify you trust the sender before sharing sensitive data."
        )
        actions = [
            "Confirm the browser address bar matches the exact site you intended to visit before signing in.",
            "Be cautious of unexpected login prompts, urgent requests, or downloadable attachments.",
            "Keep your browser and password manager active to catch lookalike domains automatically.",
        ]

    return summary, actions


async def generate_ai_explanation(
    url: str,
    final_url: str,
    redirect_count: int,
    risk_score: int,
    verdict: str,
    red_flags: list[str],
    vt: dict[str, Any],
) -> tuple[str, list[str]]:
    """Generate a concise plain-English threat summary and 3 actions using Gemini REST API."""
    load_dotenv(ENV_PATH, override=True)
    api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
    if not api_key:
        print(f"[ShieldAI][Gemini][url_scanner] GEMINI_API_KEY missing or empty in {ENV_PATH}", flush=True)
        return _rule_based_explanation(url, verdict, risk_score, red_flags, vt)

    prompt_payload = {
        "url": url,
        "final_url": final_url,
        "redirect_count": redirect_count,
        "risk_score": risk_score,
        "verdict": verdict,
        "red_flags": red_flags,
        "virustotal": {
            "status": vt.get("status"),
            "malicious": vt.get("malicious", 0),
            "suspicious": vt.get("suspicious", 0),
            "total_engines": vt.get("total_engines", 0),
        },
    }

    prompt = (
        "You are ShieldAI, a cybersecurity analyst explaining a URL scan to an everyday user. "
        "Based ONLY on the JSON findings below, return a JSON object with exactly two keys:\n"
        '- "ai_summary": 2-3 clear, concise plain-English sentences explaining the risk level and main evidence.\n'
        '- "recommended_actions": an array of exactly 3 short, practical action steps.\n\n'
        f"Findings:\n{json.dumps(prompt_payload, indent=2)}"
    )

    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }

    headers = {
        "x-goog-api-key": api_key,
        "Content-Type": "application/json",
    }

    timeout = httpx.Timeout(20.0)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            for idx, model in enumerate(GEMINI_MODELS):
                resp = await client.post(gemini_endpoint(model), headers=headers, json=body)
                if resp.status_code in {404, 429, 503} and idx < len(GEMINI_MODELS) - 1:
                    print(
                        f"[ShieldAI][Gemini][url_scanner] HTTP {resp.status_code} ({model}), "
                        f"falling back to {GEMINI_MODELS[idx + 1]}: {resp.text[:500]}",
                        flush=True,
                    )
                    continue
                if resp.status_code != 200:
                    print(
                        f"[ShieldAI][Gemini][url_scanner] HTTP {resp.status_code} "
                        f"({model}): {resp.text[:1000]}",
                        flush=True,
                    )
                    return _rule_based_explanation(url, verdict, risk_score, red_flags, vt)

                parsed = _extract_gemini_json(resp.json(), "url_scanner")
                if not parsed:
                    return _rule_based_explanation(url, verdict, risk_score, red_flags, vt)

                summary = str(parsed.get("ai_summary", "")).strip()
                actions = [
                    str(item).strip()
                    for item in parsed.get("recommended_actions", [])
                    if str(item).strip()
                ]
                if summary and len(actions) >= 1:
                    return summary, actions[:3]

                print(
                    f"[ShieldAI][Gemini][url_scanner] Incomplete JSON fields ({model}): keys={list(parsed.keys())}",
                    flush=True,
                )
                break
    except httpx.TimeoutException as exc:
        print(f"[ShieldAI][Gemini][url_scanner] Request timed out: {exc}", flush=True)
    except Exception as exc:
        print(f"[ShieldAI][Gemini][url_scanner] Request failed: {type(exc).__name__}: {exc}", flush=True)

    return _rule_based_explanation(url, verdict, risk_score, red_flags, vt)


async def scan_url(raw_url: str) -> UrlScanResponse:
    """Execute the full 4-layer phishing URL analysis pipeline."""
    normalized_url = normalize_url(raw_url)
    heuristic_checks, red_flags, heuristic_score = run_heuristic_checks(normalized_url)

    (final_url, redirect_count, redirect_note), vt = await asyncio.gather(
        inspect_redirects(normalized_url),
        check_virustotal(normalized_url),
    )

    if redirect_note:
        heuristic_checks.append(_make_check("Redirect Inspection", "warning", 0, redirect_note))
    else:
        status = "warning" if redirect_count >= 3 else "pass"
        detail = (
            f"Followed {redirect_count} redirect hop(s) to {final_url}."
            if redirect_count > 0
            else "No redirects detected; destination stayed on the original URL."
        )
        heuristic_checks.append(_make_check("Redirect Inspection", status, 0, detail))

    risk_score, verdict = _calculate_score(
        heuristic_score=heuristic_score,
        vt=vt,
        redirect_count=redirect_count,
        original_url=normalized_url,
        final_url=final_url,
        red_flags=red_flags,
    )

    ai_summary, recommended_actions = await generate_ai_explanation(
        url=normalized_url,
        final_url=final_url,
        redirect_count=redirect_count,
        risk_score=risk_score,
        verdict=verdict,
        red_flags=red_flags,
        vt=vt,
    )

    return UrlScanResponse(
        url=normalized_url,
        final_url=final_url,
        redirect_count=redirect_count,
        risk_score=risk_score,
        verdict=verdict,
        red_flags=red_flags,
        heuristic_checks=heuristic_checks,
        virustotal=vt,
        ai_summary=ai_summary,
        recommended_actions=recommended_actions,
    )
