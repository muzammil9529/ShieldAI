import base64
import json
import os
import re
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

from app.models.scam_scan import ScamScanResponse
from app.services.url_scanner import (
    GEMINI_MODELS,
    PHISHING_KEYWORDS,
    SUSPICIOUS_TLDS,
    _extract_gemini_json,
    gemini_endpoint,
)

ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_PATH, override=True)

ALLOWED_MIME_TYPES = {
    "image/png": "image/png",
    "image/jpeg": "image/jpeg",
    "image/jpg": "image/jpeg",
    "image/webp": "image/webp",
}
EXTENSION_TO_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB

URL_REGEX = re.compile(r"(?:https?://[^\s<>'\"`]+|www\.[^\s<>'\"`]+)", re.IGNORECASE)
IPV4_REGEX = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|$)", re.IGNORECASE)

SCAM_RULES: list[dict[str, Any]] = [
    {
        "id": "banking_kyc",
        "category": "Banking/KYC Fraud",
        "weight": 34,
        "tactics": ["Fear & Intimidation", "Artificial Urgency"],
        "flag": "Claims bank/KYC account suspension or demands immediate PAN/KYC update.",
        "patterns": [
            r"\bkyc\b",
            r"\bpan\s+kyc\b",
            r"\bpan\s+card\b",
            r"\byono\b",
            r"\bsbi\b.{0,40}\b(block|suspend|kyc|update|verify)\b",
            r"\bhdfc\b.{0,40}\b(block|suspend|kyc|update|verify)\b",
            r"\bicici\b.{0,40}\b(block|suspend|kyc|update|verify)\b",
            r"\baccount\s+(will\s+be\s+|has\s+been\s+)?(blocked|suspended|frozen|deactivated)\b",
            r"\bdebit\s+card\s+(blocked|suspended|expir)",
            r"\bnet\s*banking\s+(blocked|suspended|kyc|update)",
        ],
        "min_hits": 1,
    },
    {
        "id": "utility_disconnection",
        "category": "Utility / Electricity Disconnection Scam",
        "weight": 32,
        "tactics": ["Fear & Intimidation", "Artificial Urgency"],
        "flag": "Threatens electricity or utility disconnection to pressure immediate payment.",
        "patterns": [
            r"\belectricity\b.{0,40}\b(disconnect|cut|unpaid|bill|tonight|block)\b",
            r"\bpower\s+(will\s+be\s+)?(cut|disconnected)\b",
            r"\belectricity\s+officer\b",
            r"\bprevious\s+month\s+bill\s+(not\s+)?updated\b",
        ],
        "min_hits": 1,
    },
    {
        "id": "otp_pin_cvv",
        "category": "Banking/KYC Fraud",
        "weight": 30,
        "tactics": ["Credential Harvesting"],
        "flag": "Asks for or references sensitive verification codes (OTP, PIN, CVV, or MPIN).",
        "patterns": [
            r"\b(share|send|enter|provide|tell)\b.{0,25}\b(otp|pin|cvv|mpin|password|verification\s+code)\b",
            r"\b(otp|cvv|mpin|upi\s+pin)\b",
            r"\bone[\s-]?time\s+password\b",
        ],
        "min_hits": 1,
    },
    {
        "id": "upi_qr_scam",
        "category": "UPI/Payment Scam",
        "weight": 34,
        "tactics": ["Financial Deception", "Artificial Urgency"],
        "flag": "Mentions QR codes, UPI PIN entry, or collect requests to receive money (a classic payment scam).",
        "patterns": [
            r"\bqr\s*code\b.{0,35}\b(receive|refund|cashback|money|scan|accept)\b",
            r"\bscan\s+(this\s+|the\s+)?qr\b",
            r"\bcollect\s+request\b",
            r"\benter\s+(your\s+)?upi\s+pin\b.{0,25}\b(receive|get|refund|claim)\b",
            r"\b(gpay|phonepe|paytm|bhim|upi)\b.{0,30}\b(refund|cashback|pending|approve|pin)\b",
        ],
        "min_hits": 1,
    },
    {
        "id": "job_task_scam",
        "category": "Job/Task Scam",
        "weight": 44,
        "tactics": ["Greed / Too Good To Be True"],
        "flag": "Promises unusually high daily pay for simple online tasks (YouTube likes, Telegram HR, prepaid tasks).",
        "patterns": [
            r"\b(part[\s-]?time|work[\s-]?from[\s-]?home|wfh)\s*(job|work|income)?\b",
            r"\b(like|liking|subscribe)\s+(youtube|instagram|google)\s+(videos?|channels?|reviews?)\b",
            r"\btelegram\b.{0,30}(@|hr|task|job|earn|pay|admin)",
            r"@[\w]*task[\w]*|@hr_[\w]+",
            r"\bearn\s+(rs\.?|inr|₹|\$)\s*\d[\d,]*(\s*[-–to]+\s*(rs\.?|inr|₹|\$)?\s*\d[\d,]*)?\s*(daily|per\s+day|every\s+day|hourly)?\b",
            r"\bprepaid\s+task\b",
            r"\bmessage\s+hr\b",
        ],
        "min_hits": 2,
    },
    {
        "id": "digital_arrest",
        "category": "Digital Arrest / Impersonation",
        "weight": 42,
        "tactics": ["Authority Impersonation", "Fear & Intimidation"],
        "flag": "Uses law-enforcement, courier, or regulator intimidation (FedEx/CBI/TRAI/Digital Arrest).",
        "patterns": [
            r"\bdigital\s+arrest\b",
            r"\b(fedex|dhl|bluedart)\b.{0,45}\b(parcel|customs|narcotics|drugs|illegal|police|seized)\b",
            r"\b(cbi|ed|ncb|trai|cyber\s*crime|narcotics|supreme\s+court)\b.{0,45}\b(arrest|warrant|case|laundering|block|fine|sim|aadhaar|illegal)\b",
            r"\bmoney\s+laundering\b",
            r"\barrest\s+warrant\b",
            r"\bsim\s+(card\s+)?(will\s+be\s+)?(blocked|disconnected)\b",
            r"\baadhaar\b.{0,35}\b(misuse|illegal|case|block|police|cbi)\b",
        ],
        "min_hits": 1,
    },
    {
        "id": "lottery_prize",
        "category": "Lottery/Prize Scam",
        "weight": 34,
        "tactics": ["Greed / Too Good To Be True"],
        "flag": "Claims unexpected lottery winnings, jackpot, or cash prize to lure payment or personal details.",
        "patterns": [
            r"\blottery\b",
            r"\bjackpot\b",
            r"\blucky\s+winner\b",
            r"\bclaim\s+(your\s+)?(prize|reward|cash|gift|voucher|bonus)\b",
            r"\b(won|winner\s+of)\s+(rs\.?|inr|₹|\$)\s*\d[\d,]*\b",
            r"\bkbc\b.{0,30}\b(prize|winner|lottery|lakh|crore)\b",
            r"\bfree[\s-]?gift\b",
        ],
        "min_hits": 1,
    },
    {
        "id": "urgency",
        "category": None,
        "weight": 18,
        "tactics": ["Artificial Urgency"],
        "flag": "Uses high-pressure urgency language to stop you from thinking or verifying.",
        "patterns": [
            r"\bimmediately\b",
            r"\burgent(ly)?\b",
            r"\bwithin\s+\d+\s*(min|minute|hour|hr)s?\b",
            r"\bblocked\s+today\b",
            r"\bsuspended\s+today\b",
            r"\blast\s+chance\b",
            r"\bfinal\s+warning\b",
            r"\bact\s+now\b",
            r"\blegal\s+action\b",
            r"\btonight\b",
        ],
        "min_hits": 1,
    },
]


def validate_image_upload(
    filename: str | None,
    content_type: str | None,
    content: bytes,
) -> str:
    """Validate uploaded screenshot type and size, returning the normalized MIME type."""
    if not content:
        raise ValueError("Uploaded image file is empty.")

    if len(content) > MAX_IMAGE_BYTES:
        raise ValueError("Uploaded image exceeds the maximum allowed size of 5 MB.")

    normalized_ct = (content_type or "").split(";", 1)[0].strip().lower()
    ext = Path(filename or "").suffix.lower()

    if normalized_ct in ALLOWED_MIME_TYPES:
        return ALLOWED_MIME_TYPES[normalized_ct]

    if ext in EXTENSION_TO_MIME:
        return EXTENSION_TO_MIME[ext]

    raise ValueError("Unsupported file type. Please upload a PNG, JPG, JPEG, or WEBP screenshot.")


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs from text, trimming trailing sentence punctuation."""
    if not text:
        return []
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?)\"']}>")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def _analyze_embedded_urls(urls: list[str]) -> tuple[list[str], int]:
    """Inspect extracted URLs for quick phishing signals."""
    flags: list[str] = []
    score = 0
    for url in urls:
        lower = url.lower()
        reasons: list[str] = []
        if lower.startswith("http://"):
            reasons.append("uses unencrypted HTTP")
        if IPV4_REGEX.search(lower):
            reasons.append("uses a raw IP address")
        if "xn--" in lower:
            reasons.append("contains punycode")
        if "@" in lower.split("://", 1)[-1].split("/", 1)[0]:
            reasons.append("contains '@' host obfuscation")
        matched_tld = next(
            (tld for tld in SUSPICIOUS_TLDS if re.search(rf"{re.escape(tld)}(?:[/:?#]|$)", lower)),
            None,
        )
        if matched_tld:
            reasons.append(f"uses high-risk TLD {matched_tld}")
        kw_hits = [kw for kw in PHISHING_KEYWORDS if kw in lower]
        if kw_hits:
            reasons.append(f"contains phishing keywords ({', '.join(kw_hits[:4])})")

        if reasons:
            score += min(30, 10 + 7 * len(reasons))
            flags.append(f"Suspicious link detected ({url}): {', '.join(reasons)}.")
    return flags, min(35, score)


def run_scam_heuristics(text: str) -> dict[str, Any]:
    """Run Indian & global scam pattern heuristics and URL extraction on text."""
    extracted_urls = extract_urls(text)
    lowered = text.lower()

    matched_categories: dict[str, int] = {}
    tactics: list[str] = []
    red_flags: list[str] = []
    score = 0

    for rule in SCAM_RULES:
        hits = sum(1 for pat in rule["patterns"] if re.search(pat, lowered, re.IGNORECASE))
        if hits >= rule["min_hits"]:
            # Boost score when multiple distinct signals match within the same rule
            rule_score = rule["weight"] + min(24, max(0, hits - rule["min_hits"]) * 6)
            score += rule_score
            red_flags.append(rule["flag"])
            for tactic in rule["tactics"]:
                if tactic not in tactics:
                    tactics.append(tactic)
            cat = rule.get("category")
            if cat:
                matched_categories[cat] = matched_categories.get(cat, 0) + rule_score

    # Special case: single job-scam hint (e.g., Telegram + money) without hitting 2 patterns
    if "Job/Task Scam" not in matched_categories:
        if "congrat" in lowered and any(k in lowered for k in ("selected", "earn", "salary", "prize", "won")):
            score += 22
            matched_categories["Job/Task Scam"] = 22
            if "Greed / Too Good To Be True" not in tactics:
                tactics.append("Greed / Too Good To Be True")
            red_flags.append("Uses congratulatory lure paired with easy money or selection claim.")

    url_flags, url_score = _analyze_embedded_urls(extracted_urls)
    if url_flags:
        score += url_score
        red_flags.extend(url_flags)

    # Cap total heuristic score cleanly at 100
    score = min(100, score)

    if matched_categories:
        scam_category = max(matched_categories.items(), key=lambda kv: kv[1])[0]
    else:
        scam_category = "Legitimate / Low Risk" if score <= 30 else "Suspicious Message"

    return {
        "score": score,
        "scam_category": scam_category,
        "manipulation_tactics": tactics,
        "red_flags": red_flags,
        "extracted_urls": extracted_urls,
    }


def _verdict_from_score(score: int) -> str:
    if score <= 30:
        return "Safe"
    if score <= 65:
        return "Suspicious"
    return "High Risk"


def _rule_based_scam_fallback(
    input_type: str,
    heuristics: dict[str, Any],
    has_image: bool,
) -> dict[str, Any]:
    score = int(heuristics["score"])
    verdict = _verdict_from_score(score)
    category = heuristics["scam_category"]
    tactics = heuristics["manipulation_tactics"]
    red_flags = heuristics["red_flags"]

    if has_image and input_type == "image":
        summary = (
            "Screenshot received, but AI vision OCR is currently unavailable (check GEMINI_API_KEY "
            "or network connectivity). Please review the image carefully or paste the message text "
            "for rule-based detection."
        )
        actions = [
            "Avoid clicking links, scanning QR codes, or sharing OTPs shown in the screenshot until verified.",
            "Paste the visible text into the message box above to run offline heuristic pattern checks.",
            "Contact the organization directly using an official phone number, app, or website.",
        ]
        return {
            "extracted_text": None,
            "scam_category": "Unverified Screenshot",
            "manipulation_tactics": [],
            "red_flags": ["AI vision analysis was unavailable; screenshot text could not be extracted."],
            "risk_score": max(score, 0),
            "ai_summary": summary,
            "recommended_actions": actions,
        }

    if verdict == "High Risk":
        summary = (
            f"This message scored {score}/100 (High Risk) and closely matches {category} patterns "
            f"with {len(red_flags)} detected red flag(s). Do not respond, click links, or transfer money."
        )
        actions = [
            "Do not click any links, scan QR codes, message Telegram/WhatsApp handles, or share OTPs/PINs.",
            "Verify the claim independently by contacting the official bank, employer, or agency directly.",
            "Block the sender and report the scam to your bank or cybercrime portal (e.g., 1930 / cybercrime.gov.in in India).",
        ]
    elif verdict == "Suspicious":
        summary = (
            f"This message scored {score}/100 (Suspicious) with {len(red_flags)} indicator(s) "
            f"resembling {category}. Proceed cautiously and verify the sender before taking action."
        )
        actions = [
            "Confirm the sender's identity through a separate, trusted contact channel before replying.",
            "Do not enter passwords, banking details, or payment approvals via links from the message.",
            "Inspect any embedded URLs using the URL Scanner tab before deciding to trust them.",
        ]
    else:
        summary = (
            f"This message scored {score}/100 (Safe) with no common scam, urgency, or impersonation "
            "patterns detected. Still double-check unexpected requests for money or sensitive info."
        )
        actions = [
            "Verify the sender looks familiar before clicking attachments or calendar invites.",
            "Never share OTPs, UPI PINs, or passwords even if a message appears routine.",
            "If anything later feels rushed or unusual, pause and verify directly with the sender.",
        ]

    return {
        "extracted_text": None,
        "scam_category": category,
        "manipulation_tactics": tactics,
        "red_flags": red_flags,
        "risk_score": score,
        "ai_summary": summary,
        "recommended_actions": actions,
    }


async def _call_gemini_multimodal(
    text: str,
    image_bytes: bytes | None,
    mime_type: str | None,
    heuristics: dict[str, Any],
) -> dict[str, Any] | None:
    """Call Gemini REST API with optional image bytes and text for structured scam analysis."""
    load_dotenv(ENV_PATH, override=True)
    api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
    if not api_key:
        print(f"[ShieldAI][Gemini][scam_analyzer] GEMINI_API_KEY missing or empty in {ENV_PATH}", flush=True)
        return None

    context_note = {
        "has_text": bool(text),
        "has_image": image_bytes is not None,
        "preliminary_heuristic_score": heuristics["score"],
        "preliminary_category": heuristics["scam_category"],
        "preliminary_red_flags": heuristics["red_flags"],
        "preliminary_urls": heuristics["extracted_urls"],
    }

    prompt = (
        "You are ShieldAI, an expert cybersecurity and anti-scam analyst covering both Indian "
        "(UPI, KYC, SBI/HDFC, electricity disconnection, Telegram task jobs, FedEx/CBI/TRAI/Digital Arrest) "
        "and global scams.\n\n"
        "Calibration rules — follow these carefully to avoid false positives on legitimate Indian service SMS "
        "while keeping high sensitivity for real scams:\n"
        "1. Official Root Domain Verification: Always inspect the actual root domain of any URL. "
        "Branded short paths on an official root domain (e.g., www.jio.com/r/..., sbi.co.in/..., hdfcbank.com/..., "
        "airtel.in/..., *.gov.in) are legitimate official redirects, NOT suspicious third-party URL shorteners. "
        "Flag URLs only if the domain is a lookalike/typosquat (e.g., jio-recharge-offer.xyz, sbi-kyc-update.in), "
        "a raw IP address, or an unverified third-party shortener (bit.ly, tinyurl.com, etc.) paired with urgency.\n"
        "2. Indian TRAI DLT Sender IDs: Recognize standard Indian DLT alphanumeric headers ending in "
        "-S (Service), -T (Transactional), -G (Government), or -P (Promotional) (e.g., JZ-JIOINF-S, AX-HDFCBK-T) "
        "as standard carrier-registered headers — do NOT flag them as 'unverified alphanumeric sender IDs' unless "
        "the message content or URL itself is malicious. By contrast, official-sounding warnings sent from personal "
        "10-digit mobile numbers (+91...) are a strong red flag.\n"
        "3. Routine Billing/Service Notices vs. Phishing: Normal telecom, utility, or bank alerts "
        "(e.g., plan expired, recharge reminder, bill due) that link to an official domain and do NOT ask for "
        "OTPs, UPI PINs, CVV, card details, APK downloads, or remote-access apps (AnyDesk/TeamViewer) must be "
        "scored SAFE (0-25).\n"
        "4. Keep High Sensitivity for Real Scams: Still score HIGH RISK (70-100) whenever a message involves "
        "lookalike/suspicious domains, APK downloads, requests for OTP/PIN/KYC via unofficial links, personal "
        "mobile numbers impersonating banks/police ('digital arrest', customs, electricity disconnection), "
        "fake job/lottery/investment traps, or QR-code-to-receive-money scams.\n"
        "5. Nuanced Red Flags: When a message is legitimate, return an empty or minimal red_flags list and clearly "
        "explain in ai_summary why it appears authentic (e.g., verified official root domain and standard TRAI DLT header).\n\n"
        "Analyze the provided message text and/or screenshot image carefully.\n"
        "Return ONLY a valid JSON object with exactly these keys:\n"
        '- "extracted_text": string of all legible text transcribed from the screenshot image, or null if no image was provided.\n'
        '- "scam_category": short category label (e.g., "Banking/KYC Fraud", "UPI/Payment Scam", "Job/Task Scam", '
        '"Digital Arrest / Impersonation", "Lottery/Prize Scam", "Utility / Electricity Disconnection Scam", '
        '"Phishing", or "Legitimate / Low Risk").\n'
        '- "manipulation_tactics": array of tactics spotted (e.g., "Artificial Urgency", "Fear & Intimidation", '
        '"Authority Impersonation", "Greed / Too Good To Be True"), empty array if legitimate.\n'
        '- "red_flags": array of concise, specific evidence strings explaining what is suspicious (empty if safe).\n'
        '- "risk_score": integer from 0 to 100 (0-30 Safe, 31-65 Suspicious, 66-100 High Risk).\n'
        '- "ai_summary": 2-3 clear plain-English sentences explaining the verdict and key evidence.\n'
        '- "recommended_actions": array of exactly 3 short, practical next steps for the user.\n\n'
        f"Context:\n{json.dumps(context_note, indent=2)}\n"
    )
    if text:
        prompt += f"\nPasted message text:\n\"\"\"\n{text}\n\"\"\"\n"

    parts: list[dict[str, Any]] = [{"text": prompt}]
    if image_bytes is not None and mime_type:
        parts.append(
            {
                "inlineData": {
                    "mimeType": mime_type,
                    "data": base64.b64encode(image_bytes).decode("ascii"),
                }
            }
        )

    body = {
        "contents": [{"parts": parts}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }

    headers = {
        "x-goog-api-key": api_key,
        "Content-Type": "application/json",
    }

    timeout = httpx.Timeout(25.0)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            for idx, model in enumerate(GEMINI_MODELS):
                resp = await client.post(gemini_endpoint(model), headers=headers, json=body)
                if resp.status_code in {404, 429, 503} and idx < len(GEMINI_MODELS) - 1:
                    print(
                        f"[ShieldAI][Gemini][scam_analyzer] HTTP {resp.status_code} ({model}), "
                        f"falling back to {GEMINI_MODELS[idx + 1]}: {resp.text[:500]}",
                        flush=True,
                    )
                    continue
                if resp.status_code != 200:
                    print(
                        f"[ShieldAI][Gemini][scam_analyzer] HTTP {resp.status_code} "
                        f"({model}): {resp.text[:1000]}",
                        flush=True,
                    )
                    return None

                parsed = _extract_gemini_json(resp.json(), "scam_analyzer")
                if not parsed:
                    return None

                if parsed.get("ai_summary"):
                    return parsed

                print(
                    f"[ShieldAI][Gemini][scam_analyzer] Missing ai_summary field ({model}): keys={list(parsed.keys())}",
                    flush=True,
                )
                break
    except httpx.TimeoutException as exc:
        print(f"[ShieldAI][Gemini][scam_analyzer] Request timed out: {exc}", flush=True)
    except Exception as exc:
        print(f"[ShieldAI][Gemini][scam_analyzer] Request failed: {type(exc).__name__}: {exc}", flush=True)

    return None


def _dedupe_strings(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        cleaned = str(item).strip()
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


async def analyze_scam(
    text: str | None = None,
    image_bytes: bytes | None = None,
    filename: str | None = None,
    content_type: str | None = None,
) -> ScamScanResponse:
    """Execute the 2-layer multimodal scam & screenshot analysis pipeline."""
    cleaned_text = (text or "").strip()
    has_text = bool(cleaned_text)
    has_image = image_bytes is not None

    if not has_text and not has_image:
        raise ValueError("Please provide suspicious message text, a screenshot image, or both.")

    mime_type: str | None = None
    if has_image:
        mime_type = validate_image_upload(filename, content_type, image_bytes or b"")

    if has_text and has_image:
        input_type = "text+image"
    elif has_image:
        input_type = "image"
    else:
        input_type = "text"

    # Layer 1: Heuristic & pattern checks on provided text
    heuristics = run_scam_heuristics(cleaned_text)

    # Layer 2: Gemini multimodal vision/text analysis
    gemini_result = await _call_gemini_multimodal(
        text=cleaned_text,
        image_bytes=image_bytes,
        mime_type=mime_type,
        heuristics=heuristics,
    )

    if gemini_result is None:
        fallback = _rule_based_scam_fallback(input_type, heuristics, has_image)
        risk_score = max(0, min(100, int(fallback["risk_score"])))
        return ScamScanResponse(
            input_type=input_type,
            risk_score=risk_score,
            verdict=_verdict_from_score(risk_score),
            scam_category=fallback["scam_category"],
            manipulation_tactics=fallback["manipulation_tactics"],
            red_flags=fallback["red_flags"],
            extracted_text=fallback["extracted_text"],
            extracted_urls=heuristics["extracted_urls"],
            ai_summary=fallback["ai_summary"],
            recommended_actions=fallback["recommended_actions"],
        )

    extracted_text_raw = gemini_result.get("extracted_text")
    extracted_text = str(extracted_text_raw).strip() if isinstance(extracted_text_raw, str) and extracted_text_raw.strip() else None

    # Re-run heuristics if Gemini extracted text from a screenshot
    if extracted_text:
        combined_text = f"{cleaned_text}\n{extracted_text}".strip()
        heuristics = run_scam_heuristics(combined_text)

    heuristic_score = int(heuristics["score"])
    try:
        gemini_score = max(0, min(100, int(round(float(gemini_result.get("risk_score", heuristic_score))))))
    except (TypeError, ValueError):
        gemini_score = heuristic_score

    # Transparent scoring blend between heuristics and Gemini
    if input_type == "image" and heuristic_score == 0:
        final_score = gemini_score
    else:
        blended = int(round(0.45 * heuristic_score + 0.55 * gemini_score))
        # Preserve strong signal from either layer so high-risk scams aren't diluted
        final_score = max(blended, gemini_score) if gemini_score >= 70 else blended
        if heuristic_score >= 70:
            final_score = max(final_score, heuristic_score - 8)
    final_score = max(0, min(100, final_score))
    verdict = _verdict_from_score(final_score)

    scam_category = str(gemini_result.get("scam_category") or heuristics["scam_category"]).strip()
    if verdict == "Safe" and not scam_category:
        scam_category = "Legitimate / Low Risk"

    gemini_tactics = gemini_result.get("manipulation_tactics") if isinstance(gemini_result.get("manipulation_tactics"), list) else []
    manipulation_tactics = _dedupe_strings(list(gemini_tactics) + heuristics["manipulation_tactics"])

    gemini_flags = gemini_result.get("red_flags") if isinstance(gemini_result.get("red_flags"), list) else []
    red_flags = _dedupe_strings(list(gemini_flags) + heuristics["red_flags"])

    ai_summary = str(gemini_result.get("ai_summary", "")).strip()
    gemini_actions = gemini_result.get("recommended_actions") if isinstance(gemini_result.get("recommended_actions"), list) else []
    recommended_actions = _dedupe_strings(list(gemini_actions))[:3]
    if not recommended_actions:
        recommended_actions = _rule_based_scam_fallback(input_type, heuristics, has_image)["recommended_actions"]

    return ScamScanResponse(
        input_type=input_type,
        risk_score=final_score,
        verdict=verdict,
        scam_category=scam_category,
        manipulation_tactics=manipulation_tactics,
        red_flags=red_flags,
        extracted_text=extracted_text,
        extracted_urls=heuristics["extracted_urls"],
        ai_summary=ai_summary,
        recommended_actions=recommended_actions,
    )
