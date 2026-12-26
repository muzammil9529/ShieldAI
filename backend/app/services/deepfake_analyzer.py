import base64
import io
import json
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from PIL import ExifTags, Image, ImageOps, UnidentifiedImageError

from app.models.deepfake_scan import DeepfakeScanResponse, ForensicMetadata
from app.services.url_scanner import (
    GEMINI_MODELS,
    _extract_gemini_json,
    gemini_endpoint,
)

ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_PATH, override=True)

ALLOWED_MIME_TYPES = {
    "image/jpeg": "image/jpeg",
    "image/jpg": "image/jpeg",
    "image/png": "image/png",
    "image/webp": "image/webp",
}
EXTENSION_TO_MIME = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}
MAX_MEDIA_BYTES = 10 * 1024 * 1024  # 10 MB

AI_SIGNATURE_PATTERNS: list[tuple[str, str]] = [
    (r"\bmidjourney\b", "Midjourney"),
    (r"\bdall[\s-]?e\b", "DALL-E"),
    (r"\bstable[\s-]?diffusion\b", "Stable Diffusion"),
    (r"\bstability\s*ai\b", "Stability AI"),
    (r"\bcomfyui\b", "ComfyUI"),
    (r"\bautomatic1111\b", "AUTOMATIC1111"),
    (r"\b(?:adobe\s+)?firefly\b", "Adobe Firefly"),
    (r"\bc2pa\b", "C2PA Content Credentials"),
    (r"\bai[\s-]?generated\b", "AI Generated Tag"),
    (r"\bsynthetic\s+media\b", "Synthetic Media Tag"),
    (r"\bimagen\b", "Google Imagen"),
    (r"\bnovelai\b", "NovelAI"),
    (r"\binvokeai\b", "InvokeAI"),
    (r"\bleonardo\.ai\b", "Leonardo AI"),
    (r"\bideogram\b", "Ideogram"),
    (r"\btrainedalgorithmicmedia\b", "IPTC Trained Algorithmic Media"),
    (r"\bcompositewith(?:trainedalgorithmicmedia|synthetic)\b", "IPTC AI Composite"),
    (r"\bbimg\s*creator\b|\bbing\s+image\s+creator\b", "Bing Image Creator"),
]

EDITOR_KEYWORDS = (
    "photoshop",
    "lightroom",
    "gimp",
    "canva",
    "snapseed",
    "picsart",
    "facetune",
    "remini",
    "pixlr",
)


def validate_media_upload(
    filename: str | None,
    content_type: str | None,
    content: bytes,
) -> str:
    """Validate uploaded image type and size, returning the normalized MIME type."""
    if not content:
        raise ValueError("Uploaded image file is empty.")

    if len(content) > MAX_MEDIA_BYTES:
        raise ValueError("Uploaded image exceeds the maximum allowed size of 10 MB.")

    normalized_ct = (content_type or "").split(";", 1)[0].strip().lower()
    ext = Path(filename or "").suffix.lower()

    if normalized_ct in ALLOWED_MIME_TYPES:
        return ALLOWED_MIME_TYPES[normalized_ct]

    if ext in EXTENSION_TO_MIME:
        return EXTENSION_TO_MIME[ext]

    raise ValueError("Unsupported file type. Please upload a JPEG, PNG, or WEBP image.")


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore").replace("\x00", "").strip()
    return str(value).replace("\x00", "").strip()


def extract_forensic_metadata(image_bytes: bytes) -> ForensicMetadata:
    """Extract local image properties, EXIF camera/software fields, and AI metadata markers."""
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            img_format = (img.format or "UNKNOWN").upper()
            width, height = img.size
            color_mode = img.mode or "UNKNOWN"
            resolution = f"{width} x {height}"
            file_size_kb = round(len(image_bytes) / 1024.0, 1)

            exif_dict: dict[str, str] = {}
            try:
                raw_exif = img.getexif()
                if raw_exif:
                    for tag_id, value in raw_exif.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        cleaned = _clean_text(value)
                        if cleaned:
                            exif_dict[tag_name] = cleaned

                    # Also inspect the Exif IFD sub-directory (UserComment, etc.)
                    try:
                        exif_ifd = raw_exif.get_ifd(0x8769)
                        if exif_ifd:
                            for tag_id, value in exif_ifd.items():
                                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                                cleaned = _clean_text(value)
                                if cleaned and tag_name not in exif_dict:
                                    exif_dict[tag_name] = cleaned
                    except Exception:
                        pass
            except Exception:
                pass

            info_chunks: dict[str, str] = {}
            for key, value in (img.info or {}).items():
                if key in {"icc_profile", "exif"}:
                    continue
                cleaned = _clean_text(value)
                if cleaned:
                    info_chunks[str(key)] = cleaned[:2000]
    except UnidentifiedImageError as exc:
        raise ValueError("Uploaded file is not a valid or readable image.") from exc

    exif_present = bool(exif_dict)

    make = exif_dict.get("Make", "").strip()
    model = exif_dict.get("Model", "").strip()
    if make and model:
        camera_model = model if model.lower().startswith(make.lower()) else f"{make} {model}"
    else:
        camera_model = model or make or None

    software_tag = (
        exif_dict.get("Software")
        or exif_dict.get("ProcessingSoftware")
        or info_chunks.get("Software")
        or info_chunks.get("software")
        or info_chunks.get("CreatorTool")
        or None
    )

    # Combine EXIF, PNG info chunks, and raw ASCII-safe header/footer snippets (for XMP/C2PA)
    raw_head = image_bytes[:65536].decode("latin-1", errors="ignore")
    raw_tail = image_bytes[-16384:].decode("latin-1", errors="ignore") if len(image_bytes) > 65536 else ""
    searchable_text = "\n".join(
        [
            *[f"{k}: {v}" for k, v in exif_dict.items()],
            *[f"{k}: {v}" for k, v in info_chunks.items()],
            raw_head,
            raw_tail,
        ]
    )

    matched_ai_tags: list[str] = []
    for pattern, label in AI_SIGNATURE_PATTERNS:
        if re.search(pattern, searchable_text, re.IGNORECASE) and label not in matched_ai_tags:
            matched_ai_tags.append(label)

    # Detect Stable Diffusion PNG "parameters" chunk even without the literal phrase "Stable Diffusion"
    sd_params = info_chunks.get("parameters", "")
    if sd_params and "Steps:" in sd_params and "Sampler:" in sd_params:
        if "Stable Diffusion Parameters" not in matched_ai_tags:
            matched_ai_tags.append("Stable Diffusion Parameters")

    # Detect ComfyUI JSON workflow/prompt chunks
    if ("workflow" in info_chunks or "prompt" in info_chunks) and "class_type" in searchable_text:
        if "ComfyUI Workflow" not in matched_ai_tags:
            matched_ai_tags.append("ComfyUI Workflow")

    return ForensicMetadata(
        format=img_format,
        resolution=resolution,
        file_size_kb=file_size_kb,
        color_mode=color_mode,
        exif_present=exif_present,
        camera_model=camera_model,
        software_tag=software_tag,
        ai_metadata_found=bool(matched_ai_tags),
        ai_tags_matched=matched_ai_tags,
    )


def _verdict_from_score(score: int) -> str:
    if score <= 30:
        return "SAFE"
    if score <= 65:
        return "SUSPICIOUS"
    return "HIGH RISK"


def _build_local_fallback(metadata: ForensicMetadata) -> DeepfakeScanResponse:
    """Graceful metadata-only fallback if Gemini vision analysis is unavailable."""
    red_flags: list[str] = []
    score = 10
    classification = "Unverified (Metadata Only)"

    if metadata.ai_metadata_found:
        score = 78
        classification = "AI-Generated"
        tags = ", ".join(metadata.ai_tags_matched)
        red_flags.append(f"Embedded AI generation/provenance metadata detected: {tags}.")
    elif metadata.software_tag and any(ed in metadata.software_tag.lower() for ed in EDITOR_KEYWORDS):
        score = 40
        classification = "Edited / Filtered"
        red_flags.append(f"Image metadata indicates editing software: {metadata.software_tag}.")
    else:
        score = 15
        classification = "Unverified (Metadata Only)"
        red_flags.append("Gemini Vision forensic inspection was temporarily unavailable; only local metadata was checked.")

    verdict = _verdict_from_score(score)

    if metadata.ai_metadata_found:
        summary = (
            f"Local forensic metadata checks found explicit AI generation or provenance markers "
            f"({', '.join(metadata.ai_tags_matched)}). Visual AI inspection was unavailable, "
            "but embedded metadata strongly suggests synthetic or AI-assisted creation."
        )
        actions = [
            "Treat this image as likely AI-generated or AI-edited until verified from an original source.",
            "Run a reverse image search to check where this image first appeared online.",
            "Do not rely on it as proof of identity, news, or financial/legal documentation.",
        ]
    elif classification == "Edited / Filtered":
        summary = (
            f"Local metadata shows editing software ({metadata.software_tag}) was used to save this image. "
            "Gemini visual forensic analysis was temporarily unavailable, so manipulation artifacts could not be confirmed."
        )
        actions = [
            "Retry the scan shortly to complete the full Gemini visual artifact inspection.",
            "Ask the sender for the original, unedited photo if authenticity matters.",
            "Check for context clues or reverse-search the image if it appears in a suspicious claim.",
        ]
    else:
        summary = (
            "No AI generator signatures were detected in local EXIF or file metadata. "
            "Because Gemini visual forensic inspection was temporarily unavailable, visual deepfake "
            "artifacts were not evaluated."
        )
        actions = [
            "Retry the scan shortly to run the full Gemini visual forensic check.",
            "Remember that missing EXIF metadata is normal for WhatsApp, Instagram, and X downloads.",
            "Verify suspicious or high-stakes images through reverse search or a trusted primary source.",
        ]

    return DeepfakeScanResponse(
        risk_score=score,
        verdict=verdict,
        classification=classification,
        summary=summary,
        red_flags=red_flags,
        recommended_actions=actions,
        forensic_metadata=metadata,
    )


def _compress_for_gemini(
    image_bytes: bytes,
    max_dim: int = 1024,
    quality: int = 80,
) -> tuple[bytes, str]:
    """Create an in-memory RGB JPEG copy (max 1024px, quality 80) for fast Gemini Vision upload."""
    with Image.open(io.BytesIO(image_bytes)) as img:
        img = ImageOps.exif_transpose(img)
        if img.mode in {"RGBA", "LA", "P"}:
            rgba = img.convert("RGBA")
            background = Image.new("RGB", rgba.size, (255, 255, 255))
            background.paste(rgba, mask=rgba.split()[-1])
            img = background
        elif img.mode != "RGB":
            img = img.convert("RGB")

        img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
        out = io.BytesIO()
        img.save(out, format="JPEG", quality=quality, optimize=True)
        return out.getvalue(), "image/jpeg"


async def _call_gemini_forensics(
    image_bytes: bytes,
    mime_type: str,
    metadata: ForensicMetadata,
) -> tuple[dict[str, Any] | None, float]:
    """Send compressed image bytes + extracted local metadata to Gemini Vision for forensic analysis."""
    start = time.perf_counter()
    load_dotenv(ENV_PATH, override=True)
    api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
    if not api_key:
        print(f"[ShieldAI][Gemini][deepfake_analyzer] GEMINI_API_KEY missing or empty in {ENV_PATH}", flush=True)
        return None, 0.0

    meta_summary = metadata.model_dump()
    prompt = (
        "You are ShieldAI, an expert digital media forensics analyst specializing in detecting "
        "AI-generated imagery, deepfakes, face-swaps, and heavy photo manipulation.\n\n"
        "Inspect the attached image carefully for visual forensic artifacts, including:\n"
        "- Unnatural skin smoothness, plastic/waxy texture, or overly uniform pores\n"
        "- Asymmetrical eyes, pupils, ears, glasses frames, earrings, or teeth\n"
        "- Warped hands, extra/merged fingers, or unnatural limb proportions\n"
        "- Face-swap blending seams, mismatched skin tone, or blurring along the jawline/hairline/neck\n"
        "- Inconsistent lighting directions, reflections, or missing/impossible shadows\n"
        "- Garbled, nonsensical, or melting background text and repeating background textures\n"
        "- Also weigh the extracted local metadata/EXIF summary provided below.\n\n"
        "Calibration rules — follow strictly to avoid false positives:\n"
        "1. Do NOT mark normal smartphone photos or WhatsApp/Instagram/social-media images as HIGH RISK "
        "just because EXIF metadata is missing (messaging and social apps routinely strip EXIF).\n"
        "2. Score authentic, natural photos as SAFE (0-30).\n"
        "3. Score heavily filtered, retouched, or Photoshopped real images as SUSPICIOUS (31-65).\n"
        "4. Score clearly AI-generated, synthetic, or face-swapped images as HIGH RISK (66-100).\n"
        "5. If the image appears authentic, return an empty or minimal red_flags list and explain clearly "
        "why it looks natural.\n\n"
        "Return ONLY a valid JSON object with exactly these keys:\n"
        '- "risk_score": integer from 0 to 100.\n'
        '- "classification": short label such as "Likely Authentic", "Edited / Filtered", "AI-Generated", or "Possible Deepfake".\n'
        '- "summary": 2-3 clear plain-English sentences explaining the forensic verdict and main visual/metadata evidence.\n'
        '- "red_flags": array of concise forensic evidence strings (empty or minimal if authentic).\n'
        '- "recommended_actions": array of exactly 3 practical next steps for the user.\n\n'
        f"Local Forensic Metadata Summary:\n{json.dumps(meta_summary, indent=2)}\n"
    )

    body = {
        "contents": [
            {
                "parts": [
                    {"text": prompt},
                    {
                        "inlineData": {
                            "mimeType": mime_type,
                            "data": base64.b64encode(image_bytes).decode("ascii"),
                        }
                    },
                ]
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 512,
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
                        f"[ShieldAI][Gemini][deepfake_analyzer] HTTP {resp.status_code} ({model}), "
                        f"falling back to {GEMINI_MODELS[idx + 1]}: {resp.text[:500]}",
                        flush=True,
                    )
                    continue
                if resp.status_code != 200:
                    print(
                        f"[ShieldAI][Gemini][deepfake_analyzer] HTTP {resp.status_code} "
                        f"({model}): {resp.text[:1000]}",
                        flush=True,
                    )
                    return None, time.perf_counter() - start

                parsed = _extract_gemini_json(resp.json(), "deepfake_analyzer")
                if not parsed:
                    return None, time.perf_counter() - start

                if parsed.get("summary"):
                    return parsed, time.perf_counter() - start

                print(
                    f"[ShieldAI][Gemini][deepfake_analyzer] Missing summary field ({model}): keys={list(parsed.keys())}",
                    flush=True,
                )
                break
    except httpx.TimeoutException as exc:
        print(f"[ShieldAI][Gemini][deepfake_analyzer] Request timed out: {exc}", flush=True)
    except Exception as exc:
        print(f"[ShieldAI][Gemini][deepfake_analyzer] Request failed: {type(exc).__name__}: {exc}", flush=True)

    return None, time.perf_counter() - start


def _dedupe_strings(items: list[Any]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        cleaned = str(item).strip()
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


async def analyze_deepfake_media(
    image_bytes: bytes,
    filename: str | None = None,
    content_type: str | None = None,
) -> DeepfakeScanResponse:
    """Execute the 2-layer deepfake & AI media forensic analysis pipeline."""
    mime_type = validate_media_upload(filename, content_type, image_bytes)

    t_meta = time.perf_counter()
    metadata = extract_forensic_metadata(image_bytes)
    meta_elapsed = time.perf_counter() - t_meta

    t_compress = time.perf_counter()
    gemini_bytes, gemini_mime = _compress_for_gemini(image_bytes, max_dim=1024, quality=80)
    compress_elapsed = time.perf_counter() - t_compress

    gemini_result, gemini_elapsed = await _call_gemini_forensics(
        image_bytes=gemini_bytes,
        mime_type=gemini_mime,
        metadata=metadata,
    )

    orig_kb = round(len(image_bytes) / 1024.0)
    payload_kb = round(len(gemini_bytes) / 1024.0)
    print(
        f"[Deepfake] metadata={meta_elapsed:.2f}s, compress={compress_elapsed:.2f}s, "
        f"gemini={gemini_elapsed:.2f}s, orig={orig_kb}KB, payload={payload_kb}KB",
        flush=True,
    )

    if gemini_result is None:
        return _build_local_fallback(metadata)

    try:
        risk_score = max(0, min(100, int(round(float(gemini_result.get("risk_score", 0))))))
    except (TypeError, ValueError):
        risk_score = 0

    red_flags = _dedupe_strings(
        gemini_result.get("red_flags") if isinstance(gemini_result.get("red_flags"), list) else []
    )

    # Preserve explicit embedded AI generator signatures even if visual inspection looks clean
    if metadata.ai_metadata_found:
        tags_str = ", ".join(metadata.ai_tags_matched)
        meta_flag = f"Embedded AI generation/provenance metadata detected: {tags_str}."
        if not any(tags_str.lower() in f.lower() or "metadata" in f.lower() for f in red_flags):
            red_flags.insert(0, meta_flag)
        risk_score = max(risk_score, 72)

    verdict = _verdict_from_score(risk_score)
    classification = str(gemini_result.get("classification") or "").strip()
    if not classification:
        if verdict == "HIGH RISK":
            classification = "AI-Generated" if metadata.ai_metadata_found else "Possible Deepfake"
        elif verdict == "SUSPICIOUS":
            classification = "Edited / Filtered"
        else:
            classification = "Likely Authentic"

    summary = str(gemini_result.get("summary", "")).strip()
    actions = _dedupe_strings(
        gemini_result.get("recommended_actions")
        if isinstance(gemini_result.get("recommended_actions"), list)
        else []
    )[:3]
    if not actions:
        actions = _build_local_fallback(metadata).recommended_actions

    return DeepfakeScanResponse(
        risk_score=risk_score,
        verdict=verdict,
        classification=classification,
        summary=summary,
        red_flags=red_flags,
        recommended_actions=actions,
        forensic_metadata=metadata,
    )
