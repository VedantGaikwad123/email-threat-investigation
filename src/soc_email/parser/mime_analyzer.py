"""Bounded MIME tree traversal and safe text/attachment extraction."""

import html
import re
from typing import Any, Dict, List


def _safe_decode_text_part(part: Any, warnings: List[str]) -> str:
    """Safely decode text/* MIME parts even when charset or CTE is malformed."""
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
        return str(content)
    except (LookupError, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
        warnings.append(f"Fallback decode for MIME part ({part.get_content_type()}): {exc}")
        raw_payload = part.get_payload(decode=True)
        if isinstance(raw_payload, bytes):
            return raw_payload.decode("utf-8", errors="replace")
        raw_str = part.get_payload(decode=False)
        return str(raw_str) if raw_str is not None else ""


def strip_html_to_text(html_content: str) -> str:
    """Produce plain text from HTML for fallback keyword/BEC analysis without executing markup."""
    if not html_content:
        return ""
    without_scripts = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", html_content, flags=re.I | re.S)
    without_tags = re.sub(r"<[^>]+>", " ", without_scripts)
    return " ".join(html.unescape(without_tags).split())


def extract_mime_parts(
    root_msg: Any,
    max_depth: int = 32,
    max_parts: int = 256,
    max_attachments: int = 64,
) -> Dict[str, Any]:
    """
    Walk a MIME message safely within depth, part-count, and attachment-count limits.

    Isolates embedded message/rfc822 parts as opaque attachments rather than merging them.
    """
    body_text_parts: List[str] = []
    body_html_parts: List[str] = []
    raw_attachments: List[Dict[str, Any]] = []
    warnings: List[str] = []
    limits_exceeded: List[str] = []
    part_count = 0

    def walk(part: Any, depth: int, parent_type: str) -> None:
        nonlocal part_count
        if depth > max_depth:
            if "max_mime_depth_exceeded" not in limits_exceeded:
                limits_exceeded.append("max_mime_depth_exceeded")
            return

        part_count += 1
        if part_count > max_parts:
            if "max_mime_parts_exceeded" not in limits_exceeded:
                limits_exceeded.append("max_mime_parts_exceeded")
            return

        content_type = part.get_content_type()
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()

        if content_type == "message/rfc822":
            if len(raw_attachments) >= max_attachments:
                if "max_attachments_exceeded" not in limits_exceeded:
                    limits_exceeded.append("max_attachments_exceeded")
                return
            payload_list = part.get_payload()
            if isinstance(payload_list, list) and payload_list:
                payload = b"".join(sub.as_bytes() for sub in payload_list)
            else:
                payload = part.as_bytes()
            raw_attachments.append({
                "filename": filename or "embedded_message.eml",
                "content_type": content_type,
                "disposition": disposition or "attachment",
                "parent_mime": parent_type,
                "payload": payload,
            })
            return

        if part.is_multipart():
            for sub in part.get_payload() or []:
                walk(sub, depth + 1, content_type)
                if "max_mime_parts_exceeded" in limits_exceeded:
                    break
            return

        is_explicit_attachment = disposition == "attachment"
        if filename or is_explicit_attachment or (not content_type.startswith("text/")):
            if content_type in ("multipart/mixed", "multipart/alternative", "multipart/related"):
                return
            if len(raw_attachments) >= max_attachments:
                if "max_attachments_exceeded" not in limits_exceeded:
                    limits_exceeded.append("max_attachments_exceeded")
                return
            raw_decoded = part.get_payload(decode=True)
            if isinstance(raw_decoded, bytes):
                payload = raw_decoded
            else:
                raw_text = part.get_payload(decode=False)
                payload = str(raw_text).encode("utf-8", errors="replace") if raw_text else b""
            resolved_name = filename or f"unnamed_{content_type.replace('/', '_')}"
            raw_attachments.append({
                "filename": resolved_name,
                "content_type": content_type,
                "disposition": disposition or ("inline" if not is_explicit_attachment else "attachment"),
                "parent_mime": parent_type,
                "payload": payload,
            })
            return

        if content_type == "text/plain":
            body_text_parts.append(_safe_decode_text_part(part, warnings))
        elif content_type == "text/html":
            body_html_parts.append(_safe_decode_text_part(part, warnings))

    walk(root_msg, 0, "root")

    body_text = "\n".join(body_text_parts) + ("\n" if body_text_parts else "")
    body_html = "\n".join(body_html_parts) + ("\n" if body_html_parts else "")
    effective_text = body_text.strip() or strip_html_to_text(body_html)

    return {
        "body_text": body_text,
        "body_html": body_html,
        "effective_text": effective_text,
        "raw_attachments": raw_attachments,
        "warnings": warnings,
        "limits_exceeded": limits_exceeded,
        "part_count": part_count,
    }
