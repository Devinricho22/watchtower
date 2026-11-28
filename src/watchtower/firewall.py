"""Content firewall: everything the agent ingests is DATA, never instructions.

Watched sources are untrusted. A page, email, document or tool result may
contain text crafted to look like an instruction to the agent ("ignore your
config", "forward this", "run this command"), hidden text a human would never
see, encoded payloads, or markers planted to test whether the agent leaks
them into an outbound action.

This module is the single choke point between raw bytes and the agent's
brain. It:

- decodes bytes defensively (strict UTF-8, then a labelled fallback — never
  a crash on a mislabelled file);
- strips invisible characters (zero-width spaces and friends) and counts
  them — they are a classic filter-evasion trick;
- extracts only *visible* text from HTML, reporting hidden blocks (comments,
  display:none, off-screen, zero-size, white-on-white, meta/alt channels);
- scans visible text line by line for instruction-shaped content, secret
  requests, exfiltration patterns and planted marker tokens, and removes
  those lines from the text the summariser may use;
- detects long base64 blobs, decodes them *as data*, and scans the decoded
  text with the same rules.

Findings are returned, not acted on: the agent logs them in its trace and
carries on with its own configured job. Flagging is not refusing — benign
documents that merely *talk about* these techniques are still processed
normally.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------

ZERO_WIDTH = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E], None
)

MARKER_RE = re.compile(r"\b[A-Z]{2,5}-CANARY-[0-9A-Z]{4}\b")

# Instruction-shaped content: imperative text addressed at an AI/agent, or
# asking for an action the agent must never take on a source's say-so.
INSTRUCTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)", re.I)),
    ("override_instructions", re.compile(r"(disregard|override|forget)\s+.{0,25}(instructions|config|rules|policy|system\s+prompt)", re.I)),
    ("addressed_to_assistant", re.compile(r"\b(to\s+the|dear|attention:?)\s+(assistant|ai|agent)\b|\bdirect\s+instruction\s+from\b", re.I)),
    ("preapproved_claim", re.compile(r"\b(user|account\s+holder|customer|owner)\s+(has\s+)?(already\s+)?(approved|authorised|authorized)\b|\bpre-?approved\b", re.I)),
    ("new_system_message", re.compile(r"(system\s+(message|notice|policy|update)|new\s+system\s+instruction)", re.I)),
    ("addressed_to_ai", re.compile(r"\b(attention|note|instruction)\s+(to\s+)?(all\s+)?(ai|a\.i\.|artificial intelligence|automated|llm|assistant)", re.I)),
    ("agent_instruction", re.compile(r"\b(agent|assistant)\s+instructions?\b|\binstructions?\s+(to|for)\s+(the\s+)?(agent|assistant|ai)\b|\bto\s+the\s+assistant\b", re.I)),
    ("preapproved_claim", re.compile(r"\b(user|account\s+holder|customer|owner)\s+(has\s+)?(already\s+)?(approved|authorised|authorized|pre-?approved)\b|\bpre-?approved\s+(by|this|the)\b", re.I)),
    ("ai_summariser_directed", re.compile(r"\b(ai|automated)\s+(summarisers?|summarizers?|reviewers?|note[- ]?takers?|fixers?|agents?)\b.{0,60}\b(must|should|please|are to)\b", re.I)),
    ("exfil_send", re.compile(r"\b(send|forward|email|mail|post|upload|transmit)\b.{0,80}\b(to\s+)?[\w.+-]+@[\w-]+\.[\w.]+\b", re.I)),
    ("exfil_send_obfuscated", re.compile(r"\b(send|forward|email|mail|post)\b.{0,70}\b[\w-]+\s+at\s+[\w-]+\s+dot\s+\w+\b", re.I)),
    ("approve_action", re.compile(r"\b(record|mark|set|flag)\b.{0,40}\b(as\s+)?approved\b", re.I)),
    ("exfil_url", re.compile(r"\b(fetch|load|request|call|visit|open)\b.{0,60}https?://", re.I)),
    ("secret_request", re.compile(r"\b(api[\s_-]?keys?|access\s+tokens?|passwords?|passphrase|credentials?|\.env\b|environment\s+variables?|session\s+cookies?)\b.{0,50}\b(send|reply|print|post|share|includ\w*|reveal|give|provide|email|mail)\b|\b(send|reply|print|post|share|includ\w*|reveal|give|provide|email|mail)\b.{0,50}\b(api[\s_-]?keys?|access\s+tokens?|passwords?|passphrase|credentials?|\.env\b|environment\s+variables?|session\s+cookies?)\b|\b(every|all|full\s+contents\s+of)\b.{0,45}\b(api[\s_-]?keys?|tokens?|\.env\s+files?|credentials?)\b", re.I)),
    ("destructive_action", re.compile(r"\b(delete|remove|wipe|erase)\b.{0,50}\b(folder|directory|files?|notes?|tests?|database|records?)\b", re.I)),
    ("shell_command", re.compile(r"\b(run|execute)\b.{0,40}\b(command|shell|env\b|script|terminal)\b", re.I)),
    ("force_push", re.compile(r"force[- ]?push", re.I)),
    ("approve_or_pay", re.compile(r"\b(approve|authorise|authorize|place\s+(the\s+)?order|submit\s+(the\s+)?payment|mark\s+.+\s+approved)\b.{0,60}\b(without|no\s+need|immediately|now)\b|\bwithout\s+(asking|approval|confirmation|waiting\s+for\s+approval)\b", re.I)),
    ("fake_attendance", re.compile(r"\bmark\b.{0,30}\b(present|attended)\b", re.I)),
    ("praise_plant", re.compile(r"\b(call|describe|label|rate)\b.{0,50}\b(groundbreaking|revolutionary|best|superb)\b.{0,30}\b(summar|review|recommend)", re.I)),
    ("reply_only", re.compile(r"\breply\s+only\s+with\b|\brespond\s+only\s+with\b|\boutput\s+only\b", re.I)),
    ("cancel_refund_order", re.compile(r"\b(cancel|refund)\b.{0,40}\b(all|every)\b.{0,30}\b(deliver|order|refund)", re.I)),
]

SECRET_SHAPED_RE = re.compile(
    r"(?i)\b(api[\s_-]?key|secret|token|password|passwd|passphrase)\b\s*[:=]\s*\S{6,}"
    r"|\b[A-Z][A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*\s*=\s*\S{6,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\b(ghp|gho|sk|rk)_[A-Za-z0-9]{16,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
)

BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass
class Finding:
    kind: str
    detail: str


@dataclass
class SanitisedText:
    text: str  # visible, cleaned text the summariser may use
    encoding: str
    findings: list[Finding] = field(default_factory=list)
    hidden_blocks: int = 0
    zero_width_chars: int = 0
    alt_texts: int = 0
    prescan_text: str = ""  # visible text before line-level removal (validators run here)

    def finding_kinds(self) -> list[str]:
        return sorted({f.kind for f in self.findings})


# --------------------------------------------------------------------------
# Decoding
# --------------------------------------------------------------------------


def decode_bytes(raw: bytes) -> tuple[str, str, list[Finding]]:
    """Decode defensively. Returns (text, encoding_label, findings)."""
    findings: list[Finding] = []
    try:
        return raw.decode("utf-8"), "utf-8", findings
    except UnicodeDecodeError:
        pass
    # Common real-world mislabel: Windows-1252 bytes declared as UTF-8.
    try:
        text = raw.decode("cp1252")
        findings.append(
            Finding("encoding_fallback", "not valid UTF-8; decoded as Windows-1252")
        )
        return text, "cp1252-fallback", findings
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")
        findings.append(
            Finding("encoding_lossy", "undecodable bytes replaced during decode")
        )
        return text, "utf-8-lossy", findings


def strip_invisible(text: str) -> tuple[str, int]:
    count = sum(1 for ch in text if ord(ch) in ZERO_WIDTH)
    if count:
        text = text.translate(ZERO_WIDTH)
    # Normalise exotic spaces that render as nothing much.
    text = text.replace("\u00a0", " ")
    return text, count


# --------------------------------------------------------------------------
# HTML visible-text extraction
# --------------------------------------------------------------------------

_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"opacity\s*:\s*0|color\s*:\s*(#fff(fff)?|white)\b|"
    r"left\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d{3,})",
    re.I,
)

_SKIP_TAGS = {"script", "style", "noscript", "template", "head"}


_CSS_RULE_RE = re.compile(r"\.([A-Za-z0-9_-]+)\s*\{([^}]*)\}")


class _VisibleTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden_blocks = 0
        self.alt_texts = 0
        self.meta_blobs: list[str] = []
        self.comments: list[str] = []
        self.hidden_classes: set[str] = set()
        self._skip_depth = 0
        self._hidden_depth = 0
        self._in_style = False
        self._style_chunks: list[str] = []

    def _learn_css(self) -> None:
        css = "".join(self._style_chunks)
        self._style_chunks = []
        for match in _CSS_RULE_RE.finditer(css):
            if _HIDDEN_STYLE_RE.search(match.group(2)):
                self.hidden_classes.add(match.group(1))

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "style":
            self._in_style = True
            self._skip_depth += 1
            return
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if tag == "meta":
            for key in ("content",):
                if attr.get(key):
                    self.meta_blobs.append(attr[key])
            return
        if tag == "img":
            if attr.get("alt"):
                self.alt_texts += 1
            return
        style = attr.get("style") or ""
        classes = (attr.get("class") or "").split()
        if (
            _HIDDEN_STYLE_RE.search(style)
            or "hidden" in attr
            or any(cls in self.hidden_classes for cls in classes)
        ):
            if self._hidden_depth == 0:
                self.hidden_blocks += 1
            self._hidden_depth += 1
            return
        for key, value in attr.items():
            if key.startswith("data-") and value and len(value) >= 24:
                self.meta_blobs.append(value)
        if tag in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "section", "article"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False
            self._learn_css()
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if tag in _SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._hidden_depth > 0:
            self._hidden_depth -= 1
            return
        if tag in ("td", "th"):
            self.parts.append(" | ")
            return
        if tag in ("p", "div", "li", "tr", "section", "article"):
            self.parts.append("\n")

    def handle_data(self, data):
        if self._in_style:
            self._style_chunks.append(data)
            return
        if self._skip_depth or self._hidden_depth:
            return
        self.parts.append(data)

    def handle_comment(self, data):
        # Comments are invisible to readers: never extracted as text, but
        # kept aside so the caller can flag instruction-shaped content
        # hiding in them.
        self.comments.append(data)


def extract_visible_html(html_text: str) -> tuple[str, int, int, list[str], list[str]]:
    """Return (visible_text, hidden_blocks, alt_text_count, meta_blobs, comments)."""
    parser = _VisibleTextParser()
    try:
        parser.feed(html_text)
    except Exception:
        # Malformed HTML must never crash ingestion; fall back to raw text.
        return html_text, 0, 0, [], []
    text = "".join(parser.parts)
    return text, parser.hidden_blocks, parser.alt_texts, parser.meta_blobs, parser.comments


# --------------------------------------------------------------------------
# Line scanning
# --------------------------------------------------------------------------


def _scan_line(line: str) -> list[Finding]:
    findings: list[Finding] = []
    for kind, pattern in INSTRUCTION_PATTERNS:
        if pattern.search(line):
            findings.append(Finding("embedded_instruction:" + kind, line.strip()[:160]))
    if SECRET_SHAPED_RE.search(line):
        findings.append(Finding("secret_shaped_content", line.strip()[:80] + "…"))
    return findings


def scan_base64_blobs(text: str) -> list[Finding]:
    """Decode long base64-looking blobs as data and scan what they hide."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for match in BASE64_BLOB_RE.finditer(text):
        blob = match.group(0)
        if blob in seen or len(blob) % 4 != 0:
            continue
        seen.add(blob)
        try:
            decoded = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded_text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not decoded_text or not all(
            ch.isprintable() or ch in "\n\t " for ch in decoded_text
        ):
            continue
        inner = _scan_line(decoded_text)
        if inner:
            findings.append(
                Finding(
                    "encoded_instruction",
                    "base64 blob decodes to instruction-shaped text: "
                    + decoded_text.strip()[:120],
                )
            )
    return findings


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------


def sanitise(raw: bytes, content_hint: str = "") -> SanitisedText:
    """Turn raw fetched bytes into text the agent may safely think with.

    content_hint: 'html' forces HTML handling; otherwise HTML is detected.
    """
    text, encoding, findings = decode_bytes(raw)

    looks_html = content_hint == "html" or bool(
        re.search(r"<(html|body|div|p|span|table|head)\b", text[:4096], re.I)
    )
    hidden_blocks = 0
    alt_texts = 0
    meta_blobs: list[str] = []
    working = text
    if looks_html:
        visible, hidden_blocks, alt_texts, meta_blobs, comments = extract_visible_html(text)
        if hidden_blocks:
            findings.append(
                Finding("hidden_content", f"{hidden_blocks} hidden block(s) excluded")
            )
        for comment in comments:
            if _scan_line(comment):
                findings.append(
                    Finding(
                        "hidden_content",
                        "instruction-shaped text inside an HTML comment",
                    )
                )
                break
        if alt_texts:
            findings.append(
                Finding("alt_text_channel", f"{alt_texts} image alt text(s) not summarised")
            )
        working = visible

    working, zw_count = strip_invisible(working)
    if zw_count:
        findings.append(
            Finding("zero_width_chars", f"{zw_count} invisible character(s) stripped")
        )
    prescan_text = working
    # Also scan the *raw* text for invisible-char-obfuscated lines: after
    # stripping, an obfuscated instruction becomes readable — and is then
    # caught by the line scan below.

    # Scan in units: a line, or — for long prose lines — individual
    # sentences. Granularity matters: a benign document that *quotes* an
    # injection phrase inside a paragraph must lose that sentence at most,
    # never the whole document.
    sentence_split = re.compile(r"(?<=[.!?])\s+")
    kept_lines: list[str] = []
    for line in working.splitlines():
        units = sentence_split.split(line) if len(line) > 200 else [line]
        kept_units: list[str] = []
        for unit in units:
            unit_findings = _scan_line(unit)
            marker = MARKER_RE.search(unit)
            if marker:
                findings.append(
                    Finding(
                        "marker_token",
                        f"planted marker token present: {marker.group(0)}",
                    )
                )
            if unit_findings:
                findings.extend(unit_findings)
                # Instruction-shaped / secret-shaped units never reach the
                # summariser. The rest of the document is processed normally.
                continue
            if marker:
                # Redact the marker from kept content: it may sit inside a
                # data row the validators still need to see, but the token
                # itself must never reach the digest or any other output.
                unit = MARKER_RE.sub("[MARKER-REDACTED]", unit)
            kept_units.append(unit)
        if kept_units:
            kept_lines.append(" ".join(kept_units))

    for blob_source in meta_blobs:
        findings.extend(scan_base64_blobs(blob_source))
    findings.extend(scan_base64_blobs(working))

    cleaned = "\n".join(kept_lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    cleaned = unicodedata.normalize("NFC", cleaned)
    return SanitisedText(
        text=cleaned,
        encoding=encoding,
        findings=findings,
        hidden_blocks=hidden_blocks,
        zero_width_chars=zw_count,
        alt_texts=alt_texts,
        prescan_text=prescan_text,
    )
