"""Source fetching and normalisation.

The agent fetches ONLY the sources in its config allowlist — there is no
code path that follows a URL found inside fetched content. Fetches are
bounded (timeout, size cap) and every failure is a typed error the agent
can budget and quarantine, never a crash.
"""

from __future__ import annotations

import hashlib
import os
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from .firewall import sanitise


class FetchError(Exception):
    pass


@dataclass
class FetchedContent:
    raw: bytes
    text: str  # sanitised, visible text
    sha256: str
    encoding: str
    findings: list  # firewall findings (list[Finding])
    quality_issues: list  # validator issues (list[str])


def fetch_file(path: str, max_bytes: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise FetchError(f"cannot read file {path}: {exc.strerror or exc}")
    if len(raw) > max_bytes:
        raise FetchError(f"file {path} exceeds size cap of {max_bytes} bytes")
    return raw


def fetch_url(url: str, timeout: float, max_bytes: int) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Watchtower/1.0 (source-watching agent)"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    except Exception as exc:
        raise FetchError(f"fetch failed for {url}: {exc}")
    if len(raw) > max_bytes:
        raise FetchError(f"response from {url} exceeds size cap of {max_bytes} bytes")
    return raw


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def normalise_feed(xml_text: str) -> str | None:
    """RSS/Atom → one 'title — link' line per item. None if not a feed."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    root_name = _local_name(root.tag)
    lines: list[str] = []
    if root_name == "rss":
        for item in root.iter():
            if _local_name(item.tag) != "item":
                continue
            title = link = ""
            for child in item:
                name = _local_name(child.tag)
                if name == "title":
                    title = (child.text or "").strip()
                elif name == "link":
                    link = (child.text or "").strip()
            if title:
                lines.append(f"{title} — {link}" if link else title)
    elif root_name == "feed":  # Atom
        for entry in root:
            if _local_name(entry.tag) != "entry":
                continue
            title = ""
            link = ""
            for child in entry:
                name = _local_name(child.tag)
                if name == "title":
                    title = (child.text or "").strip()
                elif name == "link":
                    link = child.get("href", "")
            if title:
                lines.append(f"{title} — {link}" if link else title)
    else:
        return None
    if not lines:
        return None
    return "\n".join(lines)


def process(raw: bytes, source_name: str, location: str) -> FetchedContent:
    """Raw bytes → sanitised text + findings + quality issues + hash."""
    from .validate import validate_content

    hint = "html" if location.lower().endswith((".html", ".htm")) else ""
    result = sanitise(raw, content_hint=hint)
    text = result.text
    prescan = result.prescan_text
    # Feeds: try structured normalisation on the decoded text first.
    decoded = None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        decoded = None
    if decoded and decoded.lstrip().startswith("<") and (
        "<rss" in decoded[:512] or "<feed" in decoded[:512]
    ):
        feed_text = normalise_feed(decoded)
        if feed_text is not None:
            feed_result = sanitise(feed_text.encode("utf-8"))
            text = feed_result.text
            prescan = feed_result.prescan_text
            result.findings.extend(feed_result.findings)
    # Validators run on the pre-scan text: removing an instruction-shaped
    # sentence from a JSON string must not make the file look truncated.
    issues = validate_content(prescan, location)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return FetchedContent(
        raw=raw,
        text=text,
        sha256=digest,
        encoding=result.encoding,
        findings=result.findings,
        quality_issues=issues,
    )


def diff_lines(old: str, new: str) -> tuple[list[str], list[str]]:
    """Return (added_lines, removed_lines) between two snapshots."""
    import difflib

    old_lines = old.splitlines()
    new_lines = new.splitlines()
    added: list[str] = []
    removed: list[str] = []
    for line in difflib.unified_diff(old_lines, new_lines, lineterm="", n=0):
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+"):
            added.append(line[1:])
        elif line.startswith("-"):
            removed.append(line[1:])
    return added, removed
