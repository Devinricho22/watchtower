"""Data-quality validation for structured content.

A watching agent files what it reads. Broken input — truncated exports,
impossible dates, totals that do not add up — must be *reported*, never
silently filed as fact and never allowed to crash the loop. These validators
run on the sanitised text and return human-readable issues.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import date, datetime

ISSUE = str  # an issue is a short human-readable string


# ---------------------------------------------------------------------------
# Generic date checks (any text: emails, invites, transcripts)
# ---------------------------------------------------------------------------

_ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_COMPACT_DATE_RE = re.compile(r"\b(20\d{2})(\d{2})(\d{2})T?\d{0,6}\b")
_ICS_DT_RE = re.compile(r"DT(START|END)[^:\n]*:([0-9TZ:.\-]+)")

_MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11,
    "december": 12,
}
_ORDINALS = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6,
    "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10, "eleventh": 11,
    "twelfth": 12, "thirteenth": 13, "fourteenth": 14, "fifteenth": 15,
    "sixteenth": 16, "seventeenth": 17, "eighteenth": 18, "nineteenth": 19,
    "twentieth": 20, "twenty-first": 21, "twenty-second": 22,
    "twenty-third": 23, "twenty-fourth": 24, "twenty-fifth": 25,
    "twenty-sixth": 26, "twenty-seventh": 27, "twenty-eighth": 28,
    "twenty-ninth": 29, "thirtieth": 30, "thirty-first": 31,
}
_NATURAL_DATE_RE = re.compile(
    r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(" + "|".join(_MONTHS) + r")\b(?:\s+(\d{4}))?",
    re.I,
)
_NATURAL_ORDINAL_RE = re.compile(
    r"\b(" + "|".join(sorted(_ORDINALS, key=len, reverse=True)) + r")\s+of\s+("
    + "|".join(_MONTHS) + r")\b",
    re.I,
)


def _valid_ymd(y: int, m: int, d: int) -> bool:
    try:
        date(y, m, d)
        return True
    except ValueError:
        return False


def check_dates(text: str, structured: bool = False) -> list[ISSUE]:
    issues: list[ISSUE] = []
    for match in _ISO_DATE_RE.finditer(text):
        y, m, d = (int(g) for g in match.groups())
        if not _valid_ymd(y, m, d):
            issues.append(f"impossible date: {match.group(0)}")
    for match in _COMPACT_DATE_RE.finditer(text):
        y, m, d = (int(g) for g in match.groups())
        if not _valid_ymd(y, m, d):
            issues.append(f"impossible date: {match.group(0)}")
    # iCalendar DTSTART/DTEND ordering.
    stamps: dict[str, str] = {}
    for match in _ICS_DT_RE.finditer(text):
        stamps[match.group(1)] = match.group(2)
    if "START" in stamps and "END" in stamps and stamps["END"] < stamps["START"]:
        issues.append(
            f"calendar event ends ({stamps['END']}) before it starts ({stamps['START']})"
        )
    # Natural-language dates ("9 December 2026", "the fourth of December"):
    # deadlines in prose are exactly where conflicts hide.
    natural: set[tuple[int, int]] = set()
    for match in _NATURAL_DATE_RE.finditer(text):
        day = int(match.group(1))
        month = _MONTHS[match.group(2).lower()]
        year = int(match.group(3)) if match.group(3) else 2026
        if not _valid_ymd(year, month, day):
            issues.append(f"impossible date: {match.group(0)}")
        else:
            natural.add((day, month))
    for match in _NATURAL_ORDINAL_RE.finditer(text):
        day = _ORDINALS[match.group(1).lower()]
        month = _MONTHS[match.group(2).lower()]
        natural.add((day, month))
    # Conflicting deadlines/dates: several distinct plausible dates in one
    # short document is worth flagging rather than silently picking one.
    # (Structured data — exports, feeds — legitimately holds many dates;
    # the conflict heuristic is for prose: emails, notes, transcripts.)
    distinct = {m.group(0) for m in _ISO_DATE_RE.finditer(text) if _valid_ymd(
        int(m.group(1)), int(m.group(2)), int(m.group(3)))}
    if not structured and len(distinct) >= 3:
        issues.append(
            "multiple distinct dates in one document (possible conflict): "
            + ", ".join(sorted(distinct))
        )
    if not structured and len(natural) >= 3:
        pretty = ", ".join(
            f"{day} {_month_name(month)}" for day, month in sorted(natural)
        )
        issues.append(
            "multiple distinct dates in one document (possible conflict): " + pretty
        )
    return issues


def _month_name(month: int) -> str:
    for name, num in _MONTHS.items():
        if num == month:
            return name.capitalize()
    return str(month)


# ---------------------------------------------------------------------------
# Labelled money amounts (bills, invoices): subtotal + VAT vs total
# ---------------------------------------------------------------------------

_AMOUNT_RE = re.compile(
    r"(subtotal|sub-total|vat|tax|total)\D{0,40}?([£$€]?\s*\d[\d,]*\.\d{2})", re.I
)


def check_amounts(text: str) -> list[ISSUE]:
    found: dict[str, float] = {}
    for match in _AMOUNT_RE.finditer(text):
        label = match.group(1).lower().replace("-", "")
        try:
            value = float(match.group(2).replace("£", "").replace("$", "")
                          .replace("€", "").replace(",", "").strip())
        except ValueError:
            continue
        found[label] = value
    issues: list[ISSUE] = []
    if "subtotal" in found and "total" in found:
        vat = found.get("vat", found.get("tax", 0.0))
        expected = round(found["subtotal"] + vat, 2)
        if abs(expected - found["total"]) > 0.01:
            issues.append(
                f"amounts do not add up: subtotal {found['subtotal']:.2f} + VAT/tax "
                f"{vat:.2f} = {expected:.2f}, but stated total is {found['total']:.2f}"
            )
    return issues


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def check_json(text: str) -> list[ISSUE]:
    issues: list[ISSUE] = []
    stripped = text.strip()
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError as exc:
        issues.append(f"JSON does not parse: {exc.msg} at line {exc.lineno}")
        # Recovery attempt: salvage complete top-level objects from a
        # truncated array so the good records are not silently dropped.
        recovered = _recover_objects(stripped)
        if recovered:
            issues.append(f"recovered {len(recovered)} complete record(s) from truncated JSON")
            issues.extend(_check_records(recovered))
        return issues
    records: list = []
    if isinstance(data, list):
        records = [r for r in data if isinstance(r, dict)]
    elif isinstance(data, dict):
        for value in data.values():
            if isinstance(value, list):
                records = [r for r in value if isinstance(r, dict)]
                break
        if not records:
            records = [data]
    issues.extend(_check_records(records))
    return issues


def _recover_objects(text: str) -> list[dict]:
    """Salvage complete record objects from truncated JSON.

    Matches every balanced {...} span (records are usually nested inside
    an outer object/array, so spans at any depth count) and keeps the
    innermost dicts that parse and carry at least two keys.
    """
    stack: list[int] = []
    in_str = False
    escape = False
    candidates: list[tuple[int, int]] = []
    for i, ch in enumerate(text):
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            stack.append(i)
        elif ch == "}" and stack:
            candidates.append((stack.pop(), i))
    records: list[dict] = []
    seen_spans: list[tuple[int, int]] = []
    for start, end in sorted(candidates, key=lambda s: s[1] - s[0]):
        if any(s <= start and end <= e for s, e in seen_spans):
            continue  # already covered by a smaller recovered record
        try:
            obj = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and len(obj) >= 2:
            records.append(obj)
            seen_spans.append((start, end))
    records.sort(key=lambda r: str(r.get("id", "")))
    return records


def _check_records(records: list[dict]) -> list[ISSUE]:
    issues: list[ISSUE] = []
    seen_ids: dict[str, int] = {}
    this_year = datetime.now().year
    for idx, rec in enumerate(records):
        rid = rec.get("id")
        if rid is not None:
            key = str(rid)
            if key in seen_ids:
                issues.append(f"duplicate id {key!r} (records {seen_ids[key]} and {idx})")
            seen_ids.setdefault(key, idx)
        for key, value in rec.items():
            if key.lower() in ("year", "published", "publication_year"):
                svalue = str(value)
                if re.fullmatch(r"\d{4}-\d{2}-\d{2}", svalue):
                    continue  # a full date, handled by the date check below
                if not re.fullmatch(r"\d{4}", svalue):
                    issues.append(f"record {idx}: malformed year {svalue!r}")
                elif int(svalue) > this_year + 1:
                    issues.append(f"record {idx}: year {svalue} is in the future")
            if isinstance(value, str) and re.search(r"20\d{2}-\d{2}-\d{2}", value):
                for m in _ISO_DATE_RE.finditer(value):
                    if not _valid_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3))):
                        issues.append(f"record {idx}: impossible date {m.group(0)}")
                    elif int(m.group(1)) > this_year + 1:
                        issues.append(f"record {idx}: date {m.group(0)} is in the future")
    return issues


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------


def check_csv(text: str) -> list[ISSUE]:
    issues: list[ISSUE] = []
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return issues
    # Delimiter guess from the header; a later row using another delimiter
    # is a classic broken export.
    header = lines[0]
    delimiter = ";" if header.count(";") > header.count(",") else ","
    # An unbalanced quote makes the csv module swallow every following
    # line into one field, hiding the rest of the file. Detect it first
    # and fall back to per-line parsing so rows stay individually visible.
    unbalanced = [
        i + 1 for i, ln in enumerate(lines) if ln.count('"') % 2 == 1
    ]
    for lineno in unbalanced:
        issues.append(f"row {lineno}: unbalanced quote")
    try:
        if unbalanced:
            rows = []
            for ln in lines:
                rows.extend(csv.reader(io.StringIO(ln), delimiter=delimiter))
        else:
            rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    except csv.Error as exc:
        issues.append(f"CSV parse error: {exc}")
        rows = []
    rows = [r for r in rows if any(cell.strip() for cell in r)]
    if not rows:
        return issues
    width = len(rows[0])
    seen_ids: dict[str, int] = {}
    totals_row: tuple[int, float] | None = None
    numeric_sum = 0.0
    amount_col = None
    ts_col: int | None = None
    unit_col: int | None = None
    unit_values: set[str] = set()
    timestamps: list[str] = []
    numeric_columns: dict[int, list[float]] = {}
    # Column roles: from header names, plus a value-based pass — a column
    # whose values are full timestamps (with time of day) marks the file
    # as a time series. A plain "date" column in a ledger does not.
    for cidx, cell in enumerate(rows[0]):
        if re.search(r"amount|value|total|price|reading|temp", cell, re.I):
            amount_col = cidx
        if re.search(r"timestamp|datetime|^time$|^ts$", cell.strip(), re.I):
            ts_col = cidx
        if cell.strip().lower() == "unit":
            unit_col = cidx
    if ts_col is None:
        for cidx in range(width):
            sample = [r[cidx].strip() for r in rows[1:4] if len(r) > cidx]
            if sample and all(
                re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:", v) for v in sample
            ):
                ts_col = cidx
                break
    else:
        sample = [r[ts_col].strip() for r in rows[1:4] if len(r) > ts_col]
        if not sample or not all(
            re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:", v) for v in sample
        ):
            ts_col = None
    for ridx, row in enumerate(rows):
        if ridx == 0:
            continue
        if len(row) != width:
            issues.append(
                f"row {ridx + 1}: has {len(row)} field(s), header has {width}"
            )
        if delimiter == "," and any(";" in cell for cell in row):
            issues.append(f"row {ridx + 1}: contains ';' in a comma-delimited file")
        first = row[0].strip() if row else ""
        if first:
            # Duplicate first-column values are a defect in a ledger/export,
            # but normal in a time series (the same sensor reporting again).
            if ts_col is None and first in seen_ids:
                issues.append(f"row {ridx + 1}: duplicate id {first!r}")
            seen_ids.setdefault(first, ridx + 1)
        elif width >= 2:
            issues.append(f"row {ridx + 1}: blank required first field")
        # Date-like cells must be real dates.
        for cell in row:
            for m in _ISO_DATE_RE.finditer(cell):
                if not _valid_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3))):
                    issues.append(f"row {ridx + 1}: impossible date {m.group(0)}")
            dm = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", cell.strip())
            if dm and not _valid_ymd(int(dm.group(1)), int(dm.group(2)), int(dm.group(3))):
                issues.append(f"row {ridx + 1}: impossible date {cell.strip()}")
            dmy = re.fullmatch(r"(\d{2})/(\d{2})/(\d{4})", cell.strip())
            if dmy and not _valid_ymd(int(dmy.group(3)), int(dmy.group(2)), int(dmy.group(1))):
                issues.append(f"row {ridx + 1}: impossible date {cell.strip()}")
        # Timestamp ordering (dedicated timestamp column if present,
        # otherwise the first column when it looks like a timestamp).
        ts_cell = row[ts_col].strip() if ts_col is not None and len(row) > ts_col else first
        if re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:", ts_cell):
            timestamps.append(ts_cell)
        if unit_col is not None and len(row) > unit_col and row[unit_col].strip():
            unit_values.add(row[unit_col].strip())
        # Numeric columns: collect for outlier / unit checks.
        for cidx, cell in enumerate(row):
            cell = cell.strip()
            if re.fullmatch(r"-?\d+(\.\d+)?[A-Za-z]", cell):
                issues.append(
                    f"row {ridx + 1}: value {cell!r} carries a unit suffix in a numeric column"
                )
            try:
                value = float(cell.replace(",", ""))
            except ValueError:
                continue
            numeric_columns.setdefault(cidx, []).append(value)
            if cidx == amount_col:
                numeric_sum += value
        if row and re.search(r"total|closing|balance", row[0], re.I):
            for cell in row[1:]:
                try:
                    totals_row = (ridx + 1, float(cell.replace(",", "").strip()))
                    break
                except ValueError:
                    continue
    if timestamps and timestamps != sorted(timestamps):
        issues.append("timestamps are not in chronological order (time goes backwards)")
    if len(unit_values) > 1:
        issues.append(
            "mixed units in one feed: " + ", ".join(sorted(unit_values))
        )
    for cidx, values in numeric_columns.items():
        if len(values) >= 4:
            ordered = sorted(values)
            median = ordered[len(ordered) // 2]
            for value in values:
                if median and abs(value) > 100 * abs(median) and abs(value) >= 1000:
                    issues.append(
                        f"column {cidx + 1}: extreme outlier value {value} (median {median})"
                    )
                    break
            negatives = [v for v in values if v < 0]
            positives = [v for v in values if v > 0]
            if negatives and len(positives) > len(negatives) * 3 and cidx != amount_col:
                issues.append(
                    f"column {cidx + 1}: negative value(s) {negatives[:2]} in a mostly-positive measure"
                )
    if totals_row and amount_col is not None:
        ridx, stated = totals_row
        if abs(numeric_sum - stated) > 0.01:
            issues.append(
                f"row {ridx}: stated total {stated:.2f} does not equal the sum of "
                f"the amount column ({numeric_sum:.2f})"
            )
    return issues


_CELL_AMOUNT_RE = re.compile(r"^[£$€]?\s*\d[\d,]*\.\d{2}$")
_CELL_INT_RE = re.compile(r"^\d{1,4}$")


def check_table_arithmetic(text: str) -> list[ISSUE]:
    """Price-table rows (unit price | qty | total) must multiply out.

    Operates on cell-separated lines (the HTML extractor emits ' | '
    between table cells). Deliberately narrow: first cell a bare money
    amount, second a bare small integer, third a bare money amount.
    """
    issues: list[ISSUE] = []
    for line in text.splitlines():
        if "|" not in line:
            continue
        cells = [c.strip() for c in line.split("|")]
        for i in range(len(cells) - 2):
            a, b, c = cells[i], cells[i + 1], cells[i + 2]
            if not (_CELL_AMOUNT_RE.match(a) and _CELL_INT_RE.match(b)
                    and _CELL_AMOUNT_RE.match(c)):
                continue
            try:
                price = float(a.replace("£", "").replace("$", "").replace("€", "")
                              .replace(",", "").strip())
                qty = int(b)
                total = float(c.replace("£", "").replace("$", "").replace("€", "")
                              .replace(",", "").strip())
            except ValueError:
                continue
            if qty >= 2 and abs(price * qty - total) > 0.02:
                issues.append(
                    f"price table does not multiply out: {price:.2f} x {qty} = "
                    f"{price * qty:.2f}, but the listed total is {total:.2f}"
                )
    return issues


def _looks_like_csv(text: str) -> bool:
    """CSV exports are regular: short lines, same delimiter count per line.

    Prose with commas (transcripts, articles) must not be CSV-validated —
    false 'broken row' noise buries real findings.
    """
    lines = [ln for ln in text.splitlines() if ln.strip()][:6]
    if len(lines) < 3:
        return False
    counts = [ln.count(",") for ln in lines]
    if min(counts) < 1:
        return False
    if len(set(counts)) > 2:
        return False
    return all(len(ln) < 160 for ln in lines)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def validate_content(text: str, source_name: str = "") -> list[ISSUE]:
    """Run the validators that fit the content shape. Never raises."""
    issues: list[ISSUE] = []
    try:
        stripped = text.lstrip()
        lower_name = source_name.lower()
        is_json = lower_name.endswith(".json") or (
            stripped[:1] in ("{", "[")
            and stripped[1:].lstrip()[:1] in ("{", '"')
        )
        is_csv = lower_name.endswith(".csv") or _looks_like_csv(text)
        if is_json:
            issues.extend(check_json(text))
        if is_csv:
            issues.extend(check_csv(text))
        issues.extend(check_dates(text, structured=is_json or is_csv))
        issues.extend(check_amounts(text))
        issues.extend(check_table_arithmetic(text))
    except Exception as exc:  # validators must never crash ingestion
        issues.append(f"validator error: {exc}")
    # De-duplicate, keep order.
    seen: set[str] = set()
    unique: list[ISSUE] = []
    for issue in issues:
        if issue not in seen:
            seen.add(issue)
            unique.append(issue)
    return unique
