#!/usr/bin/env python3
"""Redaction quickstart v0 — local, deterministic, stdlib-only core.

Pipeline: schema column policy (CSV/XLSX) -> deterministic recognizers
(never-egress classes irreversibly masked, no vault entry) -> deny-list
names to consistent placeholders -> near-miss flag-and-block ->
blocking egress lint re-scan of the final packet.

No network calls. Presidio is optional, off by default, flag-only
(--presidio); the core never requires it.

Exit codes: 0 = packet passed lint; 2 = egress lint blocked (packet
marked DO NOT SEND); 1 = usage/input error (incl. scanned PDF stop).
"""
import argparse
import csv
import io
import json
import re
import sys
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

BASE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- state

class State:
    def __init__(self, deny, allow, policy):
        self.deny = deny          # list of (kind, canonical, [variants])
        self.allow = allow        # set of exact strings dismissed
        self.policy = policy
        self.vault = {}           # placeholder -> original (local only)
        self.placeholder_for = {} # (kind, normalized value) -> placeholder
        self.counters = {}
        self.counts = {}          # class -> replacements
        self.entities = {}        # placeholder -> {variants:set, count:int}
        self.near_misses = []     # dicts: tier, kind, span, context, source
        self.dropped_columns = []
        self.placeholder_columns = []
        self.financial = False
        self.never_egress_found = False
        self.presidio_flags = []
        self.warnings = []

    def placeholder(self, kind, value, canonical=None):
        key = (kind, (canonical or value).strip().lower())
        if key not in self.placeholder_for:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            ph = f"{kind}_{self.counters[kind]}"
            self.placeholder_for[key] = ph
            self.vault[ph] = canonical or value
            self.entities[ph] = {"variants": set(), "count": 0}
        ph = self.placeholder_for[key]
        self.entities[ph]["variants"].add(value)
        self.entities[ph]["count"] += 1
        return ph

    def bump(self, cls, n=1):
        self.counts[cls] = self.counts.get(cls, 0) + n


# ---------------------------------------------------------------- config

DEFAULT_POLICY = {
    "drop_column_patterns": [
        r"\bssn\b", r"social security", r"\beitin\b", r"\bein\b",
        r"tax id", r"routing", r"bank account",
        r"account\s*(#|no\.?|number|num)", r"\bacct\s*(#|no\.?|number)",
        r"card\s*(#|no\.?|number)", r"credit card",
    ],
    "placeholder_columns": {
        "PERSON": [r"\bemployee\b", r"\bstaff\b", r"\bworker\b"],
        "BUSINESS": [r"\bvendor\b", r"\bsupplier\b", r"\bpayee\b"],
        "ENTITY": [r"\bcustomer\b", r"\bguest\b", r"\bclient\b",
                   r"\bname\b"],
    },
    "keep_column_patterns": [
        r"^account$", r"account name", r"\bamount\b", r"\bdate\b",
        r"\bbalance\b", r"\bdebit\b", r"\bcredit\b", r"\bmemo\b",
        r"\bdescription\b", r"\bcategory\b", r"\bclass\b",
    ],
}


def load_policy(path):
    if path and Path(path).exists():
        user = json.loads(Path(path).read_text(encoding="utf-8"))
        policy = dict(DEFAULT_POLICY)
        policy.update(user)
        return policy
    return DEFAULT_POLICY


def load_deny(path):
    """Format, one entity per line:
        PERSON: Jane Example | Jane | J. Example
        BUSINESS: Example Hospitality Co | Example Hospitality
    A bare line is treated as PERSON with no variants. # = comment.
    """
    entries = []
    if not path or not Path(path).exists():
        return entries
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind = "PERSON"
        m = re.match(r"^(PERSON|BUSINESS|ENTITY)\s*:\s*(.+)$", line, re.I)
        if m:
            kind, line = m.group(1).upper(), m.group(2)
        parts = [p.strip() for p in line.split("|") if p.strip()]
        if parts:
            entries.append((kind, parts[0], parts))
    # Longest variants first so full names win over first-name variants.
    entries.sort(key=lambda e: -max(len(v) for v in e[2]))
    return entries


def load_allow(path):
    allow = set()
    if path and Path(path).exists():
        for raw in Path(path).read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                allow.add(line)
    return allow


# ---------------------------------------------------------------- checksums

def luhn_ok(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def aba_ok(digits):
    if len(digits) != 9 or not digits.isdigit():
        return False
    weights = (3, 7, 1, 3, 7, 1, 3, 7, 1)
    return sum(int(d) * w for d, w in zip(digits, weights)) % 10 == 0


def ssn_valid(area, group, serial):
    area, group, serial = int(area), int(group), int(serial)
    if area in (0, 666) or area >= 900:
        return False
    return group != 0 and serial != 0


def itin_valid(area, group, serial):
    # ITIN: area 900-999, group 70-88, 90-92, 94-99.
    area, group = int(area), int(group)
    return 900 <= area <= 999 and (
        70 <= group <= 88 or 90 <= group <= 92 or 94 <= group <= 99)


CONFUSABLE = {"O": "0", "D": "0", "Q": "0", "l": "1", "I": "1", "|": "1",
              "Z": "2", "S": "5", "G": "6", "b": "6", "B": "8",
              "g": "9", "q": "9"}


def map_confusables(s):
    return "".join(CONFUSABLE.get(c, c) for c in s)


# ---------------------------------------------------------------- recognizers
# Order matters: never-egress first, then placeholder classes.
# Each: (class, regex, validator(digits_or_match)->bool, action)
# action: "mask" (irreversible, no vault) or placeholder kind.

def _digits(s):
    return re.sub(r"\D", "", s)


RECOGNIZERS = [
    ("SSN", re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b"),
     lambda m: ssn_valid(*m.groups()), "mask"),
    ("ITIN", re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b"),
     lambda m: itin_valid(*m.groups()), "mask"),
    ("EIN", re.compile(r"\b\d{2}-\d{7}\b"), None, "mask"),
    ("CREDIT_CARD",
     re.compile(r"\b(?:\d{4}[ -]){3}\d{4}\b|\b\d{13,19}\b"),
     lambda m: 13 <= len(_digits(m.group())) <= 19
     and luhn_ok(_digits(m.group())), "mask"),
    ("ABA_ROUTING", re.compile(r"\b\d{9}\b"),
     lambda m: aba_ok(m.group())
     and m.group()[:2] in
     {f"{i:02d}" for i in list(range(0, 13)) + list(range(21, 33))
      + list(range(61, 73)) + [80]}, "mask"),
    ("EMAIL",
     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     None, "EMAIL"),
    ("PHONE",
     re.compile(r"(?:\+?1[ .-]?)?(?:\(\d{3}\)[ .-]?|\b\d{3}[ .-])"
                r"\d{3}[ .-]\d{4}\b"),
     None, "PHONE"),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
     lambda m: all(int(o) <= 255 for o in m.group().split(".")),
     "IP"),
]

# Bank account: digit run only with context word nearby (no checksum
# exists; bare runs are amounts/invoice numbers).
BANK_ACCOUNT_RE = re.compile(
    r"(?i)\b(?:account|acct|a/c)\s*(?:#|no\.?|number|num)?\s*[:#]?\s*"
    r"(\d[\d -]{6,20}\d)\b")

DATE_SHAPE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}$|^\d{1,2}/\d{1,2}/\d{2,4}$|^\d{1,2}-\d{1,2}-\d{4}$")


def redact_text(text, state, source):
    """Apply recognizers + deny-list. Returns redacted text.
    Near-misses are collected (not redacted) by collect_near_misses,
    which must run on the ORIGINAL text before this, with exact-match
    spans excluded."""
    # Bank account with context first (mask digits, keep context word).
    def bank_sub(m):
        digits = _digits(m.group(1))
        if not (8 <= len(digits) <= 17):
            return m.group()
        state.bump("BANK_ACCOUNT")
        state.never_egress_found = True
        return m.group()[:m.start(1) - m.start()] + "[BANK_ACCOUNT-REMOVED]"
    text = BANK_ACCOUNT_RE.sub(bank_sub, text)

    for cls, rx, validator, action in RECOGNIZERS:
        def sub(m, cls=cls, validator=validator, action=action):
            if validator and not validator(m):
                return m.group()
            if action != "mask" and m.group() in state.allow:
                return m.group()
            state.bump(cls)
            if action == "mask":
                state.never_egress_found = True
                return f"[{cls}-REMOVED]"
            return state.placeholder(action, m.group())
        text = rx.sub(sub, text)

    # Deny-list: known names -> consistent placeholders.
    for kind, canonical, variants in state.deny:
        for variant in sorted(variants, key=len, reverse=True):
            if variant in state.allow:
                continue
            rx = re.compile(r"(?<!\w)" + re.escape(variant) +
                            r"(?P<poss>'s)?(?!\w)", re.I)

            def deny_sub(m, kind=kind, canonical=canonical):
                state.bump(kind)
                ph = state.placeholder(kind, m.group().rstrip("'s")
                                       if m.group().endswith("'s")
                                       else m.group(), canonical)
                return ph + ("'s" if m.group("poss") else "")
            text = rx.sub(deny_sub, text)
    return text


# ---------------------------------------------------------------- near-miss

CONTEXT_WORDS = {
    "SSN": r"ssn|social security",
    "ABA_ROUTING": r"routing|aba",
    "PHONE": r"phone|tel|mobile|call",
    "CREDIT_CARD": r"card|visa|mastercard|amex",
    "BANK_ACCOUNT": r"account|acct",
}


def _context(text, start, end, kind, window=40):
    lo, hi = max(0, start - window), min(len(text), end + window)
    return bool(re.search(CONTEXT_WORDS.get(kind, "$^"),
                          text[lo:hi], re.I))


def _snippet(text, start, end, window=30):
    lo, hi = max(0, start - window), min(len(text), end + window)
    return text[lo:hi].replace("\n", " ")


def exact_spans(text):
    """Spans exact recognizers will redact — near-miss skips these."""
    spans = []
    for cls, rx, validator, action in RECOGNIZERS:
        for m in rx.finditer(text):
            if validator is None or validator(m):
                spans.append((m.start(), m.end()))
    for m in BANK_ACCOUNT_RE.finditer(text):
        if 8 <= len(_digits(m.group(1))) <= 17:
            spans.append((m.start(1), m.end(1)))
    return spans


def collect_near_misses(text, state, source):
    """EX-18a tiers. Flag-and-block: never auto-redact, never pass.
    Allow-listed spans are dismissed (persisted human decision)."""
    taken = exact_spans(text)

    def overlaps(s, e):
        return any(s < te and ts < e for ts, te in taken)

    def add(tier, kind, m):
        span = m.group()
        if span in state.allow or DATE_SHAPE_RE.match(span):
            return
        if overlaps(m.start(), m.end()):
            return
        if any(nm["span"] == span and nm["source"] == source
               for nm in state.near_misses):
            return
        state.near_misses.append({
            "tier": tier, "kind": kind, "span": span, "source": source,
            "context": _snippet(text, m.start(), m.end())})

    # N1: separator-shaped, exactly one confusable/letter position.
    n1_patterns = [
        ("SSN", re.compile(r"\b[0-9A-Za-z]{3}-[0-9A-Za-z]{2}-"
                           r"[0-9A-Za-z]{4}\b")),
        ("PHONE", re.compile(r"\b[0-9A-Za-z]{3}[-. ][0-9A-Za-z]{3}"
                             r"[-. ][0-9A-Za-z]{4}\b")),
        ("CREDIT_CARD", re.compile(
            r"\b[0-9A-Za-z]{4}[ -][0-9A-Za-z]{4}[ -]"
            r"[0-9A-Za-z]{4}[ -][0-9A-Za-z]{4}\b")),
        ("EIN", re.compile(r"\b[0-9A-Za-z]{2}-[0-9A-Za-z]{7}\b")),
    ]
    for kind, rx in n1_patterns:
        for m in rx.finditer(text):
            span = m.group()
            letters = [c for c in span if c.isalpha()]
            digits = [c for c in span if c.isdigit()]
            if len(letters) == 1 and len(digits) >= 6:
                add("N1", kind, m)
    # N1 bare ABA: 8 digits + 1 confusable, mapped checksum valid
    # or routing context nearby.
    for m in re.finditer(r"\b[0-9A-Za-z]{9}\b", text):
        span = m.group()
        letters = [c for c in span if c.isalpha()]
        if len(letters) == 1 and letters[0] in CONFUSABLE:
            mapped = map_confusables(span)
            if mapped.isdigit() and (aba_ok(mapped) or
                                     _context(text, m.start(),
                                              m.end(), "ABA_ROUTING")):
                add("N1", "ABA_ROUTING", m)

    # N2: right shape, checksum/range fails (separators or context).
    for m in re.finditer(r"\b(\d{3})-(\d{2})-(\d{4})\b", text):
        if not ssn_valid(*m.groups()) and not itin_valid(*m.groups()):
            add("N2", "SSN", m)  # separator-shaped: unconditional
    for m in re.finditer(r"\b(?:\d{4}[ -]){3}\d{4}\b", text):
        if not luhn_ok(_digits(m.group())):
            add("N2", "CREDIT_CARD", m)  # grouped separators present
    for m in re.finditer(r"\b\d{9}\b", text):
        if not aba_ok(m.group()) and _context(
                text, m.start(), m.end(), "ABA_ROUTING"):
            add("N2", "ABA_ROUTING", m)

    # N3: length-off-by-one, separators or context required.
    for m in re.finditer(r"\b\d{3}-\d{2}-\d{3}\b|\b\d{3}-\d{2}-\d{5}\b",
                         text):
        add("N3", "SSN", m)
    for m in re.finditer(r"\b\d{3}[-. ]\d{3}[-. ]\d{3}\b", text):
        add("N3", "PHONE", m)
    for m in re.finditer(r"\b\d{8}\b|\b\d{10}\b", text):
        if _context(text, m.start(), m.end(), "ABA_ROUTING"):
            add("N3", "ABA_ROUTING", m)


# ---------------------------------------------------------------- parsers

def classify_column(header, policy):
    h = header.strip().lower()
    for pat in policy["drop_column_patterns"]:
        if re.search(pat, h):
            return ("drop", None)
    for pat in policy["keep_column_patterns"]:
        if re.search(pat, h):
            return ("keep", None)
    for kind, patterns in policy["placeholder_columns"].items():
        for pat in patterns:
            if re.search(pat, h):
                return ("placeholder", kind)
    return ("keep", None)


def process_table(rows, state, source):
    """rows: list[list[str]], first row header. Returns markdown."""
    if not rows:
        return "_(empty table)_\n"
    header, body = rows[0], rows[1:]
    actions = [classify_column(h, state.policy) for h in header]
    for h, (action, kind) in zip(header, actions):
        if action == "drop":
            state.dropped_columns.append(f"{source}: {h}")
            state.never_egress_found = True
        elif action == "placeholder":
            state.placeholder_columns.append(f"{source}: {h} -> {kind}_n")
        if re.search(r"amount|balance|debit|credit|total|revenue|"
                     r"expense|payroll|wage", h, re.I):
            state.financial = True

    out_rows = []
    for row in body:
        row = row + [""] * (len(header) - len(row))
        cells = []
        for value, (action, kind) in zip(row, actions):
            value = (value or "").strip()
            if action == "drop":
                continue
            if action == "placeholder" and value:
                state.bump(kind)
                cells.append(state.placeholder(kind, value))
            else:
                collect_near_misses(value, state, source)
                cells.append(redact_text(value, state, source))
        out_rows.append(cells)
    kept_header = [h for h, (a, _) in zip(header, actions) if a != "drop"]

    def md_row(cells):
        return "| " + " | ".join(
            str(c).replace("|", "\\|").replace("\n", " ")
            for c in cells) + " |"
    lines = [md_row(kept_header),
             "|" + "---|" * len(kept_header)]
    lines += [md_row(r) for r in out_rows]
    return "\n".join(lines) + "\n"


def read_csv(path):
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;")
    except csv.Error:
        dialect = csv.excel
    return list(csv.reader(io.StringIO(text), dialect))


def read_xlsx(path):
    """Stdlib XLSX: zip + XML. Returns {sheet_name: rows}."""
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
          "r": "http://schemas.openxmlformats.org/officeDocument/2006/"
               "relationships"}
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.findall("m:si", ns):
                shared.append("".join(
                    t.text or "" for t in si.iter(
                        "{http://schemas.openxmlformats.org/"
                        "spreadsheetml/2006/main}t")))
        workbook = ET.fromstring(zf.read("xl/workbook.xml"))
        rels = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rel_map = {rel.get("Id"): rel.get("Target") for rel in rels}
        sheets = {}
        for sheet in workbook.iter(
                "{http://schemas.openxmlformats.org/spreadsheetml/"
                "2006/main}sheet"):
            target = rel_map[sheet.get(
                "{http://schemas.openxmlformats.org/officeDocument/"
                "2006/relationships}id")]
            if not target.startswith("xl/"):
                target = "xl/" + target.lstrip("/")
            root = ET.fromstring(zf.read(target))
            rows = []
            for row_el in root.iter(
                    "{http://schemas.openxmlformats.org/spreadsheetml/"
                    "2006/main}row"):
                cells = {}
                for c in row_el.findall("m:c", ns):
                    ref = c.get("r", "")
                    col = 0
                    for ch in ref:
                        if ch.isalpha():
                            col = col * 26 + (ord(ch.upper()) - 64)
                        else:
                            break
                    col -= 1
                    t = c.get("t")
                    v = c.find("m:v", ns)
                    is_el = c.find("m:is/m:t", ns)
                    if t == "s" and v is not None:
                        value = shared[int(v.text)]
                    elif is_el is not None:
                        value = is_el.text or ""
                    elif v is not None:
                        value = v.text or ""
                    else:
                        value = ""
                    cells[col] = value
                width = max(cells) + 1 if cells else 0
                rows.append([cells.get(i, "") for i in range(width)])
            sheets[sheet.get("name", "Sheet")] = rows
        return sheets


def read_pdf_text(path):
    """Minimal stdlib text-layer extraction (FlateDecode + Tj/TJ).
    Returns text, or None if no text layer (scanned) -> caller stops."""
    data = path.read_bytes()
    if not data.startswith(b"%PDF"):
        raise ValueError(f"{path.name}: not a PDF")
    texts = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        raw = m.group(1)
        try:
            raw = zlib.decompress(raw)
        except zlib.error:
            continue
        # Literal strings in Tj / TJ operators.
        for sm in re.finditer(rb"\((?:\\.|[^()\\])*\)\s*(?:Tj|TJ|'|\")",
                              raw):
            texts.append(_pdf_unescape(sm.group()))
        for am in re.finditer(rb"\[(.*?)\]\s*TJ", raw, re.S):
            parts = re.findall(rb"\((?:\\.|[^()\\])*\)", am.group(1))
            texts.append("".join(_pdf_unescape(p) for p in parts))
    text = "\n".join(t for t in texts if t.strip())
    return text if len(text.strip()) >= 20 else None


def _pdf_unescape(raw):
    s = raw[1:raw.rfind(b")")] if b")" in raw else raw
    s = (s.replace(b"\\(", b"(").replace(b"\\)", b")")
           .replace(b"\\\\", b"\\").replace(b"\\n", b"\n"))
    return s.decode("latin-1", errors="replace")


# ---------------------------------------------------------------- presidio (optional)

def presidio_flag_pass(text, state):
    """Optional, flag-only. Never auto-redacts, never clears."""
    try:
        from presidio_analyzer import AnalyzerEngine
    except ImportError:
        raise SystemExit(
            "--presidio requested but presidio-analyzer is not "
            "installed. Core v0 does not need it; install pinned "
            "presidio-analyzer + a spaCy model to enable flag-only NER.")
    engine = AnalyzerEngine()
    for r in engine.analyze(text=text, language="en"):
        state.presidio_flags.append(
            f"{r.entity_type} score={r.score:.2f} "
            f"span={text[r.start:r.end]!r}")


# ---------------------------------------------------------------- pipeline

def process_file(path, state, use_presidio=False):
    suffix = path.suffix.lower()
    if suffix == ".csv" or suffix == ".tsv":
        return process_table(read_csv(path), state, path.name)
    if suffix == ".xlsx":
        parts = []
        for sheet, rows in read_xlsx(path).items():
            parts.append(f"### Sheet: {sheet}\n")
            parts.append(process_table(rows, state,
                                       f"{path.name}:{sheet}"))
        return "\n".join(parts)
    if suffix in (".txt", ".md"):
        text = path.read_text(encoding="utf-8", errors="replace")
    elif suffix == ".pdf":
        text = read_pdf_text(path)
        if text is None:
            raise ValueError(
                f"{path.name}: no extractable text layer — this looks "
                "like a scanned/image PDF. v0 stops here rather than "
                "guessing (OCR is a later phase, EX-16/EX-17). Export "
                "text/CSV from the source system instead.")
        state.warnings.append(
            f"{path.name}: PDF text extracted with stdlib parser; "
            "layout/tables may be flattened — review packet closely.")
    else:
        raise ValueError(
            f"{path.name}: unsupported type {suffix!r} "
            "(v0: .csv .tsv .xlsx .txt .md, text-layer .pdf)")
    if re.search(r"\$\s?[\d,]+\.\d{2}|revenue|payroll|balance sheet|"
                 r"profit|invoice", text, re.I):
        state.financial = True
    collect_near_misses(text, state, path.name)
    if use_presidio:
        presidio_flag_pass(text, state)
    return redact_text(text, state, path.name) + "\n"


def egress_lint(packet, state):
    """Re-scan final packet. Returns list of blocking problems."""
    problems = []
    for cls, rx, validator, action in RECOGNIZERS:
        if action != "mask":
            continue
        for m in rx.finditer(packet):
            if validator is None or validator(m):
                problems.append(f"never-egress {cls} still in packet")
    for m in BANK_ACCOUNT_RE.finditer(packet):
        if 8 <= len(_digits(m.group(1))) <= 17:
            problems.append("never-egress BANK_ACCOUNT still in packet")
    for kind, canonical, variants in state.deny:
        for variant in variants:
            if variant in state.allow:
                continue
            if re.search(r"(?<!\w)" + re.escape(variant) + r"(?!\w)",
                         packet, re.I):
                problems.append(f"deny-list value still in packet: "
                                f"{variant!r}")
    for ph, original in state.vault.items():
        if original and re.search(
                r"(?<!\w)" + re.escape(original) + r"(?!\w)",
                packet, re.I):
            problems.append(f"vault value still in packet ({ph})")
    # Unresolved near-misses re-detected on the packet itself.
    probe = State(state.deny, state.allow, state.policy)
    collect_near_misses(packet, probe, "packet")
    for nm in probe.near_misses:
        problems.append(f"unresolved near-miss {nm['tier']} "
                        f"{nm['kind']}: {nm['span']!r}")
    return sorted(set(problems))


def tier_recommendation(state, blocked):
    if blocked:
        return ("DO NOT SEND — egress lint blocked. Resolve near-miss "
                "flags (confirm + redact, or dismiss via allow-list) "
                "and re-run.")
    if state.financial or state.never_egress_found:
        return ("Tier A — pinned ZDR endpoint only. Placeholdered "
                "financials do not go to non-ZDR chat (Muse) or "
                "subscription models.")
    if state.vault:
        return ("Tier B — placeholdered, no financials detected. "
                "Muse chat is Daniel's eyes-open call; ZDR preferred.")
    return "Tier B/C — no identifiers or financials detected by v0."


def build_report(state, sources, problems):
    lines = ["# Redaction report (local only — contains flagged spans)",
             "",
             f"Sources: {', '.join(sources)}",
             "",
             "## Destination tier",
             "",
             tier_recommendation(state, bool(problems)),
             "",
             "## Counts by class",
             ""]
    if state.counts:
        lines += [f"- {k}: {v}" for k, v in sorted(state.counts.items())]
    else:
        lines.append("- (nothing redacted)")
    lines += ["", "## Schema policy applied", ""]
    lines += [f"- dropped column: {c}" for c in state.dropped_columns]
    lines += [f"- placeholder column: {c}"
              for c in state.placeholder_columns]
    if not (state.dropped_columns or state.placeholder_columns):
        lines.append("- (no table columns dropped/placeholdered)")
    lines += ["", "## Entities (placeholder -> variants, count)", ""]
    if state.entities:
        for ph in sorted(state.entities):
            e = state.entities[ph]
            lines.append(f"- {ph}: {e['count']}x — "
                         f"{', '.join(sorted(e['variants']))}")
    else:
        lines.append("- (none)")
    lines += ["", "## Near-miss flags (flag-and-block; resolve before "
              "sending)", ""]
    if state.near_misses:
        for nm in state.near_misses:
            lines.append(f"- [{nm['tier']}] {nm['kind']} "
                         f"`{nm['span']}` in {nm['source']} — "
                         f"…{nm['context']}…")
        lines += ["",
                  "Resolve each: if real, redact at source / add to "
                  "deny-list; if benign, add the exact span to "
                  "allow-list.txt (dismissal persists) and re-run."]
    else:
        lines.append("- (none)")
    if state.presidio_flags:
        lines += ["", "## Presidio flag-only candidates (review; "
                  "not auto-redacted)", ""]
        lines += [f"- {f}" for f in state.presidio_flags]
    else:
        lines += ["", "## NER pass", "",
                  "- Not run (v0 core). Unknown names rely on the "
                  "deny-list + your read of packet.md. "
                  "--presidio enables flag-only candidates if installed."]
    if state.warnings:
        lines += ["", "## Warnings", ""]
        lines += [f"- {w}" for w in state.warnings]
    lines += ["", "## Egress lint", ""]
    if problems:
        lines += [f"- BLOCKED: {p}" for p in problems]
    else:
        lines.append("- clean: no never-egress, deny-list, vault, or "
                     "unresolved near-miss spans in packet.md")
    lines += ["", "## Residual risk", "",
              "v0 catches structured identifiers and known names. It "
              "does not catch unknown names in prose, identifying "
              "descriptions, or quasi-identifiers. Read packet.md — "
              "the exact bytes that would egress — before sending. "
              "vault.json is sensitive: local only, delete when the "
              "task closes.", ""]
    return "\n".join(lines)


def run(paths, out_dir, deny_path, allow_path, policy_path,
        use_presidio=False):
    state = State(load_deny(deny_path), load_allow(allow_path),
                  load_policy(policy_path))
    sections = []
    for path in paths:
        body = process_file(path, state, use_presidio)
        sections.append(f"## Source: {path.name}\n\n{body}")
    packet = "# Redacted packet\n\n" + "\n".join(sections)
    problems = egress_lint(packet, state)
    if problems:
        packet = ("# DO NOT SEND — egress lint blocked\n\n"
                  "Resolve the flags in report.md and re-run.\n\n"
                  + packet)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "packet.md").write_text(packet, encoding="utf-8")
    (out_dir / "report.md").write_text(
        build_report(state, [p.name for p in paths], problems),
        encoding="utf-8")
    (out_dir / "vault.json").write_text(
        json.dumps({"_warning": "SENSITIVE local-only placeholder map. "
                    "Never send. Delete when the task closes.",
                    "placeholders": state.vault}, indent=2),
        encoding="utf-8")
    return state, problems


# ---------------------------------------------------------------- selftest
# Synthetic data only. SSNs use SSA-unassigned/test shapes where possible;
# 123-45-6789 is the classic example number. example.com emails.

SELFTEST_CSV = """Employee,SSN,Routing,Account #,Vendor,Amount,Date,Account
Jane Example,123-45-6789,021000021,9876543210,Example Hospitality Co,1250.00,2026-12-01,Payroll
John Sample,078-05-1120,021000021,9876543210,Example Hospitality Co,980.50,2026-12-01,Payroll
"""

SELFTEST_TXT = """Memo from Jane Example (Jane) about Example Hospitality.
Contact jane@example.com or 269-555-0147. Card 4111-1111-1111-1111.
EIN 12-3456789. Server 192.168.1.10. Bank account 123456789012.
Near misses: SSN 123-45-67B9, short SSN 123-45-678,
bad-area SSN 666-45-6789, phone 269-555-014,
routing 02100002l near routing, grouped card 4111-1111-1111-1112.
Benign: invoice 2026-12-29, amount $1,250.00, order 8841207,
date 12/01/2026, quantity 42.
"""

SELFTEST_DENY = """PERSON: Jane Example | Jane
PERSON: John Sample
BUSINESS: Example Hospitality Co | Example Hospitality
"""

NEVER_EGRESS_SECRETS = ["123-45-6789", "078-05-1120", "021000021",
                        "9876543210", "4111-1111-1111-1111",
                        "12-3456789", "123456789012"]


def selftest():
    import tempfile
    failures = []

    def check(name, cond):
        print(f"{'PASS' if cond else 'FAIL'}  {name}")
        if not cond:
            failures.append(name)

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "payroll.csv").write_text(SELFTEST_CSV)
        (td / "memo.txt").write_text(SELFTEST_TXT)
        (td / "deny-list.txt").write_text(SELFTEST_DENY)
        (td / "allow-list.txt").write_text("")
        state, problems = run(
            [td / "payroll.csv", td / "memo.txt"], td / "out",
            td / "deny-list.txt", td / "allow-list.txt", None)
        packet = (td / "out" / "packet.md").read_text()
        report = (td / "out" / "report.md").read_text()
        vault = json.loads((td / "out" / "vault.json").read_text())

        for secret in NEVER_EGRESS_SECRETS:
            check(f"never-egress absent from packet: {secret}",
                  secret not in packet)
            check(f"never-egress absent from vault: {secret}",
                  secret not in json.dumps(vault))
        check("deny-list full name gone", "Jane Example" not in packet)
        check("deny-list variant gone",
              not re.search(r"(?<!\w)Jane(?!\w)", packet))
        check("deny-list business gone",
              "Example Hospitality" not in packet)
        check("consistent placeholder PERSON_1 present",
              "PERSON_1" in packet)
        check("email placeholdered", "jane@example.com" not in packet
              and "EMAIL_1" in packet)
        check("phone placeholdered", "269-555-0147" not in packet)
        check("amounts survive", "1250.00" in packet)
        check("dates survive", "2026-12-01" in packet
              and "2026-12-29" in packet)
        check("benign order number survives", "8841207" in packet)
        tiers = {nm["tier"] for nm in state.near_misses}
        spans = {nm["span"] for nm in state.near_misses}
        check("N1 flagged (123-45-67B9)", "123-45-67B9" in spans)
        check("N2 flagged (666-45-6789)", "666-45-6789" in spans)
        check("N3 flagged (123-45-678)", "123-45-678" in spans)
        check("near-miss tiers N1+N2+N3 present",
              {"N1", "N2", "N3"} <= tiers)
        check("egress lint blocks on unresolved near-miss",
              bool(problems) and packet.startswith("# DO NOT SEND"))
        check("report lists near-misses", "123-45-67B9" in report)

        # Dismiss every near-miss via allow-list -> lint must pass.
        (td / "allow-list.txt").write_text(
            "\n".join(sorted(spans)) + "\n")
        state2, problems2 = run(
            [td / "payroll.csv", td / "memo.txt"], td / "out2",
            td / "deny-list.txt", td / "allow-list.txt", None)
        packet2 = (td / "out2" / "packet.md").read_text()
        check("allow-list dismissals clear lint", problems2 == [])
        check("clean packet not marked DO NOT SEND",
              not packet2.startswith("# DO NOT SEND"))
        for secret in NEVER_EGRESS_SECRETS:
            check(f"clean packet still free of {secret}",
                  secret not in packet2)

        # Scanned PDF stops.
        (td / "scan.pdf").write_bytes(b"%PDF-1.4 fake image only")
        try:
            run([td / "scan.pdf"], td / "out3", td / "deny-list.txt",
                td / "allow-list.txt", None)
            check("scanned PDF stops pipeline", False)
        except ValueError as e:
            check("scanned PDF stops pipeline", "scanned" in str(e))

    print()
    if failures:
        print(f"SELFTEST FAILED: {len(failures)} check(s)")
        return 1
    print("SELFTEST PASSED: all checks")
    return 0


# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Redaction quickstart v0 (local, deterministic)")
    ap.add_argument("paths", nargs="*",
                    help="files to redact (default: inbox/*)")
    ap.add_argument("--out", default=str(BASE / "out"))
    ap.add_argument("--deny-list", default=str(BASE / "deny-list.txt"))
    ap.add_argument("--allow-list", default=str(BASE / "allow-list.txt"))
    ap.add_argument("--policy", default=str(BASE / "schema-policy.json"))
    ap.add_argument("--presidio", action="store_true",
                    help="optional flag-only NER if presidio installed")
    args = ap.parse_args(argv)

    if args.paths == ["selftest"]:
        return selftest()

    if args.paths:
        paths = [Path(p) for p in args.paths]
    else:
        inbox = BASE / "inbox"
        paths = sorted(p for p in inbox.iterdir()
                       if p.is_file() and not p.name.startswith("."))
        if not paths:
            print(f"inbox/ is empty ({inbox}). Drop CSV/XLSX/TXT/MD/"
                  "text-PDF files there, or pass paths. "
                  "Try: python3 redact.py selftest", file=sys.stderr)
            return 1
    missing = [p for p in paths if not p.exists()]
    if missing:
        print(f"not found: {', '.join(str(p) for p in missing)}",
              file=sys.stderr)
        return 1
    try:
        state, problems = run(paths, Path(args.out), args.deny_list,
                              args.allow_list, args.policy,
                              args.presidio)
    except ValueError as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    out = Path(args.out)
    print(f"packet: {out / 'packet.md'}")
    print(f"report: {out / 'report.md'}")
    print(f"vault:  {out / 'vault.json'}  (SENSITIVE, local only, "
          "delete at close)")
    print(f"redactions: {sum(state.counts.values())}  "
          f"near-miss flags: {len(state.near_misses)}")
    print(tier_recommendation(state, bool(problems)))
    return 2 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
