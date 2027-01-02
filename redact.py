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
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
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
        self.presidio_ran = False
        self.warnings = []
        self.generated_tokens = set()  # mask tokens we emitted

    def mask(self, cls):
        """Emit a mask token, recording its provenance: only
        tokens recorded here are protected from deny/vault
        matching, so token-shaped source text ("[JANE-REMOVED]")
        is still substituted and linted like any other text."""
        token = f"[{cls}-REMOVED]"
        self.generated_tokens.add(token)
        return token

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
        r"\bssns?\b", r"social security", r"soc(ial)?\.? sec",
        r"\bitins?\b", r"\bfeins?\b", r"\beins?\b", r"\btins?\b",
        r"taxpayer ?id", r"federal ?id",
        r"employer ?(ids?|identifi(cation|er)s?)\b",
        r"\bss ?#",
        r"\btax ?(ids?|identifi(cation|er)s?)\b",
        r"routing", r"bank accounts?",
        r"\bbank accts?\b",
        # Numeric suffixes ("Account No1", "Acct Number2") are
        # still number columns; the trailing boundary keeps
        # "Account NOK" / "Card Notes" out of "no".
        r"account\s*(#|no\.?\s*\d*\b|numbers?\s*\d*\b|num\s*\d*\b)",
        r"\bacct\.?\s*(#|no\.?\s*\d*\b|numbers?\s*\d*\b|num\s*\d*\b)",
        r"card\s*(#|no\.?\s*\d*\b|numbers?\s*\d*\b|num\s*\d*\b)",
        r"credit cards?",
    ],
    "placeholder_columns": {
        "PERSON": [r"\bemployees?\b", r"\bstaff\b", r"\bworkers?\b"],
        "BUSINESS": [r"\bvendors?\b", r"\bsuppliers?\b",
                     r"\bpayees?\b"],
        "ENTITY": [r"\bcustomers?\b", r"\bguests?\b", r"\bclients?\b",
                   r"\bname\b"],
        "PHONE": [r"\bphones?\b", r"\btelephones?\b", r"\bmobiles?\b",
                  r"\bcells?\b"],
        # normalize_header turns "E-mail" into "e mail".
        "EMAIL": [r"\be ?mails?\b"],
    },
    "keep_column_patterns": [
        r"^account(?:\s*\((?:usd|eur|gbp|cad|aud|chf|jpy)\)"
        r"|\s+(?:usd|eur|gbp|cad|aud|chf|jpy))?$",
        r"account name",
        r"^acct(?:\s*\((?:usd|eur|gbp|cad|aud|chf|jpy)\)"
        r"|\s+(?:usd|eur|gbp|cad|aud|chf|jpy))?$",
        r"^checking account(?:\s*\((?:usd|eur|gbp|cad|aud|chf|jpy)\)"
        r"|\s+(?:usd|eur|gbp|cad|aud|chf|jpy))?$",
        r"^account id(?:\s*\((?:usd|eur|gbp|cad|aud|chf|jpy)\)"
        r"|\s+(?:usd|eur|gbp|cad|aud|chf|jpy))?$",
        r"gl account",
        r"\bamount\b", r"\bdate\b",
        r"\bbalance\b", r"\bdebit\b", r"\bcredit\b", r"\bmemo\b",
        r"\bdescription\b", r"\bcategory\b", r"\bclass\b",
    ],
    # Headers kept for their names (Payroll, Operating) and short
    # ledger codes whose cells are still value-checked: an
    # account-number-shaped cell under one of these is masked,
    # never kept on the header's say-so. "Acct", "Checking
    # Account", "Account ID", and "GL Account" hold the same
    # mix of names, codes, and full account numbers. A trailing
    # qualifier ("Checking Account (USD)", "Account ID USD")
    # does not change that mix, so the value-check aliases admit
    # ANY currency-code-shaped bare qualifier (SEK, NOK, USDC --
    # not just the keep list) or any parenthetical qualifier:
    # value-checking is the safety net and stays broad even
    # where the keep rules above stay restricted to listed
    # currencies, so a holder/name qualifier ("(Holder Name)",
    # "(Customer)") still placeholders as ENTITY instead of
    # riding the keep alias raw. An empty qualifier ("Checking
    # Account ()") counts too, as does a bare numeric qualifier
    # ("Account 1", "Acct 2" -- numbered columns whose cells
    # are value-checked, not dropped, so names survive). In a
    # placeholder column under
    # one of these headers, process_table runs the account
    # checks before placeholdering, so a holder name next to
    # a number masks whole -- never retained, and never stored
    # in the vault or report.
    "account_value_headers": [
        r"^account(?:\s*\(.*\)|\s+(?:[a-z]{2,4}|\d+))?$",
        r"account name",
        r"^acct(?:\s*\(.*\)|\s+(?:[a-z]{2,4}|\d+))?$",
        r"^checking account(?:\s*\(.*\)|\s+(?:[a-z]{2,4}|\d+))?$",
        r"^account id(?:\s*\(.*\)|\s+(?:[a-z]{2,4}|\d+))?$",
        r"gl account"],
}


def read_text_strict(path):
    """Decode a text input or stop. Replacement decoding hides
    encoding failures from every recognizer (a UTF-16 file full of
    SSNs once passed with NULs interleaved), so: honour UTF-8/16/32
    BOMs, decode strictly, and reject NULs."""
    data = Path(path).read_bytes()
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        codec = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        codec = "utf-16"
    elif data.startswith(b"\xef\xbb\xbf"):
        codec = "utf-8-sig"
    else:
        codec = "utf-8"
    try:
        text = data.decode(codec)
    except UnicodeDecodeError as e:
        raise ValueError(
            f"{Path(path).name}: cannot decode as {codec} ({e}). "
            "Re-save as UTF-8 (or UTF-16 with BOM) and re-run — "
            "v0 stops rather than guessing at bytes it cannot read.")
    if "\x00" in text:
        raise ValueError(
            f"{Path(path).name}: contains NUL characters after "
            f"{codec} decoding — this looks like a mislabelled "
            "encoding. Re-save as UTF-8 and re-run.")
    return text


def load_policy(path):
    if path:
        if not Path(path).exists():
            raise ValueError(f"policy file not found: {path} — "
                             "refusing to run with a silently "
                             "defaulted policy")
        user = json.loads(read_text_strict(path))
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
    if not path:
        return entries
    if not Path(path).exists():
        raise ValueError(
            f"deny-list file not found: {path} — refusing to run "
            "with an empty deny-list. Copy the tracked template "
            "deny-list.txt to deny-list.local.txt (git-ignored), "
            "put real names there, or pass --deny-list.")
    for raw in read_text_strict(path).splitlines():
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
    if path:
        if not Path(path).exists():
            raise ValueError(f"allow-list file not found: {path}")
        for raw in read_text_strict(path).splitlines():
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


ABA_PREFIXES = {f"{i:02d}" for i in list(range(0, 13))
                + list(range(21, 33)) + list(range(61, 73)) + [80]}


def aba_full_ok(digits):
    """Checksum AND Federal Reserve prefix range — the exact
    recognizer's rule, shared with near-miss detection."""
    return aba_ok(digits) and digits[:2] in ABA_PREFIXES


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


# Separator class for identifier shapes: ASCII hyphen, dot, space,
# tab, underscore (filenames: employee_123_45_6789.txt,
# 4111_1111_1111_1111), slash ("123/45/6789"), non-breaking and
# thin/hair/figure spaces, zero-width characters and the soft
# hyphen (invisible separators pasted from word processors and
# web pages), and the Unicode hyphens/dashes word processors
# substitute in. A dotted EIN-shaped decimal masks too:
# over-redacting a decimal is the safe side of that ambiguity.
_NDASH = (r"[._/ \t\u00a0\u2007\u2009\u200a\u202f"
          r"\u00ad\u200b\u200c\u200d\u2060\ufeff]")
_DASH = r"[-\u2010-\u2015\u2212]"
SEP = (r"[-._/ \t\u00a0\u2007\u2009\u200a\u202f"
       r"\u00ad\u200b\u200c\u200d\u2060\ufeff\u2010-\u2015\u2212]")
# A separator RUN at a group boundary: "123 - 45 - 6789",
# "123--45--6789", and "4111 - 1111 - ..." are the same
# identifiers typed with spaces around (or repeated) dashes;
# a single-character SEP let all of them through clean, and
# near-miss/lint shared the blind spot. A line wrap counts only
# when a dash carries it, on either side of the break:
# "123-45-\n6789" (dash before) and "123\n-45-6789" /
# "123-45\n-6789" (break before the dash, optional horizontal
# space between break and dash) are the same wrapped
# identifier. A bare newline between digit groups joins
# unrelated records, so it is not a separator on its own.
# No possessive quantifiers anywhere in this file: they need
# Python 3.11+, and the quickstart advertises plain Python 3.
# Instead each run is maximal -- a run followed by a negative
# lookahead for its own class can only match at full length,
# so backtracking never re-enters the rest of the pattern at a
# shorter length -- and dash/non-dash classes are disjoint, so
# the wrap branches have one parse each. The earlier
# SEP*/SEP+ overlap backtracked quadratically on long hyphen
# runs ("123" + "-"*3200); these branches scan a separator run
# a constant number of times.
SEPR = (rf"(?:{SEP}*(?!{SEP})(?:\r\n|\r|\n)[ \t]*(?![ \t])"
        rf"{_DASH}{SEP}*(?!{SEP})"
        rf"|(?:{_NDASH}*(?!{_NDASH}){_DASH})+"
        rf"{_NDASH}*(?!{_NDASH})(?:\r\n|\r|\n)[ \t]*(?![ \t])"
        rf"|{SEP}+(?!{SEP}))")
# Identifier boundaries that accept underscore delimiters:
# \b fails next to "_" (a word character), so a filename like
# employee_123-45-6789.txt kept its SSN in the packet's source
# label. LB/RB still reject partial matches inside a longer
# alphanumeric run.
LB = r"(?<![0-9A-Za-z])"
RB = r"(?![0-9A-Za-z])"

RECOGNIZERS = [
    ("SSN", re.compile(rf"{LB}(\d{{3}}){SEPR}(\d{{2}}){SEPR}"
                       rf"(\d{{4}}){RB}"),
     lambda m: ssn_valid(*m.groups()), "mask"),
    ("ITIN", re.compile(rf"{LB}(\d{{3}}){SEPR}(\d{{2}}){SEPR}"
                        rf"(\d{{4}}){RB}"),
     lambda m: itin_valid(*m.groups()), "mask"),
    ("EIN", re.compile(rf"{LB}\d{{2}}{SEPR}\d{{7}}{RB}"),
     None, "mask"),
    ("CREDIT_CARD",
     re.compile(rf"{LB}(?:\d{{4}}{SEPR}){{3}}\d{{4}}{RB}"
                rf"|{LB}\d{{4}}{SEPR}\d{{6}}{SEPR}\d{{4,5}}{RB}"
                rf"|{LB}\d{{13,19}}{RB}"),
     lambda m: 13 <= len(_digits(m.group())) <= 19
     and luhn_ok(_digits(m.group())), "mask"),
    ("ABA_ROUTING", re.compile(rf"{LB}\d{{9}}{RB}"),
     lambda m: aba_full_ok(m.group()), "mask"),
    # Unicode-aware: internationalized addresses
    # (josé@example.com, info@münchen.example) placeholder whole
    # instead of passing or matching only an ASCII tail.
    ("EMAIL",
     re.compile(r"\b[\w.'%+-]+@[\w-]+(?:\.[\w-]+)*"
                r"\.[^\W\d_]{2,}\b"),
     None, "EMAIL"),
    ("PHONE",
     re.compile(rf"(?:\+?1{SEP}*)?"
                rf"(?:\(\d{{3}}\){SEP}*|{LB}\d{{3}}{SEPR})"
                rf"\d{{3}}{SEPR}\d{{4}}{RB}"),
     None, "PHONE"),
    ("IP", re.compile(rf"{LB}(?:\d{{1,3}}\.){{3}}\d{{1,3}}{RB}"),
     lambda m: all(int(o) <= 255 for o in m.group().split(".")),
     "IP"),
]

# Bank account: digit run only with context word nearby (no checksum
# exists; bare runs are amounts/invoice numbers). One shared run
# shape everywhere an account value is recognised (prose, Account
# cells, egress lint): at least 8 digits, separators from the same
# SEP set as the other identifiers (en-dash / NBSP / dot / U+2212
# forms word processors produce). A separator may repeat or carry
# surrounding spaces ("98765 - 43210", "98765  43210" — the forms a
# human types around a dash), but a dot never carries a following
# space, so "account 12345678. 2024" still ends at the sentence dot
# instead of swallowing the next sentence's year.
# There is deliberately no upper digit bound: a following amount or
# phone number ("account 987654321012 250000.00") is masked along
# with the account (fail closed) rather than pushing the combined
# run past a cap and rejecting the match entirely, which once let
# the account itself reach the packet unmasked. The one thing a run
# never swallows is a following whole date — "account 98765432 -
# 2026-12-01", "account 987654321  2026-12-01", and "account
# 98765432 12-01-2026" mask the account and keep the date, however
# short the account: the separator is not consumed when a date
# starts right after it. A run also never starts mid-number (the
# (?<!\d) boundary: an Account cell once kept its leading digits)
# and never starts with a whole date standing alone, though a
# date-shaped prefix with more digits after it is an identifier,
# not a date, and masks whole.
# Maximal runs (run + negative lookahead for its own class,
# the pre-3.11 stand-in for possessive quantifiers):
# separator characters are never digits, so a run never needs
# to give characters back, and a long hyphen run cannot
# backtrack quadratically.
ACCOUNT_SEP = (r"(?:[ \t\u00a0\u202f]*(?![ \t\u00a0\u202f])"
               r"(?:[-\u2010-\u2015\u2212]"
               r"[ \t\u00a0\u202f]*(?![ \t\u00a0\u202f]))+"
               r"|[ \t\u00a0\u202f]+(?![ \t\u00a0\u202f])"
               r"|\.+(?!\.)|_+(?!_))")
# Plausible years only (1800-2199): a following 1899-12-01 or
# 2100-12-01 is still a whole date to keep, not account digits
# to swallow, but "1234-12-11" and "12-11-3456" are grouped
# account numbers whose groups merely look date-shaped — with
# any four-digit year accepted they passed unmasked.
_YEAR = r"(?:1[89]|2[01])\d{2}"
_DATE_CORE = (r"(?:" + _YEAR + r"[-/.](?:0?[1-9]|1[0-2])[-/.]"
              r"(?:0?[1-9]|[12]\d|3[01])"
              r"|(?:0?[1-9]|[12]\d|3[01])[-/.]"
              r"(?:0?[1-9]|[12]\d|3[01])[-/.]" + _YEAR + r")")
# A date only counts as whole when no account continuation
# follows it, judged by the same separator rules as the run
# itself: "1234-12-11-2010-99" is a grouped account whose
# middle merely looks like a date (the trailing -99 makes it
# an identifier), and a date followed by spaces then more
# digits is a prefix, not a standalone date. But a dot never
# carries a following space in ACCOUNT_SEP, so the sentence
# boundary in "2026-12-01. 100 invoices" is not a numeric
# continuation and the date stays whole.
_DATE_END = r"(?!\d|" + ACCOUNT_SEP + r"\d)"
# The following-date exemption inside a run applies only when
# the date follows whitespace ("account 98765432 - 2026-12-01"
# keeps the date). A date-shaped suffix attached by a dash
# alone ("98765432-2026-12-01", "1234-2026-12-01") is
# indistinguishable from grouped account digits, so it masks
# with the account (fail closed) instead of stopping the run
# short of eight digits and letting the account through.
ACCOUNT_RUN = (r"(?<!\d)(?!" + _DATE_CORE + _DATE_END + r")"
               r"\d(?:(?:" + ACCOUNT_SEP +
               r"(?!(?<=[ \t\u00a0\u202f])" + _DATE_CORE +
               _DATE_END + r"))?\d){7,}")
ACCOUNT_RUN_RE = re.compile(ACCOUNT_RUN)
# Underscore-delimited labels count too ("bank_account_9876..."):
# LB accepts the "_" before the label and [\s_]* the one after it.
# Plural and punctuated labels ("Accounts:", "Acct. ...") and a
# dash connector ("Account Number - ...", "account-9876...")
# are the same label typed other ways; gaps are maximal runs
# (negative lookahead for the gap class) so long punctuation
# runs cannot backtrack into partitions among the gaps.
BANK_ACCOUNT_RE = re.compile(
    r"(?i)" + LB + r"(?:bank[\s_-]*(?![\s_-]))?"
    r"(?:accounts?|accts?|a/c)\.?"
    r"[\s_]*(?![\s_])(?:#|no\.?|number|num|name)?"
    r"[\s_]*(?![\s_])"
    r"(?:is(?![0-9A-Za-z])|=|:|#|-+(?!-))?"
    r"[\s_]*(?![\s_])[:#]?[\s_]*(?![\s_])"
    r"(" + ACCOUNT_RUN + r")")
# Account-labelled numeric candidate the grammar above cannot
# parse ("Account: 1234567", "Account: 987,654,3210",
# "account 98765/43210"): flag-and-block in near-miss instead
# of passing clean. Unlabelled bare numbers are untouched.
ACCOUNT_LABEL_CANDIDATE_RE = re.compile(
    r"(?i)" + LB + r"(?:bank[\s_-]*(?![\s_-]))?"
    r"(?:accounts?|accts?|a/c)\.?"
    r"[\s_]*(?![\s_])(?:#|no\.?|number|num|name)?"
    r"[\s_:.#=/-]{0,4}(?![\s_:.#=/-])"
    r"(\d+(?:[.,/_ -]\d+)*)")

# Whole-date exemption uses the account grammar's own date
# constraints (plausible year, real month/day ranges): a
# shape-only check exempted "9876-54-32" -- month 54, year
# outside 1800-2199 -- as a date and shipped the account
# number raw. The two-digit-year form keeps its month/day
# ranges for the same reason.
DATE_SHAPE_RE = re.compile(
    r"^(?:" + _DATE_CORE
    + r"|(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/\d{2})$")

# Grouped digit candidate joined by "/" or "," ("98765/43210",
# "987,654,3210"): the account grammar's separators exclude
# both, so under an account-value header such a cell is an
# account number the grammar cannot parse -- flag-and-block
# (process_table) and block again in the Markdown lint, rather
# than shipping raw. Whole dates and short ledger codes
# (under 7 digits) are exempt; names never match.
GROUPED_ACCOUNT_RE = re.compile(r"(?<!\d)\d+(?:[/,]\d+)+(?!\d)")


def _grouped_account_matches(text):
    return [m for m in GROUPED_ACCOUNT_RE.finditer(text)
            if len(_digits(m.group())) >= 7
            and not DATE_SHAPE_RE.match(m.group())]


def _uncovered_account_runs(text, covered):
    """(start, end) account runs in text with the covered spans
    subtracted. An exemption covers only its own span: in
    "12345678 12/34567890" with the grouped candidate
    allow-listed, the account run "12345678 12" overlaps the
    exemption, but the uncovered prefix is still an independent
    account number and must mask (or block in the lint) on its
    own. A remainder under 8 digits, or a whole date, is not
    an account run."""
    runs = []
    for m in ACCOUNT_RUN_RE.finditer(text):
        segments = [(m.start(), m.end())]
        for cov_start, cov_end in covered:
            rest = []
            for seg_start, seg_end in segments:
                if cov_end <= seg_start or cov_start >= seg_end:
                    rest.append((seg_start, seg_end))
                    continue
                if cov_start > seg_start:
                    rest.append((seg_start, cov_start))
                if cov_end < seg_end:
                    rest.append((cov_end, seg_end))
            segments = rest
        for seg_start, seg_end in segments:
            while seg_start < seg_end and \
                    not text[seg_start].isdigit():
                seg_start += 1
            while seg_end > seg_start and \
                    not text[seg_end - 1].isdigit():
                seg_end -= 1
            if len(_digits(text[seg_start:seg_end])) >= 8 and \
                    not DATE_SHAPE_RE.match(
                        text[seg_start:seg_end]):
                runs.append((seg_start, seg_end))
    return runs


# Name boundaries for deny-list / vault matching, shared by
# substitution and egress lint so the two cannot drift apart:
# Unicode-aware (deny "Ana" must not carve up the distinct name
# "Anaïs"), with underscore exempted so underscore-delimited
# source text ("_Ana_", "file_Ana_backup") still matches.
NAME_LB = r"(?<![^\W_])"
NAME_RB = r"(?![^\W_])"


def _literal_pattern(value):
    """Regex for a listed name/original. A whitespace run inside
    the listed value matches any whitespace run in the text —
    "Jane Example" also matches "Jane  Example", "Jane\tExample",
    and a line-wrapped "Jane\nExample" — in substitution and in
    lint alike."""
    tokens = value.split()
    if not tokens:
        return re.escape(value)
    return r"\s+".join(re.escape(tok) for tok in tokens)


def _name_pattern(value, possessive=False):
    return (NAME_LB + _literal_pattern(value)
            + (r"(?P<poss>'s)?" if possessive else "") + NAME_RB)


def _protected_spans(text, state):
    """Spans of generated placeholders and mask tokens in text.
    Deny/vault matching must not match inside its own output:
    original "1" sits inside PERSON_1 and deny entry "Person"
    inside PERSON_1, and either match once blocked a clean
    packet. Source text keeps underscore-delimited matching;
    only tokens this run actually generated are protected —
    token-shaped source text ("[JANE-REMOVED]") gets no
    protection and is substituted/linted like any other text."""
    spans = []
    for token in state.generated_tokens:
        start = text.find(token)
        while start != -1:
            spans.append((start, start + len(token)))
            start = text.find(token, start + 1)
    placeholders = set(state.vault) | set(state.placeholder_for.values())
    for ph in placeholders:
        start = text.find(ph)
        while start != -1:
            spans.append((start, start + len(ph)))
            start = text.find(ph, start + 1)
    return spans


def _overlaps_protected(start, end, spans):
    return any(start < pe and ps < end for ps, pe in spans)


# Explicit identifier labels attached to their values:
# "SSN123-45-6789", "ITIN912701234", "EIN12-3456789",
# "card4111111111111111". LB rejected a digit right after a
# label, so these reached the packet raw and near-miss/lint
# shared the blind spot. A known label supplies the boundary
# the digit run lacks — the label itself must start at a name
# boundary (underscore-delimited filenames count) and the value
# must end at RB, so an arbitrary longer alphanumeric reference
# containing digits ("REFABC123456789XYZ", "XSSN123-45-6789")
# never partially matches. The gap/suffix allowance
# ("SSN number: 123...", "cardno4111...") makes attached forms
# get exactly the treatment spaced forms already had: separated
# shapes classify by shape whatever the label, compact shapes
# keep their context requirement with the label as context.
# Invalid label-attached shapes are near-misses, mirroring the
# spaced tiers. One matcher feeds recognition, exact spans,
# near-miss, placeholder-column checks, and egress lint.
_ID_LABELS = {
    "ssn": (r"(?:ssns?|itins?|tins?|social[\s_-]?security"
            r"|tax[\s_-]?(?:id|identification)"
            r"|taxpayer[\s_-]?(?:id|identification)"
            r"|federal[\s_-]?(?:tax[\s_-]?)?id)"),
    "ein": (r"(?:feins?|eins?"
            r"|employer[\s_-]?(?:id|identification))"),
    "card": (r"(?:credit[\s_-]?card|cards?|visa|mastercard|amex"
             r"|american[\s_-]?express)"),
    "routing": r"(?:routing|aba)",
    "phone": r"(?:phone|telephone|tel|mobile|call)",
}
# Maximal gap (negative lookahead for the gap class): label
# punctuation never overlaps the suffix, connector, or value
# that follows, and a long hyphen run after a label cannot
# backtrack. The connector covers prose forms
# ("EIN number is 123456789", "SSN is 123-45-6789").
_LABEL_GAP = r"[\s_:#-]*(?![\s_:#-])"
_LABEL_SUFFIX = r"(?:number|num|no\.?)?"
_LABEL_CONNECTOR = r"(?:is(?![0-9A-Za-z])|=)?"


def _cls_tax_separated(m, label):
    if ssn_valid(m.group("a"), m.group("b"), m.group("c")):
        return ("SSN", True, None)
    if itin_valid(m.group("a"), m.group("b"), m.group("c")):
        return ("ITIN", True, None)
    return ("SSN", False, "N2")


def _cls_compact9(m, label):
    d = m.group("v")
    if label == "ein":
        return ("EIN", True, None)
    if label == "routing":
        valid = aba_full_ok(d)
        return ("ABA_ROUTING", valid, None if valid else "N2")
    if label == "ssn":
        if ssn_valid(d[:3], d[3:5], d[5:]):
            return ("SSN", True, None)
        if itin_valid(d[:3], d[3:5], d[5:]):
            return ("ITIN", True, None)
        return ("SSN", False, "N2")
    # Card/phone label: a spaced compact 9-digit run masks only
    # as an ABA routing number; keep that rule attached too.
    if aba_full_ok(d):
        return ("ABA_ROUTING", True, None)
    return None


def _cls_card(m, label):
    valid = luhn_ok(_digits(m.group("v")))
    return ("CREDIT_CARD", valid, None if valid else "N2")


def _cls_phone_compact(m, label):
    valid = m.group("a")[0] not in "01" and m.group("b")[0] not in "01"
    return ("PHONE", valid, None if valid else "N2")


def _near_miss(tier, cls):
    return lambda m, label: (cls, False, tier)


def _confusable(cls):
    def classify(m, label):
        span = m.group("v")
        letters = sum(c.isalpha() for c in span)
        digits = sum(c.isdigit() for c in span)
        if letters == 1 and digits >= 6:
            return (cls, False, "N1")
        return None
    return classify


def _confusable_compact9(m, label):
    span = m.group("v")
    if sum(c.isalpha() for c in span) != 1:
        return None
    cls = {"ssn": "SSN", "ein": "EIN",
           "routing": "ABA_ROUTING"}[label]
    return (cls, False, "N1")


# (labels allowed or None for any, value pattern, classifier)
# Classifiers return (class, valid, near-miss tier) or None.
_LABEL_SHAPES = [
    (None, rf"(?P<v>(?P<a>\d{{3}}){SEPR}(?P<b>\d{{2}}){SEPR}"
           rf"(?P<c>\d{{4}})){RB}", _cls_tax_separated),
    (None, rf"(?P<v>\d{{2}}{SEPR}\d{{7}}){RB}",
     lambda m, label: ("EIN", True, None)),
    (None, rf"(?P<v>(?:\d{{4}}{SEPR}){{3}}\d{{4}}"
           rf"|\d{{4}}{SEPR}\d{{6}}{SEPR}\d{{4,5}}){RB}", _cls_card),
    (None, rf"(?P<v>\d{{13,19}}){RB}", _cls_card),
    (None, rf"(?P<v>(?:\+?1{SEPR})?\d{{3}}{SEPR}\d{{3}}{SEPR}"
           rf"\d{{4}}){RB}",
     lambda m, label: ("PHONE", True, None)),
    (None, rf"(?P<v>\d{{9}}){RB}", _cls_compact9),
    ({"phone"}, rf"(?P<v>1?(?P<a>\d{{3}})(?P<b>\d{{3}})\d{{4}}){RB}",
     _cls_phone_compact),
    ({"routing"}, rf"(?P<v>\d{{8}}|\d{{10}}){RB}",
     _near_miss("N3", "ABA_ROUTING")),
    # Length-off compact EIN ("EIN is 12345678") blocks like
    # the routing form instead of passing as a bare number.
    ({"ein"}, rf"(?P<v>\d{{8}}|\d{{10}}){RB}",
     _near_miss("N3", "EIN")),
    (None, rf"(?P<v>\d{{3}}{SEPR}\d{{2}}{SEPR}"
           rf"(?:\d{{3}}|\d{{5}})){RB}", _near_miss("N3", "SSN")),
    (None, rf"(?P<v>\d{{3}}{SEPR}\d{{3}}{SEPR}\d{{3}}){RB}",
     _near_miss("N3", "PHONE")),
    (None, rf"(?P<v>[0-9A-Za-z]{{3}}{SEPR}[0-9A-Za-z]{{2}}{SEPR}"
           rf"[0-9A-Za-z]{{4}}){RB}", _confusable("SSN")),
    (None, rf"(?P<v>[0-9A-Za-z]{{2}}{SEPR}[0-9A-Za-z]{{7}}){RB}",
     _confusable("EIN")),
    (None, rf"(?P<v>(?:[0-9A-Za-z]{{4}}{SEPR}){{3}}[0-9A-Za-z]{{4}}"
           rf"|[0-9A-Za-z]{{4}}{SEPR}[0-9A-Za-z]{{6}}{SEPR}"
           rf"[0-9A-Za-z]{{4,5}}){RB}", _confusable("CREDIT_CARD")),
    (None, rf"(?P<v>[0-9A-Za-z]{{3}}{SEPR}[0-9A-Za-z]{{3}}{SEPR}"
           rf"[0-9A-Za-z]{{4}}){RB}", _confusable("PHONE")),
    ({"ssn", "ein", "routing"}, rf"(?P<v>[0-9A-Za-z]{{9}}){RB}",
     _confusable_compact9),
    (None, rf"(?P<v>[0-9A-Za-z]{{13,19}}){RB}",
     _confusable("CREDIT_CARD")),
    ({"phone"}, rf"(?P<v>1?[0-9A-Za-z]{{10}}){RB}",
     _confusable("PHONE")),
]

_LABEL_VALUE_RES = []
for _label_kind, _label in _ID_LABELS.items():
    for _labels, _value, _classify in _LABEL_SHAPES:
        if _labels is None or _label_kind in _labels:
            _LABEL_VALUE_RES.append((
                _label_kind,
                re.compile(NAME_LB + _label + _LABEL_GAP
                           + _LABEL_SUFFIX + _LABEL_GAP
                           + _LABEL_CONNECTOR + _LABEL_GAP
                           + _value, re.I),
                _classify))


def label_attached_matches(text):
    """Yield (class, valid, tier, value_start, value_end) for
    every known-label identifier value in text."""
    for label_kind, rx, classify in _LABEL_VALUE_RES:
        for m in rx.finditer(text):
            result = classify(m, label_kind)
            if result is not None:
                cls, valid, tier = result
                yield cls, valid, tier, m.start("v"), m.end("v")


def redact_text(text, state, source):
    """Apply recognizers + deny-list. Returns redacted text.
    Near-misses are collected (not redacted) by collect_near_misses,
    which must run on the ORIGINAL text before this, with exact-match
    spans excluded."""
    # Compact (separator-free) SSN/ITIN and phone numbers are only
    # recognisable with a context word nearby — a bare 9/10-digit
    # run is as often an invoice or account reference. With context
    # and valid ranges they mask/placeholder like the separated
    # forms; with context and invalid ranges near-miss blocks them.
    # Determine every contextual span from the ORIGINAL text
    # before any replacement changes its length: masking a bank
    # account first expands the text and can push a compact SSN's
    # context word outside the window ("123456789 account
    # 9876543210; xxxx SSN" once passed clean). Priority on
    # overlap: bank account, then compact SSN/ITIN, then compact
    # phone — an account number near "call" is still an account
    # number, and masking it as a reversible phone placeholder
    # would put a never-egress value in the vault.
    candidates = []  # (start, priority, end, class, replacement_fn)
    for m in BANK_ACCOUNT_RE.finditer(text):
        if len(_digits(m.group(1))) >= 8:
            candidates.append((m.start(1), 0, m.end(1),
                               "BANK_ACCOUNT",
                               lambda: state.mask("BANK_ACCOUNT")))
    for m in re.finditer(LB + r"\d{9}" + RB, text):
        if not _context(text, m.start(), m.end(), "SSN"):
            continue
        d = m.group()
        if ssn_valid(d[:3], d[3:5], d[5:]):
            candidates.append((m.start(), 1, m.end(), "SSN",
                               lambda: state.mask("SSN")))
        elif itin_valid(d[:3], d[3:5], d[5:]):
            candidates.append((m.start(), 1, m.end(), "ITIN",
                               lambda: state.mask("ITIN")))
    for m in re.finditer(LB + r"1?(\d{3})(\d{3})(\d{4})" + RB, text):
        if not _context(text, m.start(), m.end(), "PHONE"):
            continue
        if m.group(1)[0] in "01" or m.group(2)[0] in "01":
            continue  # invalid NANP: near-miss flags it
        if m.group() in state.allow:
            continue
        candidates.append((m.start(), 2, m.end(), "PHONE",
                           lambda v=m.group():
                           state.placeholder("PHONE", v)))
    # Label-attached values ("SSN123-45-6789") mask/placeholder
    # like their spaced forms; invalid ones are near-misses.
    for cls, valid, _tier, start, end in label_attached_matches(text):
        if not valid:
            continue
        value = text[start:end]
        if cls == "PHONE":
            if value in state.allow:
                continue
            candidates.append((start, 2, end, cls,
                               lambda v=value:
                               state.placeholder("PHONE", v)))
        else:
            candidates.append((start, 1, end, cls,
                               lambda c=cls: state.mask(c)))
    candidates.sort(key=lambda c: (c[0], c[1]))
    out, pos = [], 0
    for start, _prio, end, cls, replacement in candidates:
        if start < pos:
            # Overlapped by a higher-priority span: one mask
            # covers the union, so a longer overlapping span
            # cannot leak its trailing digits past the mask.
            pos = max(pos, end)
            continue
        out.append(text[pos:start])
        state.bump(cls)
        if _prio != 2:
            state.never_egress_found = True
        out.append(replacement())
        pos = end
    out.append(text[pos:])
    text = "".join(out)

    for cls, rx, validator, action in RECOGNIZERS:
        def sub(m, cls=cls, validator=validator, action=action):
            if validator and not validator(m):
                return m.group()
            if action != "mask" and m.group() in state.allow:
                return m.group()
            state.bump(cls)
            if action == "mask":
                state.never_egress_found = True
                return state.mask(cls)
            return state.placeholder(action, m.group())
        text = rx.sub(sub, text)

    # Deny-list: known names -> consistent placeholders. One
    # boundary/whitespace rule (_name_pattern), shared with
    # egress lint; generated placeholders and mask tokens are
    # protected so a variant never matches inside its own output.
    for kind, canonical, variants in state.deny:
        for variant in sorted(variants, key=len, reverse=True):
            if variant in state.allow:
                continue
            rx = re.compile(_name_pattern(variant, possessive=True),
                            re.I)
            protected = _protected_spans(text, state)

            def deny_sub(m, kind=kind, canonical=canonical,
                         protected=protected):
                if _overlaps_protected(m.start(), m.end(), protected):
                    return m.group()
                state.bump(kind)
                ph = state.placeholder(kind, m.group()[:-2]
                                       if m.group("poss")
                                       else m.group(), canonical)
                return ph + ("'s" if m.group("poss") else "")
            text = rx.sub(deny_sub, text)
    return text


# ---------------------------------------------------------------- near-miss

CONTEXT_WORDS = {
    "SSN": r"ssn|social security|soc(ial)?\.? sec|itin|tax id|"
           r"\btins?\b|taxpayer id|federal id",
    "ABA_ROUTING": r"routing|aba",
    "PHONE": r"phone|tel|mobile|call",
    "CREDIT_CARD": r"card|visa|mastercard|amex",
    "BANK_ACCOUNT": r"account|acct",
}


def _context(text, start, end, kind, window=40):
    lo, hi = max(0, start - window), min(len(text), end + window)
    return bool(re.search(CONTEXT_WORDS.get(kind, "$^"),
                          text[lo:hi], re.I))


def _sanitized_snippet(text, start, end, spans, window=30):
    """Context snippet with exact-identifier spans masked out
    (union of overlapping spans, so a longer span sharing a
    start with a
    shorter one cannot leak its trailing digits). Detection and
    context distances are judged on the original text; only the
    stored context is sanitized, so report.md never carries a
    raw identifier that sat next to a near-miss flag."""
    lo, hi = max(0, start - window), min(len(text), end + window)
    parts, pos = [], lo
    for span_start, span_end in sorted(spans):
        if span_end <= lo or span_start >= hi:
            continue
        if span_start < pos:
            pos = max(pos, min(span_end, hi))
            continue
        parts.append(text[pos:span_start])
        parts.append("[REDACTED]")
        pos = min(span_end, hi)
    parts.append(text[pos:hi])
    return "".join(parts).replace("\n", " ")


def exact_spans(text):
    """Spans exact recognizers will redact — near-miss skips these."""
    spans = []
    for cls, rx, validator, action in RECOGNIZERS:
        for m in rx.finditer(text):
            if validator is None or validator(m):
                spans.append((m.start(), m.end()))
    for m in BANK_ACCOUNT_RE.finditer(text):
        if len(_digits(m.group(1))) >= 8:
            spans.append((m.start(1), m.end(1)))
    for m in re.finditer(LB + r"\d{9}" + RB, text):
        d = m.group()
        if _context(text, m.start(), m.end(), "SSN") and (
                ssn_valid(d[:3], d[3:5], d[5:])
                or itin_valid(d[:3], d[3:5], d[5:])):
            spans.append((m.start(), m.end()))
    for m in re.finditer(LB + r"1?(\d{3})(\d{3})(\d{4})" + RB, text):
        if _context(text, m.start(), m.end(), "PHONE") and \
                m.group(1)[0] not in "01" and \
                m.group(2)[0] not in "01":
            spans.append((m.start(), m.end()))
    spans += [(start, end)
              for _cls, valid, _tier, start, end
              in label_attached_matches(text) if valid]
    return spans


def collect_near_misses(text, state, source, extra_taken=()):
    """EX-18a tiers. Flag-and-block: never auto-redact, never pass.
    Allow-listed spans are dismissed (persisted human decision).
    extra_taken: spans already masked by the caller (account
    runs) — flags overlapping them are skipped and stored
    contexts mask them, without shortening the text first."""
    taken = exact_spans(text) + list(extra_taken)

    def overlaps(s, e):
        return any(s < te and ts < e for ts, te in taken)

    def add(tier, kind, m=None, span=None, start=None, end=None):
        if m is not None:
            span, start, end = m.group(), m.start(), m.end()
        if span in state.allow or DATE_SHAPE_RE.match(span):
            return
        if overlaps(start, end):
            return
        if any(nm["span"] == span and nm["source"] == source
               for nm in state.near_misses):
            return
        state.near_misses.append({
            "tier": tier, "kind": kind, "span": span, "source": source,
            "context": _sanitized_snippet(text, start, end,
                                          taken)})

    # N1: separator-shaped, exactly one confusable/letter position.
    n1_patterns = [
        ("SSN", re.compile(rf"{LB}[0-9A-Za-z]{{3}}{SEPR}"
                           rf"[0-9A-Za-z]{{2}}{SEPR}"
                           rf"[0-9A-Za-z]{{4}}{RB}")),
        ("PHONE", re.compile(rf"{LB}[0-9A-Za-z]{{3}}{SEPR}"
                             rf"[0-9A-Za-z]{{3}}{SEPR}"
                             rf"[0-9A-Za-z]{{4}}{RB}")),
        ("CREDIT_CARD", re.compile(
            rf"{LB}[0-9A-Za-z]{{4}}{SEPR}[0-9A-Za-z]{{4}}{SEPR}"
            rf"[0-9A-Za-z]{{4}}{SEPR}[0-9A-Za-z]{{4}}{RB}"
            rf"|{LB}[0-9A-Za-z]{{4}}{SEPR}[0-9A-Za-z]{{6}}{SEPR}"
            rf"[0-9A-Za-z]{{4,5}}{RB}")),
        ("EIN", re.compile(rf"{LB}[0-9A-Za-z]{{2}}{SEPR}"
                           rf"[0-9A-Za-z]{{7}}{RB}")),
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
    for m in re.finditer(LB + r"[0-9A-Za-z]{9}" + RB, text):
        span = m.group()
        letters = [c for c in span if c.isalpha()]
        if len(letters) == 1 and letters[0] in CONFUSABLE:
            mapped = map_confusables(span)
            if mapped.isdigit() and (aba_ok(mapped) or
                                     _context(text, m.start(),
                                              m.end(), "ABA_ROUTING")):
                add("N1", "ABA_ROUTING", m)

    # N2: right shape, checksum/range fails (separators or context).
    for m in re.finditer(rf"{LB}(\d{{3}}){SEPR}(\d{{2}}){SEPR}"
                         rf"(\d{{4}}){RB}", text):
        if not ssn_valid(*m.groups()) and not itin_valid(*m.groups()):
            add("N2", "SSN", m)  # separator-shaped: unconditional
    for m in re.finditer(rf"{LB}(?:\d{{4}}{SEPR}){{3}}\d{{4}}{RB}"
                         rf"|{LB}\d{{4}}{SEPR}\d{{6}}{SEPR}\d{{4,5}}{RB}",
                         text):
        if not luhn_ok(_digits(m.group())):
            add("N2", "CREDIT_CARD", m)  # grouped separators present
    for m in re.finditer(LB + r"\d{9}" + RB, text):
        if not aba_full_ok(m.group()) and _context(
                text, m.start(), m.end(), "ABA_ROUTING"):
            add("N2", "ABA_ROUTING", m)
        d = m.group()
        if _context(text, m.start(), m.end(), "SSN") and not (
                ssn_valid(d[:3], d[3:5], d[5:])
                or itin_valid(d[:3], d[3:5], d[5:])):
            add("N2", "SSN", m)  # compact, context, invalid range
    for m in re.finditer(LB + r"1?(\d{3})(\d{3})(\d{4})" + RB, text):
        if _context(text, m.start(), m.end(), "PHONE") and (
                m.group(1)[0] in "01" or m.group(2)[0] in "01"):
            add("N2", "PHONE", m)  # compact, context, invalid NANP

    # N3: length-off-by-one, separators or context required.
    for m in re.finditer(rf"{LB}\d{{3}}{SEPR}\d{{2}}{SEPR}\d{{3}}{RB}"
                         rf"|{LB}\d{{3}}{SEPR}\d{{2}}{SEPR}\d{{5}}{RB}",
                         text):
        add("N3", "SSN", m)
    for m in re.finditer(rf"{LB}\d{{3}}{SEPR}\d{{3}}{SEPR}\d{{3}}{RB}",
                         text):
        add("N3", "PHONE", m)
    for m in re.finditer(LB + r"\d{8}" + RB + "|" +
                         LB + r"\d{10}" + RB, text):
        if _context(text, m.start(), m.end(), "ABA_ROUTING"):
            add("N3", "ABA_ROUTING", m)

    # Account-labelled numeric candidates the account grammar
    # cannot parse ("Account: 1234567" length-off,
    # "Account: 987,654,3210" comma-grouped, slash-grouped)
    # flag-and-block; short ledger codes ("account 10100")
    # stay under the threshold. A candidate the grammar masked
    # only in part ("account 12345678/90123" masks the first
    # run, leaving "/90123") flags its uncovered remainder --
    # skipping on any exact-span overlap once let the trailing
    # fragment ship in a sendable packet. A remainder that is
    # a whole date ("account 98765432 12/01/2026") is exempt
    # via add()'s date check; a fully covered candidate
    # ("account 987654321012 250000.00") stays unflagged.
    for m in ACCOUNT_LABEL_CANDIDATE_RE.finditer(text):
        digits = len(_digits(m.group(1)))
        if digits < 7 or m.group(1) in state.allow:
            continue
        tier = "N3" if digits == 7 else "N2"
        start, end = m.start(1), m.end(1)
        segments, pos = [], start
        for ts, te in sorted(taken):
            if te <= pos:
                continue
            if ts >= end:
                break
            if ts > pos:
                segments.append((pos, min(ts, end)))
            pos = max(pos, te)
            if pos >= end:
                break
        if pos < end:
            segments.append((pos, end))
        if segments == [(start, end)]:
            add(tier, "BANK_ACCOUNT", span=m.group(1),
                start=start, end=end)
            continue
        for seg_start, seg_end in segments:
            while seg_start < seg_end and \
                    text[seg_start] in ".,/_ -":
                seg_start += 1
            while seg_end > seg_start and \
                    text[seg_end - 1] in ".,/_ -":
                seg_end -= 1
            if seg_start < seg_end:
                add(tier, "BANK_ACCOUNT",
                    span=text[seg_start:seg_end],
                    start=seg_start, end=seg_end)

    # Label-attached invalid shapes ("SSN666-45-6789",
    # "card4111111111111112") flag at the same tiers as their
    # spaced forms; add() dedupes the spaced duplicates.
    for cls, valid, tier, start, end in label_attached_matches(text):
        if not valid:
            add(tier, cls, span=text[start:end], start=start, end=end)


# ---------------------------------------------------------------- parsers

def normalize_header(header):
    """account_number / accountNumber / Account-Number all classify
    like 'account number' — underscores are word characters, so
    word-boundary patterns silently missed snake_case headers."""
    h = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", header.strip())
    h = re.sub(r"[_\-]+", " ", h.lower())
    return re.sub(r"\s+", " ", h).strip()


def classify_column(header, policy):
    h = normalize_header(header)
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


def never_egress_cls(value):
    """Class name if value contains a never-egress identifier,
    else None. Placeholder columns must check this BEFORE creating
    a placeholder — otherwise the raw identifier lands in vault.json
    and report.md, breaking the no-vault-entry guarantee."""
    m = BANK_ACCOUNT_RE.search(value)
    if m and len(_digits(m.group(1))) >= 8:
        return "BANK_ACCOUNT"
    for cls, rx, validator, action in RECOGNIZERS:
        if action != "mask":
            continue
        for m in rx.finditer(value):
            if validator is None or validator(m):
                return cls
    d = value.strip()
    if re.fullmatch(r"\d{9}", d):
        if ssn_valid(d[:3], d[3:5], d[5:]):
            return "SSN"
        if itin_valid(d[:3], d[3:5], d[5:]):
            return "ITIN"
    # Contextual compact form anywhere in the cell ("SSN 123456789"
    # in an Employee column): the whole cell must not become a
    # placeholder with the raw identifier in the vault.
    for m in re.finditer(LB + r"\d{9}" + RB, value):
        d = m.group()
        if _context(value, m.start(), m.end(), "SSN"):
            if ssn_valid(d[:3], d[3:5], d[5:]):
                return "SSN"
            if itin_valid(d[:3], d[3:5], d[5:]):
                return "ITIN"
    # Label-attached form anywhere in the cell ("SSN123-45-6789"):
    # same no-vault-entry rule.
    for cls, valid, _tier, _start, _end in \
            label_attached_matches(value):
        if valid and cls != "PHONE":
            return cls
    return None


def resolve_deny(value, state):
    """(kind, canonical) if value is a deny-list variant, so a table
    alias and the prose full name share one placeholder."""
    # Whitespace runs normalize away, matching the deny regex:
    # a "Jane  Example" / line-wrapped cell is the listed name.
    v = " ".join(value.split()).lower()
    for kind, canonical, variants in state.deny:
        if any(v == " ".join(var.split()).lower()
               for var in variants):
            return kind, canonical
    return None


def _account_shaped(value):
    """Whole cell is an account-number-shaped digit run (8 or
    more digits, separators allowed). Names like Payroll/Operating
    are not; amounts under an Account header are not kept on
    the header's say-so either."""
    v = value.strip()
    return bool(re.fullmatch(ACCOUNT_RUN, v))


def _header_signals(row, policy):
    """(signal_count, drop_headers): cells matching any policy
    pattern (drop, keep, placeholder, or account-value) — a
    real header row matches several; a title or data row
    usually matches few. Account-value headers count even
    where the restricted keep rules do not ("Checking Account
    (SEK)"): they are classified headers, not title text, and
    treating one as unclassified once stopped a valid ledger
    as a suspected title row."""
    signals, drops = 0, set()
    for cell in row:
        h = normalize_header(cell or "")
        if not h:
            continue
        if any(re.search(p, h)
               for p in policy["drop_column_patterns"]):
            signals += 1
            drops.add(h)
        elif any(re.search(p, h)
                 for p in policy["keep_column_patterns"]) or any(
                     re.search(p, h)
                     for pats in policy["placeholder_columns"].values()
                     for p in pats) or any(
                         re.search(p, h)
                         for p in policy.get(
                             "account_value_headers",
                             DEFAULT_POLICY[
                                 "account_value_headers"])):
            signals += 1
    return signals, drops


def _is_header_label(cell, policy):
    """Cell is a header label, not a ledger description that
    merely contains a policy word: a policy pattern matches and
    every remaining word is header vocabulary ("Bank Acct",
    "Bank Account Number", "Employee Full Name"), where "Bank
    account fee" leaves "fee" over and is data."""
    h = normalize_header(cell or "")
    if not h:
        return False
    patterns = (policy["drop_column_patterns"]
                + policy["keep_column_patterns"]
                + policy.get(
                    "account_value_headers",
                    DEFAULT_POLICY["account_value_headers"])
                + [p for pats in
                   policy["placeholder_columns"].values()
                   for p in pats])
    for p in patterns:
        m = re.search(p, h)
        if m and all(w in ("bank", "number", "no", "id",
                           "name", "type", "full", "legal",
                           "first", "last", "middle",
                           "preferred", "display", "given",
                           "family")
                     for w in (h[:m.start()] + " "
                               + h[m.end():]).split()):
            return True
    return False


def _collect_near_misses_masked(text, state, source):
    """collect_near_misses for a cell about to be masked whole:
    flags are judged on the original text (replacing exact
    identifiers with short tokens first once pulled a distant
    number inside the SSN context window and false-blocked a
    clean cell), and collect_near_misses sanitizes each stored
    context — the placeholder-column guarantee is that raw
    identifiers reach neither vault.json nor report.md."""
    collect_near_misses(text, state, source)


def process_table(rows, state, source, use_presidio=False):
    """rows: list[list[str]], first row header. Returns markdown."""
    if not rows:
        if use_presidio:
            presidio_flag_pass("", state)  # never silently skip
        return "_(empty table)_\n"
    header, body = rows[0], rows[1:]
    # A title row before the real header disables the drop
    # policy for every column under it ("Vendor Report,," over
    # "Payee,Bank Acct,Amount" once shipped the account number
    # clean). Fail closed: a label-like row in the first data
    # rows carrying a drop header the first row lacks, where
    # the first row has blank cells or fewer header signals,
    # means row 1 is not the header.
    head_signals, head_drops = _header_signals(header, state.policy)
    for idx, row in enumerate(body[:3], start=2):
        signals, drops = _header_signals(row, state.policy)
        # A purely numeric cell is data, not a label: a ledger
        # row like "Bank account fee,Debit,10" carries two policy
        # signals in its text cells but is not a header row. The
        # one exception is a plausible year cell under a first row
        # with blank cells — a title row over a real header whose
        # year column ("Payee,Bank Acct,2026") is numeric: there
        # the year must not disable the guard and let the drop
        # column through. The exemption is year-shaped only: an
        # ordinary amount stays data evidence even when the real
        # header has a trailing blank column ("Description,Type,
        # Value," over "Bank account fee,Debit,10," once stopped
        # as a suspected title row).
        header_has_blank = any(
            not (h or "").strip() for h in header)
        label_like = all(
            len(_digits(c or "")) < 5
            and ((header_has_blank and re.fullmatch(
                    r"(?:19|20)\d{2}", (c or "").strip()))
                 or not re.fullmatch(
                    r"[$€£]?\(?-?[\d,]+(?:\.\d+)?%?\)?",
                    (c or "").strip()))
            for c in row)
        # A non-year numeric header cell ("Payee,Bank Acct,1"
        # under a title row) is not label-like, yet the row is
        # still the real header when the data under its drop
        # column is account-shaped — that combination once
        # shipped the account clean under a blank rendered
        # header. The account may be embedded in the cell
        # ("Checking 987654321012"), not only the whole cell.
        # Later account-shaped values count as header evidence
        # when the candidate carries at least two header labels,
        # OR when the row-1 cell above its drop column matches
        # no policy pattern at all (blank title cell, or title
        # text): then column policy plainly does not apply to
        # that column. The label count alone was not enough —
        # "Operating Bank Account", "Bank Account (USD)", and
        # "Payee legal name" are policy-bearing headers whose
        # extra words fall outside the fixed label vocabulary,
        # and each shipped its account clean under a numeric
        # header cell. A ledger row ("Bank account fee,Debit,
        # 10,") stays data either way: one label, and the cell
        # above its drop-shaped description is a real
        # classified header ("Description"), so an unrelated
        # later transaction in that column does not make it a
        # displaced header.
        drop_cols = [i for i, c in enumerate(row)
                     if normalize_header(c) in drops - head_drops]
        header_labels = sum(
            1 for c in row
            if _is_header_label(c, state.policy))
        unclassified_drop_header = any(
            i >= len(header)
            or _header_signals([header[i]], state.policy)[0] == 0
            for i in drop_cols)
        account_under_drop = (
            (header_labels >= 2 or unclassified_drop_header)
            and any(
                i < len(later)
                and any(len(_digits(m.group())) >= 8
                        for m in ACCOUNT_RUN_RE.finditer(
                            later[i] or ""))
                for later in body[idx - 1:] for i in drop_cols))
        # Account-shaped data under a candidate drop header is
        # not evidence enough on its own: a valid ledger
        # ("Description,Type,Value" over "Bank Account,Debit,10"
        # over "98765432,Debit,20") has two header labels in its
        # first data row and a numeric description later, and
        # once stopped as a suspected title row. Require
        # independent evidence that row 1 is a title, not the
        # header: a blank/unclassified row-1 cell over the
        # candidate, or candidate cells that do not fit row 1's
        # typed headers — a title row whose cells match policy
        # words ("Amount,Date,Total" over "Payee,Bank Acct,1")
        # puts text under Amount/Date, while the ledger row
        # fits Description/Type/Value. The label-like path
        # still needs a blank or a signal lead, so a real
        # header over ordinary data rows does not stop.
        def _typed_mismatch(i, cell):
            if i >= len(header) or not cell:
                return False
            h = normalize_header(header[i])
            if re.search(r"\b(amount|balance|debit|credit|total|"
                         r"value|price|cost|quantity|qty|count|"
                         r"rate)\b", h):
                return not re.fullmatch(
                    r"[$€£]?\(?-?[\d,]+(?:\.\d+)?%?\)?", cell)
            if re.search(r"\bdate\b", h):
                return not (
                    DATE_SHAPE_RE.match(cell)
                    or re.fullmatch(r"(?:19|20)\d{2}", cell)
                    or re.search(r"\b(jan|feb|mar|apr|may|jun|jul|"
                                 r"aug|sep|oct|nov|dec)", cell,
                                 re.I))
            return False

        title_evidence = (
            unclassified_drop_header
            or any(i < len(header)
                   and not (header[i] or "").strip()
                   and (c or "").strip()
                   for i, c in enumerate(row))
            or any(_typed_mismatch(i, (c or "").strip())
                   for i, c in enumerate(row)))
        # Equal signal counts do not dismiss a later sensitive
        # header: counting account-value headers as evidence
        # ("Checking Account (SEK),Description" = 2) once let
        # "Payee,SSN" (= 2) pass as data and shipped the SSN
        # under Description. A genuine qualified header stays
        # accepted because its data rows are not label-like
        # header rows / carry no title evidence, not because
        # its signal count wins a tie. The one tie that is
        # data, not a displaced header: every new drop header
        # is account-family and sits under an already
        # value-checked account column ("Account,Description"
        # over "Bank Account,Debit" is a ledger row naming
        # the account; numbers under it mask either way). A
        # sensitive header displaced into an unprotected
        # column (SSN under Description) still stops, and so
        # does a placeholder header displaced the same way
        # ("Bank Account,Employee" under "Account,
        # Description" once shipped the employee names raw:
        # the drop column was protected, the PERSON column
        # was not).
        # A placeholder-pattern match alone is not header
        # evidence: "Employee benefits" is a ledger
        # description, not a displaced "Employee" header.
        # Require header-label shape (every remaining word
        # header vocabulary, or every word itself a
        # placeholder/drop label: "Employee Email").
        def _placeholder_header(cell):
            if classify_column(cell, state.policy)[0] != \
                    "placeholder":
                return False
            if _is_header_label(cell, state.policy):
                return True
            words = normalize_header(cell).split()
            return bool(words) and all(
                classify_column(w, state.policy)[0]
                in ("placeholder", "drop") for w in words)

        displaced_placeholder = any(
            _placeholder_header(c)
            and (i >= len(header)
                 or classify_column(header[i], state.policy)
                 != classify_column(c, state.policy))
            for i, c in enumerate(row))
        protected_drops = (
            bool(drop_cols) and not displaced_placeholder
            and all(
                i < len(header)
                and re.search(r"\b(account|acct)\b",
                              normalize_header(row[i]))
                and any(re.search(p,
                                  normalize_header(header[i]))
                        for p in state.policy.get(
                            "account_value_headers",
                            DEFAULT_POLICY[
                                "account_value_headers"]))
                for i in drop_cols))
        if (drops - head_drops and signals >= 2
                and ((account_under_drop and title_evidence)
                     or (label_like
                         and (header_has_blank
                              or signals > head_signals
                              or (signals == head_signals
                                  and not protected_drops))))):
            raise ValueError(
                f"{source}: row {idx} looks like the real header "
                f"({', '.join(c for c in row if c)}) under a "
                "title row — column policy would not apply. "
                "Remove title rows so the header is row 1 and "
                "re-run.")
    # Extra non-blank cells beyond the header width would be
    # silently discarded by the zip below; never drop data
    # silently. (Trailing blank cells carry nothing; short
    # rows pad.)
    for idx, row in enumerate(body, start=2):
        if len(row) > len(header) and any(
                (c or "").strip() for c in row[len(header):]):
            raise ValueError(
                f"{source}: row {idx} has {len(row)} cells but "
                f"the header has {len(header)} — extra cells "
                "would be silently dropped. Fix the export "
                "(title rows / stray delimiters) and re-run.")
    actions = [classify_column(h, state.policy) for h in header]
    for h, (action, kind) in zip(header, actions):
        if action == "drop":
            state.dropped_columns.append(f"{source}: {h}")
            state.never_egress_found = True
        elif action == "placeholder":
            state.placeholder_columns.append(f"{source}: {h} -> {kind}_n")
        if re.search(r"amount|balance|debit|credit|total|revenue|"
                     r"expense|payroll|wage", normalize_header(h)):
            state.financial = True

    # Kept headers are packet metadata: redact them like any other
    # text (a header can itself be an email address or a name).
    kept_header = []
    presidio_text = []
    for h, (action, _) in zip(header, actions):
        if action == "drop":
            continue
        collect_near_misses(h, state, source)
        kept_header.append(redact_text(h, state, source))
        presidio_text.append(h)

    out_rows = []
    for row in body:
        row = row + [""] * (len(header) - len(row))
        cells = []
        for value, (action, kind), h in zip(row, actions, header):
            value = (value or "").strip()
            if action == "drop":
                continue
            # Placeholder columns skip this value check (it would
            # retain the name text); the placeholder branch below
            # runs the same account checks and masks whole.
            if value and action != "placeholder" and any(
                    re.search(p, normalize_header(h))
                    for p in state.policy.get(
                        "account_value_headers",
                        DEFAULT_POLICY["account_value_headers"])):
                # "Account" is kept for names (Payroll); an
                # account-number-shaped run anywhere in the cell
                # ("Checking 987654321012") masks anyway, keeping
                # the name text. Short ledger codes (10100) stay.
                # A grouped candidate the grammar cannot parse
                # ("98765/43210", "987,654,3210") masks whole --
                # never partially, leaving a "12/" fragment --
                # and flag-and-blocks as a near-miss, so the
                # packet cannot ship until a human resolves it
                # (allow-listing the exact span dismisses both
                # the flag and the mask on re-run).
                grouped_all = _grouped_account_matches(value)
                grouped = [m for m in grouped_all
                           if m.group() not in state.allow]
                # The grouped candidate masks whole (or,
                # allow-listed, stays whole), so no fragment of
                # it survives either way -- but the exemption
                # covers only its own span: an uncovered
                # account-shaped remainder of an overlapping
                # run ("12345678 12/34567890") masks separately.
                runs = _uncovered_account_runs(
                    value, [(g.start(), g.end())
                            for g in grouped_all])
                spans = sorted(
                    [(g.start(), g.end()) for g in grouped]
                    + runs)
                masked, pos = [], 0
                for span_start, span_end in spans:
                    if span_start < pos:
                        pos = max(pos, span_end)  # union mask
                        continue
                    masked.append(value[pos:span_start])
                    masked.append(state.mask("BANK_ACCOUNT"))
                    pos = span_end
                masked.append(value[pos:])
                masked = "".join(masked)
                for m in grouped:
                    digits = len(_digits(m.group()))
                    if not any(nm["span"] == m.group()
                               and nm["source"] == source
                               for nm in state.near_misses):
                        state.near_misses.append({
                            "tier": "N3" if digits == 7 else "N2",
                            "kind": "BANK_ACCOUNT",
                            "span": m.group(), "source": source,
                            # exact_spans has no header
                            # context: include the account
                            # runs this header identified, or
                            # a bare account beside the
                            # grouped candidate ("876543210987;
                            # 98765/43210") survives raw in
                            # report.md. Pass every span
                            # unfiltered: an exact identifier
                            # overlapping the candidate (an SSN
                            # sharing its last four digits,
                            # "123-45-6789/987654321012") must
                            # mask in the context too. The
                            # grouped candidate itself stays
                            # flagged in the span field.
                            "context": _sanitized_snippet(
                                value, m.start(), m.end(),
                                exact_spans(value) + runs)})
                if grouped or runs:
                    # Judge independent near-misses on the
                    # original cell (masking first shortens
                    # context distances); account spans are
                    # extra-taken so they neither flag nor
                    # land in a stored context.
                    collect_near_misses(value, state, source,
                                        extra_taken=spans)
                    state.bump("BANK_ACCOUNT")
                    state.never_egress_found = True
                    retained = redact_text(masked, state, source)
                    # The retained name text ("Unknown Person")
                    # still goes through the requested Presidio
                    # pass like any other kept cell.
                    presidio_text.append(retained)
                    cells.append(retained)
                    continue
            if action == "placeholder" and value:
                # A placeholder column under an account-value
                # header ("Checking Account (Holder Name)") can
                # carry "Alice Exampleton 987654321012": the
                # bare run has no account keyword for
                # never_egress_cls to catch, so placeholdering
                # would store the full number in vault.json and
                # report.md. Run the account checks first and
                # mask whole (name not retained); grouped
                # candidates flag-and-block as near-misses,
                # allow-listed spans stay exempt.
                if any(re.search(p, normalize_header(h))
                       for p in state.policy.get(
                           "account_value_headers",
                           DEFAULT_POLICY["account_value_headers"])):
                    grouped_all = _grouped_account_matches(value)
                    grouped = [m for m in grouped_all
                               if m.group() not in state.allow]
                    runs = _uncovered_account_runs(
                        value, [(g.start(), g.end())
                                for g in grouped_all])
                    if grouped or runs:
                        for m in grouped:
                            digits = len(_digits(m.group()))
                            if not any(nm["span"] == m.group()
                                       and nm["source"] == source
                                       for nm in state.near_misses):
                                state.near_misses.append({
                                    "tier": "N3" if digits == 7
                                            else "N2",
                                    "kind": "BANK_ACCOUNT",
                                    "span": m.group(),
                                    "source": source,
                                    # Same rule as the
                                    # value-checked path above:
                                    # account runs join every
                                    # exact span, unfiltered, in
                                    # the sanitizer; the grouped
                                    # candidate stays flagged.
                                    "context": _sanitized_snippet(
                                        value, m.start(), m.end(),
                                        exact_spans(value)
                                        + runs)})
                        # Masking whole must not swallow an
                        # independent near-miss elsewhere in
                        # the cell ("... 987654321012 SSN
                        # 123-45-67B9" once shipped clean, flag
                        # lost): collect on the original cell
                        # with the account spans extra-taken, so
                        # distances stay true and the number
                        # itself never lands in a flag context
                        # (overlapping spans union in the
                        # sanitizer, trailing digits included).
                        spans = sorted(
                            [(g.start(), g.end())
                             for g in grouped_all] + runs)
                        collect_near_misses(value, state, source,
                                            extra_taken=spans)
                        state.bump("BANK_ACCOUNT")
                        state.never_egress_found = True
                        cells.append(state.mask("BANK_ACCOUNT"))
                        continue
                cls = never_egress_cls(value)
                if cls:
                    # Same lost-flag rule: a valid identifier
                    # masking the cell does not dismiss an
                    # independent near-miss beside it.
                    _collect_near_misses_masked(value, state, source)
                    state.bump(cls)
                    state.never_egress_found = True
                    cells.append(state.mask(cls))
                    continue
                probe = State(state.deny, state.allow, state.policy)
                collect_near_misses(value, probe, source)
                if probe.near_misses:
                    state.near_misses.extend(probe.near_misses)
                    cells.append(state.mask("FLAGGED"))
                    continue
                resolved = resolve_deny(value, state)
                if resolved:
                    kind, canonical = resolved
                    state.bump(kind)
                    cells.append(state.placeholder(kind, value,
                                                   canonical))
                else:
                    state.bump(kind)
                    cells.append(state.placeholder(kind, value))
            else:
                collect_near_misses(value, state, source)
                if action == "keep" and value:
                    presidio_text.append(value)
                cells.append(redact_text(value, state, source))
        out_rows.append(cells)
    if use_presidio:
        # Requested NER runs on kept table content too — silently
        # skipping tables would leave memo/description cells
        # uninspected while the user believes they were checked.
        presidio_flag_pass("\n".join(presidio_text), state)

    def md_row(cells):
        return "| " + " | ".join(
            str(c).replace("|", "\\|").replace("\n", " ")
            for c in cells) + " |"
    lines = [md_row(kept_header),
             "|" + "---|" * len(kept_header)]
    lines += [md_row(r) for r in out_rows]
    return "\n".join(lines) + "\n"


def read_csv(path):
    text = read_text_strict(path)
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;")
    except csv.Error:
        dialect = csv.excel
    return list(csv.reader(io.StringIO(text), dialect))


# Built-in Excel number-format ids that are dates/times
# (ECMA-376 table): 14-22 date/time, 27-36 locale dates,
# 45-47 time/duration, 50/57 locale dates.
_XLSX_DATE_FMT_IDS = (set(range(14, 23)) | set(range(27, 37))
                      | {45, 46, 47, 50, 57})


def _xlsx_format_is_elapsed(fmt_id, custom):
    """Elapsed-time format ([h]:mm:ss and friends; built-in
    id 46): a duration, not a calendar date. Value 1.5 is
    36 hours, and converting it as a date serial once turned
    it into 1900-01-01 12:00:00, discarding the whole day."""
    if fmt_id == 46:
        return True
    code = custom.get(fmt_id)
    return bool(code and re.search(r"\[[hms]+\]", code, re.I))


def _xlsx_elapsed_to_hms(serial):
    """Elapsed-time serial (in days) -> "H:MM:SS" with total
    hours, or None for a negative serial (raw number kept)."""
    if serial < 0:
        return None
    seconds = round(serial * 86400)
    return (f"{seconds // 3600}:"
            f"{seconds % 3600 // 60:02d}:{seconds % 60:02d}")


def _xlsx_format_is_date(fmt_id, custom):
    if _xlsx_format_is_elapsed(fmt_id, custom):
        return False
    if fmt_id in _XLSX_DATE_FMT_IDS:
        return True
    code = custom.get(fmt_id)
    if not code:
        return False
    # Strip quoted literals, backslash escapes, and bracketed
    # sections (colors, locales, currency) — what remains of a
    # date/time code is y/m/d/h/s tokens; a numeric code
    # ("#,##0", "0.00E+00", "[Red](#,##0)") has none.
    code = re.sub(r'"[^"]*"|\\.|\[[^\]]*\]', "", code)
    return bool(re.search(r"[ydhsm]", code, re.I))


def _xlsx_serial_to_iso(serial, date1904):
    """Excel date serial -> ISO date/datetime string, or None
    when the serial is outside the representable date range
    (the raw number is kept then — it is not a date)."""
    if serial < 0:
        return None
    days = int(serial)
    seconds = round((serial - days) * 86400)
    if seconds == 86400:
        days, seconds = days + 1, 0
    try:
        if date1904:
            day = date(1904, 1, 1) + timedelta(days=days)
        elif days == 0:
            day = None  # time-only serial in the 1900 system
        else:
            # 1900 system, including Excel's fictitious
            # 1900-02-29 at serial 60 (mapped to Feb 28);
            # serials after it shift back one day.
            offset = days if days < 60 else days - 1
            if days == 60:
                offset = 59
            day = date(1899, 12, 31) + timedelta(days=offset)
    except OverflowError:
        return None
    clock = (f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}"
             f":{seconds % 60:02d}")
    if day is None:
        return clock if seconds else None
    return f"{day.isoformat()} {clock}" if seconds \
        else day.isoformat()


def read_xlsx(path):
    """Stdlib XLSX: zip + XML. Returns {sheet_name: rows}.
    Date-formatted numeric cells convert from Excel serials to
    ISO dates (1900/1904 workbook date systems), so a date
    column reaches the packet as dates, not raw serials."""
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
        workbook_pr = workbook.find("m:workbookPr", ns)
        date1904 = workbook_pr is not None and \
            workbook_pr.get("date1904") in ("1", "true")
        # Style indexes whose number format is a date/time,
        # and those whose format is elapsed time (duration).
        date_styles = set()
        elapsed_styles = set()
        if "xl/styles.xml" in names:
            styles = ET.fromstring(zf.read("xl/styles.xml"))
            custom = {}
            num_fmts = styles.find("m:numFmts", ns)
            if num_fmts is not None:
                for fmt in num_fmts.findall("m:numFmt", ns):
                    custom[int(fmt.get("numFmtId"))] = \
                        fmt.get("formatCode", "")
            cell_xfs = styles.find("m:cellXfs", ns)
            if cell_xfs is not None:
                for i, xf in enumerate(
                        cell_xfs.findall("m:xf", ns)):
                    fmt_id = int(xf.get("numFmtId", "0"))
                    if _xlsx_format_is_elapsed(fmt_id, custom):
                        elapsed_styles.add(i)
                    elif _xlsx_format_is_date(fmt_id, custom):
                        date_styles.add(i)
        rels = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rel_map = {rel.get("Id"): rel.get("Target") for rel in rels}
        sheets = {}
        for sheet in workbook.iter(
                "{http://schemas.openxmlformats.org/spreadsheetml/"
                "2006/main}sheet"):
            target = rel_map[sheet.get(
                "{http://schemas.openxmlformats.org/officeDocument/"
                "2006/relationships}id")]
            if target.startswith("/"):
                # Package-absolute target: resolve from the root,
                # not from xl/ (xl/xl/worksheets/... does not exist).
                target = target.lstrip("/")
            elif not target.startswith("xl/"):
                target = "xl/" + target
            root = ET.fromstring(zf.read(target))
            rows = []
            for row_el in root.iter(
                    "{http://schemas.openxmlformats.org/spreadsheetml/"
                    "2006/main}row"):
                cells = {}
                next_col = 0
                for c in row_el.findall("m:c", ns):
                    ref = c.get("r", "")
                    col = 0
                    for ch in ref:
                        if ch.isalpha():
                            col = col * 26 + (ord(ch.upper()) - 64)
                        else:
                            break
                    # The r attribute is optional in the spec:
                    # a cell without it takes the next column
                    # in document order. Discarding it silently
                    # dropped whole rows once.
                    col = col - 1 if col else next_col
                    next_col = col + 1
                    t = c.get("t")
                    v = c.find("m:v", ns)
                    is_el = c.find("m:is", ns)
                    if (c.find("m:f", ns) is not None
                            and (v is None
                                 or (not v.text and t != "str"))
                            and is_el is None):
                        # Formula with no cached result (openpyxl
                        # writes an empty <v/>, not a missing one;
                        # t="str" legitimately returns ""):
                        # emitting a blank would silently drop
                        # the value.
                        raise ValueError(
                            f"{path.name}: cell {ref or '?'} is a "
                            "formula with no cached result — "
                            "recalculation is needed before its "
                            "value can be read. Re-export from a "
                            "spreadsheet app that recalculates, "
                            "then re-run.")
                    if t == "s" and v is not None:
                        value = shared[int(v.text)]
                    elif is_el is not None:
                        # Rich inline strings split text across runs;
                        # collect every descendant text run, as the
                        # shared-string reader does.
                        value = "".join(
                            x.text or "" for x in is_el.iter(
                                "{http://schemas.openxmlformats.org/"
                                "spreadsheetml/2006/main}t"))
                    elif v is not None:
                        value = v.text or ""
                        if t in (None, "n") and re.fullmatch(
                                r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)"
                                r"[eE][+-]?\d+",
                                value.strip()):
                            # A numeric cell in scientific
                            # notation ("3.78282246310005E14")
                            # is the same number as its plain
                            # form (a Luhn-valid card), but no
                            # recognizer or lint expands it, so
                            # it shipped clean. Expand losslessly
                            # before recognition (and before the
                            # date/duration checks below, which
                            # judge the expanded value); an
                            # exponent too large to expand
                            # safely stops instead of guessing.
                            try:
                                dec = Decimal(value.strip())
                            except InvalidOperation:
                                dec = None
                            if dec is None or abs(
                                    dec.as_tuple().exponent) > 1000 \
                                    or (dec and abs(
                                        dec.adjusted()) > 1000):
                                raise ValueError(
                                    f"{path.name}: cell "
                                    f"{ref or '?'} has an "
                                    "unsupported numeric "
                                    "representation — re-export "
                                    "with plain decimal values, "
                                    "then re-run.")
                            # format(..., "f") is exact;
                            # normalize() would round past the
                            # 28-digit decimal context.
                            value = format(dec, "f")
                        if t in (None, "n") and value and \
                                c.get("s", "").isdigit() and \
                                int(c.get("s")) in \
                                date_styles | elapsed_styles:
                            try:
                                serial = float(value)
                            except ValueError:
                                serial = None
                            # Never convert a raw value that is
                            # itself a never-egress identifier
                            # (a valid ABA number misformatted
                            # as elapsed time): the conversion
                            # is reversible, so the identifier
                            # would reach the packet encoded
                            # instead of masked. Account-shaped
                            # magnitudes (>= 8 digits, no
                            # plausible duration or date serial)
                            # stay raw for the same reason, so
                            # downstream recognition sees them.
                            if serial is not None and \
                                    never_egress_cls(value) \
                                    is None and \
                                    serial < 10_000_000:
                                converted = (
                                    _xlsx_elapsed_to_hms(serial)
                                    if int(c.get("s"))
                                    in elapsed_styles else
                                    _xlsx_serial_to_iso(
                                        serial, date1904))
                                if converted is not None:
                                    value = converted
                    else:
                        value = ""
                    cells[col] = value
                width = max(cells) + 1 if cells else 0
                rows.append([cells.get(i, "") for i in range(width)])
            sheets[sheet.get("name", "Sheet")] = rows
        return sheets


def _pdf_name_decode(raw):
    """PDF name bytes with #xx hex escapes decoded."""
    return re.sub(rb"#([0-9A-Fa-f]{2})",
                  lambda m: bytes([int(m.group(1), 16)]), raw)


def _pdf_stream_info(data, stream_start, lex_start=0):
    """(filters, is_non_text) from the stream's outer dictionary,
    lexed with dict-depth/string/comment awareness so nested
    dicts, strings, or comments cannot spoof classification or
    hide /Filter. Returns None when the dictionary cannot be
    located/parsed — caller stops rather than guessing."""
    win = lex_start  # verified boundary: prev stream end
    # Collect object heads outside strings/comments in one lex
    # pass, so fake heads embedded in either cannot spoof
    # classification (and candidate count stays real).
    heads = []
    i = win
    while i < stream_start:
        c = data[i]
        if c == 37:
            ends = [x for x in (data.find(b"\n", i),
                                data.find(b"\r", i))
                    if x != -1 and x < stream_start]
            i = stream_start if not ends else min(ends) + 1
            continue
        if c == 40:
            end = _pdf_literal_end(data, i)
            i = stream_start if end is None else end
            continue
        m = (re.compile(rb"[0-9]+\s+[0-9]+\s+obj\b")
             .match(data, i, stream_start)
             if data[i] in b"0123456789" else None)
        if m and (i == 0 or data[i - 1] in b" \t\r\n\x00\x0c"):
            heads.append(i)
            i = m.end()
            continue
        i += 1
    for head_start in heads:
        if stream_start - head_start > 65536:
            continue
        info = _pdf_parse_stream_dict(
            data[head_start:stream_start])
        if info is not None:
            hdr = bytearray(data[:8192])
            j = 0
            while j < len(hdr):
                if hdr[j] == 37:
                    ends = [x for x in (hdr.find(b"\n", j),
                                        hdr.find(b"\r", j))
                            if x != -1]
                    e = len(hdr) if not ends else min(ends)
                    hdr[j:e] = b" " * (e - j)
                    j = e
                elif hdr[j] == 40:
                    e = _pdf_literal_end(bytes(hdr), j)
                    e = len(hdr) if e is None else e
                    hdr[j:e] = b" " * (e - j)
                    j = e
                else:
                    j += 1
            hint = None
            dstart = hdr.find(b"<<")
            if dstart != -1:
                depth, j = 0, dstart
                while j < len(hdr) - 1:
                    if hdr[j:j + 2] == b"<<":
                        depth += 1
                        j += 2
                        continue
                    if hdr[j:j + 2] == b">>":
                        depth -= 1
                        j += 2
                        if depth == 0:
                            break
                        continue
                    j += 1
                first_dict = bytes(hdr[dstart:j])
                if re.search(rb"/Linearized\s+[0-9]",
                             first_dict):
                    hint = re.search(
                        rb"/H\s*\[\s*([0-9]+)\s+[0-9]+\s*\]",
                        first_dict)
            if hint and int(hint.group(1)) == head_start:
                return info[0], True, info[2], False
            return info
    return None


def _pdf_parse_stream_dict(seg):
    # Find the dictionary, skipping comments and strings.
    i, n = 0, len(seg)
    start = None
    while i < n:
        if seg[i] == 37:
            ends = [x for x in (seg.find(b"\n", i),
                                seg.find(b"\r", i)) if x != -1]
            i = n if not ends else min(ends) + 1
            continue
        if seg[i] == 40:
            end = _pdf_literal_end(seg, i)
            if end is None:
                return None
            i = end
            continue
        if seg[i:i + 2] == b"<<":
            start = i
            break
        i += 1
    if start is None:
        return None
    pairs = {}
    i, n, depth = start, len(seg), 0
    key = None
    while i < n:
        if seg[i:i + 2] == b"<<":
            if depth == 1 and key is not None:
                if key in pairs:
                    return None
                pairs[key] = b"dict"
                key = None
            depth += 1
            i += 2
            continue
        if seg[i:i + 2] == b">>":
            depth -= 1
            i += 2
            if depth == 0:
                break
            continue
        c = seg[i]
        if c == 37:  # comment
            nl = seg.find(b"\n", i)
            cr = seg.find(b"\r", i)
            ends = [x for x in (nl, cr) if x != -1]
            i = n if not ends else min(ends) + 1
            continue
        if c == 40:  # literal string: skip balanced
            end = _pdf_literal_end(seg, i)
            if end is None:
                return None
            if depth == 1 and key is not None:
                if key in pairs:
                    return None
                pairs[key] = b"string"
                key = None
            i = end
            continue
        if depth == 1 and c == 60 and seg[i:i + 2] != b"<<":
            end = seg.find(b">", i)
            if end == -1:
                return None
            if key is not None:
                if key in pairs:
                    return None
                pairs[key] = b"string"
                key = None
            i = end + 1
            continue
        if depth == 1 and c == 47:  # /Name at outer level
            j = i + 1
            while j < n and seg[j] not in b" \t\r\n\x00\x0c()<>[]{}/%":
                j += 1
            name = _pdf_name_decode(seg[i + 1:j])
            if key is None:
                if name in pairs:
                    return None  # duplicate key: ambiguous dict
                key = name
            else:
                pairs[key] = b"/" + name
                key = None
            i = j
            continue
        if depth == 1 and c == 91:  # array value, balanced
            j, adepth = i, 0
            while j < n:
                if seg[j] == 37:
                    ends = [x for x in (seg.find(b"\n", j),
                                        seg.find(b"\r", j))
                            if x != -1]
                    j = n if not ends else min(ends) + 1
                    continue
                if seg[j] == 40:
                    e2 = _pdf_literal_end(seg, j)
                    if e2 is None:
                        return None
                    j = e2
                    continue
                if seg[j] == 91:
                    adepth += 1
                elif seg[j] == 93:
                    adepth -= 1
                    if adepth == 0:
                        break
                j += 1
            if j >= n:
                return None
            if key is not None:
                if key in pairs:
                    return None
                pairs[key] = seg[i:j + 1]
                key = None
            i = j + 1
            continue
        if depth == 1 and (c in b"0123456789" or c in b"+-."):
            m = re.match(rb"[+-]?[0-9]*\.?[0-9]+"
                         rb"(\s+[0-9]+\s+R)?", seg[i:])
            if m:
                if key is not None:
                    if key in pairs:
                        return None
                    pairs[key] = (b"ref" if m.group(1)
                                  else m.group(0))
                    key = None
                i += m.end()
                continue
        if depth == 1 and key is not None:
            m = re.match(rb"(?:true|false|null)\b", seg[i:])
            if m:
                if key in pairs:
                    return None
                pairs[key] = m.group(0)
                key = None
                i += m.end()
                continue
        i += 1
    if depth != 0:
        return None
    rest = re.sub(rb"%[^\r\n]*(?:\r\n|\r|\n)", b"",
                  seg[i:]).strip()
    if rest not in (b"", b"stream"):
        return None  # dict does not end at this stream
    filters = []
    fv = pairs.get(b"Filter")
    if fv is not None:
        if fv == b"ref":
            return None  # indirect filter: cannot verify decoding
        if fv.startswith(b"["):
            inner = re.sub(rb"%[^\r\n]*", b"", fv[1:-1]).strip()
            names = re.findall(rb"/([^\s/\[\]<>]+)", inner)
            rest = re.sub(rb"/[^\s/\[\]<>]+", b"", inner).strip()
            if rest:
                return None
            filters = [_pdf_name_decode(x) for x in names]
        elif fv.startswith(b"/"):
            filters = [fv[1:]]
        else:
            return None
    # /Length1 (embedded font program) and /Alternate (ICC
    # profile) are only hints, not proof: either key alone on a
    # content/Form stream once suppressed shown text without
    # inspection. An explicit /Subtype /Form is content and is
    # never skipped for these keys; without a definitive
    # non-text type the stream is ambiguous and the caller
    # inspects the decoded payload before skipping it.
    if pairs.get(b"Subtype") == b"/Form":
        non_text, ambiguous = False, False
    else:
        non_text = (
            pairs.get(b"Subtype") == b"/Image"
            or pairs.get(b"Type") in (b"/XRef", b"/ObjStm",
                                      b"/Metadata",
                                      b"/EmbeddedFile",
                                      b"/CMap")
            or pairs.get(b"Subtype") in (b"/XML", b"/Type1C",
                                         b"/CIDFontType0C",
                                         b"/OpenType")
            or pairs.get(b"Type") in (b"/Halftone", b"/Sound")
            or b"FunctionType" in pairs)
        ambiguous = (not non_text
                     and (b"Length1" in pairs
                          or b"Alternate" in pairs))
    length = pairs.get(b"Length")
    return filters, non_text, length, ambiguous


def _pdf_has_text_ops(raw):
    """Shown-text operators / marked-content alternate text in
    a decoded stream payload: a string or TJ array operand
    followed by Tj/TJ/'/", or an /Alt /ActualText name. Used
    to tell a genuine font/ICC payload from a content stream
    wearing /Length1 or /Alternate keys."""
    if re.search(rb"(?:\)|\]|>)\s*(?:Tj|TJ)(?![A-Za-z])"
                 rb"|\)\s*['\"]", raw):
        return True
    return any(_pdf_name_decode(x) in (b"Alt", b"ActualText")
               for x in re.findall(rb"/([^\s/<>[\](){}%]+)",
                                   raw))


def _pdf_identifier_values(text):
    """Normalised identifier values recognizers would redact
    or flag in text (exact spans plus label-attached shapes,
    valid or near-miss)."""
    spans = exact_spans(text) + [
        (start, end) for _cls, _valid, _tier, start, end
        in label_attached_matches(text)]
    return {re.sub(r"[^0-9A-Za-z@.]", "", text[s:e]).lower()
            for s, e in spans}


def _pdf_join_operands(texts):
    """Join shown-text operands with newlines, except where
    that separation would split an identifier across operands
    ("SSN 123-4" Tj "5-6789" Tj once shipped the SSN raw: a
    bare newline is not an identifier separator). Positioning
    between Tj operands is not tracked, so a boundary is only
    tightened when a space- or empty-joined variant reveals
    an identifier crossing that boundary which the newline
    form misses — unrelated records keep their newline (deny
    names still match across it as whitespace), and amounts
    ending one record are not merged into the next."""
    texts = [t for t in texts if t.strip()]
    if not texts:
        return ""
    result = texts[0]
    for idx in range(1, len(texts)):
        nxt = texts[idx]
        sep = "\n"
        prev_char, next_char = result[-1:], nxt[:1]
        # Cheap prefilter: a crossing identifier needs tight
        # boundary characters and a digit/@ near the boundary
        # on the left, a digit/@/. on the right. Word-to-word
        # boundaries (names, prose) never pay for the check.
        if (prev_char.isalnum() or prev_char in "@._-") and \
                (next_char.isalnum() or next_char in "@._-") and \
                re.search(r"[0-9@]", result[-24:]) and \
                re.search(r"[0-9@.]", nxt[:24]):
            left = result[-64:]
            # Right contexts join following operands one at a
            # time so an identifier split over three or more
            # operands is recognised at its first boundary
            # (each later boundary is then tightened in turn),
            # without fusing the word operand after the final
            # fragment onto the identifier and hiding it.
            rights, joined = [], ""
            for following in texts[idx:idx + 8]:
                joined += following
                rights.append(joined[:64])
                if len(joined) >= 64:
                    break
            baselines = [_pdf_identifier_values(
                left + "\n" + right) for right in rights]
            for candidate in (" ", ""):
                for right, baseline in zip(rights, baselines):
                    variant = left + candidate + right
                    spans = exact_spans(variant) + [
                        (s, e) for _c, _v, _t, s, e
                        in label_attached_matches(variant)]
                    crossing = {
                        re.sub(r"[^0-9A-Za-z@.]", "",
                               variant[s:e]).lower()
                        for s, e in spans
                        if s < len(left)
                        and e > len(left) + len(candidate)}
                    if crossing - baseline:
                        sep = candidate
                        break
                if sep != "\n":
                    break
        result += sep + nxt
    return result


def read_pdf_text(path):
    """Minimal stdlib text-layer extraction (FlateDecode + Tj/TJ).
    Returns text, or None if no text layer (scanned) -> caller stops."""
    data = path.read_bytes()
    if not data.startswith(b"%PDF"):
        raise ValueError(f"{path.name}: not a PDF")
    texts = []
    prev_end = 0
    # Stream extents come from verified /Length, not a regex
    # up to "endstream": the regex required a newline before
    # endstream, so a final stream ending "\r"-only or with no
    # line ending was silently dropped (indirect-/Length
    # streams included, which must stop), and an embedded
    # "endstream" in a payload could swallow following
    # content. Every stream keyword outside a consumed payload
    # is visited; its payload is the /Length bytes after the
    # stream EOL, and an endstream must follow within the
    # historical ±2-byte generator tolerance.
    while True:
        m = re.search(rb"(?<!end)stream(?:\r\n|\r|\n)",
                      data[prev_end:])
        if m is None:
            break
        stream_start = prev_end + m.start()
        payload_start = prev_end + m.end()
        info = _pdf_stream_info(data, stream_start, prev_end)
        if info is None:
            raise ValueError(
                f"{path.name}: PDF stream dictionary cannot "
                "be parsed — extraction could be incomplete, "
                "stopping instead of guessing")
        filters, non_text, length, ambiguous = info
        if length is None or length == b"ref" \
                or not length.isdigit():
            raise ValueError(
                f"{path.name}: PDF stream /Length is missing "
                "or indirect — extent cannot be verified, "
                "stopping instead of guessing")
        raw = None
        for extent in (int(length), int(length) - 1,
                       int(length) + 1, int(length) - 2,
                       int(length) + 2):
            if extent < 0:
                continue
            end = payload_start + extent
            tail = re.match(rb"(?:\r\n|\r|\n)?endstream",
                            data[end:end + 12])
            if tail:
                raw = data[payload_start:end]
                prev_end = end + tail.end()
                break
        if raw is None:
            raise ValueError(
                f"{path.name}: PDF stream extent does not "
                "match /Length — extraction could be "
                "incomplete, stopping instead of guessing")
        if non_text:
            continue  # image/font/metadata/xref: no shown text
        if filters == [b"FlateDecode"]:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raise ValueError(
                    f"{path.name}: a FlateDecode stream failed to "
                    "decompress — extraction would be incomplete, "
                    "stopping instead of guessing")
        elif filters:
            # Any other filter, alone or chained with FlateDecode
            # (e.g. [/FlateDecode /ASCII85Decode]), means we
            # cannot fully decode the stream; decompressing one
            # layer and reading the rest as content silently
            # drops text.
            raise ValueError(
                f"{path.name}: unsupported PDF stream filter "
                f"{filters[0].decode()} — extraction could be "
                "incomplete, stopping instead of guessing")
        elif ambiguous:
            # Unfiltered /Length1 or /Alternate stream: shown
            # text in the payload means content wearing font/
            # ICC keys — extract it. No text operators means a
            # genuine binary font/ICC payload — skip it. A
            # payload that is really zlib despite no declared
            # filter is inspected decompressed, so compression
            # cannot hide the operators either.
            if not _pdf_has_text_ops(raw):
                try:
                    decoded = zlib.decompress(raw)
                except zlib.error:
                    continue  # genuine binary font/ICC stream
                if not _pdf_has_text_ops(decoded):
                    continue
                raw = decoded
        elif not (b"Tj" in raw or b"TJ" in raw or b"BT" in raw):
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raise ValueError(
                    f"{path.name}: an unfiltered PDF stream is "
                    "neither readable text nor a known non-text "
                    "payload — extraction could be incomplete, "
                    "stopping instead of guessing")
        if ambiguous and not _pdf_has_text_ops(raw):
            continue  # decoded font/ICC payload, no shown text
        # Literal and hexadecimal strings in Tj / TJ operators,
        # scanned token by token. A regex operand pattern cannot
        # match a literal containing balanced unescaped
        # parentheses — valid, common PDF ("Total (net)
        # revenue…") — and silently dropped that text while
        # other paragraphs cleared the length floor. The scanner
        # balances parentheses (escapes honoured) and fails
        # closed on a text operator whose operand it could not
        # consume, rather than shipping incomplete text.
        head = raw[:2048].lstrip()
        if ((head.startswith(b"/CIDInit")
                and b"findresource" in head
                and b"begincmap" in head) or (
                head.startswith(b"begincmap")
                and b"endcmap" in raw)) and not re.search(
                rb"\b(?:Tj|TJ)\b|['\"]", raw) and not any(
                _pdf_name_decode(x) in (b"Alt", b"ActualText")
                for x in re.findall(rb"/([^\s/<>\[\](){}%]+)",
                                    raw)):
            continue  # typeless ToUnicode CMap
        texts.extend(_pdf_text_operands(raw, path.name))
    text = _pdf_join_operands(texts)
    return text if len(text.strip()) >= 20 else None


def _pdf_literal_end(raw, i):
    """Index just past the literal string starting at raw[i]=='(',
    balancing unescaped nested parentheses; None if unterminated."""
    depth = 0
    while i < len(raw):
        c = raw[i]
        if c == 92:  # backslash escapes the next byte
            i += 2
            continue
        if c == 40:
            depth += 1
        elif c == 41:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _pdf_tj_text(parts):
    """Join TJ parts [(text, adjustment-before), ...]. A large
    negative adjustment is a word gap (a space is ~250-333
    thousandths of an em; kerning adjustments are far smaller,
    so -100 separates the two) and becomes a space. A
    letter<->digit part boundary also becomes a space whatever
    the adjustment: label/value and value/word parts
    ("SSN"|"123-45-6789", "123-45-6789"|"paid") must not fuse
    into a token recognizer boundaries reject. Everything else
    joins empty, so identifiers and words split across parts
    at kerning adjustments stay whole."""
    if not parts:
        return ""
    out = parts[0][0]
    for text, adjustment in parts[1:]:
        prev_char, next_char = out[-1:], text[:1]
        if prev_char and next_char \
                and not prev_char.isspace() \
                and not next_char.isspace() and (
                (adjustment is not None and adjustment <= -100)
                or (prev_char.isalpha() and next_char.isdigit())
                or (prev_char.isdigit() and next_char.isalpha())):
            out += " "
        out += text
    return out


def _pdf_text_operands(raw, name):
    """Text shown by Tj / ' / \" / TJ operators in one content
    stream, plus /Alt and /ActualText marked-content strings
    (what copy/accessibility extraction yields). Raises on a
    text operator with no consumable operand, or a string
    operand overwritten unconsumed — extraction would be
    incomplete either way."""
    def fail(what):
        raise ValueError(
            f"{name}: {what} — extraction would be incomplete, "
            "stopping instead of guessing")

    out = []
    i, n = 0, len(raw)
    pending = None
    dict_depth = 0
    last_name = None
    prev_operand = None  # 'name' | 'dict' | 'other'

    def set_pending(value):
        nonlocal pending
        if pending == []:
            pending = None  # dash/empty array, not text
        if pending is not None:
            fail("PDF text operand overwritten before use")
        pending = value

    while i < n:
        c = raw[i]
        prev_ok = i == 0 or raw[i - 1] in b" \t\r\n\x00\x0c()<>[]{}/%"
        if c == 37:  # comment to end of line (CR or LF)
            ends = [x for x in (raw.find(b"\n", i),
                                raw.find(b"\r", i)) if x != -1]
            i = n if not ends else min(ends) + 1
        elif raw[i:i + 2] == b"<<":
            dict_depth += 1
            i += 2
        elif raw[i:i + 2] == b">>":
            dict_depth = max(0, dict_depth - 1)
            last_name = None
            if dict_depth == 0:
                prev_operand = 'dict'
            i += 2
        elif c == 47:  # /Name token
            j = i + 1
            while j < n and raw[j] not in b" \t\r\n\x00\x0c()<>[]{}/%":
                j += 1
            last_name = _pdf_name_decode(raw[i + 1:j])
            if not dict_depth:
                prev_operand = 'name'
            i = j
        elif c == 40:  # literal string
            end = _pdf_literal_end(raw, i)
            if end is None:
                fail("unterminated PDF literal string")
            value = _pdf_string(raw[i:end])
            if dict_depth:
                if last_name in (b"Alt", b"ActualText"):
                    out.append(value)
            else:
                set_pending(value)
            last_name = None
            i = end
        elif c == 60:  # hex string
            end = raw.find(b">", i)
            if end == -1:
                fail("unterminated PDF hex string")
            body = raw[i + 1:end]
            if not re.fullmatch(rb"[0-9A-Fa-f\s]*", body):
                fail("PDF hex string with non-hex content")
            value = _pdf_string(raw[i:end + 1])
            if dict_depth:
                if last_name in (b"Alt", b"ActualText"):
                    out.append(value)
            else:
                set_pending(value)
            last_name = None
            i = end + 1
        elif c == 91 and not dict_depth:  # TJ array
            # Parts carry the positioning adjustment before
            # them: TJ numbers (thousandths of an em, subtracted
            # from the advance) are how generators encode word
            # gaps, and ignoring them joined
            # [(SSN)-250(123-45-6789)-250(paid)]TJ into
            # "SSN123-45-6789paid", which no recognizer masks.
            parts = []  # (text, adjustment before it or None)
            adjustment = 0.0
            i += 1
            while i < n and raw[i] != 93:
                if raw[i] == 40:
                    end = _pdf_literal_end(raw, i)
                    if end is None:
                        fail("unterminated PDF literal string")
                    parts.append((_pdf_string(raw[i:end]),
                                  adjustment if parts else None))
                    adjustment = 0.0
                    i = end
                elif raw[i] == 60 and raw[i:i + 2] != b"<<":
                    end = raw.find(b">", i)
                    if end == -1:
                        fail("unterminated PDF hex string")
                    if not re.fullmatch(rb"[0-9A-Fa-f\s]*",
                                        raw[i + 1:end]):
                        fail("PDF hex string with non-hex content")
                    parts.append((_pdf_string(raw[i:end + 1]),
                                  adjustment if parts else None))
                    adjustment = 0.0
                    i = end + 1
                elif raw[i] == 37:
                    ends = [x for x in (raw.find(b"\n", i),
                                        raw.find(b"\r", i))
                            if x != -1]
                    i = n if not ends else min(ends) + 1
                elif raw[i] in b"0123456789+-.":
                    m = re.match(rb"[+-]?[0-9]*\.?[0-9]+",
                                 raw[i:])
                    if m:
                        adjustment += float(m.group())
                        i += m.end()
                    else:
                        i += 1
                else:
                    i += 1
            if i >= n:
                fail("unterminated PDF TJ array")
            i += 1
            set_pending(parts)
        elif c in b"0123456789+-." and prev_ok:
            m = re.match(rb"[+-]?[0-9]*\.?[0-9]+", raw[i:])
            if dict_depth and last_name in (b"Alt",
                                            b"ActualText"):
                fail("indirect PDF /Alt or /ActualText "
                     "reference cannot be extracted")
            if not dict_depth:
                prev_operand = 'other'
            i += m.end() if m else 1
        elif prev_ok and not dict_depth and (
                raw[i:i + 3] == b"BDC"
                or raw[i:i + 2] == b"DP") and (
                i + (3 if raw[i:i + 3] == b"BDC" else 2) >= n
                or raw[i + (3 if raw[i:i + 3] == b"BDC" else 2)]
                in b" \t\r\n\x00\x0c()<>[]{}/%"):
            if prev_operand == 'name':
                fail("PDF marked-content property-list "
                     "reference cannot be extracted")
            prev_operand = None
            i += 3 if raw[i:i + 3] == b"BDC" else 2
        elif prev_ok and raw[i:i + 2] == b"BI" and (
                i + 2 >= n or raw[i + 2] in b" \t\r\n\x00\x0c/"):
            # Inline image: skip BI … ID <binary> EI.
            idm = re.search(rb"\bID[ \t\r\n\x00\x0c]", raw[i:])
            if idm is None:
                fail("unterminated PDF inline image")
            start = i + idm.end()
            eim = re.search(rb"[ \t\r\n\x00\x0c]EI(?=[ \t\r\n\x00\x0c]|$)",
                            raw[start:])
            if eim is None:
                fail("unterminated PDF inline image")
            if pending not in (None, []):
                fail("PDF text operand overwritten "
                     "before use")
            i = start + eim.end()
        elif prev_ok and not dict_depth and raw[i:i + 2] in (
                b"Tj", b"TJ") and (
                i + 2 >= n or raw[i + 2] in b" \t\r\n\x00\x0c()<>[]{}/%"):
            op = raw[i:i + 2]
            if op == b"Tj" and isinstance(pending, str):
                out.append(pending)
            elif op == b"TJ" and isinstance(pending, list):
                out.append(_pdf_tj_text(pending))
            else:
                fail(f"PDF {op.decode()} operator without a "
                     "readable text operand")
            pending = None
            i += 2
        elif prev_ok and not dict_depth and c in (39, 34):
            if not isinstance(pending, str):
                fail("PDF show-text operator without a readable "
                     "text operand")
            out.append(pending)
            pending = None
            i += 1
        else:
            i += 1
    if pending not in (None, []):
        fail("PDF text operand never shown by an operator")
    return out


def _pdf_decode(data):
    """Bytes of one PDF string -> text. PDF strings are
    PDFDocEncoding (approximated as Latin-1) or UTF-16BE with a
    BOM; UTF-16BE without a BOM also occurs. Decoding UTF-16
    bytes as Latin-1 leaves NULs interleaved and every
    recognizer blind ("123-45-6789" once reached the packet
    NUL-separated), so: honour BOMs, detect NUL-alternating
    UTF-16, and stop on any other NUL-bearing string rather
    than guessing at an unsupported encoding."""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        codec = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        codec = "utf-16"
    elif b"\x00" in data:
        codec = None
        if len(data) % 2 == 0 and len(data) >= 4:
            even, odd = data[0::2], data[1::2]
            even_nul = even.count(0) / len(even)
            odd_nul = odd.count(0) / len(odd)
            if even_nul >= 0.8 and odd_nul <= 0.2:
                codec = "utf-16-be"
            elif odd_nul >= 0.8 and even_nul <= 0.2:
                codec = "utf-16-le"
        if codec is None:
            raise ValueError(
                "PDF string contains NUL bytes in an unsupported "
                "encoding — extraction would be unreliable, "
                "stopping instead of guessing. Export text/CSV "
                "from the source system instead.")
    else:
        return data.decode("latin-1", errors="replace")
    try:
        text = data.decode(codec)
    except UnicodeDecodeError:
        raise ValueError(
            f"PDF string cannot decode as {codec} — extraction "
            "would be unreliable, stopping instead of guessing. "
            "Export text/CSV from the source system instead.")
    if "\x00" in text:
        raise ValueError(
            "PDF string still contains NUL characters after "
            f"{codec} decoding — stopping instead of guessing. "
            "Export text/CSV from the source system instead.")
    return text


def _pdf_string(raw):
    """Decode one PDF string operand: <hex> or (literal)."""
    if raw.startswith(b"<"):
        digits = re.sub(rb"\s+", b"", raw[1:-1])
        if len(digits) % 2:
            digits += b"0"
        return _pdf_decode(bytes.fromhex(digits.decode("ascii")))
    return _pdf_unescape(raw)


def _pdf_unescape(raw):
    s = raw[1:raw.rfind(b")")] if b")" in raw else raw
    out = bytearray()
    i = 0
    escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9,
               ord("b"): 8, ord("f"): 12, ord("("): 40,
               ord(")"): 41, ord("\\"): 92}
    while i < len(s):
        c = s[i]
        if c != 92 or i + 1 >= len(s):  # not a backslash escape
            out.append(c)
            i += 1
            continue
        nxt = s[i + 1]
        if 48 <= nxt <= 55:  # octal escape, up to 3 digits
            j = i + 1
            while j < len(s) and j < i + 4 and 48 <= s[j] <= 55:
                j += 1
            out.append(int(s[i + 1:j], 8) & 0xFF)
            i = j
        elif nxt in (10, 13):  # line continuation
            i += 2
            if nxt == 13 and i < len(s) and s[i] == 10:
                i += 1
        else:
            out.append(escapes.get(nxt, nxt))
            i += 2
    return _pdf_decode(bytes(out))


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
    results = engine.analyze(text=text, language="en")
    state.presidio_ran = True
    for r in results:
        state.presidio_flags.append(
            f"{r.entity_type} score={r.score:.2f} "
            f"span={text[r.start:r.end]!r}")


# ---------------------------------------------------------------- pipeline

def process_file(path, state, use_presidio=False, source=None):
    # source is the redacted filename label: every report.md
    # reference (near-miss, warning, schema-policy entries)
    # names the source by label, never the raw filename, so a
    # never-egress identifier in a filename stays out of the
    # report just as it stays out of the packet.
    if source is None:
        source = path.name
    suffix = path.suffix.lower()
    if suffix == ".csv" or suffix == ".tsv":
        return process_table(read_csv(path), state, source,
                             use_presidio)
    if suffix == ".xlsx":
        parts = []
        for sheet, rows in read_xlsx(path).items():
            # Sheet names are packet metadata: redact like text,
            # and name the sheet by its redacted label in
            # report entries too.
            label = redact_text(sheet, state, source)
            collect_near_misses(sheet, state,
                                f"{source}:{label}")
            parts.append(f"### Sheet: {label}\n")
            parts.append(process_table(rows, state,
                                       f"{source}:{label}",
                                       use_presidio))
        return "\n".join(parts)
    if suffix in (".txt", ".md"):
        text = read_text_strict(path)
    elif suffix == ".pdf":
        text = read_pdf_text(path)
        if text is None:
            raise ValueError(
                f"{source}: no extractable text layer — this looks "
                "like a scanned/image PDF. v0 stops here rather than "
                "guessing (OCR is a later phase, EX-16/EX-17). Export "
                "text/CSV from the source system instead.")
        state.warnings.append(
            f"{source}: PDF text extracted with stdlib parser; "
            "layout/tables may be flattened — review packet closely.")
    else:
        raise ValueError(
            f"{source}: unsupported type {suffix!r} "
            "(v0: .csv .tsv .xlsx .txt .md, text-layer .pdf)")
    if re.search(r"\$\s?[\d,]+\.\d{2}|revenue|payroll|balance sheet|"
                 r"profit|invoice", text, re.I):
        state.financial = True
    collect_near_misses(text, state, source)
    if use_presidio:
        presidio_flag_pass(text, state)
    return redact_text(text, state, source) + "\n"


def egress_lint(packet, state):
    """Re-scan final packet. Returns list of blocking problems."""
    problems = []
    for cls, rx, validator, action in RECOGNIZERS:
        for m in rx.finditer(packet):
            if validator is not None and not validator(m):
                continue
            if action == "mask":
                problems.append(f"never-egress {cls} still in packet")
            elif m.group() not in state.allow:
                # A raw email/phone/IP that reached the packet by a
                # path that never placeholdered it (metadata etc.).
                problems.append(f"unredacted {cls} still in packet")
    for m in re.finditer(LB + r"\d{9}" + RB, packet):
        d = m.group()
        if _context(packet, m.start(), m.end(), "SSN") and (
                ssn_valid(d[:3], d[3:5], d[5:])
                or itin_valid(d[:3], d[3:5], d[5:])):
            problems.append("never-egress compact SSN/ITIN still "
                            "in packet")
    for m in re.finditer(LB + r"1?(\d{3})(\d{3})(\d{4})" + RB, packet):
        if _context(packet, m.start(), m.end(), "PHONE") and \
                m.group(1)[0] not in "01" and \
                m.group(2)[0] not in "01" and \
                m.group() not in state.allow:
            problems.append("unredacted compact PHONE still in packet")
    for m in BANK_ACCOUNT_RE.finditer(packet):
        if len(_digits(m.group(1))) >= 8:
            problems.append("never-egress BANK_ACCOUNT still in packet")
    # Label-attached values ("SSN123-45-6789") block like their
    # spaced forms; invalid ones block via the near-miss probe
    # below.
    for cls, valid, _tier, start, end in \
            label_attached_matches(packet):
        if not valid:
            continue
        if cls == "PHONE":
            if packet[start:end] not in state.allow:
                problems.append("unredacted PHONE still in packet")
        else:
            problems.append(f"never-egress {cls} still in packet")
    # Markdown tables in the packet: an account-number-shaped
    # cell under an Account/Account Name header is a bank
    # account number even though no label sits next to it in
    # the packet text. (process_table masks these; this is the
    # re-scan catching any other path into the packet.)
    account_headers = state.policy.get(
        "account_value_headers",
        DEFAULT_POLICY["account_value_headers"])

    def md_cells(line):
        # Split on unescaped pipes only: a cell containing \|
        # must not shift the account column's index.
        body = line.strip()
        if body.startswith("|"):
            body = body[1:]
        if body.endswith("|") and not body.endswith("\\|"):
            body = body[:-1]
        return [c.strip().replace("\\|", "|") for c in
                re.split(r"(?<!\\)\|", body)]

    lines = packet.splitlines()
    for i, line in enumerate(lines[:-1]):
        if not (line.startswith("|")
                and re.fullmatch(r"\|[\s:|-]+\|", lines[i + 1])):
            continue
        header = md_cells(line)
        cols = [j for j, h in enumerate(header)
                if any(re.search(p, normalize_header(h))
                       for p in account_headers)]
        if not cols:
            continue
        for row_line in lines[i + 2:]:
            if not row_line.startswith("|"):
                break
            cells = md_cells(row_line)
            # An account run inside an allow-listed grouped
            # candidate ("12/34567890" dismissed whole) is
            # part of the dismissed span, not a leak -- but
            # only that span is exempt (see _run_leak).
            def _run_leak(cell):
                # The allow-list exemption covers only the
                # dismissed grouped span; an uncovered
                # account-shaped remainder still leaks.
                allowed = [(m.start(), m.end()) for m in
                           _grouped_account_matches(cell)
                           if m.group() in state.allow]
                return bool(_uncovered_account_runs(cell, allowed))

            if any(j < len(cells) and _run_leak(cells[j])
                   for j in cols):
                problems.append(
                    "never-egress BANK_ACCOUNT still in packet "
                    "(Account column)")
                break
            # Grouped candidates the grammar cannot parse
            # ("98765/43210") and partial-mask fragments
            # ("12/[BANK_ACCOUNT-REMOVED]") block too;
            # process_table masks and flags these, this is
            # the re-scan for any other path into the packet.
            if any(j < len(cells) and (
                    any(m.group() not in state.allow
                        for m in
                        _grouped_account_matches(cells[j]))
                    or re.search(
                        r"\d+\s*[/,]\s*\[BANK_ACCOUNT-REMOVED\]",
                        cells[j]))
                   for j in cols):
                problems.append(
                    "unresolved grouped BANK_ACCOUNT in packet "
                    "(Account column)")
                break
    # Deny/vault re-scan uses the substitution rule exactly
    # (Unicode boundary, underscore exempt, whitespace runs
    # flexible) and ignores matches inside generated
    # placeholders/mask tokens — original "1" inside PERSON_1
    # is the placeholder working, not a leak.
    protected = _protected_spans(packet, state)

    def unprotected_match(value):
        return any(not _overlaps_protected(m.start(), m.end(),
                                           protected)
                   for m in re.finditer(_name_pattern(value),
                                        packet, re.I))

    for kind, canonical, variants in state.deny:
        for variant in variants:
            if variant in state.allow:
                continue
            if unprotected_match(variant):
                problems.append(f"deny-list value still in packet: "
                                f"{variant!r}")
    for ph, original in state.vault.items():
        if original and unprotected_match(original):
            problems.append(f"vault value still in packet ({ph})")
    # Accumulated unresolved near-misses block even when the
    # flagged value was removed from the packet (placeholder
    # cells): flag-and-block is about the unresolved flag, not
    # only about what survived into the packet bytes.
    for nm in state.near_misses:
        problems.append(f"unresolved near-miss {nm['tier']} "
                        f"{nm['kind']}: {nm['span']!r}")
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
    elif state.presidio_ran:
        lines += ["", "## NER pass", "",
                  "- Presidio ran; no candidates flagged. That is "
                  "not a clearance — unknown names still rely on "
                  "the deny-list + your read of packet.md."]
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


ARTIFACT_NAMES = ("packet.md", "report.md", "vault.json")


def _invalidate_artifacts(paths, out_dir):
    """Remove a prior run's artifacts, collision-safely: reject
    an existing input that is also an output artifact before
    deleting anything (`redact.py packet.md --out .` must not
    unlink its source), and unlink only the three artifact
    names — never unrelated files in the output directory. A
    missing input that merely names an artifact path is not a
    source to protect, so stale artifacts still invalidate."""
    artifacts = {(out_dir / name).resolve()
                 for name in ARTIFACT_NAMES}
    for path in paths:
        if Path(path).exists() and Path(path).resolve() in artifacts:
            raise ValueError(
                f"{Path(path).name}: input is also an output "
                f"artifact in {out_dir} — refusing to overwrite "
                "the source; choose a different --out directory")
    if out_dir.is_dir():
        for name in ARTIFACT_NAMES:
            (out_dir / name).unlink(missing_ok=True)


def run(paths, out_dir, deny_path, allow_path, policy_path,
        use_presidio=False):
    # Invalidate any prior run's artifacts before loading config:
    # a failed run (missing deny-list included) must not leave a
    # stale clean packet/report/vault looking current.
    _invalidate_artifacts(paths, out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    state = State(load_deny(deny_path), load_allow(allow_path),
                  load_policy(policy_path))
    sections = []
    labels = []
    for path in paths:
        # Filenames are packet metadata: redact like any other
        # text, and use the redacted label as the source name
        # everywhere report.md references the file.
        label = redact_text(path.name, state, "filename")
        collect_near_misses(path.name, state, label)
        labels.append(label)
        body = process_file(path, state, use_presidio,
                            source=label)
        sections.append(f"## Source: {label}\n\n{body}")
    packet = "# Redacted packet\n\n" + "\n".join(sections)
    problems = egress_lint(packet, state)
    if problems:
        packet = ("# DO NOT SEND — egress lint blocked\n\n"
                  "Resolve the flags in report.md and re-run.\n\n"
                  + packet)
    (out_dir / "packet.md").write_text(packet, encoding="utf-8")
    (out_dir / "report.md").write_text(
        build_report(state, labels, problems),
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
        (td / "payroll.csv").write_text(SELFTEST_CSV, encoding="utf-8")
        (td / "memo.txt").write_text(SELFTEST_TXT, encoding="utf-8")
        (td / "deny-list.txt").write_text(SELFTEST_DENY, encoding="utf-8")
        (td / "allow-list.txt").write_text("", encoding="utf-8")
        state, problems = run(
            [td / "payroll.csv", td / "memo.txt"], td / "out",
            td / "deny-list.txt", td / "allow-list.txt", None)
        packet = (td / "out" / "packet.md").read_text(encoding="utf-8")
        report = (td / "out" / "report.md").read_text(encoding="utf-8")
        vault = json.loads((td / "out" / "vault.json").read_text(encoding="utf-8"))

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
            "\n".join(sorted(spans)) + "\n", encoding="utf-8")
        state2, problems2 = run(
            [td / "payroll.csv", td / "memo.txt"], td / "out2",
            td / "deny-list.txt", td / "allow-list.txt", None)
        packet2 = (td / "out2" / "packet.md").read_text(encoding="utf-8")
        check("allow-list dismissals clear lint", problems2 == [])
        check("clean packet not marked DO NOT SEND",
              not packet2.startswith("# DO NOT SEND"))
        for secret in NEVER_EGRESS_SECRETS:
            check(f"clean packet still free of {secret}",
                  secret not in packet2)

        # --- CodeRabbit PR #1 findings, one seeded check each ---
        (td / "forms.txt").write_text(
            "SSN 123456789 and SSN 123 45 6789 and "
            "SSN 123\u201145\u20116789. ITIN 912701234. "
            "Card 3782 822463 10005. Call 2695550147. "
            "routing 991000009. Bad card 3782 822463 10006.\n", encoding="utf-8")
        st, probs = run([td / "forms.txt"], td / "outf",
                        td / "deny-list.txt", td / "allow-list.txt",
                        None)
        pkt = (td / "outf" / "packet.md").read_text(encoding="utf-8")
        for secret in ("123456789", "123 45 6789", "912701234",
                       "3782 822463 10005", "2695550147"):
            check(f"compact/grouped form masked: {secret}",
                  secret not in pkt)
        check("routing prefix failure flagged N2",
              any(nm["span"] == "991000009"
                  and nm["kind"] == "ABA_ROUTING"
                  for nm in st.near_misses))
        check("grouped card Luhn failure flagged",
              any(nm["span"] == "3782 822463 10006"
                  for nm in st.near_misses))

        (td / "snake.csv").write_text(
            "account_number,employee_name,ITIN,Amount,"
            "jane@example.com\n"
            "9876543210,Jane Example,912701234,10,x\n", encoding="utf-8")
        run([td / "snake.csv"], td / "outs", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outs" / "packet.md").read_text(encoding="utf-8")
        check("snake_case account_number dropped",
              "9876543210" not in pkt)
        check("ITIN column dropped", "912701234" not in pkt)
        check("snake_case employee_name placeholdered",
              "Jane Example" not in pkt and "PERSON_1" in pkt)
        check("metadata header email redacted",
              "jane@example.com" not in pkt)

        (td / "alias.csv").write_text("Employee,Amount\nJane,10\n", encoding="utf-8")
        (td / "alias.txt").write_text("Jane Example approved it.\n", encoding="utf-8")
        run([td / "alias.csv", td / "alias.txt"], td / "outa",
            td / "deny-list.txt", td / "allow-list.txt", None)
        pkt = (td / "outa" / "packet.md").read_text(encoding="utf-8")
        check("table alias shares prose placeholder",
              pkt.count("PERSON_1") >= 2 and "PERSON_2" not in pkt)

        (td / "ph.csv").write_text(
            "Employee,Amount\n123-45-6789,10\n", encoding="utf-8")
        run([td / "ph.csv"], td / "outp", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outp" / "packet.md").read_text(encoding="utf-8")
        rep = (td / "outp" / "report.md").read_text(encoding="utf-8")
        vlt = (td / "outp" / "vault.json").read_text(encoding="utf-8")
        check("never-egress in placeholder column masked",
              "[SSN-REMOVED]" in pkt)
        check("placeholder-column SSN absent from vault/report",
              "123-45-6789" not in vlt
              and "123-45-6789" not in rep)

        (td / "memo16.txt").write_bytes(
            "Jane SSN 123-45-6789 jane@example.com".encode("utf-16"))
        run([td / "memo16.txt"], td / "out16", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "out16" / "packet.md").read_text(encoding="utf-8")
        check("UTF-16 input decoded and redacted",
              "123-45-6789" not in pkt
              and "jane@example.com" not in pkt
              and "Jane" not in pkt)

        for label, kwargs in (
                ("missing deny-list stops",
                 {"deny_path": td / "nope.txt"}),
                ("missing policy stops",
                 {"policy_path": td / "nope.json"})):
            args = {"deny_path": td / "deny-list.txt",
                    "allow_path": td / "allow-list.txt",
                    "policy_path": None}
            args.update(kwargs)
            try:
                run([td / "memo.txt"], td / "outx", **args)
                check(label, False)
            except ValueError:
                check(label, True)

        # XLSX: package-absolute sheet target + rich inline string.
        ns_main = ("http://schemas.openxmlformats.org/"
                   "spreadsheetml/2006/main")
        ns_r = ("http://schemas.openxmlformats.org/officeDocument/"
                "2006/relationships")
        with zipfile.ZipFile(td / "book.xlsx", "w") as zf:
            zf.writestr("xl/workbook.xml",
                        f'<workbook xmlns="{ns_main}" '
                        f'xmlns:r="{ns_r}"><sheets>'
                        '<sheet name="jane@example.com" sheetId="1" '
                        'r:id="rId1"/></sheets></workbook>')
            zf.writestr("xl/_rels/workbook.xml.rels",
                        '<Relationships xmlns="http://schemas.'
                        'openxmlformats.org/package/2006/'
                        'relationships"><Relationship Id="rId1" '
                        'Type="x" Target="/xl/worksheets/'
                        'sheet1.xml"/></Relationships>')
            zf.writestr("xl/worksheets/sheet1.xml",
                        f'<worksheet xmlns="{ns_main}"><sheetData>'
                        '<row><c r="A1" t="inlineStr"><is>'
                        '<r><t>Employee</t></r></is></c>'
                        '<c r="B1" t="inlineStr"><is>'
                        '<r><t>Amount</t></r></is></c></row>'
                        '<row><c r="A2" t="inlineStr"><is>'
                        '<r><t>Jane </t></r><r><t>Example</t></r>'
                        '</is></c><c r="B2"><v>10</v></c></row>'
                        '</sheetData></worksheet>')
        run([td / "book.xlsx"], td / "outxl", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outxl" / "packet.md").read_text(encoding="utf-8")
        check("xlsx absolute target + rich inline string read",
              "PERSON_1" in pkt and "10" in pkt)
        check("xlsx sheet-name metadata redacted",
              "jane@example.com" not in pkt)

        # PDF: compressed + unfiltered content streams both read.
        comp = zlib.compress(
            b"BT (Compressed paragraph text here) Tj ET")
        plain = b"BT (Unfiltered revenue total paragraph) Tj ET"
        (td / "doc.pdf").write_bytes(
            b"%%PDF-1.4\n1 0 obj\n<< /Length %d /Filter "
            b"/FlateDecode >>\nstream\n" % len(comp) + comp +
            b"\nendstream\nendobj\n2 0 obj\n<< /Length %d >>\n"
            b"stream\n" % len(plain) + plain +
            b"\nendstream\nendobj\n%%%%EOF\n")
        run([td / "doc.pdf"], td / "outpdf", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outpdf" / "packet.md").read_text(encoding="utf-8")
        check("pdf compressed and unfiltered streams both read",
              "Compressed paragraph" in pkt
              and "Unfiltered revenue" in pkt)

        # --presidio on a table must actually invoke the pass on
        # retained content, never silently skip it.
        presidio_calls = []
        real_presidio = globals()["presidio_flag_pass"]
        globals()["presidio_flag_pass"] = (
            lambda text, state: presidio_calls.append(text))
        try:
            run([td / "payroll.csv"], td / "outpr",
                td / "deny-list.txt", td / "allow-list.txt",
                None, use_presidio=True)
        finally:
            globals()["presidio_flag_pass"] = real_presidio
        check("presidio table pass invoked on retained content",
              any("Payroll" in call for call in presidio_calls))

        # --- CodeRabbit re-review of 869e7c0, one check each ---
        (td / "bankphone.txt").write_text(
            "Bank account 2695550147; call today.\n",
            encoding="utf-8")
        st, probs = run([td / "bankphone.txt"], td / "outbp",
                        td / "deny-list.txt", td / "allow-list.txt",
                        None)
        pkt = (td / "outbp" / "packet.md").read_text(
            encoding="utf-8")
        vlt = (td / "outbp" / "vault.json").read_text(
            encoding="utf-8")
        check("bank account masked before compact phone",
              "[BANK_ACCOUNT-REMOVED]" in pkt
              and "2695550147" not in pkt and "2695550147" not in vlt
              and st.never_egress_found and probs == [])

        (td / "ctx.csv").write_text(
            "Employee,Amount\nSSN 123456789,10\n", encoding="utf-8")
        run([td / "ctx.csv"], td / "outctx", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outctx" / "packet.md").read_text(
            encoding="utf-8")
        vlt = (td / "outctx" / "vault.json").read_text(
            encoding="utf-8")
        check("contextual compact SSN in placeholder cell masked",
              "[SSN-REMOVED]" in pkt and "123456789" not in pkt
              and "123456789" not in vlt)

        (td / "nm.csv").write_text(
            "Employee,Amount\n123-45-67B9,10\n", encoding="utf-8")
        (td / "empty-allow.txt").write_text("", encoding="utf-8")
        st, probs = run([td / "nm.csv"], td / "outnm",
                        td / "deny-list.txt", td / "empty-allow.txt",
                        None)
        pkt = (td / "outnm" / "packet.md").read_text(
            encoding="utf-8")
        check("removed near-miss cell still blocks packet",
              bool(st.near_misses) and bool(probs)
              and pkt.startswith("# DO NOT SEND")
              and "123-45-67B9" not in pkt)

        hex_text = "Total revenue 99999 and SSN 123-45-6789".encode(
            "latin-1").hex().encode("ascii")
        (td / "hex.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 165 >>\nstream\n"
            b"BT (Opening paragraph text for length) Tj <" +
            hex_text + b"> Tj "
            b"(Octal SSN 123\\05545\\0556789 end) Tj ET\n"
            b"endstream\nendobj\n%%EOF\n")
        run([td / "hex.pdf"], td / "outhex", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outhex" / "packet.md").read_text(
            encoding="utf-8")
        check("pdf hex string decoded and redacted",
              "Total revenue 99999" in pkt
              and "123-45-6789" not in pkt)
        check("pdf octal escapes decoded before redaction",
              "Octal SSN" in pkt and "123\\055" not in pkt)

        # Balanced unescaped parentheses inside a literal are
        # valid PDF; a regex operand silently dropped such
        # paragraphs. Tj and TJ forms both extract whole.
        (td / "nested.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 124 >>\nstream\n"
            b"BT (Opening paragraph text for length) Tj "
            b"(Total (net) revenue SSN 123-45-6789 end) Tj "
            b"[(Grouped (gross) total 99999)] TJ ET\n"
            b"endstream\nendobj\n%%EOF\n")
        run([td / "nested.pdf"], td / "outnested",
            td / "deny-list.txt", td / "allow-list.txt", None)
        pkt = (td / "outnested" / "packet.md").read_text(
            encoding="utf-8")
        check("pdf nested-paren Tj and TJ extracted whole",
              "Total (net) revenue" in pkt
              and "Grouped (gross) total 99999" in pkt
              and "123-45-6789" not in pkt)

        # A filter chain we cannot fully decode stops, even
        # when FlateDecode is one of the layers.
        comp = zlib.compress(
            b"BT (Chained filter paragraph text here) Tj ET")
        (td / "chain.pdf").write_bytes(
            b"%%PDF-1.4\n1 0 obj\n<< /Length %d /Filter "
            b"[/FlateDecode /ASCII85Decode] >>\nstream\n"
            % len(comp) + comp +
            b"\nendstream\nendobj\n%%EOF\n")
        try:
            run([td / "chain.pdf"], td / "outchain",
                td / "deny-list.txt", td / "allow-list.txt", None)
            check("pdf filter chain stops", False)
        except ValueError as e:
            check("pdf filter chain stops",
                  "unsupported PDF stream filter" in str(e))

        # A stray /Image token does not spoof the image
        # exemption for a chained-filter content stream.
        (td / "spoof.pdf").write_bytes(
            b"%%PDF-1.4\n1 0 obj\n<< /Length %d /Foo /Image "
            b"/Filter [/FlateDecode /ASCII85Decode] >>\nstream\n"
            % len(comp) + comp +
            b"\nendstream\nendobj\n%%EOF\n")
        try:
            run([td / "spoof.pdf"], td / "outspoof",
                td / "deny-list.txt", td / "allow-list.txt", None)
            check("pdf stray /Image does not exempt chain", False)
        except ValueError as e:
            check("pdf stray /Image does not exempt chain",
                  "unsupported PDF stream filter" in str(e))

        # Flate image/metadata streams are skipped, not scanned
        # as content; /Alt text is extracted; comments and
        # inline images do not trip the scanner.
        img = zlib.compress(b"\x27\x22\x28\xff" * 64)
        (td / "img.pdf").write_bytes(
            b"%%PDF-1.4\n1 0 obj\n<< /Length 198 >>\nstream\n"
            b"BT %% comment with ' and Tj and (unclosed\n"
            b"/Span << /Alt (Alt SSN 123-45-6789) >> BDC "
            b"(Visible paragraph text for length) Tj EMC "
            b"BI /W 1 /H 1 /CS /G /BPC 8 ID \x27\x22\x28 EI "
            b"(After image paragraph text) Tj ET\n"
            b"endstream\nendobj\n"
            b"2 0 obj\n<< /Type /XObject /Subtype /Image "
            b"/Length %d /Filter /FlateDecode >>\nstream\n"
            % len(img) + img +
            b"\nendstream\nendobj\n%%EOF\n")
        run([td / "img.pdf"], td / "outimg",
            td / "deny-list.txt", td / "allow-list.txt", None)
        pkt = (td / "outimg" / "packet.md").read_text(
            encoding="utf-8")
        check("pdf image skipped, Alt extracted, comment/inline "
              "image tolerated",
              "Visible paragraph" in pkt
              and "After image paragraph" in pkt
              and "Alt SSN" in pkt
              and "123-45-6789" not in pkt)

        # Nested-dict spoof, form-feed operator boundary, CR
        # comment, dash array, indirect /Alt.
        (td / "spoof2.pdf").write_bytes(
            b"%%PDF-1.4\n1 0 obj\n<< /Length %d /Filter "
            b"/FlateDecode /DecodeParms << /Subtype /Image >> "
            b">>\nstream\n" % len(comp) + comp +
            b"\nendstream\nendobj\n%%EOF\n")
        run([td / "spoof2.pdf"], td / "outspoof2",
            td / "deny-list.txt", td / "allow-list.txt", None)
        pkt = (td / "outspoof2" / "packet.md").read_text(
            encoding="utf-8")
        check("pdf nested /Subtype does not skip content stream",
              "Chained filter paragraph" in pkt)
        (td / "misc.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 89 >>\nstream\n"
            b"BT [3 2] 0 d %x\r"
            b"(CR comment paragraph text here) Tj\x0c"
            b"(Second visible paragraph text) Tj ET\n"
            b"endstream\nendobj\n%%EOF\n")
        run([td / "misc.pdf"], td / "outmisc",
            td / "deny-list.txt", td / "allow-list.txt", None)
        pkt = (td / "outmisc" / "packet.md").read_text(
            encoding="utf-8")
        check("pdf dash array, CR comment, form-feed boundary",
              "CR comment paragraph" in pkt
              and "Second visible paragraph" in pkt)
        (td / "indalt.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 75 >>\nstream\n"
            b"BT /Span << /Alt 5 0 R >> BDC "
            b"(Visible paragraph text for length) Tj EMC ET\n"
            b"endstream\nendobj\n%%EOF\n")
        try:
            run([td / "indalt.pdf"], td / "outindalt",
                td / "deny-list.txt", td / "allow-list.txt", None)
            check("pdf indirect /Alt stops", False)
        except ValueError as e:
            check("pdf indirect /Alt stops", "indirect" in str(e))

        # String/bool dict values do not shift key pairing;
        # begincmap in shown text is text; Type1C font stream
        # is skipped.
        (td / "dictval.pdf").write_bytes(
            b"%%PDF-1.4\n1 0 obj\n<< /Foo (x) /Bar true "
            b"/Length %d /Filter /FlateDecode >>\nstream\n"
            % len(comp) + comp +
            b"\nendstream\nendobj\n"
            b"2 0 obj\n<< /Length 44 >>\nstream\n"
            b"BT (begincmap is just shown text here) Tj ET\n"
            b"endstream\nendobj\n"
            b"3 0 obj\n<< /Subtype /Type1C /Length %d "
            b"/Filter /FlateDecode >>\nstream\n"
            % len(img) + img +
            b"\nendstream\nendobj\n%%EOF\n")
        run([td / "dictval.pdf"], td / "outdictval",
            td / "deny-list.txt", td / "allow-list.txt", None)
        pkt = (td / "outdictval" / "packet.md").read_text(
            encoding="utf-8")
        check("pdf dict values, begincmap text, Type1C skipped",
              "Chained filter paragraph" in pkt
              and "begincmap is just shown text" in pkt)

        # --- CodeRabbit review of 0484112, one check each ---
        def pdf1(dict_extra, payload,
                 tail=b"\nendstream\nendobj\n%%EOF\n"):
            return (b"%%PDF-1.4\n1 0 obj\n<< /Length %d "
                    % len(payload) + dict_extra
                    + b" >>\nstream\n" + payload + tail)

        def pdf_packet(name, data):
            (td / name).write_bytes(data)
            run([td / name], td / ("out-" + name),
                td / "deny-list.txt", td / "allow-list.txt",
                None)
            return (td / ("out-" + name) / "packet.md"
                    ).read_text(encoding="utf-8")

        # TJ positioning gaps are word boundaries: ignoring
        # -250 joined label, SSN, and following word into one
        # unmaskable token.
        pkt = pdf_packet("tjgap.pdf", pdf1(b"",
            b"BT [(SSN)-250(123-45-6789)-250"
            b"(paid in full today)]TJ ET"))
        check("pdf TJ gap reconstructs word boundaries",
              "123-45-6789" not in pkt
              and "paid in full today" in pkt)
        # Kerning-size adjustments keep fragments joined, so
        # an identifier split across TJ parts still masks.
        pkt = pdf_packet("tjfrag.pdf", pdf1(b"",
            b"BT [(Opening paragraph text for length )]TJ "
            b"[(123-45-)(6789)]TJ "
            b"[(Payroll total )10(99999 today)]TJ ET"))
        check("pdf TJ kerning fragments stay joined",
              "123-45-6789" not in pkt
              and "Payroll total 99999" in pkt)
        # An SSN split across two Tj operands masks; the
        # newline join alone is not an identifier separator.
        pkt = pdf_packet("tjsplit.pdf", pdf1(b"",
            b"BT (Opening paragraph text for length) Tj "
            b"(SSN 123-4) Tj (5-6789) Tj "
            b"(Jane) Tj (Example approved the payroll) Tj "
            b"(Total revenue 99999) Tj "
            b"(2026 report paragraph here) Tj ET"))
        check("pdf SSN split across Tj operands masked",
              "123-45-6789" not in pkt
              and "123-4" not in pkt)
        check("pdf operand join keeps names and records apart",
              "Jane" not in pkt and "PERSON_1" in pkt
              and "99999" in pkt
              and "2026 report paragraph" in pkt)
        # /Length1 and /Alternate alone do not suppress shown
        # text: explicit Form, and ambiguous streams whose
        # payload carries text operators, are extracted.
        shown = b"BT (Visible paragraph SSN 123-45-6789) Tj ET"
        pkt = pdf_packet("formlen1.pdf", pdf1(
            b"/Type /XObject /Subtype /Form /Length1 5",
            shown))
        check("pdf Form stream with /Length1 extracted",
              "Visible paragraph" in pkt
              and "123-45-6789" not in pkt)
        pkt = pdf_packet("len1spoof.pdf",
                         pdf1(b"/Length1 5", shown))
        check("pdf /Length1 content stream not suppressed",
              "Visible paragraph" in pkt
              and "123-45-6789" not in pkt)
        pkt = pdf_packet("altspoof.pdf",
                         pdf1(b"/Alternate /DeviceRGB /N 3",
                              shown))
        check("pdf /Alternate content stream not suppressed",
              "Visible paragraph" in pkt
              and "123-45-6789" not in pkt)
        # Genuine font/ICC payloads (flate or raw binary, no
        # text operators) are still skipped, not extracted
        # or stopped on.
        font = zlib.compress(b"\x00\x01font program bytes " * 8)
        icc = zlib.compress(b"\x00\x02icc profile bytes " * 8)
        rawfont = b"\x00\x01\x02raw font program bytes here"
        pkt = pdf_packet("genuine.pdf",
            pdf1(b"", b"BT (Genuine streams paragraph text) "
                       b"Tj ET")[:-len(b"%%EOF\n")]
            + b"2 0 obj\n<< /Length1 999 /Length %d "
              b"/Filter /FlateDecode >>\nstream\n" % len(font)
            + font + b"\nendstream\nendobj\n"
            + b"3 0 obj\n<< /Alternate /DeviceRGB /N 3 "
              b"/Length %d /Filter /FlateDecode >>\nstream\n"
              % len(icc)
            + icc + b"\nendstream\nendobj\n"
            + b"4 0 obj\n<< /Length1 999 /Length %d >>\n"
              b"stream\n" % len(rawfont)
            + rawfont + b"\nendstream\nendobj\n%%EOF\n")
        check("pdf genuine font and ICC streams skipped",
              "Genuine streams paragraph" in pkt)
        # Stream endings: \r-only and no line ending before
        # endstream are consumed via verified /Length, not
        # silently dropped; indirect /Length still stops.
        payload = b"BT (CR stream paragraph SSN 123-45-6789) Tj ET"
        pkt = pdf_packet("crstream.pdf",
            b"%%PDF-1.4\r1 0 obj\r<< /Length %d >>\rstream\r"
            % len(payload) + payload
            + b"\rendstream\rendobj\r%%EOF\r")
        check("pdf CR-only stream endings extracted",
              "CR stream paragraph" in pkt
              and "123-45-6789" not in pkt)
        pkt = pdf_packet("noeol.pdf", pdf1(b"", payload,
            tail=b"endstream\nendobj\n%%EOF\n"))
        check("pdf no line ending before endstream extracted",
              "CR stream paragraph" in pkt
              and "123-45-6789" not in pkt)
        (td / "indlen.pdf").write_bytes(
            b"%PDF-1.4\r1 0 obj\r<< /Length 5 0 R >>\rstream\r"
            + payload + b"\rendstream\rendobj\r%%EOF\r")
        try:
            run([td / "indlen.pdf"], td / "outindlen",
                td / "deny-list.txt", td / "allow-list.txt",
                None)
            check("pdf indirect /Length CR stream stops", False)
        except ValueError as e:
            check("pdf indirect /Length CR stream stops",
                  "indirect" in str(e))

        (td / "plural.csv").write_text(
            "SSNs,Bank Acct,Customers,Employees,E-mail,Account,"
            "Account Name,Amount\n"
            "123-45-6789,987654321098,Acme Customer,Jane Example,"
            "Jane Example <jane@example.com>,Payroll,Operating,10\n",
            encoding="utf-8")
        run([td / "plural.csv"], td / "outpl", td / "deny-list.txt",
            td / "allow-list.txt", None)
        pkt = (td / "outpl" / "packet.md").read_text(
            encoding="utf-8")
        check("plural SSNs and Bank Acct columns dropped",
              "123-45-6789" not in pkt
              and "987654321098" not in pkt)
        check("plural Customers/Employees placeholdered",
              "Acme Customer" not in pkt and "ENTITY_1" in pkt
              and "PERSON_1" in pkt)
        check("E-mail column placeholdered whole-cell",
              "Jane Example" not in pkt
              and "jane@example.com" not in pkt
              and "EMAIL_1" in pkt)
        check("Account and Account Name columns kept",
              "Payroll" in pkt and "Operating" in pkt)

        # Same E-mail check with an empty deny-list, so it
        # cannot pass via deny-list substitution if the column
        # were kept.
        (td / "empty-deny.txt").write_text("", encoding="utf-8")
        run([td / "plural.csv"], td / "outpl2",
            td / "empty-deny.txt", td / "allow-list.txt", None)
        pkt = (td / "outpl2" / "packet.md").read_text(
            encoding="utf-8")
        check("E-mail column placeholdered, empty deny-list",
              "Jane Example" not in pkt
              and "jane@example.com" not in pkt
              and "EMAIL_1" in pkt)

        # Input/output collision must not delete the source, and
        # a config failure must still invalidate stale artifacts.
        collide = td / "collide"
        collide.mkdir()
        (collide / "packet.md").write_text(
            "source document\n", encoding="utf-8")
        try:
            run([collide / "packet.md"], collide,
                td / "deny-list.txt", td / "allow-list.txt", None)
            check("input/output collision rejected", False)
        except ValueError:
            check("input/output collision rejected",
                  (collide / "packet.md").read_text(
                      encoding="utf-8") == "source document\n")
        stale_cfg = td / "outstalecfg"
        stale_cfg.mkdir()
        (stale_cfg / "packet.md").write_text(
            "old clean packet", encoding="utf-8")
        try:
            run([td / "memo.txt"], stale_cfg, td / "nope.txt",
                td / "allow-list.txt", None)
        except ValueError:
            pass
        check("config failure removes stale packet",
              not (stale_cfg / "packet.md").exists())

        # --- CodeRabbit review of b808f76, one check each ---
        (td / "empty2.txt").write_text("", encoding="utf-8")

        # 1. UTF-16BE PDF hex string (BOM and bare) decodes
        # before recognition; NUL-bearing unsupported stops.
        for label, raw in (
                ("bom", b"\xfe\xff" + "Opening paragraph SSN "
                 "123-45-6789 total revenue".encode("utf-16-be")),
                ("bare", "Opening paragraph SSN 123-45-6789 "
                 "total revenue".encode("utf-16-be"))):
            content = (b"BT <" + raw.hex().encode("ascii")
                       + b"> Tj ET")
            (td / f"u16{label}.pdf").write_bytes(
                b"%%PDF-1.4\n1 0 obj\n<< /Length %d >>\n"
                b"stream\n" % len(content) + content +
                b"\nendstream\nendobj\n%%EOF\n")
            run([td / f"u16{label}.pdf"], td / f"outu16{label}",
                td / "deny-list.txt", td / "empty2.txt", None)
            pkt = (td / f"outu16{label}" / "packet.md").read_text(
                encoding="utf-8")
            check(f"pdf UTF-16BE hex ({label}) decoded+redacted",
                  "Opening paragraph" in pkt
                  and "123-45-6789" not in pkt
                  and "\x00" not in pkt)
        (td / "nul.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 54 >>\nstream\n"
            b"BT (Opening paragraph text here) Tj <4100420043> Tj "
            b"ET\nendstream\nendobj\n%%EOF\n")
        try:
            run([td / "nul.pdf"], td / "outnul",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("pdf unsupported NUL string stops", False)
        except ValueError:
            check("pdf unsupported NUL string stops", True)

        # 2. Context judged on original text: bank masking must
        # not push the SSN context word out of the window.
        (td / "ctxlen.txt").write_text(
            "123456789 account 9876543210; xxxx SSN\n",
            encoding="utf-8")
        st, probs = run([td / "ctxlen.txt"], td / "outctxlen",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outctxlen" / "packet.md").read_text(
            encoding="utf-8")
        check("compact SSN context judged pre-replacement",
              "[SSN-REMOVED]" in pkt
              and "[BANK_ACCOUNT-REMOVED]" in pkt
              and "123456789" not in pkt
              and "9876543210" not in pkt and probs == [])

        # 3 + 8. Tax-id headers drop and Account values mask,
        # under BOTH the built-in defaults and schema-policy.json;
        # account names survive.
        (td / "tax.csv").write_text(
            "TIN,Taxpayer ID,Federal ID,Soc Sec No,Account,Amount\n"
            "123456789,234567891,345678912,456789123,9876543210,10\n"
            "123456789,234567891,345678912,456789123,Payroll,10\n"
            "123456789,234567891,345678912,456789123,Operating,10\n",
            encoding="utf-8")
        for label, policy in (("default", None),
                              ("schema", BASE / "schema-policy.json")):
            st, probs = run([td / "tax.csv"], td / f"outtax{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outtax{label}" / "packet.md").read_text(
                encoding="utf-8")
            check(f"tax-id headers dropped ({label} policy)",
                  all(v not in pkt for v in (
                      "123456789", "234567891", "345678912",
                      "456789123")))
            check(f"Account number-shaped cell masked ({label})",
                  "9876543210" not in pkt
                  and "[BANK_ACCOUNT-REMOVED]" in pkt
                  and "Payroll" in pkt and "Operating" in pkt
                  and probs == [])
        probe = State([], set(), DEFAULT_POLICY)
        check("egress lint flags Account-column number in packet",
              bool(egress_lint(
                  "| Account | Amount |\n|---|---|\n"
                  "| 9876543210 | 10 |\n", probe)))

        # 4. Extra non-blank cells beyond header width stop;
        # trailing blank cells do not.
        (td / "wide.csv").write_text(
            "Employee,Amount\nJane Example,10,9876543210\n",
            encoding="utf-8")
        try:
            run([td / "wide.csv"], td / "outwide",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("row wider than header stops", False)
        except ValueError:
            check("row wider than header stops", True)
        (td / "wideblank.csv").write_text(
            "Employee,Amount\nJane Example,10,\n",
            encoding="utf-8")
        st, probs = run([td / "wideblank.csv"], td / "outwideblank",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        check("trailing blank extra cell tolerated", probs == [])

        # 5. "Bank account number is ..." masks in prose and in
        # a placeholder column (never reaches the vault).
        (td / "bankis.txt").write_text(
            "Bank account number is 9876543210.\n",
            encoding="utf-8")
        (td / "bankis.csv").write_text(
            "Employee,Amount\n"
            "Bank account number is 9876543210,10\n",
            encoding="utf-8")
        st, probs = run([td / "bankis.txt", td / "bankis.csv"],
                        td / "outbankis", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outbankis" / "packet.md").read_text(
            encoding="utf-8")
        vlt = (td / "outbankis" / "vault.json").read_text(
            encoding="utf-8")
        check("'account number is' form masked everywhere",
              pkt.count("[BANK_ACCOUNT-REMOVED]") == 2
              and "9876543210" not in pkt
              and "9876543210" not in vlt and probs == [])

        # 6. Dot / NBSP / narrow-NBSP / en-dash separators.
        (td / "seps.txt").write_text(
            "SSN 123.45.6789 and 123\u00a045\u00a06789 and "
            "123\u202f45\u202f6789. "
            "Card 4111\u20131111\u20131111\u20131111 and "
            "4111.1111.1111.1111. EIN 12.3456789.\n",
            encoding="utf-8")
        st, probs = run([td / "seps.txt"], td / "outseps",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outseps" / "packet.md").read_text(
            encoding="utf-8")
        check("dotted/NBSP SSN, en-dash/dotted card, dotted EIN "
              "masked",
              all(v not in pkt for v in (
                  "123.45.6789", "123\u00a045\u00a06789",
                  "123\u202f45\u202f6789",
                  "4111\u20131111", "4111.1111", "12.3456789"))
              and probs == [])

        # 7. Title row before the real header stops the run;
        # the account number never reaches a packet.
        (td / "title.csv").write_text(
            "Vendor Report,,\nPayee,Bank Acct,Amount\n"
            "Acme,9876543210,10\n", encoding="utf-8")
        try:
            run([td / "title.csv"], td / "outtitle",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("title row before header stops", False)
        except ValueError as e:
            check("title row before header stops",
                  "header" in str(e)
                  and not (td / "outtitle" / "packet.md").exists())

        # 9. Presidio ran with no candidates reports as ran,
        # not "Not run"; not-run still reports as not run.
        import types
        fake = types.ModuleType("presidio_analyzer")
        fake.AnalyzerEngine = lambda: types.SimpleNamespace(
            analyze=lambda text, language: [])
        saved = sys.modules.get("presidio_analyzer")
        sys.modules["presidio_analyzer"] = fake
        try:
            st = State([], set(), DEFAULT_POLICY)
            presidio_flag_pass("nothing here", st)
        finally:
            if saved is None:
                del sys.modules["presidio_analyzer"]
            else:
                sys.modules["presidio_analyzer"] = saved
        rep = build_report(st, ["x.txt"], [])
        check("presidio ran/no candidates reported as ran",
              st.presidio_ran and "Presidio ran" in rep
              and "Not run" not in rep)
        rep = build_report(State([], set(), DEFAULT_POLICY),
                           ["x.txt"], [])
        check("presidio not run still reported not run",
              "Not run (v0 core)" in rep)

        # --- Re-review of e1c8b8d: one seeded check per finding ---
        # Account separators in prose: en-dash, NBSP, dot,
        # U+2212, U+2015 all mask; a following sentence year is
        # not swallowed.
        (td / "acctsep.txt").write_text(
            "Bank account: 98765\u201343210. "
            "Bank account: 98765\u00a043210. "
            "Bank account: 98765.43210. "
            "Bank account: 98765\u221243210. "
            "Bank account: 98765\u201543210. "
            "The account 12345678. 2024 was a good year.\n",
            encoding="utf-8")
        st, probs = run([td / "acctsep.txt"], td / "outacctsep",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctsep" / "packet.md").read_text(
            encoding="utf-8")
        check("account en-dash/NBSP/dot/U+2212/U+2015 masked, "
              "year kept",
              "98765" not in pkt and "43210" not in pkt
              and "2024 was a good year" in pkt and probs == [])

        # Account column: name + number masks the number only;
        # names and short ledger codes survive; U+2212 whole
        # cell masks.
        (td / "acctcell.csv").write_text(
            "Account,Amount\n"
            "Checking 987654321012,10\n"
            "987654321013 - Operating,10\n"
            "98765\u221243210,10\n"
            "Payroll,10\n"
            "10100 Checking,10\n", encoding="utf-8")
        st, probs = run([td / "acctcell.csv"], td / "outacctcell",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctcell" / "packet.md").read_text(
            encoding="utf-8")
        check("account cell name+number masks number, keeps name",
              "987654321012" not in pkt
              and "987654321013" not in pkt
              and "98765" not in pkt
              and "Checking [BANK_ACCOUNT-REMOVED]" in pkt
              and "[BANK_ACCOUNT-REMOVED] - Operating" in pkt
              and "Payroll" in pkt
              and "10100 Checking" in pkt and probs == [])

        # Ordinary ledger rows are not headers, whatever the
        # amount's size.
        for amt in ("10", "10000"):
            (td / "ledger.csv").write_text(
                "Description,Type,Value\n"
                f"Bank account fee,Debit,{amt}\n",
                encoding="utf-8")
            st, probs = run([td / "ledger.csv"], td / "outledger",
                            td / "deny-list.txt",
                            td / "empty2.txt", None)
            pkt = (td / "outledger" / "packet.md").read_text(
                encoding="utf-8")
            check(f"ledger row amount {amt} not taken as header",
                  "Bank account fee" in pkt and amt in pkt
                  and probs == [])

        # XLSX formula without a cached result stops; with one,
        # the cached value reads.
        def write_book(name, cell_xml):
            with zipfile.ZipFile(td / name, "w") as zf:
                zf.writestr(
                    "xl/workbook.xml",
                    f'<workbook xmlns="{ns_main}" '
                    f'xmlns:r="{ns_r}"><sheets>'
                    '<sheet name="Sheet" sheetId="1" '
                    'r:id="rId1"/></sheets></workbook>')
                zf.writestr(
                    "xl/_rels/workbook.xml.rels",
                    '<Relationships xmlns="http://schemas.'
                    'openxmlformats.org/package/2006/'
                    'relationships"><Relationship Id="rId1" '
                    'Type="x" Target="worksheets/sheet1.xml"/>'
                    '</Relationships>')
                zf.writestr(
                    "xl/worksheets/sheet1.xml",
                    f'<worksheet xmlns="{ns_main}"><sheetData>'
                    '<row><c r="A1" t="inlineStr"><is><t>Amount'
                    '</t></is></c></row>'
                    f'<row>{cell_xml}</row>'
                    '</sheetData></worksheet>')

        write_book("formula.xlsx",
                   '<c r="A2"><f>SUM(100,200)</f></c>')
        try:
            run([td / "formula.xlsx"], td / "outformula",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("xlsx formula without cached result stops", False)
        except ValueError as e:
            check("xlsx formula without cached result stops",
                  "cached result" in str(e))
        write_book("formula2.xlsx",
                   '<c r="A2"><f>SUM(100,200)</f><v>300</v></c>')
        st, probs = run([td / "formula2.xlsx"], td / "outformula2",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outformula2" / "packet.md").read_text(
            encoding="utf-8")
        check("xlsx formula cached result reads",
              "300" in pkt and probs == [])

        # Escaped pipe must not shift the account column in
        # egress lint; embedded name+number in a markdown
        # account cell blocks too.
        (td / "pipe.md").write_text(
            "| Note | Account |\n|---|---|\n"
            "| a\\|b | 9876543210 |\n", encoding="utf-8")
        st, probs = run([td / "pipe.md"], td / "outpipe",
                        td / "deny-list.txt", td / "empty2.txt", None)
        check("escaped pipe does not hide account cell from lint",
              bool(probs))
        (td / "pipe2.md").write_text(
            "| Account | Amount |\n|---|---|\n"
            "| Checking 987654321012 | 10 |\n", encoding="utf-8")
        st, probs = run([td / "pipe2.md"], td / "outpipe2",
                        td / "deny-list.txt", td / "empty2.txt", None)
        check("markdown account name+number blocks in lint",
              bool(probs))

        # --- Re-review of 761c8ed: one seeded check per finding ---
        # Repeated/spaced separators mask in prose and in an
        # Account cell; a following sentence year still survives.
        (td / "acctrep.txt").write_text(
            "Bank account 98765 - 43210. "
            "Bank account 98765  43210. "
            "The account 12345678. 2024 was a good year.\n",
            encoding="utf-8")
        (td / "acctrep.csv").write_text(
            "Account,Amount\n98765 - 43210,10\n",
            encoding="utf-8")
        st, probs = run([td / "acctrep.txt", td / "acctrep.csv"],
                        td / "outacctrep", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outacctrep" / "packet.md").read_text(
            encoding="utf-8")
        check("repeated/spaced account separators masked",
              "98765" not in pkt and "43210" not in pkt
              and "2024 was a good year" in pkt and probs == [])

        # The same form inside a placeholder cell must not reach
        # the vault or report as a placeholder original.
        (td / "acctph.csv").write_text(
            "Employee,Amount\nBank account 98765 - 43210,10\n"
            "Bank account 98765\u201343210,10\n"
            "Bank account 98765\u00a043210,10\n"
            "Bank account 98765.43210,10\n",
            encoding="utf-8")
        st, probs = run([td / "acctph.csv"], td / "outacctph",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctph" / "packet.md").read_text(
            encoding="utf-8")
        vlt = (td / "outacctph" / "vault.json").read_text(
            encoding="utf-8")
        rep = (td / "outacctph" / "report.md").read_text(
            encoding="utf-8")
        check("repeated-separator account in placeholder cell "
              "masked, absent from vault/report",
              "[BANK_ACCOUNT-REMOVED]" in pkt
              and "98765" not in pkt and "98765" not in vlt
              and "98765" not in rep and probs == [])

        # An account number followed by a date masks; the date
        # itself is kept in prose.
        (td / "acctdate.txt").write_text(
            "Bank account 9876543210 2026-12-01\n",
            encoding="utf-8")
        (td / "acctdate.csv").write_text(
            "Account,Amount\n9876543210 2026-12-01,10\n",
            encoding="utf-8")
        st, probs = run([td / "acctdate.txt", td / "acctdate.csv"],
                        td / "outacctdate", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outacctdate" / "packet.md").read_text(
            encoding="utf-8")
        check("account followed by date masked, date kept",
              "9876543210" not in pkt
              and "[BANK_ACCOUNT-REMOVED] 2026-12-01" in pkt
              and probs == [])

        # A numeric (year) cell in the real header must not
        # disable the title-row guard.
        (td / "titleyear.csv").write_text(
            "Vendor Report,,\nPayee,Bank Acct,2026\n"
            "Acme,987654321012,5\n", encoding="utf-8")
        try:
            run([td / "titleyear.csv"], td / "outtitleyear",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("title row over year header stops", False)
        except ValueError as e:
            check("title row over year header stops",
                  "title row" in str(e))

        # --- Re-review of 87fef12: one seeded check per finding ---
        # An account followed by an amount or a phone number masks
        # in prose (fail closed: the following number goes with
        # it) instead of the combined run exceeding a digit cap
        # and rejecting the match; lint reports the raw form.
        (td / "acctamt.txt").write_text(
            "Bank account 987654321012 250000.00\n"
            "Bank account 987654321013 415-555-0132\n",
            encoding="utf-8")
        (td / "acctamt.csv").write_text(
            "Account,Amount\n987654321014 250000.00,10\n",
            encoding="utf-8")
        (td / "acctamtph.csv").write_text(
            "Employee,Amount\n"
            "Bank account 987654321015 250000.00,10\n",
            encoding="utf-8")
        st, probs = run([td / "acctamt.txt", td / "acctamt.csv",
                         td / "acctamtph.csv"],
                        td / "outacctamt", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outacctamt" / "packet.md").read_text(
            encoding="utf-8")
        vlt = (td / "outacctamt" / "vault.json").read_text(
            encoding="utf-8")
        rep = (td / "outacctamt" / "report.md").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        check("account followed by amount/phone masked everywhere",
              all(v not in pkt and v not in vlt and v not in rep
                  for v in ("987654321012", "987654321013",
                            "987654321014", "987654321015"))
              and probs == []
              and bool(egress_lint(
                  "Bank account 987654321012 250000.00\n", probe))
              and bool(egress_lint(
                  "| Account | Amount |\n|---|---|\n"
                  "| 987654321012 250000.00 | 10 |\n", probe)))

        # A following date stays outside the match however short
        # the account: eight digits with a spaced dash, nine
        # digits with two spaces, and a month-first date.
        (td / "acctdate2.txt").write_text(
            "Bank account 98765432 - 2026-12-01\n"
            "Bank account 987654321  2026-12-01\n"
            "Bank account 98765433 12-01-2026\n",
            encoding="utf-8")
        st, probs = run([td / "acctdate2.txt"], td / "outacctdate2",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctdate2" / "packet.md").read_text(
            encoding="utf-8")
        check("short account followed by date masked, date kept",
              all(v not in pkt for v in ("98765432", "987654321",
                                         "98765433"))
              and pkt.count("2026-12-01") == 2
              and "12-01-2026" in pkt and probs == [])

        # A trailing blank header does not make an ordinary amount
        # a label: the ledger row is data, not a suspected header
        # (the year-header title-row case above still stops).
        (td / "blankhdr.csv").write_text(
            "Description,Type,Value,\n"
            "Bank account fee,Debit,10,\n", encoding="utf-8")
        st, probs = run([td / "blankhdr.csv"], td / "outblankhdr",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outblankhdr" / "packet.md").read_text(
            encoding="utf-8")
        check("trailing blank header keeps amount row as data",
              "Bank account fee" in pkt and "10" in pkt
              and probs == [])

        # Retained Account text goes through the Presidio pass.
        (td / "acctpres.csv").write_text(
            "Account,Amount\nUnknown Person 987654321012,10\n",
            encoding="utf-8")
        presidio_calls = []
        real_presidio = globals()["presidio_flag_pass"]
        globals()["presidio_flag_pass"] = (
            lambda text, state: presidio_calls.append(text))
        try:
            run([td / "acctpres.csv"], td / "outacctpres",
                td / "deny-list.txt", td / "empty2.txt", None,
                use_presidio=True)
        finally:
            globals()["presidio_flag_pass"] = real_presidio
        check("presidio pass sees retained Account text",
              any("Unknown Person" in call
                  for call in presidio_calls)
              and not any("987654321012" in call
                          for call in presidio_calls))

        # Empty <v/> is an uncached formula (openpyxl form);
        # t="str" with empty <v/> legitimately returns "".
        write_book("formula3.xlsx",
                   '<c r="A2"><f>SUM(100,200)</f><v/></c>')
        try:
            run([td / "formula3.xlsx"], td / "outformula3",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("xlsx empty-v formula stops", False)
        except ValueError as e:
            check("xlsx empty-v formula stops",
                  "cached result" in str(e))
        write_book("formula4.xlsx",
                   '<c r="A2" t="str"><f>""</f><v/></c>')
        st, probs = run([td / "formula4.xlsx"], td / "outformula4",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        check("xlsx t=str empty formula reads as blank",
              probs == [])

        # --- Re-review of bef712e: one seeded check per finding ---
        # Non-year numeric header cell under a title row still
        # stops when account-shaped data sits under the drop
        # column (ledger fixtures above stay data).
        (td / "titlenum.csv").write_text(
            "Vendor Report,,\nPayee,Bank Acct,1\n"
            "Acme,987654321012,5\n", encoding="utf-8")
        try:
            run([td / "titlenum.csv"], td / "outtitlenum",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("title row over numeric header stops", False)
        except ValueError as e:
            check("title row over numeric header stops",
                  "title row" in str(e)
                  and not (td / "outtitlenum"
                           / "packet.md").exists())

        # A date-like substring inside a grouped account does
        # not interrupt matching; a leading date followed by
        # spaces and an account masks; account-then-date and
        # out-of-range years are kept whole.
        (td / "acctdate3.txt").write_text(
            "Bank account 1234-12-11-2010-99\n"
            "Bank account 2026-12-01  987654321012\n"
            "Bank account 987654321013 1899-12-01\n"
            "Bank account 987654321014 2100-12-01\n",
            encoding="utf-8")
        st, probs = run([td / "acctdate3.txt"], td / "outacctdate3",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctdate3" / "packet.md").read_text(
            encoding="utf-8")
        check("grouped account with date-like middle masked",
              "1234-12-11-2010-99" not in pkt
              and "987654321012" not in pkt
              and "987654321013" not in pkt
              and "987654321014" not in pkt
              and "[BANK_ACCOUNT-REMOVED] 1899-12-01" in pkt
              and "[BANK_ACCOUNT-REMOVED] 2100-12-01" in pkt
              and probs == [])

        # --- Re-review of 01c046b: one seeded check per finding ---
        # A sentence boundary after a following date is not a
        # numeric continuation: the date and the next sentence
        # stay, the account masks.
        (td / "acctsent.txt").write_text(
            "Bank account 987654321012 2026-12-01. "
            "100 invoices were paid.\n", encoding="utf-8")
        st, probs = run([td / "acctsent.txt"], td / "outacctsent",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctsent" / "packet.md").read_text(
            encoding="utf-8")
        check("sentence boundary after following date kept",
              "987654321012" not in pkt
              and "[BANK_ACCOUNT-REMOVED] 2026-12-01. "
                  "100 invoices were paid." in pkt
              and probs == [])

        # An account embedded in a cell under the suspected
        # header's drop column still stops the title-row guard.
        (td / "titleembed.csv").write_text(
            "Vendor Report,,\nPayee,Bank Acct,1\n"
            "Acme,Checking 987654321012,5\n", encoding="utf-8")
        try:
            run([td / "titleembed.csv"], td / "outtitleembed",
                td / "deny-list.txt", td / "empty2.txt", None)
            check("title row over embedded account stops", False)
        except ValueError as e:
            check("title row over embedded account stops",
                  "title row" in str(e)
                  and not (td / "outtitleembed"
                           / "packet.md").exists())

        # A later account-shaped ledger value does not turn an
        # amount row into a suspected header: the candidate
        # carries one header label, not two.
        (td / "ledgerlater.csv").write_text(
            "Description,Type,Value,\n"
            "Bank account fee,Debit,10,\n"
            "98765432,Debit,20,\n", encoding="utf-8")
        st, probs = run([td / "ledgerlater.csv"],
                        td / "outledgerlater",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outledgerlater" / "packet.md").read_text(
            encoding="utf-8")
        check("later ledger account row stays data",
              "Bank account fee" in pkt and probs == [])

        # Date-shaped suffixes with implausible years mask as
        # grouped accounts in prose and Account cells, and
        # lint flags the raw form; plausible following dates
        # after whitespace stay, a dash-attached date masks
        # with the account (fail closed).
        (td / "acctdatesuffix.txt").write_text(
            "Bank account 1234-12-11-3456\n"
            "Bank account 98765-12-11-3456\n"
            "Bank account 1234-12-11\n"
            "Bank account 98765432 - 2026-12-01\n"
            "Bank account 98765433 12-01-2026\n"
            "Bank account 98765434 1899-12-01\n"
            "Bank account 98765435 2100-12-01\n"
            "Bank account 98765436-2026-12-01\n",
            encoding="utf-8")
        (td / "acctdatesuffix.csv").write_text(
            "Account,Amount\n1234-12-11-3456,10\n",
            encoding="utf-8")
        st, probs = run([td / "acctdatesuffix.txt",
                         td / "acctdatesuffix.csv"],
                        td / "outacctdatesuffix",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctdatesuffix" / "packet.md").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        check("date-shaped account suffix masked, dates kept",
              all(v not in pkt for v in (
                  "1234-12-11-3456", "98765-12-11-3456",
                  "1234-12-11", "98765432", "98765433",
                  "98765434", "98765435", "98765436"))
              and pkt.count("2026-12-01") == 1
              and "12-01-2026" in pkt
              and "1899-12-01" in pkt and "2100-12-01" in pkt
              and probs == []
              and bool(egress_lint(
                  "Bank account 1234-12-11-3456\n", probe)))

        # --- Re-review of 6d2e1a9: one seeded check per finding ---
        # Policy-bearing headers outside the fixed label
        # vocabulary ("Operating Bank Account", "Bank Account
        # (USD)", "Payee legal name") under a title row with a
        # numeric header cell still stop; the ledger fixture
        # above stays data.
        title_stops = []
        for n, hdr in enumerate((
                "Payee,Operating Bank Account,1",
                "Payee,Bank Account (USD),1",
                "Payee legal name,Bank Acct,1")):
            (td / f"titlevocab{n}.csv").write_text(
                f"Vendor Report,,\n{hdr}\n"
                "Acme,987654321012,5\n", encoding="utf-8")
            try:
                run([td / f"titlevocab{n}.csv"],
                    td / f"outtitlevocab{n}",
                    td / "deny-list.txt", td / "empty2.txt", None)
                title_stops.append(False)
            except ValueError as e:
                title_stops.append(
                    "title row" in str(e)
                    and not (td / f"outtitlevocab{n}"
                             / "packet.md").exists())
        check("title row over non-vocabulary header stops",
              all(title_stops))

        # Separator runs at group boundaries mask like single
        # separators, in prose and in egress lint.
        (td / "seprun.txt").write_text(
            "SSN 123 - 45 - 6789\n"
            "SSN 124--46--6790\n"
            "ITIN 912 - 70 - 1234\n"
            "EIN 12 - 3456789\n"
            "Card 4111 - 1111 - 1111 - 1111\n",
            encoding="utf-8")
        st, probs = run([td / "seprun.txt"], td / "outseprun",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outseprun" / "packet.md").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        check("separator-run identifiers masked",
              all(v not in pkt for v in (
                  "123 - 45", "124--46", "912 - 70",
                  "12 - 3456789", "4111 - 1111"))
              and probs == []
              and bool(egress_lint(
                  "SSN 123 - 45 - 6789\n", probe)))

        # Underscore delimiters do not hide an identifier: in
        # a source filename, in prose, and in egress lint.
        (td / "employee_123-45-6789.txt").write_text(
            "notes\n", encoding="utf-8")
        (td / "underscore.txt").write_text(
            "file employee_124-46-6790_backup\n"
            "bank_account_987654321012\n", encoding="utf-8")
        st, probs = run([td / "employee_123-45-6789.txt",
                         td / "underscore.txt"],
                        td / "outunderscore",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outunderscore" / "packet.md").read_text(
            encoding="utf-8")
        check("underscore-delimited identifiers masked",
              "123-45-6789" not in pkt
              and "124-46-6790" not in pkt
              and "987654321012" not in pkt
              and probs == []
              and bool(egress_lint(
                  "employee_123-45-6789.txt\n", probe)))

        # --- Re-review of a686bc7: one seeded check per finding ---
        # 1. Explicit labels attached to values mask like spaced
        # forms; a longer alphanumeric reference containing
        # digits does not partially match. Invalid attached
        # forms block as near-misses, lint flags the raw form,
        # and a placeholder cell never vaults the raw value.
        (td / "attached.txt").write_text(
            "SSN123-45-6789 SSN123456789 ITIN912701234 "
            "EIN12-3456789 card4111111111111111 "
            "REFABC123456789XYZ\n", encoding="utf-8")
        (td / "attached.csv").write_text(
            "Employee,Amount\nSSN123-45-6789,10\n", encoding="utf-8")
        st, probs = run([td / "attached.txt", td / "attached.csv"],
                        td / "outattached", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outattached" / "packet.md").read_text(
            encoding="utf-8")
        vlt = (td / "outattached" / "vault.json").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        check("label-attached identifiers masked, reference kept",
              all(v not in pkt for v in (
                  "SSN123-45-6789", "SSN123456789", "ITIN912701234",
                  "EIN12-3456789", "card4111111111111111"))
              and "REFABC123456789XYZ" in pkt
              and "123-45-6789" not in vlt and probs == []
              and bool(egress_lint("SSN123-45-6789\n", probe)))
        (td / "attachedbad.txt").write_text(
            "SSN666-45-6789 card4111111111111112\n",
            encoding="utf-8")
        st, probs = run([td / "attachedbad.txt"],
                        td / "outattachedbad", td / "deny-list.txt",
                        td / "empty2.txt", None)
        check("invalid label-attached identifiers block",
              bool(probs)
              and {nm["span"] for nm in st.near_misses}
              == {"666-45-6789", "4111111111111112"})

        # 2. Generated placeholders are protected from deny/vault
        # matching: original "1" and deny entry "Person" both
        # sit inside PERSON_1 without blocking the packet.
        (td / "one.csv").write_text(
            "Employee,Amount\n1,10\n", encoding="utf-8")
        (td / "deny-person.txt").write_text(
            "PERSON: Person\n", encoding="utf-8")
        (td / "person.txt").write_text("Person here\n",
                                       encoding="utf-8")
        st, probs = run([td / "one.csv"], td / "outone",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outone" / "packet.md").read_text(
            encoding="utf-8")
        st2, probs2 = run([td / "person.txt"], td / "outperson",
                          td / "deny-person.txt", td / "empty2.txt",
                          None)
        pkt2 = (td / "outperson" / "packet.md").read_text(
            encoding="utf-8")
        check("placeholder protected from deny/vault matching",
              "PERSON_1" in pkt and probs == []
              and "PERSON_1 here" in pkt2 and probs2 == [])

        # 3. Unicode-aware name boundary: deny "Ana" leaves the
        # distinct name "Anaïs" whole, still matches standalone
        # and underscore-delimited "Ana".
        (td / "deny-ana.txt").write_text("PERSON: Ana\n",
                                         encoding="utf-8")
        (td / "ana.txt").write_text(
            "Anaïs met Ana and _Ana_.\n", encoding="utf-8")
        st, probs = run([td / "ana.txt"], td / "outana",
                        td / "deny-ana.txt", td / "empty2.txt", None)
        pkt = (td / "outana" / "packet.md").read_text(
            encoding="utf-8")
        check("unicode name boundary, underscore still matches",
              "Anaïs met PERSON_1 and _PERSON_1_." in pkt
              and probs == [])

        # 4. A whitespace run inside a listed name matches any
        # whitespace run — newline, double space, tab — in
        # substitution, table-alias resolution, and egress lint.
        (td / "wrapped.txt").write_text(
            "Jane\nExample and Jane  Example and "
            "Jane\tExample approved.\n", encoding="utf-8")
        (td / "wrapped.csv").write_text(
            "Employee,Amount\nJane  Example,10\n",
            encoding="utf-8")
        st, probs = run([td / "wrapped.txt", td / "wrapped.csv"],
                        td / "outwrapped", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outwrapped" / "packet.md").read_text(
            encoding="utf-8")
        probe = State([("PERSON", "Jane Example",
                        ["Jane Example"])], set(), DEFAULT_POLICY)
        check("whitespace-run name matching in packet and lint",
              "Example" not in pkt and "PERSON_2" not in pkt
              and probs == []
              and any("deny-list" in p for p in egress_lint(
                  "Jane\nExample\n", probe)))

        # 5. Underscore/tab separators and a dash-carried line
        # wrap mask like hyphens, in prose, in a source
        # filename, and in egress lint; the invalid form blocks.
        (td / "employee_123_45_6789.txt").write_text(
            "notes\n", encoding="utf-8")
        (td / "seps2.txt").write_text(
            "SSN 123\t45\t6789\nSSN 123-45-\n6789\n"
            "EIN 12_3456789\nCard 4111_1111_1111_1111\n",
            encoding="utf-8")
        st, probs = run([td / "employee_123_45_6789.txt",
                         td / "seps2.txt"], td / "outseps2",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outseps2" / "packet.md").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        check("underscore/tab/line-wrap separators masked",
              all(v not in pkt for v in (
                  "123_45_6789", "123\t45\t6789", "123-45-",
                  "12_3456789", "4111_1111"))
              and probs == []
              and bool(egress_lint(
                  "employee_123_45_6789.txt\n", probe))
              and bool(egress_lint("SSN 666_45_6789\n", probe)))

        # 6. A valid ledger whose first data row carries two
        # header labels and a later numeric description is data,
        # not a displaced header; a policy-word title row whose
        # candidate cells do not fit its typed headers still
        # stops (displaced-header checks above unchanged).
        (td / "ledger2.csv").write_text(
            "Description,Type,Value\n"
            "Bank Account,Debit,10\n"
            "98765432,Debit,20\n", encoding="utf-8")
        st, probs = run([td / "ledger2.csv"], td / "outledger2",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outledger2" / "packet.md").read_text(
            encoding="utf-8")
        (td / "titletyped.csv").write_text(
            "Amount,Date,Total\nPayee,Bank Acct,1\n"
            "Acme,987654321012,5\n", encoding="utf-8")
        try:
            run([td / "titletyped.csv"], td / "outtitletyped",
                td / "deny-list.txt", td / "empty2.txt", None)
            title_typed_stops = False
        except ValueError as e:
            title_typed_stops = "title row" in str(e)
        check("valid ledger stays data, typed title row stops",
              "Bank Account" in pkt and "98765432" in pkt
              and probs == [] and title_typed_stops)

        # 7. Missing-input CLI path invalidates stale artifacts
        # collision-safely: unrelated files survive, and an
        # existing input that is an artifact is not unlinked.
        import contextlib
        stale_cli = td / "outstalecli"
        stale_cli.mkdir()
        for name in ARTIFACT_NAMES:
            (stale_cli / name).write_text("stale", encoding="utf-8")
        (stale_cli / "keep.txt").write_text("keep",
                                            encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            rc = main([str(td / "missing.txt"), "--out",
                       str(stale_cli), "--deny-list",
                       str(td / "deny-list.txt"), "--allow-list",
                       str(td / "empty2.txt")])
        collide_cli = td / "outcollidecli"
        collide_cli.mkdir()
        (collide_cli / "packet.md").write_text(
            "source document\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            rc2 = main([str(collide_cli / "packet.md"),
                        str(td / "missing.txt"), "--out",
                        str(collide_cli), "--deny-list",
                        str(td / "deny-list.txt"), "--allow-list",
                        str(td / "empty2.txt")])
        check("missing input invalidates stale artifacts safely",
              rc == 1 and rc2 == 1
              and all(not (stale_cli / name).exists()
                      for name in ARTIFACT_NAMES)
              and (stale_cli / "keep.txt").read_text(
                  encoding="utf-8") == "keep"
              and (collide_cli / "packet.md").read_text(
                  encoding="utf-8") == "source document\n")

        # --- CodeRabbit review of 89fcf97: one check each ---
        # 1. Token-shaped source text gets no protection; a
        # genuine generated token stays protected even when a
        # deny entry matches inside it.
        (td / "token.txt").write_text(
            "[JANE-REMOVED] approved it. SSN 123-45-6789\n",
            encoding="utf-8")
        st, probs = run([td / "token.txt"], td / "outtoken",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outtoken" / "packet.md").read_text(
            encoding="utf-8")
        (td / "deny-ssn.txt").write_text("PERSON: SSN\n",
                                        encoding="utf-8")
        st2, probs2 = run([td / "token.txt"], td / "outtoken2",
                          td / "deny-ssn.txt", td / "empty2.txt",
                          None)
        pkt2 = (td / "outtoken2" / "packet.md").read_text(
            encoding="utf-8")
        check("token-shaped source unprotected, generated token "
              "protected",
              "JANE" not in pkt and "[SSN-REMOVED]" in pkt
              and probs == [] and "[SSN-REMOVED]" in pkt2
              and probs2 == [])

        # 2. Account-label variants mask; unparseable
        # account-labelled candidates block; a bare unlabelled
        # number and a short ledger code survive.
        (td / "acctlabels.txt").write_text(
            "Acct. 9876543210\nAccount Number - 9876543211\n"
            "Accounts: 9876543212\norder 9876543213\n"
            "account 10100\n", encoding="utf-8")
        st, probs = run([td / "acctlabels.txt"], td / "outacctlab",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outacctlab" / "packet.md").read_text(
            encoding="utf-8")
        (td / "acctbad.txt").write_text(
            "Account: 1234567\nAccount: 987,654,3210\n",
            encoding="utf-8")
        st2, probs2 = run([td / "acctbad.txt"], td / "outacctbad",
                          td / "deny-list.txt", td / "empty2.txt",
                          None)
        check("account label variants masked, unparseable "
              "labelled candidates block",
              all(v not in pkt for v in ("9876543210",
                                         "9876543211",
                                         "9876543212"))
              and "order 9876543213" in pkt
              and "account 10100" in pkt and probs == []
              and bool(probs2)
              and {nm["span"] for nm in st2.near_misses}
              == {"1234567", "987,654,3210"})

        # 3. Invisible/slash SSN separators mask like hyphens;
        # the invalid slash form blocks at N2.
        (td / "ssnseps.txt").write_text(
            "123\u200b-45-6789 123\u00ad45\u00ad6789 "
            "123\u200945\u20096789 123/45/6789\n",
            encoding="utf-8")
        st, probs = run([td / "ssnseps.txt"], td / "outssnseps",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outssnseps" / "packet.md").read_text(
            encoding="utf-8")
        (td / "ssnbad.txt").write_text("666/45/6789\n",
                                      encoding="utf-8")
        st2, probs2 = run([td / "ssnbad.txt"], td / "outssnbad",
                          td / "deny-list.txt", td / "empty2.txt",
                          None)
        check("zero-width/soft-hyphen/thin-space/slash SSN "
              "separators masked, invalid blocks",
              pkt.count("[SSN-REMOVED]") == 4 and probs == []
              and bool(probs2)
              and any(nm["span"] == "666/45/6789"
                      and nm["tier"] == "N2"
                      for nm in st2.near_misses))

        # 4. Long hyphen runs parse in linear time (the
        # separator run has one parse) and still mask.
        import time
        long_dash = "123" + "-" * 6400 + "45-6789"
        probe = State([], set(), DEFAULT_POLICY)
        t0 = time.time()
        collect_near_misses(long_dash, probe, "t")
        dashed = redact_text(long_dash, probe, "t")
        check("long hyphen run linear-time and masked",
              dashed == "[SSN-REMOVED]"
              and time.time() - t0 < 2.0)

        # 5. Compact EIN after a prose connector masks;
        # length-off labelled EIN blocks.
        (td / "einconn.txt").write_text(
            "EIN number is 123456789. EIN is 900000001.\n",
            encoding="utf-8")
        st, probs = run([td / "einconn.txt"], td / "outeinconn",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outeinconn" / "packet.md").read_text(
            encoding="utf-8")
        (td / "einbad.txt").write_text("EIN is 12345678\n",
                                      encoding="utf-8")
        st2, probs2 = run([td / "einbad.txt"], td / "outeinbad",
                          td / "deny-list.txt", td / "empty2.txt",
                          None)
        check("compact EIN after connector masked, length-off "
              "blocks",
              "123456789" not in pkt and "900000001" not in pkt
              and probs == [] and bool(probs2)
              and any(nm["kind"] == "EIN"
                      for nm in st2.near_misses))

        # 6. Acct / Checking Account / Account ID / GL Account
        # headers mask account-shaped cells, keep names and
        # short ledger codes; lint re-scan covers them too.
        (td / "acctheaders.csv").write_text(
            "Acct,Checking Account,Account ID,GL Account,Amount\n"
            "9876543210,9876543211,9876543212,10100,10\n"
            "Payroll,Operating,GL-101,10200,20\n",
            encoding="utf-8")
        st, probs = run([td / "acctheaders.csv"],
                        td / "outacctheaders", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outacctheaders" / "packet.md").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        check("account header aliases mask values, keep names/"
              "codes",
              all(v not in pkt for v in ("9876543210",
                                         "9876543211",
                                         "9876543212"))
              and "Payroll" in pkt and "Operating" in pkt
              and "10100" in pkt and "10200" in pkt
              and probs == []
              and bool(egress_lint(
                  "| Checking Account |\n|---|\n"
                  "| 9876543210 |\n", probe)))

        # 7/10. XLSX: cells omitting r take the next column in
        # document order; date-formatted serials convert to
        # ISO dates in both workbook date systems.
        def write_raw_book(name, rows_xml, styles_xml=None,
                           workbook_pr=""):
            with zipfile.ZipFile(td / name, "w") as zf:
                zf.writestr(
                    "xl/workbook.xml",
                    f'<workbook xmlns="{ns_main}" '
                    f'xmlns:r="{ns_r}">{workbook_pr}<sheets>'
                    '<sheet name="Sheet" sheetId="1" '
                    'r:id="rId1"/></sheets></workbook>')
                zf.writestr(
                    "xl/_rels/workbook.xml.rels",
                    '<Relationships xmlns="http://schemas.'
                    'openxmlformats.org/package/2006/'
                    'relationships"><Relationship Id="rId1" '
                    'Type="x" Target="worksheets/sheet1.xml"/>'
                    '</Relationships>')
                if styles_xml:
                    zf.writestr("xl/styles.xml", styles_xml)
                zf.writestr(
                    "xl/worksheets/sheet1.xml",
                    f'<worksheet xmlns="{ns_main}"><sheetData>'
                    f'{rows_xml}</sheetData></worksheet>')

        write_raw_book(
            "noref.xlsx",
            '<row><c t="inlineStr"><is><t>Employee</t></is></c>'
            '<c t="inlineStr"><is><t>Amount</t></is></c></row>'
            '<row><c t="inlineStr"><is><t>Jane Example</t></is>'
            '</c><c><v>10</v></c></row>')
        write_raw_book(
            "mixedref.xlsx",
            '<row><c r="B1"><v>20</v></c><c><v>30</v></c></row>')
        sheets = read_xlsx(td / "mixedref.xlsx")
        st, probs = run([td / "noref.xlsx"], td / "outnoref",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outnoref" / "packet.md").read_text(
            encoding="utf-8")
        check("xlsx cells omitting r inferred in order",
              sheets["Sheet"][0] == ["", "20", "30"]
              and "PERSON_1" in pkt and "10" in pkt
              and probs == [])

        styles_xml = (
            f'<styleSheet xmlns="{ns_main}"><numFmts count="1">'
            '<numFmt numFmtId="164" formatCode="yyyy-mm-dd"/>'
            '</numFmts><cellXfs count="4">'
            '<xf numFmtId="0"/><xf numFmtId="14"/>'
            '<xf numFmtId="164"/><xf numFmtId="3"/>'
            '</cellXfs></styleSheet>')
        write_raw_book(
            "dates.xlsx",
            '<row><c r="A1" t="inlineStr"><is><t>Date</t></is>'
            '</c><c r="B1" t="inlineStr"><is><t>Stamp</t></is>'
            '</c><c r="C1" t="inlineStr"><is><t>Amount</t></is>'
            '</c></row>'
            '<row><c r="A2" s="1"><v>46000</v></c>'
            '<c r="B2" s="2"><v>46000.5</v></c>'
            '<c r="C2" s="3"><v>46000</v></c></row>',
            styles_xml)
        write_raw_book(
            "dates1904.xlsx",
            '<row><c r="A1" t="inlineStr"><is><t>Date</t></is>'
            '</c></row>'
            '<row><c r="A2" s="1"><v>44538</v></c></row>',
            styles_xml,
            '<workbookPr date1904="1"/>')
        st, probs = run([td / "dates.xlsx", td / "dates1904.xlsx"],
                        td / "outdates", td / "deny-list.txt",
                        td / "empty2.txt", None)
        pkt = (td / "outdates" / "packet.md").read_text(
            encoding="utf-8")
        check("xlsx date serials convert to ISO dates "
              "(1900/1904, custom format, amount untouched)",
              pkt.count("2025-12-09") == 3
              and "2025-12-09 12:00:00" in pkt
              and "| 46000 |" in pkt and probs == []
              and _xlsx_serial_to_iso(1, False) == "1900-01-01"
              and _xlsx_serial_to_iso(60, False) == "1900-02-28"
              and _xlsx_serial_to_iso(61, False) == "1900-03-01"
              and _xlsx_serial_to_iso(0.5, False) == "12:00:00")

        # 8. Compact TAXID header drops in both policy
        # definitions.
        (td / "taxid.csv").write_text(
            "Employee,TAXID,Amount\nJane Example,123456789,10\n",
            encoding="utf-8")
        st, probs = run([td / "taxid.csv"], td / "outtaxid",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outtaxid" / "packet.md").read_text(
            encoding="utf-8")
        file_policy = load_policy(BASE / "schema-policy.json")
        check("compact TAXID column dropped (both policies)",
              "123456789" not in pkt and probs == []
              and classify_column("TAXID", DEFAULT_POLICY)[0]
              == "drop"
              and classify_column("TAXID", file_policy)[0]
              == "drop"
              and classify_column("Checking Account",
                                  file_policy)[0] == "keep")

        # 9. Internationalized emails placeholder whole,
        # ASCII control included.
        (td / "emails.txt").write_text(
            "josé@example.com renée.smith@example.com "
            "info@münchen.example jane@example.com\n",
            encoding="utf-8")
        st, probs = run([td / "emails.txt"], td / "outemails",
                        td / "deny-list.txt", td / "empty2.txt", None)
        pkt = (td / "outemails" / "packet.md").read_text(
            encoding="utf-8")
        check("internationalized emails placeholdered whole",
              all(v not in pkt for v in (
                  "josé@example.com", "renée.smith@example.com",
                  "info@münchen.example", "jane@example.com",
                  "renée", "münchen"))
              and "EMAIL_4" in pkt and probs == [])

        # --- CodeRabbit review of 19d4e76: one check each ---
        # 1. Tax Identification Number / Tax Identifier headers
        # drop under both policies; compact TAXID still drops.
        (td / "taxident.csv").write_text(
            "Tax Identification Number,Tax Identifier,TAXID,"
            "Amount\n123456789,234567891,345678912,10\n",
            encoding="utf-8")
        taxident_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "taxident.csv"],
                            td / f"outtaxident{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outtaxident{label}"
                   / "packet.md").read_text(encoding="utf-8")
            taxident_ok = taxident_ok and probs == [] and all(
                v not in pkt for v in ("123456789", "234567891",
                                       "345678912"))
        check("tax identification/identifier headers dropped "
              "(both policies)", taxident_ok)

        # 2. Anchored keep aliases: holder/owner name columns
        # placeholder as ENTITY instead of leaking as keep;
        # the exact Checking Account / Account ID headers
        # still mask numeric account values.
        (td / "holder.csv").write_text(
            "Checking Account Holder Name,Account ID Owner "
            "Name,Checking Account,Account ID\n"
            "Alice Exampleton,Bob Sampleton,9876543210,"
            "9876543211\n",
            encoding="utf-8")
        holder_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "holder.csv"],
                            td / f"outholder{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outholder{label}"
                   / "packet.md").read_text(encoding="utf-8")
            holder_ok = holder_ok and probs == [] and all(
                v not in pkt for v in ("Alice Exampleton",
                                       "Bob Sampleton",
                                       "9876543210",
                                       "9876543211")) \
                and "ENTITY_1" in pkt and "ENTITY_2" in pkt \
                and pkt.count("[BANK_ACCOUNT-REMOVED]") == 2
        check("holder/owner name columns placeholdered, exact "
              "account aliases mask values (both policies)",
              holder_ok)

        # 3. No possessive quantifiers or atomic groups (both
        # need Python 3.11+; the quickstart is plain Python 3),
        # and long separator/label runs stay linear-time.
        source_text = (BASE / "redact.py").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        t0 = time.time()
        for long_text in ("123" + " -" * 3200 + "45-6789",
                          "account" + " " * 6400 + "x",
                          "SSN" + "-" * 6400 + "x"):
            collect_near_misses(long_text, probe, "t")
            redact_text(long_text, probe, "t")
        check("no possessive/atomic regex (Python 3.9-safe), "
              "long runs linear-time",
              ("*" + "+") not in source_text
              and ("+" + "+") not in source_text
              and ("(?" + ">") not in source_text
              and time.time() - t0 < 2.0)

        # 4. Break-before-dash wraps mask (text and a PDF
        # string split at the dash); a bare newline between
        # digit groups is still not a separator.
        (td / "wrap.txt").write_text(
            "SSN 123\n-45-6789 and 123-45\n-6789 and "
            "ITIN 912\n-70-1234. Bare 123\n45 6789 end.\n",
            encoding="utf-8")
        st, probs = run([td / "wrap.txt"], td / "outwrap",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outwrap" / "packet.md").read_text(
            encoding="utf-8")
        (td / "wrap.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 69 >>\nstream\n"
            b"BT (Opening paragraph SSN 123) Tj "
            b"(-45-6789 total revenue here) Tj ET\n"
            b"endstream\nendobj\n%%EOF\n")
        st2, probs2 = run([td / "wrap.pdf"], td / "outwrappdf",
                          td / "deny-list.txt", td / "empty2.txt",
                          None)
        pkt2 = (td / "outwrappdf" / "packet.md").read_text(
            encoding="utf-8")
        check("break-before-dash SSN/ITIN masked (text + PDF), "
              "bare newline not a separator",
              pkt.count("[SSN-REMOVED]") == 2
              and "[ITIN-REMOVED]" in pkt
              and "123\n45 6789" in pkt and probs == []
              and "[SSN-REMOVED]" in pkt2
              and "-45-6789" not in pkt2 and probs2 == [])

        # 5. XLSX elapsed-time formats keep their category:
        # 1.5 at [h]:mm:ss (custom and built-in 46) is
        # 36:00:00, not a 1900 calendar date.
        elapsed_styles = (
            f'<styleSheet xmlns="{ns_main}"><numFmts count="1">'
            '<numFmt numFmtId="165" formatCode="[h]:mm:ss"/>'
            '</numFmts><cellXfs count="3">'
            '<xf numFmtId="0"/><xf numFmtId="165"/>'
            '<xf numFmtId="46"/></cellXfs></styleSheet>')
        write_raw_book(
            "elapsed.xlsx",
            '<row><c r="A1" t="inlineStr"><is><t>Hours</t></is>'
            '</c><c r="B1" t="inlineStr"><is><t>Elapsed</t>'
            '</is></c></row>'
            '<row><c r="A2" s="1"><v>1.5</v></c>'
            '<c r="B2" s="2"><v>1.5</v></c></row>',
            elapsed_styles)
        st, probs = run([td / "elapsed.xlsx"], td / "outelapsed",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outelapsed" / "packet.md").read_text(
            encoding="utf-8")
        check("xlsx elapsed-time 1.5 stays 36:00:00 "
              "(custom + built-in format)",
              pkt.count("36:00:00") == 2
              and "1900-01-01" not in pkt and probs == [])

        # 6. FEIN / Employer ID / SS # / Acct Num headers drop
        # under both policies and prose FEIN masks, while
        # Account (Payroll) and Acct (short code) survive.
        (td / "identheaders.csv").write_text(
            "FEIN,Employer ID,SS #,Acct Num,Account,Acct,"
            "Amount\n"
            "12-3456789,23-4567891,123-45-6789,9876543210,"
            "Payroll,10100,10\n", encoding="utf-8")
        ident_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "identheaders.csv"],
                            td / f"outident{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outident{label}"
                   / "packet.md").read_text(encoding="utf-8")
            ident_ok = ident_ok and probs == [] and all(
                v not in pkt for v in ("12-3456789",
                                       "23-4567891",
                                       "123-45-6789",
                                       "9876543210")) \
                and "Payroll" in pkt and "10100" in pkt
        (td / "fein.txt").write_text(
            "FEIN12-3456789 and FEIN 23-4567891\n",
            encoding="utf-8")
        st, probs = run([td / "fein.txt"], td / "outfein",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outfein" / "packet.md").read_text(
            encoding="utf-8")
        check("FEIN/Employer ID/SS #/Acct Num dropped (both "
              "policies), prose FEIN masked, Account/Acct kept",
              ident_ok and "12-3456789" not in pkt
              and "23-4567891" not in pkt
              and pkt.count("[EIN-REMOVED]") == 2
              and probs == [])

        # 7. Partly masked account labels flag the uncovered
        # remainder; a whole-date remainder and a fully
        # covered candidate stay unblocked.
        (td / "partial.txt").write_text(
            "account 12345678/90123\naccount 12345678,901\n",
            encoding="utf-8")
        st, probs = run([td / "partial.txt"], td / "outpartial",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        (td / "partialok.txt").write_text(
            "account 98765432 12/01/2026\n"
            "account 987654321012 250000.00\n",
            encoding="utf-8")
        st2, probs2 = run([td / "partialok.txt"],
                          td / "outpartialok",
                          td / "deny-list.txt", td / "empty2.txt",
                          None)
        check("partly masked account remainder flags and "
              "blocks; date/fully-covered stay clean",
              bool(probs)
              and {nm["span"] for nm in st.near_misses}
              == {"90123", "901"}
              and probs2 == [] and st2.near_misses == [])

        # 8. Grouped account cells mask whole and block;
        # names, short codes, and whole dates stay unflagged;
        # the Markdown lint flags grouped cells on its own;
        # allow-listing the spans dismisses flag and mask.
        (td / "grouped.csv").write_text(
            "Account,Amount\n98765/43210,10\n"
            '"987,654,3210",20\n12/34567890,30\n'
            "Payroll,40\n10100,50\n12/01/2026,60\n",
            encoding="utf-8")
        st, probs = run([td / "grouped.csv"], td / "outgrouped",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outgrouped" / "packet.md").read_text(
            encoding="utf-8")
        probe = State([], set(), DEFAULT_POLICY)
        (td / "grouped-allow.txt").write_text(
            "98765/43210\n987,654,3210\n12/34567890\n",
            encoding="utf-8")
        st2, probs2 = run([td / "grouped.csv"],
                          td / "outgroupedallow",
                          td / "deny-list.txt",
                          td / "grouped-allow.txt", None)
        pkt2 = (td / "outgroupedallow" / "packet.md").read_text(
            encoding="utf-8")
        check("grouped account cells mask whole and block, "
              "lint flags them, benign cells unflagged",
              bool(probs)
              and {nm["span"] for nm in st.near_misses}
              == {"98765/43210", "987,654,3210", "12/34567890"}
              and all(v not in pkt for v in ("98765/43210",
                                             "987,654,3210",
                                             "12/34567890",
                                             "12/["))
              and "Payroll" in pkt and "10100" in pkt
              and "12/01/2026" in pkt
              and bool(egress_lint(
                  "| Account |\n|---|\n| 98765/43210 |\n",
                  probe))
              and egress_lint(
                  "| Account |\n|---|\n| 12/01/2026 |\n"
                  "| 101/00 |\n| Payroll |\n", probe) == []
              and probs2 == [] and "98765/43210" in pkt2
              and "12/34567890" in pkt2)

        # 9. Possessive deny match reports the full name
        # variant, not a truncated one.
        (td / "deny-james.txt").write_text("PERSON: James\n",
                                          encoding="utf-8")
        (td / "notes.txt").write_text("James's book\n",
                                     encoding="utf-8")
        st, probs = run([td / "notes.txt"], td / "outjames",
                        td / "deny-james.txt", td / "empty2.txt",
                        None)
        rep = (td / "outjames" / "report.md").read_text(
            encoding="utf-8")
        check("possessive deny match reports full variant",
              "PERSON_1: 1x — James" in rep and probs == [])

        # --- CodeRabbit review of 034ca9a: one check each ---
        # 1. Qualified account headers ("Checking Account
        # (USD)") value-check like the exact aliases under
        # both policies, in masking and in the lint; holder
        # name columns still placeholder as ENTITY.
        (td / "qualified.csv").write_text(
            "Checking Account (USD),Account ID (USD),"
            "Checking Account Holder Name,Amount\n"
            "987654321012,987654321013,Alice Exampleton,10\n",
            encoding="utf-8")
        qualified_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "qualified.csv"],
                            td / f"outqualified{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outqualified{label}"
                   / "packet.md").read_text(encoding="utf-8")
            qualified_ok = qualified_ok and probs == [] and all(
                v not in pkt for v in ("987654321012",
                                       "987654321013",
                                       "Alice Exampleton")) \
                and "ENTITY_1" in pkt \
                and pkt.count("[BANK_ACCOUNT-REMOVED]") == 2
        probe = State([], set(), DEFAULT_POLICY)
        check("qualified account headers mask values (both "
              "policies + lint), holder names placeholder",
              qualified_ok
              and bool(egress_lint(
                  "| Checking Account (USD) |\n|---|\n"
                  "| 987654321012 |\n", probe)))

        # 2. A never-egress identifier misformatted as XLSX
        # elapsed time stays raw for recognition instead of
        # converting to a reversible duration; a normal
        # duration still converts.
        write_raw_book(
            "elapsedaba.xlsx",
            '<row><c r="A1" t="inlineStr"><is><t>Reference</t>'
            '</is></c><c r="B1" t="inlineStr"><is><t>Hours</t>'
            '</is></c></row>'
            '<row><c r="A2" s="2"><v>111000025</v></c>'
            '<c r="B2" s="1"><v>1.5</v></c></row>',
            elapsed_styles)
        st, probs = run([td / "elapsedaba.xlsx"],
                        td / "outelapsedaba",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outelapsedaba"
               / "packet.md").read_text(encoding="utf-8")
        check("xlsx elapsed-formatted ABA masked, not encoded "
              "as a duration; 1.5 stays 36:00:00",
              "111000025" not in pkt
              and "2664000600" not in pkt
              and "36:00:00" in pkt and probs == [])

        # 3. An allow-listed grouped candidate exempts only
        # its own span: an independent account number before
        # or after it masks, and the lint blocks it raw.
        (td / "allowprefix.csv").write_text(
            "Account,Amount\n"
            "12345678 12/34567890,10\n"
            "12/34567890 87654321,20\n",
            encoding="utf-8")
        (td / "allowprefix-allow.txt").write_text(
            "12/34567890\n", encoding="utf-8")
        st, probs = run([td / "allowprefix.csv"],
                        td / "outallowprefix",
                        td / "deny-list.txt",
                        td / "allowprefix-allow.txt", None)
        pkt = (td / "outallowprefix"
               / "packet.md").read_text(encoding="utf-8")
        probe = State([], {"12/34567890"}, DEFAULT_POLICY)
        check("allow-listed grouped span exempts only itself; "
              "independent prefix/suffix account masks, lint "
              "blocks raw",
              probs == []
              and "12345678" not in pkt
              and "87654321" not in pkt
              and pkt.count("12/34567890") == 2
              and pkt.count("[BANK_ACCOUNT-REMOVED]") == 2
              and bool(egress_lint(
                  "| Account |\n|---|\n"
                  "| 12345678 12/34567890 |\n", probe))
              and egress_lint(
                  "| Account |\n|---|\n| 12/34567890 |\n",
                  probe) == [])

        # --- CodeRabbit review of c54ffa1: one check each ---
        # 1. Parenthetical qualifiers are currency-only: a
        # "(Holder Name)"/"(Customer)" suffix placeholders as
        # ENTITY under both policies instead of riding the
        # keep alias raw; "(USD)" still value-checks.
        (td / "parenname.csv").write_text(
            "Checking Account (Holder Name),"
            "Account (Customer),Checking Account (USD),"
            "Amount\n"
            "Alice Exampleton,Bob Exampleton,987654321012,10\n",
            encoding="utf-8")
        paren_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "parenname.csv"],
                            td / f"outparen{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outparen{label}"
                   / "packet.md").read_text(encoding="utf-8")
            paren_ok = paren_ok and probs == [] and all(
                v not in pkt for v in ("Alice Exampleton",
                                       "Bob Exampleton",
                                       "987654321012")) \
                and "ENTITY_1" in pkt and "ENTITY_2" in pkt \
                and "[BANK_ACCOUNT-REMOVED]" in pkt
        check("parenthetical name qualifiers placeholder, "
              "(USD) still masks (both policies)", paren_ok)

        # 2. Invalid date-shaped account values mask: the
        # whole-date exemption carries the account grammar's
        # year/month/day constraints, so "9876-54-32" is an
        # account number, while a real date survives; the
        # lint blocks the raw value too.
        (td / "invaliddate.csv").write_text(
            "Account,Amount\n9876-54-32,10\n2026-12-01,20\n",
            encoding="utf-8")
        invalid_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "invaliddate.csv"],
                            td / f"outinvalid{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outinvalid{label}"
                   / "packet.md").read_text(encoding="utf-8")
            invalid_ok = invalid_ok and probs == [] \
                and "9876-54-32" not in pkt \
                and "[BANK_ACCOUNT-REMOVED]" in pkt \
                and "2026-12-01" in pkt
        probe = State([], set(), DEFAULT_POLICY)
        check("invalid date-shaped account masks, valid date "
              "kept (both policies + lint)",
              invalid_ok
              and bool(egress_lint(
                  "| Account |\n|---|\n| 9876-54-32 |\n",
                  probe))
              and egress_lint(
                  "| Account |\n|---|\n| 2026-12-01 |\n",
                  probe) == [])

        # --- CodeRabbit review of 472e05a: one check ---
        # Unlisted currency qualifiers (SEK/NOK/USDC) keep the
        # broad account-value check under both policies and in
        # the lint, while the restricted keep rules still let a
        # "(Holder Name)" column placeholder -- including a
        # name+number cell, which masks whole, never retained.
        (td / "sek.csv").write_text(
            "Checking Account (SEK),Account NOK,"
            "Account ID (USDC),"
            "Checking Account (Holder Name),Amount\n"
            "987654321012,987654321013,987654321014,"
            "Alice Exampleton,10\n"
            "Payroll,Operating,GL-101,"
            "Bob Exampleton 987654321015,20\n",
            encoding="utf-8")
        sek_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "sek.csv"],
                            td / f"outsek{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outsek{label}"
                   / "packet.md").read_text(encoding="utf-8")
            sek_ok = sek_ok and probs == [] and all(
                v not in pkt for v in ("987654321012",
                                       "987654321013",
                                       "987654321014",
                                       "987654321015",
                                       "Alice Exampleton",
                                       "Bob Exampleton")) \
                and "ENTITY_1" in pkt \
                and pkt.count("[BANK_ACCOUNT-REMOVED]") >= 3 \
                and "Payroll" in pkt
        probe = State([], set(), DEFAULT_POLICY)
        check("unlisted currency qualifiers mask values (both "
              "policies + lint), holder names placeholder",
              sek_ok
              and bool(egress_lint(
                  "| Checking Account (SEK) |\n|---|\n"
                  "| 987654321012 |\n", probe)))

        # --- CodeRabbit review of 9ab6005: three checks ---
        # 1. Plural "Account Numbers"/"Acct Numbers" headers
        # drop like the singular (the word boundary that keeps
        # "Account NOK" out of "no" stays). 2. An empty
        # parenthetical qualifier ("Checking Account ()")
        # still value-checks. 3. A name+number cell in a
        # placeholder column under an account-value header
        # masks whole: the number reaches neither packet,
        # vault.json, nor report.md; a grouped candidate
        # there flag-and-blocks as a near-miss.
        (td / "plural.csv").write_text(
            "Account Numbers,Acct Numbers,Card Numbers,"
            "Checking Account (),"
            "Checking Account (Holder Name),Amount\n"
            "987654321012,987654321013,987654321014,"
            "987654321015,Alice Exampleton 987654321016,10\n"
            ",,,,Bob Exampleton,20\n",
            encoding="utf-8")
        (td / "groupedholder.csv").write_text(
            "Checking Account (Holder Name),Amount\n"
            "Alice Exampleton 98765/43210,10\n",
            encoding="utf-8")
        plural_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "plural.csv"],
                            td / f"outplural{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            out = td / f"outplural{label}"
            pkt = (out / "packet.md").read_text(encoding="utf-8")
            vault = (out / "vault.json").read_text(
                encoding="utf-8")
            report = (out / "report.md").read_text(
                encoding="utf-8")
            plural_ok = plural_ok and probs == [] and all(
                v not in pkt and v not in vault
                and v not in report
                for v in ("987654321012", "987654321013",
                          "987654321014", "987654321015",
                          "987654321016", "Alice Exampleton")) \
                and "Account Numbers" not in pkt \
                and pkt.count("[BANK_ACCOUNT-REMOVED]") >= 2 \
                and "ENTITY_1" in pkt \
                and "Bob Exampleton" not in pkt
            st, probs = run([td / "groupedholder.csv"],
                            td / f"outgrouped{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            out = td / f"outgrouped{label}"
            pkt = (out / "packet.md").read_text(encoding="utf-8")
            vault = (out / "vault.json").read_text(
                encoding="utf-8")
            report = (out / "report.md").read_text(
                encoding="utf-8")
            plural_ok = plural_ok and bool(probs) \
                and "98765/43210" not in pkt \
                and "98765/43210" not in vault \
                and "Alice Exampleton" not in pkt \
                and "[BANK_ACCOUNT-REMOVED]" in pkt
        probe = State([], set(), DEFAULT_POLICY)
        check("plural number headers drop, empty qualifier "
              "masks, holder name+number never vaulted "
              "(both policies + lint)",
              plural_ok
              and bool(egress_lint(
                  "| Checking Account () |\n|---|\n"
                  "| 987654321012 |\n", probe)))

        # --- CodeRabbit review of 5b089aa: three checks ---
        # 1. Numbered number-columns ("Account No1/No2",
        # "Acct Number1", "Card No1") drop like the unnumbered
        # forms, while "Account NOK" still only value-checks
        # and numbered name columns ("Account 1", "Acct 2")
        # mask numbers but keep names. 2. A qualified
        # account-value header ("Checking Account (SEK)") is
        # header evidence for title-row detection, so the
        # valid ledger under it no longer stops. 3. A
        # whole-cell mask in a placeholder column (account
        # run, or a valid SSN) still collects an independent
        # near-miss beside it and flag-and-blocks, with no
        # raw identifier in packet, vault, or report.
        (td / "numbered.csv").write_text(
            "Account No1,Account No2,Acct Number1,Card No1,"
            "Account 1,Acct 2,Account NOK,Amount\n"
            "987654321012,987654321013,987654321014,"
            "987654321015,987654321016,987654321017,"
            "987654321018,10\n"
            ",,,,Payroll,Operating,GL-101,20\n",
            encoding="utf-8")
        (td / "sektitle.csv").write_text(
            "Checking Account (SEK),Type,Value\n"
            "Bank Account,Debit,10\n"
            "98765432,Debit,20\n",
            encoding="utf-8")
        # Each whole-cell masking path in its own run: with
        # both cells in one file, either path collecting the
        # flag satisfied the assertion for both.
        (td / "holderflag.csv").write_text(
            "Checking Account (Holder Name),Amount\n"
            "Alice Exampleton 987654321012 SSN 123-45-67B9,10\n",
            encoding="utf-8")
        (td / "employeeflag.csv").write_text(
            "Employee,Amount\n"
            "123-45-6789 123-45-67B9,10\n",
            encoding="utf-8")
        numbered_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "numbered.csv"],
                            td / f"outnumbered{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outnumbered{label}"
                   / "packet.md").read_text(encoding="utf-8")
            numbered_ok = numbered_ok and probs == [] and all(
                v not in pkt for v in (
                    "987654321012", "987654321013",
                    "987654321014", "987654321015",
                    "987654321016", "987654321017",
                    "987654321018", "Account No1",
                    "Account No2", "Acct Number1",
                    "Card No1")) \
                and "Account 1" in pkt and "Payroll" in pkt \
                and "Operating" in pkt and "GL-101" in pkt \
                and pkt.count("[BANK_ACCOUNT-REMOVED]") >= 3
            st, probs = run([td / "sektitle.csv"],
                            td / f"outsektitle{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outsektitle{label}"
                   / "packet.md").read_text(encoding="utf-8")
            numbered_ok = numbered_ok and probs == [] \
                and "98765432" not in pkt \
                and "Bank Account" in pkt \
                and "[BANK_ACCOUNT-REMOVED]" in pkt
            st, probs = run([td / "holderflag.csv"],
                            td / f"outholderflag{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            out = td / f"outholderflag{label}"
            pkt = (out / "packet.md").read_text(encoding="utf-8")
            vault = (out / "vault.json").read_text(
                encoding="utf-8")
            report = (out / "report.md").read_text(
                encoding="utf-8")
            numbered_ok = numbered_ok and bool(probs) \
                and any(nm["span"] == "123-45-67B9"
                        for nm in st.near_misses) \
                and all(v not in pkt and v not in vault
                        and v not in report
                        for v in ("987654321012",
                                  "Alice Exampleton",
                                  "123-45-6789"))
            st, probs = run([td / "employeeflag.csv"],
                            td / f"outemployeeflag{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            out = td / f"outemployeeflag{label}"
            pkt = (out / "packet.md").read_text(encoding="utf-8")
            vault = (out / "vault.json").read_text(
                encoding="utf-8")
            report = (out / "report.md").read_text(
                encoding="utf-8")
            numbered_ok = numbered_ok and bool(probs) \
                and any(nm["span"] == "123-45-67B9"
                        for nm in st.near_misses) \
                and all(v not in pkt and v not in vault
                        and v not in report
                        for v in ("123-45-6789",))
        probe = State([], set(), DEFAULT_POLICY)
        check("numbered headers drop/value-check, qualified "
              "header is title evidence, masked placeholder "
              "cells still flag near-misses (both policies "
              "+ lint)",
              numbered_ok
              and bool(egress_lint(
                  "| Account 1 |\n|---|\n| 987654321012 |\n",
                  probe)))

        # --- CodeRabbit review of 31784a0: four findings ---
        # 1. Near-miss context distances are judged on the
        # original cell: masking a valid SSN + long email to
        # short tokens must not pull a distant number inside
        # the SSN context window and false-block. 2. (Above:
        # each whole-cell masking path asserted in its own
        # run.) 3. Equal header-signal counts do not dismiss
        # a displaced sensitive header ("Checking Account
        # (SEK),Description" over "Payee,SSN" stops; the
        # genuine SEK ledger above still passes). 4.
        # Overlapping exact spans union-mask, so trailing
        # digits reach neither packet nor report context.
        (td / "distance.csv").write_text(
            "Employee,Amount\n"
            "\"SSN 123-45-6789 " + "a" * 60
            + "@example.com 999456789\",10\n",
            encoding="utf-8")
        (td / "displaced.csv").write_text(
            "Checking Account (SEK),Description\n"
            "Payee,SSN\n"
            "A synthetic company name for the monthly "
            "payroll export,123456789\n",
            encoding="utf-8")
        (td / "overlap.csv").write_text(
            "Employee,Amount\n"
            "\"Bank account 123-45-6789 987654321012; "
            "SSN 123-45-67B9\",10\n",
            encoding="utf-8")
        review_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "distance.csv"],
                            td / f"outdistance{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outdistance{label}"
                   / "packet.md").read_text(encoding="utf-8")
            review_ok = review_ok and probs == [] \
                and st.near_misses == [] \
                and "123-45-6789" not in pkt \
                and "999456789" not in pkt
            try:
                run([td / "displaced.csv"],
                    td / f"outdisplaced{label}",
                    td / "deny-list.txt", td / "empty2.txt",
                    policy)
                review_ok = False
            except ValueError as e:
                review_ok = review_ok \
                    and "title row" in str(e)
            st, probs = run([td / "overlap.csv"],
                            td / f"outoverlap{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            out = td / f"outoverlap{label}"
            pkt = (out / "packet.md").read_text(encoding="utf-8")
            vault = (out / "vault.json").read_text(
                encoding="utf-8")
            report = (out / "report.md").read_text(
                encoding="utf-8")
            review_ok = review_ok and bool(probs) \
                and any(nm["span"] == "123-45-67B9"
                        for nm in st.near_misses) \
                and all(v not in pkt and v not in vault
                        and v not in report
                        for v in ("987654321012",
                                  "123-45-6789"))
        check("near-miss distances judged pre-mask, equal "
              "signals do not dismiss displaced header, "
              "overlapping spans union-mask (both policies)",
              review_ok)

        # --- CodeRabbit review of d8c88f4: three findings ---
        # 1. A signal-count tie alone does not reject a valid
        # ledger row ("Account,Description" over "Bank
        # Account,Debit"): the account name sits under an
        # already value-checked column, unlike the displaced
        # SSN above. 2. Flag contexts include header-derived
        # account runs, so a bare account beside a grouped
        # candidate reaches neither packet nor report (both
        # masking paths, both policies), while the grouped
        # candidate stays flagged and the packet blocked.
        # 3. A numeric XLSX cell in scientific notation
        # expands losslessly before recognition, so the card
        # it encodes masks like its plain form.
        (td / "tieledger.csv").write_text(
            "Account,Description\n"
            "Bank Account,Debit\n"
            "987654321012,Debit\n",
            encoding="utf-8")
        tie_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            st, probs = run([td / "tieledger.csv"],
                            td / f"outtie{label}",
                            td / "deny-list.txt", td / "empty2.txt",
                            policy)
            pkt = (td / f"outtie{label}"
                   / "packet.md").read_text(encoding="utf-8")
            tie_ok = tie_ok and probs == [] \
                and "Bank Account" in pkt \
                and "987654321012" not in pkt \
                and "[BANK_ACCOUNT-REMOVED]" in pkt
        check("signal-count tie under value-checked account "
              "column is a ledger row (both policies)", tie_ok)

        flagctx_ok = True
        for hdr in ("Checking Account (Holder Name)",
                    "Account"):
            (td / "flagctx.csv").write_text(
                f"{hdr},Amount\n"
                "876543210987; 98765/43210,10\n",
                encoding="utf-8")
            for label, policy in (("default", None),
                                  ("schema",
                                   BASE / "schema-policy.json")):
                out = td / f"outflagctx{label}{len(hdr)}"
                st, probs = run([td / "flagctx.csv"], out,
                                td / "deny-list.txt",
                                td / "empty2.txt", policy)
                pkt = (out / "packet.md").read_text(
                    encoding="utf-8")
                vault = (out / "vault.json").read_text(
                    encoding="utf-8")
                report = (out / "report.md").read_text(
                    encoding="utf-8")
                flagctx_ok = flagctx_ok and bool(probs) \
                    and any(nm["span"] == "98765/43210"
                            for nm in st.near_misses) \
                    and "876543210987" not in pkt \
                    and "876543210987" not in vault \
                    and "876543210987" not in report
        check("flag context sanitizes header-derived account "
              "run beside grouped candidate (both paths, "
              "both policies)", flagctx_ok)

        write_book("scinot.xlsx",
                   '<c r="A2"><v>3.78282246310005E14</v></c>')
        st, probs = run([td / "scinot.xlsx"], td / "outscinot",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        pkt = (td / "outscinot" / "packet.md").read_text(
            encoding="utf-8")
        check("xlsx scientific-notation numeric expands "
              "before recognition (card masked)",
              probs == []
              and "3.78282246310005E14" not in pkt
              and "378282246310005" not in pkt
              and "[CREDIT_CARD-REMOVED]" in pkt)

        # --- CodeRabbit review of b0a892a: two findings ---
        # 1. A placeholder header displaced under an
        # unprotected column defeats the signal-tie ledger
        # exception ("Bank Account,Employee" under
        # "Account,Description" shipped names raw), while
        # the intended "Bank Account,Debit" row above stays
        # accepted. 2. An exact identifier overlapping the
        # grouped candidate (SSN sharing its last four)
        # masks in the flag context on both masking paths,
        # so report.md carries no raw SSN; the grouped
        # candidate stays flagged and the packet blocked.
        (td / "tieperson.csv").write_text(
            "Account,Description\n"
            "Bank Account,Employee\n"
            "987654321012,Alice Exampleton\n",
            encoding="utf-8")
        tieperson_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            try:
                run([td / "tieperson.csv"],
                    td / f"outtieperson{label}",
                    td / "deny-list.txt", td / "empty2.txt",
                    policy)
                tieperson_ok = False
            except ValueError as e:
                tieperson_ok = tieperson_ok and \
                    "looks like the real header" in str(e)
        check("displaced placeholder header defeats "
              "signal-tie exception (both policies)",
              tieperson_ok)

        overlap_ok = True
        for hdr in ("Checking Account (Holder Name)",
                    "Account"):
            (td / "overlap.csv").write_text(
                f"{hdr},Amount\n"
                "123-45-6789/987654321012,10\n",
                encoding="utf-8")
            for label, policy in (("default", None),
                                  ("schema",
                                   BASE / "schema-policy.json")):
                out = td / f"outoverlap{label}{len(hdr)}"
                st, probs = run([td / "overlap.csv"], out,
                                td / "deny-list.txt",
                                td / "empty2.txt", policy)
                pkt = (out / "packet.md").read_text(
                    encoding="utf-8")
                vault = (out / "vault.json").read_text(
                    encoding="utf-8")
                report = (out / "report.md").read_text(
                    encoding="utf-8")
                overlap_ok = overlap_ok and bool(probs) \
                    and any(nm["span"]
                            == "6789/987654321012"
                            for nm in st.near_misses) \
                    and "123-45-6789" not in pkt \
                    and "123-45-6789" not in vault \
                    and "123-45-6789" not in report
        check("overlapping exact identifier masks in flag "
              "context (both paths, both policies)",
              overlap_ok)

        # --- CodeRabbit review of 3f268f4: two findings ---
        # 1. An ordinary ledger description containing a
        # placeholder word ("Employee benefits") is data, not
        # a displaced header, under both policies; the real
        # displaced "Employee" header above still stops.
        # 2. report.md names sources by redacted label: an
        # SSN in the filename reaches neither the Sources
        # line nor a near-miss entry (packet/vault already
        # clean), while the near-miss still flags/blocks.
        (td / "ledgerdesc.csv").write_text(
            "Account,Description\n"
            "Bank Account,Employee benefits\n",
            encoding="utf-8")
        ledger_ok = True
        for label, policy in (("default", None),
                              ("schema",
                               BASE / "schema-policy.json")):
            out = td / f"outledgerdesc{label}"
            st, probs = run([td / "ledgerdesc.csv"], out,
                            td / "deny-list.txt",
                            td / "empty2.txt", policy)
            pkt = (out / "packet.md").read_text(
                encoding="utf-8")
            ledger_ok = ledger_ok and probs == [] \
                and "Employee benefits" in pkt
        check("ledger description with placeholder word "
              "stays data (both policies)", ledger_ok)

        # --- CodeRabbit review of 0a8ca2f: one finding ---
        # A qualified name header ("Employee Full Name",
        # "Employee Legal Name") displaced under Description
        # is a header, not a ledger description: it stops
        # under both policies, so the name below it cannot
        # ship raw. The "Employee benefits" row above stays
        # data.
        qualified_ok = True
        for hdr in ("Employee Full Name",
                    "Employee Legal Name"):
            (td / "qualified.csv").write_text(
                "Account,Description\n"
                f"Bank Account,{hdr}\n"
                "987654321012,Alice Exampleton\n",
                encoding="utf-8")
            for label, policy in (("default", None),
                                  ("schema",
                                   BASE / "schema-policy.json")):
                try:
                    run([td / "qualified.csv"],
                        td / f"outqualified{label}{len(hdr)}",
                        td / "deny-list.txt",
                        td / "empty2.txt", policy)
                    qualified_ok = False
                except ValueError as e:
                    qualified_ok = qualified_ok and \
                        "looks like the real header" in str(e)
        check("displaced qualified employee name header "
              "stops (both policies)", qualified_ok)

        (td / "employee_123-45-6789.txt").write_text(
            "hello 123-45-67B9\n", encoding="utf-8")
        st, probs = run([td / "employee_123-45-6789.txt"],
                        td / "outfnlabel",
                        td / "deny-list.txt", td / "empty2.txt",
                        None)
        report = (td / "outfnlabel" / "report.md").read_text(
            encoding="utf-8")
        check("report.md sources use redacted filename label",
              bool(probs)
              and "123-45-6789" not in report
              and "employee_[SSN-REMOVED].txt" in report)

        # Scanned PDF stops.
        (td / "scan.pdf").write_bytes(b"%PDF-1.4 fake image only")
        try:
            run([td / "scan.pdf"], td / "out3", td / "deny-list.txt",
                td / "allow-list.txt", None)
            check("scanned PDF stops pipeline", False)
        except ValueError as e:
            check("scanned PDF stops pipeline", "scanned" in str(e))

        # A failed run invalidates the previous run's packet.
        stale = td / "outstale"
        stale.mkdir()
        (stale / "packet.md").write_text("old clean packet", encoding="utf-8")
        try:
            run([td / "scan.pdf"], stale, td / "deny-list.txt",
                td / "allow-list.txt", None)
        except ValueError:
            pass
        check("failed run removes stale packet",
              not (stale / "packet.md").exists())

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
    # Real names live in the git-ignored local file; the tracked
    # deny-list.txt is only a template (editing it invites a
    # `git add .` of real names into history).
    ap.add_argument("--deny-list",
                    default=str(BASE / "deny-list.local.txt"))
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
            # Early return still invalidates a prior run's
            # artifacts: a stale clean packet must not look
            # current after a failed run.
            _invalidate_artifacts(paths, Path(args.out))
            print(f"inbox/ is empty ({inbox}). Drop CSV/XLSX/TXT/MD/"
                  "text-PDF files there, or pass paths. "
                  "Try: python3 redact.py selftest", file=sys.stderr)
            return 1
    missing = [p for p in paths if not p.exists()]
    if missing:
        try:
            _invalidate_artifacts(paths, Path(args.out))
        except ValueError as e:
            print(f"STOP: {e}", file=sys.stderr)
            return 1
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
