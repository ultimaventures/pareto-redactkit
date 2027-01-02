# Pareto RedactKit

Local, deterministic redaction for documents you need to hand off —
to an AI assistant, a vendor, or anyone else over a channel you don't
fully trust. You get what it says: most of the benefit, least work,
fewest decisions. A Pareto tool.

**No network calls. Python 3 standard library only — nothing to
pip install.**

## Honest tiers — read this first

Redaction is risk *reduction*, not safety.

| Packet | Destination |
|---|---|
| Placeholdered names + financials | A zero-data-retention (ZDR) API endpoint only — **not** a consumer AI chat subscription |
| Low-sensitivity placeholdered text | A consumer AI chat, eyes open |
| SSNs, account/routing numbers, per-person payroll, guest/customer contacts | Never to a non-ZDR destination; the egress lint blocks these |

Redacted financials sent to a non-ZDR subscription are still your
books, with quasi-identifiers. This tool makes the packet as safe as
deterministic redaction can; it does not make the destination safe.

## Quickstart

```sh
git clone https://github.com/ultimaventures/pareto-redactkit
cd pareto-redactkit
python3 redact.py selftest   # seeded verification, run first
```

1. Copy the template to the git-ignored local file and put known
   names there (employees, board, businesses and their variants):
   `cp deny-list.txt deny-list.local.txt`, then edit
   `deny-list.local.txt`. Never put real names in the tracked
   `deny-list.txt` — a routine `git add .` would commit them. The
   tool refuses to run if the deny-list file is missing.
2. Drop exports in `inbox/` (CSV/XLSX/TXT/MD — no PDF in v0.1, see below), or
   pass paths: `python3 redact.py path/to/export.csv`
3. Read `out/report.md`, then `out/packet.md` — the exact bytes that
   would leave your machine.
4. Send `packet.md` by the tier table above. Keep `out/vault.json`
   local; delete it when the task closes.

Demo with synthetic data:

```sh
python3 redact.py examples/invoice.csv examples/memo.txt \
  --deny-list examples/demo-deny-list.txt
```

Exit codes: `0` packet passed egress lint · `2` lint blocked
(packet marked DO NOT SEND) · `1` input error (including PDF refusal).

### Optional short command (alias / symlink)

Don't want to type the full name? During setup you can install a
short alias — answer yes/no, and edit the default if it conflicts
with something on your system:

```sh
./setup.sh            # asks: install alias? [rk] — type your own or accept
./setup.sh --alias redact   # non-interactive
./setup.sh --no-alias
```

## What it does

1. **Schema column policy** (`schema-policy.json`) for CSV/XLSX:
   SSN/account/routing/tax-id columns dropped outright;
   employee/vendor/customer/name columns placeholdered; amounts,
   dates, account *names* kept (XLSX date-formatted cells convert
   from Excel serials to ISO dates). Structure beats detection —
   prefer exports over PDFs/screenshots.
2. **Deterministic recognizers**: SSN, ITIN, EIN, ABA routing
   (checksum), credit card (Luhn), bank account (context word
   required), email, phone, IP. Never-egress classes are
   irreversibly masked with **no vault entry**.
3. **Deny-list**: known names + variants → consistent `PERSON_1` /
   `BUSINESS_1` placeholders. A space inside a listed name matches
   any run of whitespace in the document — multiple spaces, a tab,
   or a line break — so `Jane Example` also catches a wrapped
   `Jane` / `Example` across lines.
4. **Near-miss flag-and-block**: identifier-shaped strings with a
   confusable letter, a failed checksum, or a missing digit are
   flagged and block egress — never auto-redacted, never silently
   passed. Dismissals in `allow-list.txt` persist.
5. **Blocking egress lint**: the final packet is re-scanned; any
   never-egress span, deny-list value, or unresolved near-miss
   stamps it DO NOT SEND.

## What it does not do (yet)

- No NER/model detection in the core: unknown names in prose rely on
  your deny-list plus your read of the packet.
- **No PDF ingestion in v0.1.** PDFs are refused outright
  (fail-closed, before anything is processed — a mixed inbox
  never yields a partial packet). The earlier hand-rolled
  extractor could silently drop or split text, and a redaction
  tool must refuse rather than guess. Workaround: export
  text/CSV from the source system, or convert the PDF
  externally (e.g. `pdftotext`) and redact the resulting text —
  extraction quality then comes from a mature converter, and
  RedactKit does the redaction. Two caveats on converted text:
  it loses the CSV/XLSX column (table) policy, so a table that
  was a spreadsheet is safer exported as CSV, and converted
  tables need a manual review of the packet; and `pdftotext`
  does not OCR image-only pages, so scanned documents need an
  OCR step first, and converted text should be compared
  against the PDF before sending. PDF support returns in v0.2 on
  a real extraction engine (Docling-class), with OCR for
  scanned documents.
- No variant joining beyond your deny-list, no interactive entity
  review, no encrypted vault, no fetch/send integrations.

Roadmap: v0.2 PDF ingestion on a Docling-class engine (incl.
OCR + layout for scanned documents), human-recipient mode (mask
all but last four for email attachments like tax returns and
pay stubs), flag-only NER second detector, editable entity review. Each lands only with seeded tests proving recall.

## License

Apache-2.0. See `LICENSE`.
