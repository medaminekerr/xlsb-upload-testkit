# xlsb-upload-testkit

Proof-of-concept payloads for testing file-upload features that accept
`.xlsb` (Excel Binary) files. Built for authorized security testing of
your own or permitted targets only.

## Regenerating payloads

```sh
pip install olefile   # only needed if you want to verify CFB containers
python3 generate_payloads.py
```

Edit `COLLAB` at the top of `generate_payloads.py` first — it points at
your Burp Collaborator / interactsh / other OOB server.

## Methodology

Upload every payload in order and record, for each: HTTP status, stored
filename, served-back URL, response headers (`Content-Type`,
`Content-Disposition`), and any error body. The categories map to a
decision tree of what the server might be doing:

### 01_extensions — what does the validator actually check?

| Payload | What it tests |
|---|---|
| `html_as_xlsb.xlsb` | Baseline: accepted at all? |
| `html_as_xlsb.jpg/.php/.jsp/.aspx/.svg` | Extension allow-list vs block-list logic |
| `double_ext.xlsb.php` / `double_ext.php.xlsb` | Which extension wins (first vs last) |
| `semicolon.php;.xlsb`, `;xlsb.php;.jpg` | IIS/ASP-style parameter handling |
| `html_as_xlsb.xlsb.jpg`, `html_as_jpg.xlsb` | Extension sniffing vs declared type |
| `NOTE_nullbyte.txt` | How to send `xlsb\x00.php` in multipart (can't exist on disk) |
| `NOTE_traversal.txt` | Path traversal via stored filename |

Note: on case-insensitive filesystems `html_as_XLSB.XLSB` collides with
`html_as_xlsb.xlsb` — craft it on the fly when needed.

### 02_magic_bytes — sniffing

| Payload | What it tests |
|---|---|
| `cfb_magic_plus_php.xlsb` | 8-byte magic check passes, body is PHP |
| `valid_cfb_workbook_is_php.xlsb` | Structurally valid OLE2 (olefile/POI open it) whose Workbook stream is PHP |
| `gif_magic_plus_php.gif`, `png_magic_plus_php.png` | Magic-byte polyglots for comparison |
| `cfb_magic_plus_html.xlsb` | Magic + HTML for inline-serving XSS |

### 03_archives — extraction pipelines

| Payload | What it tests |
|---|---|
| `zipslip_clean_and_evil.xlsx` | Real spreadsheet + `../../` traversal entries + absolute path + symlink-to-/etc/passwd. Check `tmp/` and webroot for `poc_zipslip*` markers after upload |
| `zipbomb_recursive_25x10.zip` | 80KB on disk, 25 nesting layers ×10 fan-out. Naive recursive extractors melt |
| `zipbomb_8mb_zeros.zip` | Post-extraction size validation |

### 04_content_parsing — what does the backend do with cell data?

| Payload | What it tests |
|---|---|
| `formula_injection_csv_export.*` | `=cmd|'/c calc'!A1`, `=HYPERLINK(...COLLAB...)`, `+`/`-`/`@` variants. Fires if the sheet is exported to CSV and opened in Excel by an analyst |
| `formula_live_hyperlink.*` | OOB request when the file is opened/previewed server-side |
| `external_link_ssrf_canary.xlsx` | Excel/external-link fetch on open — a hit on your COLLAB is blind SSRF proof |
| `dimension_bomb.xlsx` | `<1KB` file declaring a 17-billion-cell grid; parsers that preallocate on the dimension tag OOM |

### 05_corruption — error handling

Truncated, empty, bad-magic, and random-noise files. Watch for stack
traces, internal paths, framework versions, and whether corrupt files
still land in storage (validation-before-store vs after).

### 06_filenames — reflection & injection

XSS names (`<script>alert(1)</script>.xlsb`, `onerror=` quote-break,
`<img onerror>`), SSTI probes (`{{7*7}}`, `${7*7}`), and shell
metacharacters (`` `id` ``, `$(id)`, `|id|`, `;sleep 5;`). Check every
sink: preview page, JSON responses, admin audit logs,
`Content-Disposition` headers, and any converter the app shells out to
(`libreoffice --convert-to pdf <filename>`).

### 07_html_xss_inline_serving

Matters only if uploads are served back inline. `excel_mso_html.xlsb`
opens in real Excel *and* executes script if a browser renders it —
useful when a preview endpoint exists.

### 08_size_and_race

Boundary sizes (64KB/512KB included; run `make_bigger.sh` for 5/50/500MB
— note `make_bigger.sh` must run from inside this directory). Race
conditions: parallel uploads with alternating valid/invalid extensions,
and validation-then-move TOCTOU. Example loop is in `NOTE_race.txt`.

## Quick triage (15 min)

1. `html_as_xlsb.xlsb` vs `html_as_xlsb.php` — what wins, extension or content?
2. `valid_cfb_workbook_is_php.xlsb` — does anything execute the Workbook stream?
3. `<script>alert(1)</script>.xlsb` — is the filename reflected anywhere unescaped?
4. Download the uploaded file — force-downloaded or inline? Predictable URL?

## Legal

Only test systems you own or are explicitly authorized to test.
All payloads are inert or self-targeting (they call *your* COLLAB
server). The PHP bodies contain `phpinfo()` / comment markers only.
