# `poler` — Sovereign Ultra-Fast CLI Suite

[![Rust CI](https://github.com/Kotokvit/poler-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Kotokvit/poler-cli/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/Kotokvit/poler-cli?color=blue)](https://github.com/Kotokvit/poler-cli/releases)
[![License: POLER Source-Available 1.0](https://img.shields.io/badge/License-POLER--1.0%20Source--Available-blue.svg)](LICENSE)

> **Sovereign Ultra-Fast Filesystem Harvester, Parallel Grep, Zero-Copy Piece-Table Editor & AI-Agent MCP Engine.**

`poler` is a unified, high-performance terminal utility and AI-agent interface written in pure Rust (2021 edition). It combines disk-crawling indexing, parallel text matching, memory-mapped zero-copy editing, and Model Context Protocol (MCP) tool exposure into a single ~7 MB self-contained binary.

---

## 🚀 Quick Install

### 1-Line Universal Installer (Linux & macOS)
```bash
curl -fsSL https://raw.githubusercontent.com/Kotokvit/poler-cli/main/install.sh | bash
```

### Homebrew (macOS & Linux)
```bash
brew install Kotokvit/tap/poler
```

### Prebuilt Binaries & Cargo
Prebuilt statically linked binaries for Linux (x86_64), macOS (Apple Silicon), and Windows are available on [GitHub Releases](https://github.com/Kotokvit/poler-cli/releases/tag/v1.0.0).
```bash
cargo install poler-cli
```

---

## ⚡ Key Highlights

- **Zero-Copy Piece-Table Buffer ($O(1)$ RAM footprint):** Instantly opens and edits files of arbitrary size (tested on **40 GiB** files in milliseconds with < 100 KB metadata).
- **L1–L3 Address Crystal (`.t5a`):** Hardware-aligned 16-byte address anchors for instant subsequent searches in **2–20 ms** without re-reading the filesystem.
- **Parallel Grep:** Native multi-threaded regex and literal scanner respecting `.gitignore`, with context lines (`-A`, `-B`, `-C`) and pipe-safe ANSI color formatting.
- **Archive & Document VFS:** In-place inspection and surgical editing of `.docx`, `.epub`, `.odt`, `.pdf`, `.zip`, `.tar`, and `.tar.gz`.
- **$GF(3)$ Balanced Trit Syntax Protection:** Protects code and documents from syntax and bracket balance corruption during automated AI-agent refactoring.
- **Built-in AI MCP Server (39 Tools):** Ready out-of-the-box for AI coding environments (Claude Desktop, Cursor, Antigravity, VS Code, Zed) via `poler mcp`.
- **Multicall Compatibility:** Direct drop-in replacement for `poler-harvest` and `poler-edit-core` via symlinks or executable names.

---

## ⚔️ The Paradigm Shift: Why Ripgrep Chokes in AI-Agent Loops

> *«`ripgrep` was engineered in 2016 for a human developer staring at a terminal screen. In 2026, 80% of codebase searches are initiated by autonomous AI coding agents running in closed loops (Cursor, Claude Code, Antigravity). Forcing an AI agent to re-scan gigabytes of disk linearly on every prompt is thermodynamic and architectural insanity.»*

When an AI agent issues 40 search queries during a 3-minute debugging loop, `ripgrep` re-scans the filesystem from scratch **40 times**, re-parsing ASTs and re-reading NVMe storage.

`poler` replaces the vector-RAG path (chunking → embeddings → vector DB) with direct crystal-address retrieval. On eligible runs it projects codebase anchors into a persistent **Address Crystal (`.t5a`)**. A warm query is accepted only when a stat-metadata fingerprint for the complete searchable scope still matches; otherwise POLER performs a full scan and reports the cache miss. The freshness check reads metadata, not file contents. The historical latency figures below predate complete-scope validation and must be remeasured before being treated as current.

## Crystal-first search contract

`poler search <ROOT> -q "<QUERY>" --format json` is the stable machine interface (`poler-address-search/v1`). Its JSONL stream contains a `meta` record, zero or more `file` records, and a final `summary`. Both metadata and summary report `cache_source`, `cache_hit`, `cache_fallback_reason`, `freshness`, `coverage_complete`, and `coverage_entries`; the final summary is authoritative if files change while results are being written.

- A matching `.t5a` entry is used only after the configured searchable scope has been checked for additions, removals, renames, and metadata edits.
- Missing, old, corrupt, or mismatched crystals fall back to a full scan. Incomplete metadata snapshots disable crystal reuse; read errors or concurrent changes set `coverage_complete` to false.
- Legacy `.t5a` files remain readable. Entries without the completeness marker are treated as misses and refreshed through the normal scan path; no corpus migration is required.
- `--no-cache` forces a full scan without reading or updating the crystal.
- This API returns exact POLER search results and provenance; it does not construct vector embeddings or a separate RAG cache.

### ⚡ Head-to-Head: Reproducible Benchmark

```bash
# Verify it yourself in 10 seconds:
hyperfine --warmup 2 \
  'rg "pthread" /usr/include' \
  'poler harvest /usr/include "pthread" address'
```

| Engine | Query Mode | Latency (`/usr/include` - 45k files) | Latency (Linux Kernel / Large Monorepo) | Output Token Overhead | Closed Edit Loop |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`ripgrep` (v14+)** | Linear Scan (re-traversing FS on every run) | **150.3 ms** | **242.8 ms** | 100% (raw verbose text) | ❌ Find-only |
| **`poler harvest`** | **L1–L3 Address Crystal (`.t5a`)** | **6.7 ms** (⚡ **22× faster**) | **2.1 ms** (⚡ **115× faster**) | **-95%** (16-byte anchors) | ✅ Native Piece-Table |

<p align="center">
  <img src="assets/demo.gif" alt="Poler in Action — ripgrep vs poler harvest" width="100%">
</p>

![Poler vs Ripgrep Head-to-Head Battle](assets/battle_benchmark.png)

👉 **Read the full architectural whitepaper:** [BENCHMARKS.md](BENCHMARKS.md)

Run the head-to-head battle or the automated 5-level stress suite:
```bash
python3 benches/battle_rg.py /path/to/codebase
python3 benches/token_benchmark.py /path/to/codebase
python3 benches/stress_5levels.py
```

---

## 🛠️ CLI Subcommands

### 1. `poler harvest` — High-Speed Project & Disk Harvester
Extracts relevant snippets, full files, or exact 16-byte anchors across multiple directories:
```bash
# Markdown output with sections around matches
poler harvest /path/to/project "database connection" --format markdown

# JSONL stream of exact byte anchors for agents / editors
poler harvest /path/to/project "fn main" --format address

# Corpus mode (pure text stripped of headers for model ingestion)
poler harvest /path/to/docs "architecture" --format corpus -o corpus.txt
```

### 2. `poler grep` — Parallel Project Grep
Fast parallel search respecting `.gitignore`:
```bash
# Literal search with 2 lines of context
poler grep "GrepConfig" src/ -C 2

# Case-insensitive regex search
poler grep "(pub\s+fn\s+\w+)" src/ --regex -i

# JSON output for machine parsing
poler grep "TODO" . --json
```

### 3. `poler view` — Instant File & Document Viewer
Reads any file size without memory bloat, automatically extracting text from `.docx`, `.epub`, `.pdf`:
```bash
# View lines 1 to 50 of huge files or logs
poler view huge_server_log.txt --lines 1..50

# Read text from Word document directly in terminal
poler view specification.docx
```

### 4. `poler patch` — In-Place Surgical Text Replacement & Dry-Run
Atomic zero-copy search-and-replace using Piece-Table across plain text, logs, and containers (`.docx`, `.epub`, `.odt`, `.zip`, `.tar`):
```bash
# Surgical atomic replacement in source file
poler patch src/config.rs "debug: false" "debug: true"

# Preview changes via Unified Diff without modifying disk (Dry-Run)
poler patch src/config.rs "debug: false" "debug: true" --dry-run

# Structured JSON output for AI agents (no stderr parsing needed)
poler patch src/config.rs "debug: false" "debug: true" --json

# Direct surgical patching inside archives and Office documents (.docx, .epub, .zip)
poler patch book.docx "Chapter 1" "Prologue"
poler patch archive.zip::nested/doc.txt "old_token" "new_token" --dry-run
```

#### Differentiated Exit Codes for AI Agents
| Exit Code | Symbol | Meaning & Recommended Action |
|:---:|:---|:---|
| **`0`** | `SUCCESS` | Replacement applied or dry-run unified diff generated successfully. |
| **`1`** | `GENERAL_ERROR` | Archive rebuild error, I/O error, or binary data encountered. |
| **`2`** | `USAGE_ERROR` | Missing arguments or invalid command-line invocation syntax. |
| **`3`** | `NOT_FOUND` | `match_not_found`, `entry_not_found`, or `file_not_found` — needle not in buffer. |
| **`4`** | `AMBIGUOUS_MATCH` | Needle occurs multiple times (lines reported) — expand context. |
| **`5`** | `SYNTAX_BROKEN` | `trit_syntax_broken` — balanced bracket/delimiter check failed in $GF(3)$. |

### 5. `poler edit` — Headless JSON-RPC Editor Server
Starts the stdio JSON-RPC interface for editors, IDEs, and AI automation (supports both `"cmd"` and canonical JSON-RPC 2.0 `"method"` fields interchangeably):
```bash
# Inspect complete 71-command JSON schema
poler edit --schema

# One-shot command execution (supports both "cmd" and "method")
poler edit --exec '{"cmd":"stats","path":"Cargo.toml"}'
poler edit --exec '{"id":1,"method":"stats","path":"Cargo.toml"}'
```

### 6. `poler mcp` — Model Context Protocol Server
Exposes 39 agentic tools over standard input/output:
```bash
poler mcp
```

### 7. `poler curate`, `poler sql`, `poler cache/freeze/hydrate`, `poler dedup`, `poler status` — POLER-DB & Topic Sharding
Organize messy multi-root directories and documents (`.pdf`, `.docx`, `.epub`, `.odt`, code) into clean topic `.t5db` databases, inspect `t5a` address nodes, migrate shards between hot cache and `.tar.poler` archives, and review non-destructive deduplication plans:
```bash
# Curate directories using custom TOML topic rules
poler curate ./docs ./src --topics topics.toml --out ./curated_dbs --table --lang en

# Run zero-copy POLER-DB SQL queries over .t5db / directories
poler sql "SELECT unit_id, rel_path, line_start, t5a_addr, epsilon FROM units ORDER BY epsilon DESC LIMIT 20" ./src --table

# Freeze inactive shard to .tar.poler and hydrate back without re-scanning source files
poler cache ./src --table
poler freeze ./src --table
poler hydrate ./src --table

# Inspect deduplication plan and DB health
poler dedup ./docs --table
poler status ./src --json
```

### 8. `poler schema` — Complete Self-Documenting Manifest
Outputs machine-readable documentation of all CLI subcommands and capabilities:
```bash
poler schema
```

---

## 🔌 AI Agent Integration (MCP Configuration)

To configure `poler` in Claude Desktop (`claude_desktop_config.json`) or Cursor / Antigravity:

```json
{
  "mcpServers": {
    "poler": {
      "command": "poler",
      "args": ["mcp"]
    }
  }
}
```

This exposes `poler_harvest`, `poler_grep`, `poler_read_span`, `poler_replace_match`, `poler_piece_diff`, `poler_apply_batch`, `poler_vfs_open`, and 32 other surgical operations.

---

## 📦 Backward Compatibility (Multicall)

`poler` detects its invocation name. You can create symlinks:

```bash
ln -s ~/.local/bin/poler ~/.local/bin/poler-harvest
ln -s ~/.local/bin/poler ~/.local/bin/poler-edit-core
```

- When run as `poler-harvest`, it accepts the original `poler-harvest` CLI options.
- When run as `poler-edit-core`, it accepts the original JSON-RPC stdio and `--exec` options.

---

## 🔒 Agent API & Contract Stability (v1.0.0)

The `v1.0.0` release stabilizes the agent and editor contract across the entire POLER suite (`poler`, `poler-engine`, `poler-edit`):

1. **Process Exit Codes (0–5):**
   * `0` (`SUCCESS`), `1` (`GENERAL_ERROR`), `2` (`USAGE_ERROR`), `3` (`NOT_FOUND`), `4` (`AMBIGUOUS_MATCH`), `5` (`SYNTAX_BROKEN` with atomic rollback).
2. **Machine-Readable JSON Contract (`--json`):**
   * Output structure (`ok`, `error_code`, `error`, `path`, `diff`, `bytes`, `dry_run`) and semantic error codes (`match_not_found`, `ambiguous_match`, `trit_syntax_broken`, `file_not_found`, `entry_not_found`).
3. **JSON-RPC Protocol Invariant (`poler edit`):**
   * Dual-dispatch: canonical JSON-RPC 2.0 `"method"` and `"cmd"` are permanent interchangeable aliases.
4. **Zero-Disk-IO Dry-Run Guarantee (`--dry-run`, `--diff`):**
   * Files and container archives (`.zip`, `.docx`, `.epub`, `.odt`, `.tar`) remain bit-for-bit identical on disk during dry-run executions.

---

## 🧪 Testing & Verification

All 539 Rust unit and integration tests, plus full live regression test suites, pass 100% cleanly:

```bash
# 1. Native Rust unit & integration test suite (538 unit + 1 integration)
cargo test

# 2. Live container CRC-32 & VFS integrity test suite (10/10)
python3 tests/test_patch_crc.py

# 3. Live ergonomics, dry-run, JSON & exit codes 0-5 test suite (15/15)
python3 tests/test_ergonomics.py
```

---

## 💖 Sponsorship & Direct Donations

If `poler` saves you time, compute resources, and thousands of API context tokens:

* **USDT (TRC-20):** `THLxXNLxxoYA5rgyinypexiaD3Nb9iXo7a`  
  *(TRON Network, verify on [Tronscan](https://tronscan.org/#/address/THLxXNLxxoYA5rgyinypexiaD3Nb9iXo7a))*
* **Binance Pay ID:** `892674734` *(User: User-770b3 — zero-fee instant transfer worldwide)*
* **GitHub Sponsors:** [github.com/sponsors/Kotokvit](https://github.com/sponsors/Kotokvit)

---

## 📬 Contact & Enterprise B2B Licensing

For commercial licensing (closed-source embedding, custom engine pipelines, high-throughput cluster indexing), consulting, or security inquiries:

- **Architect & Author:** Vitalij Kotok (Kotokvit)
- **Email:** [vitalijkotok18@gmail.com](mailto:vitalijkotok18@gmail.com)
- **GitHub:** [https://github.com/Kotokvit](https://github.com/Kotokvit)
- **Phone:** +380 93 798 1708

### Enterprise Licensing & Dependency Audit
- **Commercial / Enterprise Buyout (`Section 5.2`):** Organizations embedding `poler-cli` in proprietary IDEs, SaaS platforms, or AI agent products can sign an **Enterprise Agreement** (one-time license or full commercial IP package for `poler-cli`) to waive the 5% quarterly gross-revenue royalty (`Section 5.3`). Separate private tools (`poler-engine`) are excluded and remain independent.
- **Clean Third-Party Dependency Tree:** Audited via `cargo metadata` across all 220 external crates in `Cargo.lock` — **0 GPL-only or AGPL dependencies** (all crates are permissive `MIT`, `Apache-2.0`, `BSD`, `ISC`, `Unicode-3.0`, `Zlib`, `CC0-1.0`; dual-licensed `r-efi` is used under `MIT OR Apache-2.0`).

---

## ⚖️ Лицензия и условия использования / License

Проект распространяется под лицензией **POLER Custom Source-Available & Modification Disclosure License Version 1.0** (см. полный текст [`LICENSE`](LICENSE) и практическое руководство [`TERMS.md`](TERMS.md)).

* 🔍 **Открытый исходный код (Source-Available):** Полная свобода изучения, аудита безопасности, локальной компиляции, бенчмаркинга и персонального использования.
* 🛡️ **Защита от закрытых форков (Anti-Silent-Forking):** Включение ядра или модификаций в сторонние коммерческие продукты и платформы требует обязательного уведомления правообладателя (`vitalijkotok18@gmail.com` или через Issue в репозитории) в течение 14 дней с момента первого релиза/деплоя.
* 💎 **Бесплатно для сообщества:** Личное использование, независимые исследования и интеграции внутри открытых инструментов — абсолютно бесплатны. Роялти 5% действует исключительно при валовой выручке коммерческого продукта свыше **$25 000 в квартал** (с безопасной гаванью до $10 000).
