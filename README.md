# 🛡️ Effect Security Audit Tool

AI-powered, multi-phase security auditor for source code. Built with [Effect-TS](https://effect.website/), it uses LLMs to triage, deep-audit, red-team validate, and (optionally) generate remediation fixes for vulnerabilities — outputting results as Markdown, JSON, or SARIF.

## Features

- **4-phase pipeline**: Triage → Deep Audit → Red Team Validation → Remediation
- **23 vulnerability classes** with OWASP Top 10 2021 mapping
- **CVSS v3.1 scoring** on every finding
- **Exploit PoC generation** — runnable proof-of-concept per vulnerability
- **AI-generated remediation** — concrete code fix diffs and alternative approaches
- **Multi-format output** — Markdown, JSON, SARIF 2.1.0 (GitHub Code Scanning compatible)
- **Summary dashboard** — severity distribution, OWASP/CWE breakdown, risk-ranked files
- **16 languages supported** — C, C++, Rust, Go, TypeScript, JavaScript, Java, Python, Ruby, PHP, Swift, Kotlin, C#, Scala, and more
- **Incremental scans** — SQLite history tracks analyzed files by content hash
- **Concurrent analysis** — configurable parallelism for large codebases

## Prerequisites

- [Bun](https://bun.sh/) v1.3+
- An API key for one of:
  - **Anthropic** (`ANTHROPIC_API_KEY`)
  - **OpenAI** (`OPENAI_API_KEY`)

## Installation

```bash
# Clone the repository
git clone https://github.com/davidnussio/effect-audit-tool.git
cd effect-audit-tool

# Install dependencies
bun install
```

## Configuration

Set your API key as an environment variable (Bun auto-loads `.env`):

```bash
# .env
ANTHROPIC_API_KEY=sk-ant-...
# or
OPENAI_API_KEY=sk-...
```

### Optional Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `AUDIT_PROVIDER` | `anthropic` | AI provider (`anthropic` or `openai`) |
| `AUDIT_MODEL` | auto | Model override (e.g. `claude-sonnet-4-20250514`, `gpt-4o`) |
| `AUDIT_CONCURRENCY` | `3` | Number of files analyzed in parallel |
| `AUDIT_EXTENSIONS` | `.c,.cpp,.h,.rs,.go,.ts,.tsx,.js,.jsx,.java,.py,.rb,.php,.swift,.kt,.cs,.scala` | File extensions to scan |
| `AUDIT_MIN_SEVERITY` | `low` | Minimum severity to report (`critical`, `high`, `medium`, `low`) |
| `AUDIT_OUTPUT_FORMAT` | `markdown` | Output format (`markdown`, `json`, `sarif`, `all`) |
| `AUDIT_ENABLE_REMEDIATION` | `false` | Enable Phase 4 remediation generation |

## Usage

### Basic Audit

```bash
bun run src/main.ts audit --repo /path/to/your/project
```

### Full-Featured Audit

```bash
bun run src/main.ts audit --repo ./my-project \
  --format all \
  --min-severity medium \
  --with-remediation \
  --fresh
```

### CLI Options

| Option | Alias | Description |
|--------|-------|-------------|
| `--repo <path>` | | **(required)** Path to the source code repository |
| `--provider <name>` | `-p` | AI provider: `anthropic` or `openai` |
| `--model <name>` | `-m` | Model override (e.g. `gpt-4o`, `claude-sonnet-4-20250514`) |
| `--fresh` | `-f` | Ignore analysis history and re-scan all files |
| `--min-severity <level>` | | Minimum severity: `critical`, `high`, `medium`, `low` |
| `--format <format>` | | Output: `markdown`, `json`, `sarif`, `all` |
| `--with-remediation` | `-r` | Enable Phase 4: AI-generated fix suggestions |

### Examples

```bash
# Audit with OpenAI, high severity only
bun run src/main.ts audit --repo ./src -p openai --min-severity high

# Generate SARIF for GitHub Code Scanning
bun run src/main.ts audit --repo ./src --format sarif

# Full audit with remediation using a specific model
bun run src/main.ts audit --repo ./src -m claude-sonnet-4-20250514 -r --format all --fresh

# Using the npm script shorthand
bun run audit --repo ./src
```

## Output

Reports are written to the `reports/` directory:

```
reports/
├── SUMMARY.md                    # Aggregate dashboard
├── audit-results.json            # Machine-readable JSON (--format json/all)
├── audit-results.sarif.json      # SARIF 2.1.0 for CI/CD (--format sarif/all)
├── pending/                      # Reports awaiting validation
├── validated/                    # Red-team validated reports (Markdown)
│   └── _path_to_file.ts.md
└── remediation/                  # Fix suggestions (--with-remediation)
    └── _path_to_file.ts.remediation.md
```

## How It Works

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  Phase 1:   │     │   Phase 2:   │     │   Phase 3:   │     │   Phase 4:   │
│   Triage    │────▶│  Deep Audit  │────▶│  Red Team    │────▶│ Remediation  │
│             │     │              │     │  Validation  │     │  (optional)  │
│ Risk areas, │     │ CVSS, CWE,   │     │ Accept/Reject│     │ Fix diffs,   │
│ OWASP map   │     │ exploit PoC, │     │ FP estimate, │     │ best practs, │
│             │     │ remediation  │     │ CVSS adjust  │     │ alternatives │
└─────────────┘     └──────────────┘     └──────────────┘     └──────────────┘
     │ skip if                                │ reject
     │ low risk                               │ = discard
     ▼                                        ▼
  [next file]                           [next file]
```

1. **Triage** — quick risk classification of each file (23 vulnerability classes, OWASP mapping)
2. **Deep Audit** — full vulnerability analysis with CVSS v3.1 scores, exploit PoCs, and remediation advice
3. **Red Team Validation** — adversarial AI validates findings, estimates false-positive probability, rejects weak reports
4. **Remediation** *(optional)* — generates concrete code fixes as diffs, best practices, and ranked alternative approaches

## Demo / Playground

The repo includes a vulnerable demo server for testing:

```bash
# Start the vulnerable server
bun run playground/server.ts

# Run exploit verification client
bun run playground/client.ts

# Audit the demo files
bun run src/main.ts audit --repo ./demo-audit-tool/src --fresh --format all -r
```

## License

MIT
