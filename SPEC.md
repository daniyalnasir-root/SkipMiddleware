name: skipmiddleware
repo_name: SkipMiddleware
subtitle: Bypass Next.js Middleware via Subrequest Header
naming_format: 6 (VerbNoun)
purpose: Replay a protected Next.js URL with the x-middleware-subrequest header (CVE-2025-29927), confirm the bypass against a baseline, and emit a working curl per confirmed bypass that the hunter pastes into a report.
actionable_payoff: For every confirmed bypass URL, the tool prints (and optionally writes) a copy-paste `curl -H 'x-middleware-subrequest: ...' <url>` that reproduces the unauthenticated 2xx — straight into the bug-bounty submission.
language: go
why_language: Concurrent fan-out across many candidate URLs + single static binary so it drops onto an engagement VPS without a runtime.
features:
  - Probes each URL with a no-header baseline plus four subrequest-header variants (single name, src-prefixed, doubly nested, five-deep chain).
  - Confirms the bypass only when the baseline blocks (401/403/302→login) AND a variant returns 2xx with non-empty body — stops false positives from always-200 routes.
  - Emits a copy-paste curl for every confirmed bypass URL; pipes via stdin or a wordlist file.
  - Live progress bar over stderr; final summary on stdout (clean for `tee` and CI).
  - `--emit json` writes a structured report with the winning header per URL.
input_contract: stdin (one URL per line) or `--file urls.txt`; optional `--threads N` and `--timeout` flags.
output_contract: stdout = confirmed-bypass curls (one per line) + a final summary; stderr = animated progress bar; `--emit json` adds an artifact file.
output_style: progress-bar
safe_test_target: a self-hosted Next.js demo with middleware (deploy/local-vulnerable.js) or `https://httpbin.org/status/401` for the baseline-blocked control + `https://httpbin.org/status/200` as a non-protected control.
synonym_names:
  - WalkMiddleware
  - SubrequestSlip
  - NextBypass
source_inspiration_url: https://www.assetnote.io/resources/research (CVE-2025-29927 writeup) + https://github.com/advisories/GHSA-f82v-jwr5-mffw
