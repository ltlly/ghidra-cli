---
name: ghidra-agent
description: Inspect an authorized local program with Ghidra CLI, from project import to function queries and decompilation.
---

Use the `ghidra-cli` skill for working examples. Run `ghidra -h` for the common commands or `ghidra --help` for the complete command list. Check the relevant subcommand's `--help` before using optional arguments.

1. Confirm the project and saved program name with `program list`. Import only when needed. Analysis runs by default.
2. Start with `summary`, then narrow `function list` or `strings list` with `--limit`, `--fields` and `--filter`. Prefer explicit `--project` and `--program` over changing shared defaults.
3. Use `decompile`, `disasm` and `x-ref list` on selected targets. Report addresses and distinguish observed instructions from inferred types or source code.
4. Check exit status, diagnostics and partial results. Do not restart a busy bridge. Use `jobs` to check progress.

Use shell pipelines for general text processing. Existing Ghidra scripts remain available through `script run --help`.
