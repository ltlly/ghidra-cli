---
name: ghidra-cli
description: Use ghidra or ghidra-cli for Ghidra project import, function and string queries, decompilation, disassembly, cross-references and Ghidra scripts.
---

# Ghidra CLI

Use `ghidra -h` for common commands, `ghidra --help` for the complete list and `ghidra <command> --help` for exact arguments. Both `ghidra` and `ghidra-cli` run the same CLI when installed together.

## Start with a small query

These examples use a local executable named `demo` and a project named `study`. Choose a dedicated project for new imports. Use `program list` to confirm the saved name, especially after a repeated import. Replace `entry` with a name or `0x` address from `function list`.

```bash
ghidra doctor
ghidra import ./demo --project study --json
ghidra program list --project study --json
ghidra summary --project study --program demo --json
ghidra function list --project study --program demo --count
ghidra function list --project study --program demo --filter 'size>0' --fields name,address,size --limit 10 --json
ghidra strings list --project study --program demo --limit 10 --json
ghidra decompile entry --project study --program demo -o c
ghidra disasm entry -n 5 --project study --program demo -o asm
ghidra x-ref list entry --project study --program demo --json
```

Import normally runs analysis. `--no-analyze` skips it. Run `ghidra analyze --project study --program demo` later if needed. The legacy `--detach` flag still waits. The bridge starts on demand and is shared per project. Specify both project and program when switching between targets. Never restart a shared bridge while other clients are using it.

## Output and failures

- Piped queries default to compact JSON. Use `--pretty` for indented JSON or `-o ndjson` for one record per line. Query `-o` selects a format. For `program export`, `-o` names the destination file.
- Check the process exit status and stderr. A partial result can have valid JSON on stdout and a nonzero exit. An empty query can legitimately produce `[]`. Analysis diagnostics can describe upstream limitations even when the command succeeds. Verify important inferences against disassembly.
- For long jobs use `ghidra jobs --project study`. Check `ghidra script run --help` for script arguments, `--read-only` and artifact checks. Use the shell for pipelines and quoting. Batch accepts whitespace-separated commands only.
- For less common operations, including types, tags, graphs, export and configuration, consult `ghidra --help`, then the relevant subcommand help.
