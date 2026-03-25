+++
title = "etw_patch"
chapter = false
weight = 103
+++

## etw_patch

Patch ETW (Event Tracing for Windows) functions in the current process to suppress telemetry events.

### Usage

```
etw_patch                  # Enable ETW patch (default)
etw_patch true             # Enable ETW patch
etw_patch false            # Restore original bytes (unpatch)
```

### Arguments

| Argument | Required | Default | Description |
|----------|:--------:|:-------:|-------------|
| enable_patch | No | true | `true` to patch, `false` to restore original bytes |

### What It Does

When enabled, `etw_patch` modifies the entry point of two functions in the current process's ntdll:

1. **`EtwEventWrite`** — the primary ETW event submission function
2. **`NtTraceEvent`** — the underlying kernel transition for ETW events

Both are patched with `xor eax, eax; ret` (3 bytes), causing them to immediately return `STATUS_SUCCESS` (0) without actually submitting any event.

### OPSEC Considerations

- Uses **indirect syscalls** for `NtProtectVirtualMemory` to change memory protection, avoiding userland hooks
- Locates function addresses via manual PE export table walking (no `GetProcAddress`)
- Finds ntdll base via PEB traversal (no `Process.Modules`)
- Original bytes are saved in memory and can be restored with `etw_patch false`
- Only affects the **current process** — child processes will have their own unpatched ntdll
- Kernel-level ETW providers (e.g., ETW Threat Intelligence) are **not** affected by this patch

### Recommended Workflow

```
etw_patch                    # Suppress ETW events
execute_assembly Rubeus.exe  # Run .NET tooling without ETW telemetry
etw_patch false              # Restore ETW (optional)
```

### MITRE ATT&CK

- T1562.001 — Impair Defenses: Disable or Modify Tools

### Artifacts

| Artifact | Description |
|----------|-------------|
| Memory Protection Change | ntdll .text section protection changed RX→RW→RX |
