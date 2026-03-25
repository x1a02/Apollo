+++
title = "unhook_ntdll"
chapter = false
weight = 103
+++

## unhook_ntdll

Remove all userland hooks from ntdll in the current process by replacing the `.text` section with a clean copy from disk.

### Usage

```
unhook_ntdll
```

### Arguments

This command takes no arguments.

### What It Does

1. Locates the in-memory ntdll base address via PEB traversal
2. Opens `C:\Windows\System32\ntdll.dll` from disk using `NtCreateFile`
3. Creates a `SEC_IMAGE` section mapping using `NtCreateSection`
4. Maps the clean ntdll copy into the current process using `NtMapViewOfSection`
5. Finds the `.text` section in both copies by parsing PE section headers
6. Changes the hooked `.text` protection to `PAGE_READWRITE`
7. Copies the clean `.text` bytes over the hooked `.text`
8. Restores protection to `PAGE_EXECUTE_READ`
9. Unmaps the clean copy and closes all handles

### OPSEC Considerations

- **All Nt API calls** during the unhook process use **indirect syscalls**, bypassing the very hooks being removed
- After unhooking, DInvoke-resolved ntdll functions also become hook-free
- The file read of `ntdll.dll` may be observed by EDR minifilter drivers
- `NtCreateSection` with `SEC_IMAGE` is a known indicator that some EDR products monitor
- Memory protection changes (`RX→RW→RX`) on ntdll `.text` may trigger kernel callbacks
- **Recommendation:** Run `etw_patch` before `unhook_ntdll` to suppress any ETW telemetry from the unhook operation itself

### Recommended Workflow

```
etw_patch         # Suppress ETW first
unhook_ntdll      # Remove all ntdll hooks
```

After this sequence:
- All userland ETW telemetry is suppressed
- All ntdll hooks are removed
- Both DInvoke and direct function calls to ntdll are now clean

### MITRE ATT&CK

- T1562.001 — Impair Defenses: Disable or Modify Tools

### Artifacts

| Artifact | Description |
|----------|-------------|
| File Access | Read access to `C:\Windows\System32\ntdll.dll` |
| Section Creation | `NtCreateSection` with `SEC_IMAGE` flag |
| Memory Map | `NtMapViewOfSection` of ntdll image |
| Memory Protection Change | ntdll .text section protection changed RX→RW→RX |
