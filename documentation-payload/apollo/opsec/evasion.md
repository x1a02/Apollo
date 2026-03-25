+++
title = "Evasion"
chapter = false
weight = 102
+++

## Evasion in Apollo

Apollo has several commands to modify post-exploitation parameters when performing a variety of tasks. These commands are:

- [`spawnto_x64`](/agents/apollo/commands/spawnto_x64/)
- [`spawnto_x86`](/agents/apollo/commands/spawnto_x86/)
- [`ppid`](/agents/apollo/commands/ppid/)
- [`blockdlls`](/agents/apollo/commands/blockdlls/)
- [`get_injection_techniques`](/agents/apollo/commands/get_injection_techniques/)
- [`set_injection_technique`](/agents/apollo/commands/set_injection_technique/)
- [`etw_patch`](/agents/apollo/commands/etw_patch/)
- [`unhook_ntdll`](/agents/apollo/commands/unhook_ntdll/)

### SpawnTo Commands

These commands are used to specify what process should be spawned in any [fork and run](/agents/apollo/opsec/forkandrun) tasking, such as [`execute_assembly`](/agents/apollo/commands/execute_assembly). By default, these values are set to `rundll32.exe`.

### Parent Process ID

Sometimes it's desirable to have sacrificial jobs appear as though they were spawned under another parent process besides your own. This prevents attribution of that child process's activities to your currently executing Apollo agent. To change the parent process for all jobs that spawn new processes, issue `ppid [pid]`.

{{% notice warning %}}
Here be dragons! Changing the PPID of processes can cause agent stability issues in some scenarios. For example: You should _never_ change the parent process to a process that is outside your current desktop session.
{{% /notice %}}

### Block DLLs

This prevents non-Microsoft signed DLLs from loading into your child processes. While most EDR software is now signed by Microsoft, this can occasionally help prevent side-loading of unwanted DLLs.

### Injection Technique Management

Apollo has several post-exploitation tasks that leverage process injection. A full discussion of this can be found at the [injection documentation page](/agents/apollo/opsec/injection).

### ETW Patch

The `etw_patch` command patches `EtwEventWrite` and `NtTraceEvent` in the current process's ntdll to return `STATUS_SUCCESS` immediately, effectively suppressing all ETW telemetry from the process. This is useful before running `execute_assembly` or other .NET tooling that generates ETW events observable by EDR.

- Uses indirect syscalls for memory protection changes (`NtProtectVirtualMemory`)
- Patches entry point with `xor eax, eax; ret` (3 bytes)
- Supports unpatching to restore original bytes: `etw_patch false`
- Original bytes are saved in memory for restoration

{{% notice info %}}
ETW patching only affects the current process. Child processes spawned after patching will have their own unpatched ntdll unless separately patched.
{{% /notice %}}

### NTDLL Unhook

The `unhook_ntdll` command removes all userland hooks from the current process's ntdll by replacing the `.text` section with a clean copy from disk.

**How it works:**
1. Maps a fresh copy of `ntdll.dll` from disk using `NtCreateFile` → `NtCreateSection(SEC_IMAGE)` → `NtMapViewOfSection`
2. Locates the `.text` section in both the hooked and clean copies
3. Overwrites the hooked `.text` with clean bytes
4. Cleans up the mapped view and handles

**OPSEC notes:**
- All Nt API calls during the unhook process use **indirect syscalls**, avoiding the very hooks being removed
- After unhooking, DInvoke-resolved ntdll functions also become hook-free
- EDR with kernel-level monitoring (minifilter drivers, ETW Threat Intelligence provider) may still detect the file access and memory protection changes
- Consider running `etw_patch` before `unhook_ntdll` to suppress related ETW events

{{% notice warning %}}
NTDLL unhooking is a destructive operation — it replaces the entire .text section. If the EDR's hooks serve as stability shims, removing them could cause issues. In practice this is rare.
{{% /notice %}}
