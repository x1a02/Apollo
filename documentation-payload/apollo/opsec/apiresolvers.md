+++
title = "API Resolvers"
chapter = false
weight = 102
+++

## Win32 API Resolution

Apollo uses [DInvoke](https://github.com/TheWover/DInvoke) as its sole API resolver for all native Win32 API calls. DInvoke avoids IAT entries and P/Invoke signatures by manually walking PE export tables in memory.

### DInvoke Resolution Chain

1. **PEB-first module lookup** — uses `NtCurrentTeb()` → TEB → PEB → Ldr → InLoadOrderModuleList to find loaded modules without calling any Win32 API. A one-time bootstrap resolves ntdll itself to break the circular dependency.
2. **Manual PE export table walking** — parses the in-memory PE export directory to locate function addresses (no `GetProcAddress`).
3. **Export forward resolution** — follows export forwards and resolves API Set mappings.
4. **Delegate marshalling** — returns a .NET delegate via `Marshal.GetDelegateForFunctionPointer()`.

### Indirect Syscalls (x64 only)

For Nt/Zw functions, Apollo provides a shared **indirect syscall** service accessible via `IAgent.GetApi().GetSyscallResolver()`. This bypasses all userland hooks entirely:

1. **SSN derivation** — enumerates ntdll "Zw*" exports sorted by address to derive Syscall Service Numbers.
2. **Gadget scanning** — scans ntdll `.text` section for a `syscall; ret` (`0F 05 C3`) byte sequence.
3. **Indirect stub generation** — generates stubs that `jmp` to the ntdll gadget instead of executing `syscall` directly. This means the return address on the stack points into ntdll, defeating stack-based syscall origin detection.
4. **Fallback** — if no gadget is found (e.g., on older Windows versions), falls back to direct `syscall` stubs in agent memory.

Predefined delegate types for all common Nt functions are in `ApolloInterop/Types/SyscallDelegates.cs`.

**Usage example:**
```csharp
ISyscallResolver syscall = _agent.GetApi().GetSyscallResolver();
var ntAlloc = syscall.GetSyscall<SyscallDelegates.NtAllocateVirtualMemory>("NtAllocateVirtualMemory");
// ntAlloc is now backed by an indirect syscall stub
```

### OPSEC Considerations

| Mechanism | IAT Entries | Userland Hookable | Stack Origin |
|-----------|:-----------:|:-----------------:|:------------:|
| P/Invoke (removed) | Yes | Yes | Agent |
| DInvoke | No | Yes (calls ntdll) | Agent |
| Indirect Syscall | No | No | ntdll .text |

- **DInvoke** is used for all Win32 API calls (kernel32, advapi32, etc.). These calls still pass through the target DLL's code, so EDR userland hooks on those DLLs can observe them.
- **Indirect syscalls** are used for Nt functions where maximum stealth is required (injection, memory operations, ETW patching, NTDLL unhooking). These bypass userland hooks entirely and leave a clean stack trace.
- After running `unhook_ntdll`, DInvoke calls to ntdll also become hook-free since the hooks have been removed from memory.

If one wanted to create their own custom API resolver, see the [API Resolvers](/agents/apollo/contributing/apiresolvers/) documentation for how to contribute one.
