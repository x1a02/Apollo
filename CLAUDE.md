# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Apollo is a Windows C2 agent written in C# (.NET Framework 4.0), built on the Mythic C2 framework (v3.4.6). Agent version: 2.4.2.

## Build System

**Docker build (primary):**
```bash
# Full build via Mythic
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
# Local Docker build
cd Payload_Type/apollo && docker build -t apollo .
```

**Direct .NET build:**
```bash
cd Payload_Type/apollo/apollo/agent_code
dotnet restore --verbosity quiet
dotnet build Apollo.sln
```

- Base image: `mcr.microsoft.com/dotnet/sdk:8.0`
- Assembly embedding: Costura.Fody (merges dependencies into single binary)
- Shellcode generation: Donut 2.0.0
- Output formats: EXE, shellcode, service wrapper, Scarecrow wrapper
- Python builder: `Payload_Type/apollo/apollo/mythic/main.py` (mythic-container==0.6.14)

## Architecture

### Solution Structure (Apollo.sln - 24 projects)

```
agent_code/
├── Apollo/              # Main agent entry point (Program.cs → Apollo.Agent.Apollo)
├── ApolloInterop/       # ALL interfaces (IAgent, IApi, ITask, IInjectionTechnique, IC2Profile, etc.)
│   ├── Interfaces/      # Interface definitions (IApi, ISyscallResolver, IWin32ApiResolver, etc.)
│   ├── Classes/Core/    # Base classes (Agent, InjectionTechnique, C2Profile)
│   ├── Structs/         # Win32 struct definitions (PEB/LDR structs, IO_STATUS_BLOCK, etc.)
│   ├── Types/           # Shared delegate types (SyscallDelegates.cs)
│   └── Enums/           # Win32 enums, Library enum for DInvoke resolution
├── Tasks/               # 90+ command implementations (each .cs = one command)
├── Injection/           # Process injection techniques (pluggable)
│   └── Techniques/
│       ├── CreateRemoteThread/  # Standard Win32 injection
│       ├── EarlyBird/           # QueueUserAPC injection
│       └── Syscall_x64/        # Indirect syscall injection (NtCreateThreadEx via shared SyscallService)
├── DInvokeResolver/     # Dynamic API resolution — DEFAULT RESOLVER (avoids IAT entries)
│   └── DInvoke/DynamicInvoke/
│       ├── Generic.cs   # Core resolution: PEB-first module lookup, PE export walking, API Set mapping
│       ├── Win32.cs     # Win32 API wrappers
│       └── Native.cs    # Ntdll native API wrappers
├── SyscallService/      # Shared indirect syscall service (x64 only, all projects can use)
├── Process/             # Process creation and management
├── ExecutePE/           # Unmanaged PE execution engine
├── ExecuteAssembly/     # .NET assembly execution
├── PowerShellHost/      # In-process PowerShell execution
├── COFFLoader/          # Beacon Object File (BOF) loader (C/C++)
├── KerberosTickets/     # Kerberos ticket manipulation
├── EncryptedFileStore/  # DPAPI + AES256 encrypted file caching
├── Http(x)Profile/      # HTTP/HTTPX C2 profiles
├── NamedPipeProfile/    # SMB named pipe P2P
├── TcpProfile/          # Raw TCP C2
├── WebsocketProfile/    # WebSocket C2
├── AzureBlobProfile/    # Azure Blob storage transport
├── PSKCrypto/           # Pre-shared key cryptography
├── EKECryptography/     # RSA 4096 key exchange + AES-256-CBC
└── PlaintextCrypto/     # Testing only
```

### Core Data Flow

```
Program.Main()
  → EnvironmentalKeying check (hostname/domain/registry SHA256)
  → new Apollo(uuid) → initializes all managers
  → apollo.Start() → C2ProfileManager.GetEgressCollection()
    → profile.Start() → polling loop
    → TaskManager processes responses → dispatches to Tasks/*.cs
```

### Key Abstraction: IApi (ApolloInterop/Interfaces/IApi.cs)

All Win32/Nt API calls go through `IAgent.GetApi().GetLibraryFunction<TDelegate>(Library.X, "FuncName")`. This is the central chokepoint for API resolution - changing the resolver changes all API access patterns globally.

For Nt syscalls: `IAgent.GetApi().GetSyscallResolver().GetSyscall<TDelegate>("NtFunctionName")` returns a delegate backed by an indirect syscall stub.

**Library enum** (`ApolloInterop/Enums/Win32Enums.cs`): KERNEL32, NTDLL, ADVAPI32, OLE32, CRYPT32, WS2_32, etc.

### DInvoke Resolution Chain (Default Resolver)

1. **PEB-first module lookup** via `NtCurrentTeb()` → TEB → PEB → Ldr → InLoadOrderModuleList (bootstrap for ntdll avoids circular dependency)
2. Manually walk PE export table in memory (no GetProcAddress)
3. Resolve export forwards and API Set mappings
4. Return delegate via `Marshal.GetDelegateForFunctionPointer()`

Note: SimpleResolver (P/Invoke-based LoadLibraryA+GetProcAddress) has been **removed**. DInvokeResolver is the sole resolver.

### Indirect Syscall Service (SyscallService/)

Shared service providing indirect syscalls to all projects via `ISyscallResolver` interface.

**Architecture:**
- Enumerates ntdll "Zw*" exports, sorts by address to derive SSN (Syscall Service Number) table
- Scans ntdll `.text` section for `syscall; ret` (`0F 05 C3`) gadget
- Generates **indirect** stubs: `mov r10,rcx; mov eax,<SSN>; jmp <ntdll_gadget>`
- The `jmp` targets a `syscall;ret` gadget inside ntdll .text, so the return address on the stack appears to come from ntdll (defeats stack-based syscall origin detection)
- Falls back to direct stubs (`syscall` in agent memory) if gadget not found
- Stubs allocated in `MemoryMappedFile` with RWX, cached per function+delegate type
- x64 only; `IsAvailable` returns false on x86/WOW64

**Usage:**
```csharp
var syscall = _agent.GetApi().GetSyscallResolver();
var ntAlloc = syscall.GetSyscall<SyscallDelegates.NtAllocateVirtualMemory>("NtAllocateVirtualMemory");
```

**Predefined delegates** in `ApolloInterop/Types/SyscallDelegates.cs`:
- Memory: NtAllocateVirtualMemory, NtProtectVirtualMemory, NtWriteVirtualMemory, NtReadVirtualMemory, NtFreeVirtualMemory
- Process/Thread: NtOpenProcess, NtCreateThreadEx, NtQuerySystemInformation, NtQueryInformationProcess
- Handle: NtClose, NtDuplicateObject
- File: NtCreateFile, NtReadFile, NtWriteFile
- Registry: NtOpenKey, NtQueryValueKey
- Token: NtOpenProcessToken, NtAdjustPrivilegesToken
- Section: NtCreateSection, NtMapViewOfSection, NtUnmapViewOfSection
- ETW: NtTraceEvent

### Injection Techniques (Pluggable via IInjectionTechnique)

Switched at runtime via `set_injection_technique` command. Each technique:
1. Opens target process
2. Allocates RW memory → writes payload → reprotects to RX
3. Executes via technique-specific mechanism

The `Syscall_x64/NtCreateThreadEx` technique uses the shared `SyscallService` via `_agent.GetApi().GetSyscallResolver()`.

### ETW Patch (Tasks/etw_patch.cs)

Command: `etw_patch` — patches `EtwEventWrite` and `NtTraceEvent` in ntdll with `xor eax,eax; ret` (returns STATUS_SUCCESS). Uses syscalls for memory protection changes. Supports unpatch via `enable_patch=false`.

### NTDLL Unhook (Tasks/unhook_ntdll.cs)

Command: `unhook_ntdll` — maps a fresh ntdll from disk via `NtCreateFile` → `NtCreateSection(SEC_IMAGE)` → `NtMapViewOfSection`, then overwrites the hooked `.text` section with clean bytes. **All Nt API calls go through indirect syscalls** to avoid being caught by the very hooks being removed.

### C2 Profiles

All implement `IC2Profile` from ApolloInterop. 5 egress profiles (HTTP, HTTPX, TCP, WebSocket, AzureBlob) + 2 P2P profiles (SMB named pipe, TCP).

Encryption: RSA 4096 key exchange → AES-256-CBC session encryption (EKECryptographyProvider).

### OPSEC Features

- Environmental keying (prevents sandbox detonation)
- **DInvoke** (PEB-first module resolution, avoids IAT entries and P/Invoke signatures)
- **Indirect syscalls** (x64, return address in ntdll .text, defeats stack-based detection)
- **ETW patch** (`etw_patch` command, suppresses ETW telemetry)
- **NTDLL unhook** (`unhook_ntdll` command, restores clean ntdll .text from disk)
- DPAPI+AES256 file caching (EncryptedFileStore)
- blockdlls, PPID spoofing, configurable spawnto process
- Token manipulation (steal_token, make_token)

## Key Conventions

- All command implementations: one class per file in `Tasks/` implementing task logic
- Win32 structs/enums centralized in `ApolloInterop/Structs/` and `ApolloInterop/Enums/`
- Syscall delegate types centralized in `ApolloInterop/Types/SyscallDelegates.cs`
- Delegate types for DInvoke defined alongside usage in each technique's Win32 namespace
- Manager pattern: TaskManager, InjectionManager, FileManager, ProcessManager, etc. - all initialized in Agent constructor
- P2P linking via `link`/`unlink` commands with peer tracking in PeerManager
- API resolution: DInvokeResolver (default, sole resolver) — SimpleResolver has been removed
- Syscall access: all projects should use `ISyscallResolver` from `IApi.GetSyscallResolver()` rather than creating local syscall implementations
