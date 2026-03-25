using System;
using System.Runtime.InteropServices;

namespace ApolloInterop.Types
{
    public static class SyscallDelegates
    {
        // Memory operations
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtAllocateVirtualMemory(
            IntPtr ProcessHandle,
            ref IntPtr BaseAddress,
            IntPtr ZeroBits,
            ref UIntPtr RegionSize,
            uint AllocationType,
            uint Protect);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtProtectVirtualMemory(
            IntPtr ProcessHandle,
            ref IntPtr BaseAddress,
            ref uint RegionSize,
            uint NewProtect,
            out uint OldProtect);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtWriteVirtualMemory(
            IntPtr ProcessHandle,
            IntPtr BaseAddress,
            byte[] Buffer,
            uint BufferLength,
            out uint BytesWritten);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtReadVirtualMemory(
            IntPtr ProcessHandle,
            IntPtr BaseAddress,
            IntPtr Buffer,
            uint NumberOfBytesToRead,
            out uint NumberOfBytesRead);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtFreeVirtualMemory(
            IntPtr ProcessHandle,
            ref IntPtr BaseAddress,
            ref UIntPtr RegionSize,
            uint FreeType);

        // Process / Thread
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtOpenProcess(
            ref IntPtr ProcessHandle,
            uint DesiredAccess,
            ref ObjectAttributes ObjectAttributes,
            ref ClientId ClientId);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtCreateThreadEx(
            out IntPtr ThreadHandle,
            uint DesiredAccess,
            IntPtr ObjectAttributes,
            IntPtr ProcessHandle,
            IntPtr StartAddress,
            IntPtr Parameter,
            bool CreateSuspended,
            uint StackZeroBits,
            uint SizeOfStackCommit,
            uint SizeOfStackReserve,
            IntPtr AttributeList);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtQuerySystemInformation(
            uint SystemInformationClass,
            IntPtr SystemInformation,
            uint SystemInformationLength,
            out uint ReturnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtQueryInformationProcess(
            IntPtr ProcessHandle,
            uint ProcessInformationClass,
            IntPtr ProcessInformation,
            uint ProcessInformationLength,
            out uint ReturnLength);

        // Handle operations
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtClose(IntPtr Handle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtDuplicateObject(
            IntPtr SourceProcessHandle,
            IntPtr SourceHandle,
            IntPtr TargetProcessHandle,
            out IntPtr TargetHandle,
            uint DesiredAccess,
            bool InheritHandle,
            ulong Options);

        // File operations
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtCreateFile(
            out IntPtr FileHandle,
            uint DesiredAccess,
            ref ObjectAttributes ObjectAttributes,
            ref IoStatusBlock IoStatusBlock,
            IntPtr AllocationSize,
            uint FileAttributes,
            uint ShareAccess,
            uint CreateDisposition,
            uint CreateOptions,
            IntPtr EaBuffer,
            uint EaLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtReadFile(
            IntPtr FileHandle,
            IntPtr Event,
            IntPtr ApcRoutine,
            IntPtr ApcContext,
            ref IoStatusBlock IoStatusBlock,
            IntPtr Buffer,
            uint Length,
            IntPtr ByteOffset,
            IntPtr Key);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtWriteFile(
            IntPtr FileHandle,
            IntPtr Event,
            IntPtr ApcRoutine,
            IntPtr ApcContext,
            ref IoStatusBlock IoStatusBlock,
            IntPtr Buffer,
            uint Length,
            IntPtr ByteOffset,
            IntPtr Key);

        // Registry
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtOpenKey(
            out IntPtr KeyHandle,
            uint DesiredAccess,
            ref ObjectAttributes ObjectAttributes);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtQueryValueKey(
            IntPtr KeyHandle,
            ref UnicodeString ValueName,
            uint KeyValueInformationClass,
            IntPtr KeyValueInformation,
            uint Length,
            out uint ResultLength);

        // Token
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtOpenProcessToken(
            IntPtr ProcessHandle,
            uint DesiredAccess,
            out IntPtr TokenHandle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtAdjustPrivilegesToken(
            IntPtr TokenHandle,
            bool DisableAllPrivileges,
            IntPtr NewState,
            uint BufferLength,
            IntPtr PreviousState,
            out uint ReturnLength);

        // Section / Map (for NTDLL unhook)
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtCreateSection(
            out IntPtr SectionHandle,
            uint DesiredAccess,
            IntPtr ObjectAttributes,
            ref long MaximumSize,
            uint SectionPageProtection,
            uint AllocationAttributes,
            IntPtr FileHandle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtMapViewOfSection(
            IntPtr SectionHandle,
            IntPtr ProcessHandle,
            ref IntPtr BaseAddress,
            IntPtr ZeroBits,
            UIntPtr CommitSize,
            IntPtr SectionOffset,
            ref UIntPtr ViewSize,
            uint InheritDisposition,
            uint AllocationType,
            uint Win32Protect);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtUnmapViewOfSection(
            IntPtr ProcessHandle,
            IntPtr BaseAddress);

        // ETW
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate uint NtTraceEvent(
            IntPtr TraceHandle,
            uint Flags,
            uint FieldSize,
            IntPtr Fields);

        // Shared structs for syscall delegates
        [StructLayout(LayoutKind.Sequential)]
        public struct ObjectAttributes
        {
            public int Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct ClientId
        {
            public IntPtr UniqueProcess;
            public IntPtr UniqueThread;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct IoStatusBlock
        {
            public IntPtr Status;
            public IntPtr Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct UnicodeString
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }
    }
}
