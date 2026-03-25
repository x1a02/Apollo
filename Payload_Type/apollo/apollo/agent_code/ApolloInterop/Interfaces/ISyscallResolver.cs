using System;

namespace ApolloInterop.Interfaces
{
    public interface ISyscallResolver
    {
        T GetSyscall<T>(string ntFunctionName) where T : Delegate;
        bool IsAvailable { get; }
    }
}
