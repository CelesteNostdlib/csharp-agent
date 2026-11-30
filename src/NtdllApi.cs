using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class NtdllApi
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int RtlGetVersionDelegate(ref OSVERSIONINFOW versionInfo);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtQuerySystemInformationDelegate(int systemInformationClass, IntPtr systemInformation, uint systemInformationLength, out uint returnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtAllocateVirtualMemoryDelegate(IntPtr processHandle, ref IntPtr baseAddress, IntPtr zeroBits, ref UIntPtr regionSize, uint allocationType, uint protect);
        

        public RtlGetVersionDelegate RtlGetVersion;
        public NtQuerySystemInformationDelegate NtQuerySystemInformation;
        public NtAllocateVirtualMemoryDelegate NtAllocateVirtualMemory;

        public IntPtr ModuleHandle;
        private static NtdllApi _cached;

        private NtdllApi(
            IntPtr moduleHandle,
            RtlGetVersionDelegate rtlGetVersion,
            NtQuerySystemInformationDelegate ntQuerySystemInformation,
            NtAllocateVirtualMemoryDelegate ntAllocateVirtualMemory)
        {
            ModuleHandle = moduleHandle;
            RtlGetVersion = rtlGetVersion;
            NtQuerySystemInformation = ntQuerySystemInformation;
            NtAllocateVirtualMemory = ntAllocateVirtualMemory;
        }

        public static bool TryCreateNtdll(out NtdllApi instance)
        {
            if (_cached != null)
            {
                instance = _cached;
                return true;
            }
            instance = null;

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("ntdll.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;

            var rtlGetVersion = PebWalker.ResolveDelegate<RtlGetVersionDelegate>("ntdll.dll", "RtlGetVersion");
            var ntQuerySystemInformation = PebWalker.ResolveDelegate<NtQuerySystemInformationDelegate>("ntdll.dll", "NtQuerySystemInformation");
            var ntAllocateVirtualMemory = PebWalker.ResolveDelegate<NtAllocateVirtualMemoryDelegate>("ntdll.dll", "NtAllocateVirtualMemory");

            if (rtlGetVersion == null || ntQuerySystemInformation == null || ntAllocateVirtualMemory == null)
                return false;
                
            _cached = new NtdllApi(
                moduleHandle,
                rtlGetVersion,
                ntQuerySystemInformation,
                ntAllocateVirtualMemory
            );

            instance = _cached;
            return true;
        }
    }
}