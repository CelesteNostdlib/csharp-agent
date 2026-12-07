using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class Kernel32
    {
        public delegate uint GetSystemFirmwareTableDelegate(uint firmwareTableProviderSignature, uint firmwareTableID, byte[] firmwareTableBuffer, uint size);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate IntPtr LoadLibraryWDelegate(string lpLibFileName);
        public delegate void GetNativeSystemInfoDelegate(ref SYSTEM_INFO lpSystemInfo);
        public delegate bool FlushInstructionCacheDelegate(IntPtr hProcess, IntPtr lpBaseAddress, UIntPtr dwSize);
        public delegate uint WriteFileDelegate(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

        // Read-only fields ensure immutability and prevent accidental overwriting
        public readonly GetSystemFirmwareTableDelegate GetSystemFirmwareTable;
        public readonly LoadLibraryWDelegate LoadLibraryW;
        public readonly GetNativeSystemInfoDelegate GetNativeSystemInfo;
        public readonly FlushInstructionCacheDelegate FlushInstructionCache;
        public readonly WriteFileDelegate WriteFile;
        public readonly IntPtr ModuleHandle;

        private static Kernel32 cachedKernel;

        private Kernel32(
            IntPtr moduleHandle,
            GetSystemFirmwareTableDelegate getSystemFirmwareTable,
            LoadLibraryWDelegate loadLibraryW,
            GetNativeSystemInfoDelegate getNativeSystemInfo,
            FlushInstructionCacheDelegate flushInstructionCache,
            WriteFileDelegate writeFile
            )
        {
            ModuleHandle = moduleHandle;
            GetSystemFirmwareTable = getSystemFirmwareTable;
            LoadLibraryW = loadLibraryW;
            GetNativeSystemInfo = getNativeSystemInfo;
            FlushInstructionCache = flushInstructionCache;
            WriteFile = writeFile;
        }

        public static bool TryCreateKernel32(out Kernel32 instance)
        {
            if (cachedKernel != null)
            {
                instance = cachedKernel;
                return true;
            }

            instance = null;

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("kernel32.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;
            var getSystemFirmwareTable = PebWalker.ResolveDelegate<GetSystemFirmwareTableDelegate>("kernel32.dll", "GetSystemFirmwareTable");
            var loadLibraryW = PebWalker.ResolveDelegate<LoadLibraryWDelegate>("kernel32.dll", "LoadLibraryW");
            var getNativeSystemInfo = PebWalker.ResolveDelegate<GetNativeSystemInfoDelegate>("kernel32.dll", "GetNativeSystemInfo");
            var flushInstructionCache = PebWalker.ResolveDelegate<FlushInstructionCacheDelegate>("kernel32.dll", "FlushInstructionCache");
            var writeFile = PebWalker.ResolveDelegate<WriteFileDelegate>("kernel32.dll", "WriteFile");
           
            if (getSystemFirmwareTable == null || loadLibraryW == null || getNativeSystemInfo == null || flushInstructionCache == null || writeFile == null)
                return false;
            cachedKernel = new Kernel32(
                moduleHandle,
                getSystemFirmwareTable,
                loadLibraryW,
                getNativeSystemInfo,
                flushInstructionCache,
                writeFile
            );

            instance = cachedKernel;
            return true;
        }
    }
}