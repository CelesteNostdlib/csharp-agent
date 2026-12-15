using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class AdvApi
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int RegGetValueDelegate(IntPtr hkey, string lpSubKey, string lpValue, uint dwFlags, out uint pdwType, byte[] pvData, ref uint pcbData);

        public RegGetValueDelegate RegGetValueW; 
        public IntPtr ModuleHandle;
        private static AdvApi _cachedInstance;

        private AdvApi(IntPtr moduleHandle, RegGetValueDelegate regGetValue){
            ModuleHandle = moduleHandle;
            RegGetValueW = regGetValue;
        }

        public static bool TryCreateAdvApi(out AdvApi instance)
        {
            instance = null;
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("advapi32.dll");
            if (moduleHandle == IntPtr.Zero)
            {
                NtdllApi ntdll;
                if (NtdllApi.TryCreateNtdll(out ntdll) && ntdll != null)
                    moduleHandle = ntdll.LoadDll("advapi32.dll");
                if (moduleHandle == IntPtr.Zero)
                    return false;
            }

            var regGetValue = PebWalker.ResolveDelegate<RegGetValueDelegate>("advapi32.dll", "RegGetValueW");
            if (regGetValue == null)
                return false;

            _cachedInstance = new AdvApi(moduleHandle, regGetValue);
            instance = _cachedInstance;
            return true;
        }
    }
}