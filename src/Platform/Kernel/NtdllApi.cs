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
        public delegate int RtlGetNativeSystemInformationDelegate(int systemInformationClass, IntPtr systemInformation, uint systemInformationLength, out uint returnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtAllocateVirtualMemoryDelegate(IntPtr processHandle, ref IntPtr baseAddress, IntPtr zeroBits, ref UIntPtr regionSize, uint allocationType, uint protect);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtFlushInstructionCacheDelegate(IntPtr processHandle, IntPtr baseAddress, UIntPtr length);

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate byte RtlDosPathNameToNtPathName_UDelegate(string dosName, ref UNICODE_STRING ntName, IntPtr filePart, IntPtr relativeName);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void RtlFreeUnicodeStringDelegate(ref UNICODE_STRING unicodeString);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void RtlInitUnicodeStringDelegate(ref UNICODE_STRING destination, IntPtr source);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int LdrLoadDllDelegate(IntPtr pathToFile, ref uint dllCharacteristics, ref UNICODE_STRING moduleFileName, out IntPtr moduleHandle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwCreateFileDelegate(out IntPtr fileHandle, uint desiredAccess, ref OBJECT_ATTRIBUTES objectAttributes, ref IO_STATUS_BLOCK ioStatusBlock, ref long allocationSize, uint fileAttributes, uint shareAccess, uint createDisposition, uint createOptions, IntPtr eaBuffer, uint eaLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwCloseDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryDirectoryFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, ref IO_STATUS_BLOCK ioStatusBlock, IntPtr fileInformation, uint length, int fileInformationClass, byte returnSingleEntry, IntPtr fileName, byte restartScan);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwReadFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, ref IO_STATUS_BLOCK ioStatusBlock, byte[] buffer, uint length, IntPtr byteOffset, IntPtr key);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwSetInformationFileDelegate(IntPtr fileHandle, ref IO_STATUS_BLOCK ioStatusBlock, ref long fileInformation, uint length, int fileInformationClass);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryVolumeInformationFileDelegate(IntPtr fileHandle, ref IO_STATUS_BLOCK ioStatusBlock, IntPtr volumeInformation, uint length, int volumeInformationClass);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryInformationProcessDelegate(IntPtr processHandle, int processInformationClass, IntPtr processInformation, uint processInformationLength, out uint returnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwOpenFileDelegate(out IntPtr fileHandle, uint desiredAccess, ref OBJECT_ATTRIBUTES objectAttributes, ref IO_STATUS_BLOCK ioStatusBlock, uint shareAccess, uint openOptions);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryInformationFileDelegate(IntPtr fileHandle, ref IO_STATUS_BLOCK ioStatusBlock, IntPtr fileInformation, uint length, int fileInformationClass);
        
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwWriteFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, IntPtr ioStatusBlock, IntPtr buffer, uint length, IntPtr byteOffset, IntPtr key);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryAttributesFileDelegate(ref OBJECT_ATTRIBUTES objectAttributes, IntPtr fileInformation);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwDeviceIoControlFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, IntPtr ioStatusBlock, uint ioControlCode, IntPtr inputBuffer, uint inputBufferLength, IntPtr outputBuffer, uint outputBufferLength);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwCreateEventDelegate(out IntPtr eventHandle, uint desiredAccess, IntPtr objectAttributes, int eventType, bool initialState);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwWaitForSingleObjectDelegate(IntPtr handle, bool alertable, IntPtr timeout);

        public RtlGetVersionDelegate RtlGetVersion;
        public NtQuerySystemInformationDelegate NtQuerySystemInformation;
        public RtlGetNativeSystemInformationDelegate RtlGetNativeSystemInformation;
        public NtAllocateVirtualMemoryDelegate NtAllocateVirtualMemory;
        public NtFlushInstructionCacheDelegate NtFlushInstructionCache;
        public RtlDosPathNameToNtPathName_UDelegate RtlDosPathNameToNtPathName_U;
        public RtlFreeUnicodeStringDelegate RtlFreeUnicodeString;
        public RtlInitUnicodeStringDelegate RtlInitUnicodeString;
        public LdrLoadDllDelegate LdrLoadDll;
        public ZwCreateFileDelegate ZwCreateFile;
        public ZwCloseDelegate ZwClose;
        public ZwQueryDirectoryFileDelegate ZwQueryDirectoryFile;
        public ZwReadFileDelegate ZwReadFile;
        public ZwSetInformationFileDelegate ZwSetInformationFile;
        public ZwQueryVolumeInformationFileDelegate ZwQueryVolumeInformationFile;
        public ZwQueryInformationProcessDelegate ZwQueryInformationProcess;
        public ZwOpenFileDelegate ZwOpenFile;
        public ZwQueryInformationFileDelegate ZwQueryInformationFile;
        public ZwWriteFileDelegate ZwWriteFile;
        public ZwQueryAttributesFileDelegate ZwQueryAttributesFile;
        public ZwDeviceIoControlFileDelegate ZwDeviceIoControlFile;
        public ZwCreateEventDelegate ZwCreateEvent;
        public ZwWaitForSingleObjectDelegate ZwWaitForSingleObject;

        public IntPtr ModuleHandle;
        private static NtdllApi _cached;

        private NtdllApi(
            IntPtr moduleHandle,
            RtlGetVersionDelegate rtlGetVersion,
            NtQuerySystemInformationDelegate ntQuerySystemInformation,
            RtlGetNativeSystemInformationDelegate rtlGetNativeSystemInformation,
            NtAllocateVirtualMemoryDelegate ntAllocateVirtualMemory,
            NtFlushInstructionCacheDelegate ntFlushInstructionCache,
            RtlDosPathNameToNtPathName_UDelegate rtlDosPathNameToNtPathName_U,
            RtlFreeUnicodeStringDelegate rtlFreeUnicodeString,
            RtlInitUnicodeStringDelegate rtlInitUnicodeString,
            LdrLoadDllDelegate ldrLoadDll,
            ZwCreateFileDelegate zwCreateFile,
            ZwCloseDelegate zwClose,
            ZwQueryDirectoryFileDelegate zwQueryDirectoryFile,
            ZwReadFileDelegate zwReadFile,
            ZwSetInformationFileDelegate zwSetInformationFile,
            ZwQueryVolumeInformationFileDelegate zwQueryVolumeInformationFile,
            ZwQueryInformationProcessDelegate zwQueryInformationProcess,
            ZwOpenFileDelegate zwOpenFile,
            ZwQueryInformationFileDelegate zwQueryInformationFile,
            ZwWriteFileDelegate zwWriteFile,
            ZwQueryAttributesFileDelegate zwQueryAttributesFile,
            ZwDeviceIoControlFileDelegate zwDeviceIoControlFile,
            ZwCreateEventDelegate zwCreateEvent,
            ZwWaitForSingleObjectDelegate zwWaitForSingleObject)
        {
            ModuleHandle = moduleHandle;
            RtlGetVersion = rtlGetVersion;
            NtQuerySystemInformation = ntQuerySystemInformation;
            RtlGetNativeSystemInformation = rtlGetNativeSystemInformation;
            NtAllocateVirtualMemory = ntAllocateVirtualMemory;
            NtFlushInstructionCache = ntFlushInstructionCache;
            RtlDosPathNameToNtPathName_U = rtlDosPathNameToNtPathName_U;
            RtlFreeUnicodeString = rtlFreeUnicodeString;
            RtlInitUnicodeString = rtlInitUnicodeString;
            LdrLoadDll = ldrLoadDll;
            ZwCreateFile = zwCreateFile;
            ZwClose = zwClose;
            ZwQueryDirectoryFile = zwQueryDirectoryFile;
            ZwReadFile = zwReadFile;
            ZwSetInformationFile = zwSetInformationFile;
            ZwQueryVolumeInformationFile = zwQueryVolumeInformationFile;
            ZwQueryInformationProcess = zwQueryInformationProcess;
            ZwOpenFile = zwOpenFile;
            ZwQueryInformationFile = zwQueryInformationFile;
            ZwWriteFile = zwWriteFile;
            ZwQueryAttributesFile = zwQueryAttributesFile;
            ZwDeviceIoControlFile = zwDeviceIoControlFile;
            ZwCreateEvent = zwCreateEvent;
            ZwWaitForSingleObject = zwWaitForSingleObject;
        }

       public IntPtr LoadDll(string dllName)
        {
            IntPtr source = IntPtr.Zero;
            try
            {
                source = Marshal.StringToHGlobalUni(dllName);
                var name = new UNICODE_STRING();
                RtlInitUnicodeString(ref name, source);
                uint characteristics = 0;
                IntPtr handle;
                var status = LdrLoadDll(IntPtr.Zero, ref characteristics, ref name, out handle);
                return status >= 0 ? handle : IntPtr.Zero;
            }
            catch
            {
                return IntPtr.Zero;
            }
            finally
            {
                if (source != IntPtr.Zero)
                    Marshal.FreeHGlobal(source);
            }
        }

        public bool GetNativeSystemInfo(ref SYSTEM_INFO systemInfo)
        {
            var basicSize = (uint)(IntPtr.Size == 8 ? 64 : 44);
            const uint procSize = 12;

            var basic = Marshal.AllocHGlobal((int)basicSize);
            var proc = Marshal.AllocHGlobal((int)procSize);
            try
            {
                uint returned;
                if (RtlGetNativeSystemInformation(0, basic, basicSize, out returned) < 0)
                    return false;
                if (RtlGetNativeSystemInformation(1, proc, procSize, out returned) < 0)
                    return false;

                var x64 = IntPtr.Size == 8;
                systemInfo.wReserved = 0;
                systemInfo.dwPageSize = (uint)Marshal.ReadInt32(basic, 0x08);
                systemInfo.lpMinimumApplicationAddress = Marshal.ReadIntPtr(basic, x64 ? 0x20 : 0x1C);
                systemInfo.lpMaximumApplicationAddress = Marshal.ReadIntPtr(basic, x64 ? 0x28 : 0x20);
                systemInfo.dwActiveProcessorMask = Marshal.ReadIntPtr(basic, x64 ? 0x30 : 0x24);
                systemInfo.dwNumberOfProcessors = (uint)Marshal.ReadInt32(basic, x64 ? 0x38 : 0x28);
                systemInfo.wProcessorArchitecture = (ushort)Marshal.ReadInt16(proc, 0x00);
                systemInfo.wProcessorLevel = (ushort)Marshal.ReadInt16(proc, 0x02);
                systemInfo.wProcessorRevision = (ushort)Marshal.ReadInt16(proc, 0x04);
                systemInfo.dwProcessorType = 0;
                systemInfo.dwAllocationGranularity = (uint)Marshal.ReadInt32(basic, 0x18);
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(basic);
                Marshal.FreeHGlobal(proc);
            }
        }

        public static bool WriteFile(IntPtr file, IntPtr buffer, uint count, out UIntPtr result, IntPtr overlapped)
        {
            IntPtr eventHandle = IntPtr.Zero;
            IntPtr pOffset = IntPtr.Zero;
            IntPtr pIosb = IntPtr.Zero;
            IntPtr cvalue = IntPtr.Zero;

            result = UIntPtr.Zero;

            IntPtr iosb = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(IO_STATUS_BLOCK)));

            try
            {
                if (overlapped != IntPtr.Zero)
                {
                    uint offsetLow = unchecked((uint)Marshal.ReadInt32(overlapped, 8));
                    int offsetHigh = Marshal.ReadInt32(overlapped, 12);

                    LARGE_INTEGER offset = new LARGE_INTEGER();
                    offset.LowPart = offsetLow;
                    offset.HighPart = offsetHigh;

                    pOffset = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(LARGE_INTEGER)));
                    Marshal.StructureToPtr(offset, pOffset, false);

                    eventHandle = new IntPtr(Marshal.ReadInt32(overlapped, IntPtr.Size == 8 ? 24 : 16));

                    pIosb = overlapped;

                    if ((eventHandle.ToInt64() & 1) == 0)
                        cvalue = overlapped;
                }
                else
                {
                    pIosb = iosb;
                    Marshal.WriteIntPtr(pIosb, IntPtr.Size, IntPtr.Zero);
                }

                Marshal.WriteInt32(pIosb, 0, unchecked((int)0x00000103));
                NtdllApi ntdll;
                if(!TryCreateNtdll(out ntdll))
                    throw new InvalidOperationException("Failed to create NtdllApi instance.");

                int status = ntdll.ZwWriteFile(
                    file,
                    eventHandle,
                    IntPtr.Zero,
                    cvalue,
                    pIosb,
                    buffer,
                    count,
                    pOffset,
                    IntPtr.Zero
                );

                if (status == 0x00000103 && overlapped == IntPtr.Zero)
                {
                    ntdll.ZwWaitForSingleObject(file, false, IntPtr.Zero);
                    status = Marshal.ReadInt32(pIosb, 0);
                }

                if (overlapped != IntPtr.Zero && status != 0)
                    result = UIntPtr.Zero;
                else
                    result = new UIntPtr((ulong)Marshal.ReadIntPtr(pIosb, IntPtr.Size).ToInt64());

                if (status != 0 && status != 0x00000102)
                {
                    return false;
                }

                return true;
            }
            finally
            {
                if (pOffset != IntPtr.Zero)
                    Marshal.FreeHGlobal(pOffset);

                Marshal.FreeHGlobal(iosb);
            }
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
            var rtlGetNativeSystemInformation = PebWalker.ResolveDelegate<RtlGetNativeSystemInformationDelegate>("ntdll.dll", "RtlGetNativeSystemInformation");
            var ntAllocateVirtualMemory = PebWalker.ResolveDelegate<NtAllocateVirtualMemoryDelegate>("ntdll.dll", "NtAllocateVirtualMemory");
            var ntFlushInstructionCache = PebWalker.ResolveDelegate<NtFlushInstructionCacheDelegate>("ntdll.dll", "NtFlushInstructionCache");
            var rtlDosPathNameToNtPathName_U = PebWalker.ResolveDelegate<RtlDosPathNameToNtPathName_UDelegate>("ntdll.dll", "RtlDosPathNameToNtPathName_U");
            var rtlFreeUnicodeString = PebWalker.ResolveDelegate<RtlFreeUnicodeStringDelegate>("ntdll.dll", "RtlFreeUnicodeString");
            var rtlInitUnicodeString = PebWalker.ResolveDelegate<RtlInitUnicodeStringDelegate>("ntdll.dll", "RtlInitUnicodeString");
            var ldrLoadDll = PebWalker.ResolveDelegate<LdrLoadDllDelegate>("ntdll.dll", "LdrLoadDll");
            var zwCreateFile = PebWalker.ResolveDelegate<ZwCreateFileDelegate>("ntdll.dll", "ZwCreateFile");
            var zwClose = PebWalker.ResolveDelegate<ZwCloseDelegate>("ntdll.dll", "ZwClose");
            var zwQueryDirectoryFile = PebWalker.ResolveDelegate<ZwQueryDirectoryFileDelegate>("ntdll.dll", "ZwQueryDirectoryFile");
            var zwReadFile = PebWalker.ResolveDelegate<ZwReadFileDelegate>("ntdll.dll", "ZwReadFile");
            var zwSetInformationFile = PebWalker.ResolveDelegate<ZwSetInformationFileDelegate>("ntdll.dll", "ZwSetInformationFile");
            var zwQueryVolumeInformationFile = PebWalker.ResolveDelegate<ZwQueryVolumeInformationFileDelegate>("ntdll.dll", "ZwQueryVolumeInformationFile");
            var zwQueryInformationProcess = PebWalker.ResolveDelegate<ZwQueryInformationProcessDelegate>("ntdll.dll", "ZwQueryInformationProcess");
            var zwOpenFile = PebWalker.ResolveDelegate<ZwOpenFileDelegate>("ntdll.dll", "ZwOpenFile");
            var zwQueryInformationFile = PebWalker.ResolveDelegate<ZwQueryInformationFileDelegate>("ntdll.dll", "ZwQueryInformationFile");
            var zwWriteFile = PebWalker.ResolveDelegate<ZwWriteFileDelegate>("ntdll.dll", "ZwWriteFile");
            var zwQueryAttributesFile = PebWalker.ResolveDelegate<ZwQueryAttributesFileDelegate>("ntdll.dll", "ZwQueryAttributesFile");
            var zwDeviceIoControlFile = PebWalker.ResolveDelegate<ZwDeviceIoControlFileDelegate>("ntdll.dll", "ZwDeviceIoControlFile");
            var zwCreateEvent = PebWalker.ResolveDelegate<ZwCreateEventDelegate>("ntdll.dll", "ZwCreateEvent");
            var zwWaitForSingleObject = PebWalker.ResolveDelegate<ZwWaitForSingleObjectDelegate>("ntdll.dll", "ZwWaitForSingleObject");

            if (rtlGetVersion == null || ntQuerySystemInformation == null || rtlGetNativeSystemInformation == null ||
                ntAllocateVirtualMemory == null || ntFlushInstructionCache == null ||
                rtlDosPathNameToNtPathName_U == null || rtlFreeUnicodeString == null ||
                rtlInitUnicodeString == null || ldrLoadDll == null ||
                zwCreateFile == null || zwClose == null || zwQueryDirectoryFile == null || zwReadFile == null ||
                zwSetInformationFile == null || zwQueryVolumeInformationFile == null || zwQueryInformationProcess == null ||
                zwOpenFile == null || zwQueryInformationFile == null || zwWriteFile == null || zwQueryAttributesFile == null ||
                zwDeviceIoControlFile == null || zwCreateEvent == null || zwWaitForSingleObject == null)
                return false;

            _cached = new NtdllApi(
                moduleHandle,
                rtlGetVersion,
                ntQuerySystemInformation,
                rtlGetNativeSystemInformation,
                ntAllocateVirtualMemory,
                ntFlushInstructionCache,
                rtlDosPathNameToNtPathName_U,
                rtlFreeUnicodeString,
                rtlInitUnicodeString,
                ldrLoadDll,
                zwCreateFile,
                zwClose,
                zwQueryDirectoryFile,
                zwReadFile,
                zwSetInformationFile,
                zwQueryVolumeInformationFile,
                zwQueryInformationProcess,
                zwOpenFile,
                zwQueryInformationFile,
                zwWriteFile,
                zwQueryAttributesFile,
                zwDeviceIoControlFile,
                zwCreateEvent,
                zwWaitForSingleObject
            );

            instance = _cached;
            return true;
        }
    }
}
