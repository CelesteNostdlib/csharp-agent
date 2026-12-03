using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace CSharpAgent
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct GUID
    {
        public uint Data1;
        public ushort Data2;
        public ushort Data3;
        public long Data4;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    internal struct PROPERTYKEY
    {
        public GUID FmtId;
        public uint Pid;
    }

    // FILETIME — 100ns intervals since 1601-01-01 UTC (wpd.h).
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    internal struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    // Minimal PROPVARIANT — wpd.h's PROPVARIANT_WPD: VARTYPE tag plus a
    // full-size payload union. The payload is oversized to the SDK union
    // (16 bytes) because COM writes the whole structure; only VT_FILETIME
    // payloads are consumed. 24 bytes total.
    [StructLayout(LayoutKind.Sequential)]
    internal struct PROPVARIANT_WPD
    {
        public ushort Vt;          // VARTYPE tag (VT_FILETIME for WPD date properties)
        public ushort Reserved0;   // SDK padding words
        public ushort Reserved1;
        public ushort Reserved2;
        public FILETIME FileTime;  // VT_FILETIME payload (WPD_OBJECT_DATE_*)
        public ulong PayloadPad;   // pad the union to the full 16-byte SDK size
    }

    // Input for IOCTL_STORAGE_QUERY_PROPERTY — wpd.cc's declaration. NATURAL
    // 12-byte layout, NOT ntddstor.h's pshpack1 form (9 bytes): the volume
    // storage stack rejects the 9-byte packed input with
    // STATUS_INFO_LENGTH_MISMATCH (hardware-verified on Win11 26300). Zeroed
    // fields select StorageDeviceProperty (0) / PropertyStandardQuery (0).
    [StructLayout(LayoutKind.Sequential)]
    internal struct STORAGE_PROPERTY_QUERY
    {
        public uint PropertyId;             // 0 = StorageDeviceProperty
        public uint QueryType;              // 0 = PropertyStandardQuery
        public byte AdditionalParameters;   // unused here (+ 3 pad = 12 bytes)
    }

    // Storage device descriptor — the 40-byte fixed header of wpd.cc's
    // declaration (natural layout; the consumed offsets coincide with the
    // packed form either way). Only RemovableMedia (10) and BusType (28)
    // are consumed.
    [StructLayout(LayoutKind.Sequential)]
    internal struct STORAGE_DEVICE_DESCRIPTOR
    {
        public uint Version;
        public uint Size;
        public byte DeviceType;
        public byte DeviceTypeModifier;
        public byte RemovableMedia;
        public byte CommandQueueing;
        public uint VendorIdOffset;
        public uint ProductIdOffset;
        public uint ProductRevisionOffset;
        public uint SerialNumberOffset;
        public uint BusType;                // STORAGE_BUS_TYPE (7 = USB)
        public uint RawPropertiesLength;
        public byte RawDeviceProperties;    // variable-length anchor (+ 3 pad = 40)
    }

    // --- Hand-declared WPD/COM interfaces — wpd.h's idiom (plain struct +
    // vtable pointer, full Windows SDK declaration order) in C# form: one
    // static Vtbl class per interface, every slot named by its ordinal, the
    // delegates for the slots this breed calls nested alongside. No SDK
    // headers, no import libraries, no COM interop layers. ---

    // IPortableDeviceManager vtable — SDK slot order (portabledeviceapi.h).
    internal static class IPortableDeviceManagerVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int GetDevices = 3;
        internal const int RefreshDeviceList = 4;
        internal const int GetDeviceFriendlyName = 5;
        internal const int GetDeviceDescription = 6;
        internal const int GetDeviceManufacturer = 7;
        internal const int GetDeviceProperty = 8;
        internal const int GetPrivateDevices = 9;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int GetDevicesDelegate(IntPtr self, IntPtr pPnpDeviceIds, ref uint pcPnPDeviceIDs);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int GetDeviceFriendlyNameDelegate(IntPtr self, string deviceId, IntPtr buffer, ref uint size);
    }

    // IPortableDevice vtable — SDK slot order (portabledeviceapi.h).
    internal static class IPortableDeviceVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int Open = 3;
        internal const int SendCommand = 4;
        internal const int Content = 5;
        internal const int Capabilities = 6;
        internal const int Cancel = 7;
        internal const int Close = 8;
        internal const int Advise = 9;
        internal const int Unadvise = 10;
        internal const int GetPnPDeviceID = 11;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int OpenDelegate(IntPtr self, string pnpId, IntPtr clientInfo);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int ContentDelegate(IntPtr self, out IntPtr content);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int CloseDelegate(IntPtr self);
    }

    // IPortableDeviceContent vtable — SDK slot order (portabledeviceapi.h).
    internal static class IPortableDeviceContentVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int EnumObjects = 3;
        internal const int Properties = 4;
        internal const int Transfer = 5;
        internal const int CreateObjectWithPropertiesOnly = 6;
        internal const int CreateObjectWithPropertiesAndData = 7;
        internal const int Delete = 8;
        internal const int GetObjectIDsFromPersistentUniqueIDs = 9;
        internal const int Cancel = 10;
        internal const int Move = 11;
        internal const int Copy = 12;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int EnumObjectsDelegate(IntPtr self, uint flags, string parentObjectId, IntPtr filter, out IntPtr enumerator);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int PropertiesDelegate(IntPtr self, out IntPtr properties);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int TransferDelegate(IntPtr self, out IntPtr resources);
    }

    // IEnumPortableDeviceObjectIDs vtable — SDK slot order (portabledeviceapi.h).
    internal static class IEnumPortableDeviceObjectIDsVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int Next = 3;
        internal const int Skip = 4;
        internal const int Reset = 5;
        internal const int Clone = 6;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int NextDelegate(IntPtr self, uint cObjects, IntPtr pObjIDs, out uint pcFetched);
    }

    // IPortableDeviceProperties vtable — SDK slot order (portabledeviceapi.h).
    internal static class IPortableDevicePropertiesVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int GetSupportedProperties = 3;
        internal const int GetPropertyAttributes = 4;
        internal const int GetValues = 5;
        internal const int SetValues = 6;
        internal const int Delete = 7;
        internal const int Cancel = 8;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int GetValuesDelegate(IntPtr self, string objectId, IntPtr keys, out IntPtr values);
    }

    // IPortableDeviceValues vtable — full SDK slot order (portabledevicetypes.h).
    internal static class IPortableDeviceValuesVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int GetCount = 3;
        internal const int GetAt = 4;
        internal const int SetValue = 5;
        internal const int GetValue = 6;
        internal const int SetStringValue = 7;
        internal const int GetStringValue = 8;
        internal const int SetUnsignedIntegerValue = 9;
        internal const int GetUnsignedIntegerValue = 10;
        internal const int SetSignedIntegerValue = 11;
        internal const int GetSignedIntegerValue = 12;
        internal const int SetUnsignedLargeIntegerValue = 13;
        internal const int GetUnsignedLargeIntegerValue = 14;
        internal const int SetSignedLargeIntegerValue = 15;
        internal const int GetSignedLargeIntegerValue = 16;
        internal const int SetFloatValue = 17;
        internal const int GetFloatValue = 18;
        internal const int SetErrorValue = 19;
        internal const int GetErrorValue = 20;
        internal const int SetKeyValue = 21;
        internal const int GetKeyValue = 22;
        internal const int SetBoolValue = 23;
        internal const int GetBoolValue = 24;
        internal const int SetIUnknownValue = 25;
        internal const int GetIUnknownValue = 26;
        internal const int SetGuidValue = 27;
        internal const int GetGuidValue = 28;
        internal const int SetBufferValue = 29;
        internal const int GetBufferValue = 30;
        internal const int SetIPortableDeviceValuesValue = 31;
        internal const int GetIPortableDeviceValuesValue = 32;
        internal const int SetIPortableDevicePropVariantCollectionValue = 33;
        internal const int GetIPortableDevicePropVariantCollectionValue = 34;
        internal const int SetIPortableDeviceKeyCollectionValue = 35;
        internal const int GetIPortableDeviceKeyCollectionValue = 36;
        internal const int SetIPortableDeviceValuesCollectionValue = 37;
        internal const int GetIPortableDeviceValuesCollectionValue = 38;
        internal const int RemoveValue = 39;
        internal const int CopyValuesFromPropertyStore = 40;
        internal const int CopyValuesToPropertyStore = 41;
        internal const int Clear = 42;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int GetValueDelegate(IntPtr self, ref PROPERTYKEY key, IntPtr propVariant);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int SetStringValueDelegate(IntPtr self, ref PROPERTYKEY key, string value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int GetStringValueDelegate(IntPtr self, ref PROPERTYKEY key, out IntPtr value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int SetUnsignedIntegerValueDelegate(IntPtr self, ref PROPERTYKEY key, uint value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int GetUnsignedLargeIntegerValueDelegate(IntPtr self, ref PROPERTYKEY key, out ulong value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int GetGuidValueDelegate(IntPtr self, ref PROPERTYKEY key, out GUID value);
    }

    // IPortableDeviceKeyCollection vtable — SDK slot order (portabledevicetypes.h).
    internal static class IPortableDeviceKeyCollectionVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int GetCount = 3;
        internal const int GetAt = 4;
        internal const int Add = 5;
        internal const int Clear = 6;
        internal const int RemoveAt = 7;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int AddDelegate(IntPtr self, ref PROPERTYKEY key);
    }

    // IPortableDeviceResources vtable — SDK slot order (portabledeviceapi.h).
    internal static class IPortableDeviceResourcesVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int GetSupportedResources = 3;
        internal const int GetResourceAttributes = 4;
        internal const int GetStream = 5;
        internal const int Delete = 6;
        internal const int Cancel = 7;
        internal const int CreateResource = 8;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int GetStreamDelegate(IntPtr self, string objectId, ref PROPERTYKEY key, uint mode, ref uint optimalBufferSize, out IntPtr stream);
    }

    // IStream vtable — full ISequentialStream + IStream SDK slot order (objidl.h).
    internal static class IStreamVtbl
    {
        internal const int QueryInterface = 0;
        internal const int AddRef = 1;
        internal const int Release = 2;
        internal const int Read = 3;
        internal const int Write = 4;
        internal const int Seek = 5;
        internal const int SetSize = 6;
        internal const int CopyTo = 7;
        internal const int Commit = 8;
        internal const int Revert = 9;
        internal const int LockRegion = 10;
        internal const int UnlockRegion = 11;
        internal const int Stat = 12;
        internal const int Clone = 13;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int ReadDelegate(IntPtr self, byte[] buffer, uint cb, out uint read);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int SeekDelegate(IntPtr self, long move, uint origin, out ulong newPosition);
    }

    internal static class Wpd
    {
        private static GUID MakeGuid(uint d1, ushort d2, ushort d3,
            byte b0, byte b1, byte b2, byte b3, byte b4, byte b5, byte b6, byte b7)
        {
            GUID g;
            g.Data1 = d1;
            g.Data2 = d2;
            g.Data3 = d3;
            g.Data4 = (long)((ulong)b0 | (ulong)b1 << 8 | (ulong)b2 << 16 | (ulong)b3 << 24
                | (ulong)b4 << 32 | (ulong)b5 << 40 | (ulong)b6 << 48 | (ulong)b7 << 56);
            return g;
        }

        private static PROPERTYKEY MakeKey(GUID fmtid, uint pid)
        {
            PROPERTYKEY k;
            k.FmtId = fmtid;
            k.Pid = pid;
            return k;
        }

        private static GUID MakeManagerClsid()
        {
            return MakeGuid(0x0AF10CEC, 0x2ECD, 0x4B92, 0x95, 0x81, 0x34, 0xF6, 0xAE, 0x06, 0x37, 0xF3);
        }

        // {A1567595-4C2F-4574-A6FA-ECEF917B9A40} — IID_IPortableDeviceManager
        private static GUID MakeManagerIid()
        {
            return MakeGuid(0xA1567595, 0x4C2F, 0x4574, 0xA6, 0xFA, 0xEC, 0xEF, 0x91, 0x7B, 0x9A, 0x40);
        }

        // {728A21C5-3D9E-48D7-9810-864848F0F404} — CLSID_PortableDevice
        private static GUID MakeDeviceClsid()
        {
            return MakeGuid(0x728A21C5, 0x3D9E, 0x48D7, 0x98, 0x10, 0x86, 0x48, 0x48, 0xF0, 0xF4, 0x04);
        }

        // {625E2DF8-6392-4CF0-9AD1-3CFA5F17775C} — IID_IPortableDevice
        private static GUID MakeDeviceIid()
        {
            return MakeGuid(0x625E2DF8, 0x6392, 0x4CF0, 0x9A, 0xD1, 0x3C, 0xFA, 0x5F, 0x17, 0x77, 0x5C);
        }

        // {6848F6F2-3155-4F86-B6F5-263EEEAB3143} — IID_IPortableDeviceValues
        private static GUID MakeValuesIid()
        {
            return MakeGuid(0x6848F6F2, 0x3155, 0x4F86, 0xB6, 0xF5, 0x26, 0x3E, 0xEE, 0xAB, 0x31, 0x43);
        }

        // {0C15D503-D017-47CE-9016-7B3F978721CC} — CLSID_PortableDeviceValues
        private static GUID MakeValuesClsid()
        {
            return MakeGuid(0x0C15D503, 0xD017, 0x47CE, 0x90, 0x16, 0x7B, 0x3F, 0x97, 0x87, 0x21, 0xCC);
        }

        // {DADA2357-E0AD-492E-98DB-DD61C53BA353} — IID_IPortableDeviceKeyCollection
        private static GUID MakeKeyCollectionIid()
        {
            return MakeGuid(0xDADA2357, 0xE0AD, 0x492E, 0x98, 0xDB, 0xDD, 0x61, 0xC5, 0x3B, 0xA3, 0x53);
        }

        // {DE2D022D-2480-43BE-97F0-D1FA2C9F8F4F} — CLSID_PortableDeviceKeyCollection
        private static GUID MakeKeyCollectionClsid()
        {
            return MakeGuid(0xDE2D022D, 0x2480, 0x43BE, 0x97, 0xF0, 0xD1, 0xFA, 0x2C, 0xF9, 0x8F, 0x4F);
        }

        // {27E2E392-A111-48E0-AB0C-E17705A05F85} — WPD_CONTENT_TYPE_FOLDER
        private static GUID MakeContentTypeFolder()
        {
            return MakeGuid(0x27E2E392, 0xA111, 0x48E0, 0xAB, 0x0C, 0xE1, 0x77, 0x05, 0xA0, 0x5F, 0x85);
        }

        // {99ED0160-17FF-4C44-9D98-1D7A6F941921} — WPD_CONTENT_TYPE_FUNCTIONAL_OBJECT (storage category)
        private static GUID MakeContentTypeFunctionalObject()
        {
            return MakeGuid(0x99ED0160, 0x17FF, 0x4C44, 0x9D, 0x98, 0x1D, 0x7A, 0x6F, 0x94, 0x19, 0x21);
        }

        // {EF6B490D-5CD8-437A-AFFC-DA8B60EE4A3C} — WPD_OBJECT property set fmtid
        private static GUID MakeObjectFmtid()
        {
            return MakeGuid(0xEF6B490D, 0x5CD8, 0x437A, 0xAF, 0xFC, 0xDA, 0x8B, 0x60, 0xEE, 0x4A, 0x3C);
        }

        // {204D9F0C-2292-4080-9F42-40664E70F859} — WPD_CLIENT property set fmtid
        private static GUID MakeClientFmtid()
        {
            return MakeGuid(0x204D9F0C, 0x2292, 0x4080, 0x9F, 0x42, 0x40, 0x66, 0x4E, 0x70, 0xF8, 0x59);
        }

        // {E81E79BE-34F0-41BF-B53F-F1A06AE87842} — WPD_RESOURCE fmtid
        private static GUID MakeResourceFmtid()
        {
            return MakeGuid(0xE81E79BE, 0x34F0, 0x41BF, 0xB5, 0x3F, 0xF1, 0xA0, 0x6A, 0xE8, 0x78, 0x42);
        }

        // {EF6B490D-...},4 — WPD_OBJECT_NAME
        private static PROPERTYKEY MakeKeyName()
        {
            return MakeKey(MakeObjectFmtid(), 4);
        }

        // {EF6B490D-...},12 — WPD_OBJECT_ORIGINAL_FILE_NAME
        private static PROPERTYKEY MakeKeyOriginalFileName()
        {
            return MakeKey(MakeObjectFmtid(), 12);
        }

        // {EF6B490D-...},11 — WPD_OBJECT_SIZE
        private static PROPERTYKEY MakeKeySize()
        {
            return MakeKey(MakeObjectFmtid(), 11);
        }

        // {EF6B490D-...},7 — WPD_OBJECT_CONTENT_TYPE
        private static PROPERTYKEY MakeKeyContentType()
        {
            return MakeKey(MakeObjectFmtid(), 7);
        }

        // {EF6B490D-...},18 — WPD_OBJECT_DATE_CREATED
        private static PROPERTYKEY MakeKeyDateCreated()
        {
            return MakeKey(MakeObjectFmtid(), 18);
        }

        // {EF6B490D-...},19 — WPD_OBJECT_DATE_MODIFIED
        private static PROPERTYKEY MakeKeyDateModified()
        {
            return MakeKey(MakeObjectFmtid(), 19);
        }

        // {E81E79BE-...},0 — WPD_RESOURCE_DEFAULT (the object's data stream)
        private static PROPERTYKEY MakeKeyResourceDefault()
        {
            return MakeKey(MakeResourceFmtid(), 0);
        }

        // {204D9F0C-...},2 — WPD_CLIENT_NAME
        private static PROPERTYKEY MakeKeyClientName()
        {
            return MakeKey(MakeClientFmtid(), 2);
        }

        // {204D9F0C-...},3 — WPD_CLIENT_MAJOR_VERSION
        private static PROPERTYKEY MakeKeyClientMajor()
        {
            return MakeKey(MakeClientFmtid(), 3);
        }

        // {204D9F0C-...},4 — WPD_CLIENT_MINOR_VERSION
        private static PROPERTYKEY MakeKeyClientMinor()
        {
            return MakeKey(MakeClientFmtid(), 4);
        }

        // {204D9F0C-...},5 — WPD_CLIENT_REVISION
        private static PROPERTYKEY MakeKeyClientRevision()
        {
            return MakeKey(MakeClientFmtid(), 5);
        }

        /// <summary>Full GUID equality (Data1-3 plus all 8 Data4 bytes).</summary>
        private static bool SameGuid(GUID a, GUID b)
        {
            return a.Data1 == b.Data1 && a.Data2 == b.Data2 && a.Data3 == b.Data3 && a.Data4 == b.Data4;
        }

        internal const string Scheme = "::mtp-";

        private const string DeviceObjectId = "DEVICE";   // WPD_DEVICE_OBJECT_ID
        private const ushort VtFileTime = 64;
        private const uint StgmRead = 0;
        private const uint StreamSeekSet = 0;
        private const uint IoctlStorageQueryProperty = 0x002D1400;
        private const uint BusTypeUsb = 7;
        private const byte DriveRemote = 4;
        private const byte DriveCdrom = 5;
        private const uint DriveRemovable = 2;

        internal static bool TryParsePath(string path, out ulong token, out string subPath)
        {
            token = 0;
            subPath = null;
            if (path == null || path[0] != ':' || path[1] != ':')
                return false;
            if (path[2] != 'm' || path[3] != 't' || path[4] != 'p' || path[5] != '-')
		        return false; 
          

            ulong value = 0;
            for (var i = 6; i < 22; i++)
            {
                var c = path[i];
                uint nibble;
                if (c >= '0' && c <= '9') nibble = (uint)(c - '0');
                else if (c >= 'a' && c <= 'f') nibble = (uint)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') nibble = (uint)(c - 'A' + 10);
                else return false;
                value = (value << 4) | nibble;
            }
            token = value;

            if (path[22] == '\0')
            {
                subPath = path + 22;
                return true;
            }
            if (path[22] == '\\')
            {
                subPath = path + 23;
                return true;
            }
            if (path[22] == '-')
            {
               for (var i = 23;; i++)
                {
                    if(path[i] == '\0')
                    {
                        subPath = path + i;
                        return true;
                    }
                    if(path[i] == '\\')
                    {
                        subPath = path + i + 1;
                        return true;
                    }
                }
            }
            return false;
        }

        internal static IteratorState BeginRootEnumeration()
        {
            var session = CreateSession();
            if (session == null)
                return null;

            var state = new IteratorState();
            if(state == null)
            {
                FreeSession(session);
                return null;
            }

            state.ComInitialized = session.ComInitialized;
            session.ComInitialized = false;
            state.Manager = session.Manager;
            session.Manager = IntPtr.Zero;
            state.DeviceIds = session.DeviceIds;
            session.DeviceIds = null;
            state.DeviceIndex = 0;

            // Count inference: the skip assumes every wrapper persona draws from
            // the lettered volumes on removable USB media — a persona-less
            // removable volume can inflate the count and (with a letterless
            // persona present) suppress its only listing; a persona on a
            // non-removable or non-USB volume instead keeps the duplicate.
            var volumePersonaCount = CountVolumePersonas(state.DeviceIds);
            var usbVolumeCount = CountUsbLetteredVolumes(volumePersonaCount);
            state.SkipVolumePersonas = usbVolumeCount >= volumePersonaCount;
            FreeSession(session);
            return state;
        }

        internal static IteratorState BeginObjectEnumeration(string path)
        {
            var session = OpenDevicePath(path);
            if (session == null)
                return null;

            var keys = CreatePropertyKeys();
            if (keys == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }

            var enumerator = EnumObjects(session.Content,
                session.ObjectId ?? DeviceObjectId);
            if (enumerator == IntPtr.Zero)
            {
                Release(keys);
                FreeSession(session);
                return null;
            }

            var state = new IteratorState();
            state.ComInitialized = session.ComInitialized;
            session.ComInitialized = false;
            state.Device = session.Device;
            session.Device = IntPtr.Zero;
            state.Content = session.Content;
            session.Content = IntPtr.Zero;
            state.Properties = session.Properties;
            session.Properties = IntPtr.Zero;
            state.Keys = keys;
            state.Enumerator = enumerator;
            state.AtDeviceRoot = session.ObjectId == null;
            FreeSession(session);
            return state;
        }

        internal static int NextEntry(IteratorState state, ref DirectoryEntry entry)
        {
            if (state == null)
                return -1;
            if (state.Manager != IntPtr.Zero)
                return NextRootEntry(state, ref entry);
            return NextObjectEntry(state, ref entry);
        }

        internal static void EndEnumeration(IteratorState state)
        {
            if (state == null) return;
            if (state.Enumerator != IntPtr.Zero) { Release(state.Enumerator); state.Enumerator = IntPtr.Zero; }
            if (state.Keys != IntPtr.Zero) { Release(state.Keys); state.Keys = IntPtr.Zero; }
            ReleaseSessionTail(state.Device, state.Content, state.Properties);
            state.Device = IntPtr.Zero; state.Content = IntPtr.Zero; state.Properties = IntPtr.Zero;
            if (state.Manager != IntPtr.Zero) { Release(state.Manager); state.Manager = IntPtr.Zero; }
            state.DeviceIds = null;
            if (state.ComInitialized) { state.ComInitialized = false; Com.Uninitialize(); }
        }

        internal static StreamState OpenStream(string path, out ulong sizeOut)
        {
            sizeOut = 0;
            var session = OpenDevicePath(path);
            if (session == null)
                return null;

            var keys = CreatePropertyKeys();
            if (keys == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }

            var state = new StreamState();

            var objectId = session.ObjectId ?? DeviceObjectId;
            var values = GetObjectValues(session.Properties, keys, objectId);
            if (values != IntPtr.Zero)
            {
                ulong size;
                if (GetUnsignedLargeIntegerValue(values, MakeKeySize(), out size))
                    state.Size = size;
                Release(values);
            }

            var resources = Transfer(session.Content);
            if (resources == IntPtr.Zero)
            {
                Release(keys);
                FreeSession(session);
                return null;
            }
            var stream = GetStream(resources, objectId, MakeKeyResourceDefault());
            if (stream == IntPtr.Zero)
            {
                Release(resources);
                Release(keys);
                FreeSession(session);
                return null;
            }
            Release(keys);

            state.Seekable = StreamSeek(stream, 0);

            state.ComInitialized = session.ComInitialized;
            session.ComInitialized = false;
            state.Device = session.Device;
            session.Device = IntPtr.Zero;
            state.Content = session.Content;
            session.Content = IntPtr.Zero;
            state.Properties = session.Properties;
            session.Properties = IntPtr.Zero;
            state.Resources = resources;
            state.ObjectId = session.ObjectId;
            session.ObjectId = null;
            state.Stream = stream;
            sizeOut = state.Size;
            FreeSession(session);
            return state;
        }

        internal static int StreamRead(StreamState state, byte[] buffer)
        {
            if (state == null || state.Stream == IntPtr.Zero)
                return -1;
            var read = StreamRead(state.Stream, buffer, buffer.Length);
            if (read < 0)
                return -1;
            state.Position += (ulong)read;
            return read;
        }

        internal static bool StreamSeek(StreamState state, ulong absoluteOffset)
        {
            if (state == null || state.Stream == IntPtr.Zero)
                return false;
            if (absoluteOffset == state.Position)
                return true;   // SetOffset(0)-then-read makes no COM call
            if (state.Seekable)
            {
                if (!StreamSeek(state.Stream, absoluteOffset))
                    return false;
                state.Position = absoluteOffset;
                return true;
            }
            return DiscardToOffset(state, absoluteOffset);
        }

        internal static ulong StreamTell(StreamState state)
        {
            return state == null ? 0 : state.Position;
        }

        internal static void CloseStream(StreamState state)
        {
            if (state == null) return;
            if (state.Stream != IntPtr.Zero) { Release(state.Stream); state.Stream = IntPtr.Zero; }
            if (state.Resources != IntPtr.Zero) { Release(state.Resources); state.Resources = IntPtr.Zero; }
            ReleaseSessionTail(state.Device, state.Content, state.Properties);
            state.Device = IntPtr.Zero; state.Content = IntPtr.Zero; state.Properties = IntPtr.Zero;
            state.ObjectId = null;
            if (state.ComInitialized) { state.ComInitialized = false; Com.Uninitialize(); }
        }

        internal sealed class IteratorState
        {
            internal bool ComInitialized;
            internal IntPtr Manager;        // root phase: device manager (null in object phase)
            internal string[] DeviceIds;    // root phase: PnP device ids
            internal int DeviceIndex;       // root phase: next device to emit
            internal bool SkipVolumePersonas;
            internal IntPtr Device;         // object phase: Open()'d device session
            internal IntPtr Content;        // object phase: content interface
            internal IntPtr Properties;     // object phase: property reader
            internal IntPtr Keys;           // object phase: fetched property set
            internal IntPtr Enumerator;     // object phase: child id cursor
            internal bool AtDeviceRoot;     // object phase: enumerating the device root (its storages)
        }

        internal sealed class StreamState
        {
            internal bool ComInitialized;
            internal IntPtr Device;
            internal IntPtr Content;
            internal IntPtr Properties;
            internal IntPtr Resources;
            internal string ObjectId;       // resolved object id (null = DEVICE root)
            internal IntPtr Stream;
            internal ulong Size;
            internal ulong Position;        // tracked
            internal bool Seekable;         // FALSE for sequential-only device streams
        }

        private sealed class DeviceSession
        {
            internal bool ComInitialized;
            internal string[] DeviceIds;
            internal IntPtr Manager;
            internal IntPtr Device;
            internal IntPtr Content;
            internal IntPtr Properties;
            internal string ObjectId;       // resolved target (DEVICE root = null)
        }

        /// <summary>Releases everything still set in the session and the COM init.</summary>
        private static void FreeSession(DeviceSession session)
        {
            if (session == null) return;
            ReleaseSessionTail(session.Device, session.Content, session.Properties);
            session.Device = IntPtr.Zero; session.Content = IntPtr.Zero; session.Properties = IntPtr.Zero;
            if (session.Manager != IntPtr.Zero) { Release(session.Manager); session.Manager = IntPtr.Zero; }
            session.DeviceIds = null;
            session.ObjectId = null;
            if (session.ComInitialized) { session.ComInitialized = false; Com.Uninitialize(); }
        }

        /// <summary>The shared teardown tail: properties → content → device(Close).</summary>
        private static void ReleaseSessionTail(IntPtr device, IntPtr content, IntPtr properties)
        {
            if (properties != IntPtr.Zero) Release(properties);
            if (content != IntPtr.Zero) Release(content);
            if (device != IntPtr.Zero)
            {
                DeviceClose(device);
                Release(device);
            }
        }

        // =========================================================================
        // Open/resolve pipeline shared by enumeration and streaming
        // =========================================================================

        /// <summary>COM init + device manager + the PnP device id list (a valid EMPTY
        /// list when no device is present). Null = failure.</summary>
        private static DeviceSession CreateSession()
        {
            if (!Com.Initialize())
                return null;
            var session = new DeviceSession();
            session.ComInitialized = true;

            session.Manager = Com.CreateInstance(MakeManagerClsid(), MakeManagerIid());
            if (session.Manager == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }

            session.DeviceIds = GetDevices(session.Manager);
            if (session.DeviceIds == null)
            {
                FreeSession(session);
                return null;
            }
            return session;
        }

        /// <summary>Finds the device whose id hashes to the root-listing token —
        /// Djb2::Hash is case-folding, so casing never matters. Null = no match.</summary>
        private static string MatchDevice(DeviceSession session, ulong token)
        {
            for (var i = 0; i < session.DeviceIds.Length; i++)
            {
                if (Djb2Hash(session.DeviceIds[i]) == token)
                    return session.DeviceIds[i];
            }
            return null;
        }

        /// <summary>Builds the property key collection fetched for every object read.</summary>
        private static IntPtr CreatePropertyKeys()
        {
            var keys = Com.CreateInstance(MakeKeyCollectionClsid(), MakeKeyCollectionIid());
            if (keys == IntPtr.Zero)
                return IntPtr.Zero;
            var objectFmtid = MakeObjectFmtid();
            var keysToAdd = new[]
            {
                MakeKey(objectFmtid, 4),  // WPD_OBJECT_NAME
                MakeKey(objectFmtid, 12), // WPD_OBJECT_ORIGINAL_FILE_NAME
                MakeKey(objectFmtid, 11), // WPD_OBJECT_SIZE
                MakeKey(objectFmtid, 7),  // WPD_OBJECT_CONTENT_TYPE
                MakeKey(objectFmtid, 18), // WPD_OBJECT_DATE_CREATED
                MakeKey(objectFmtid, 19)  // WPD_OBJECT_DATE_MODIFIED
            };
            for (var i = 0; i < keysToAdd.Length; i++)
            {
                if (!KeyCollectionAdd(keys, keysToAdd[i]))
                {
                    Release(keys);
                    return IntPtr.Zero;
                }
            }
            return keys;
        }

        /// <summary>Fetches the requested properties of one object; IntPtr.Zero on
        /// failure (an unreadable object).</summary>
        private static IntPtr GetObjectValues(IntPtr properties, IntPtr keys, string objectId)
        {
            return GetValues(properties, objectId, keys);
        }

        /// <summary>Opens the device behind a pseudo-path and resolves the full subpath
        /// to an object id. Missing device → 0x80070651 (ERROR_DEVICE_REMOVED);
        /// missing object → 0x80070002 (ERROR_FILE_NOT_FOUND).</summary>
        private static DeviceSession OpenDevicePath(string path)
        {
            ulong token;
            string subPath;
            if (!TryParsePath(path, out token, out subPath))
                return null;

            var session = CreateSession();
            if (session == null)
                return null;

            var matchedId = MatchDevice(session, token);
            if (matchedId == null)
            {
                FreeSession(session);   // 0x80070651 ERROR_DEVICE_REMOVED — no device carries this token
                return null;
            }

            session.Device = Com.CreateInstance(MakeDeviceClsid(), MakeDeviceIid());
            if (session.Device == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }

            // Neutral client identification — WPD rejects Open() without one.
            var clientInfo = Com.CreateInstance(MakeValuesClsid(), MakeValuesIid());
            if (clientInfo == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }
            var keyClientName = MakeKeyClientName();
            var keyClientMajor = MakeKeyClientMajor();
            var keyClientMinor = MakeKeyClientMinor();
            var keyClientRevision = MakeKeyClientRevision();
            SetStringValue(clientInfo, keyClientName, "pird");
            SetUnsignedIntegerValue(clientInfo, keyClientMajor, 1);
            SetUnsignedIntegerValue(clientInfo, keyClientMinor, 0);
            SetUnsignedIntegerValue(clientInfo, keyClientRevision, 0);
            var opened = DeviceOpen(session.Device, matchedId, clientInfo);
            Release(clientInfo);
            if (!opened)
            {
                FreeSession(session);
                return null;
            }

            // The device id list is no longer needed once Open() has the matched id.
            session.DeviceIds = null;
            if (session.Manager != IntPtr.Zero) { Release(session.Manager); session.Manager = IntPtr.Zero; }

            // Content/Properties come off the opened device (not CoCreated directly).
            session.Content = DeviceContent(session.Device);
            if (session.Content == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }
            session.Properties = ContentProperties(session.Content);
            if (session.Properties == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }

            var keys = CreatePropertyKeys();
            if (keys == IntPtr.Zero)
            {
                FreeSession(session);
                return null;
            }

            // Walk the object path segment by segment from the device root.
            string current = null;
            var offset = 0;
            while (offset < subPath.Length)
            {
                var start = offset;
                while (offset < subPath.Length && subPath[offset] != '\\')
                    offset++;
                var segment = subPath.Substring(start, offset - start);
                if (segment.Length == 0)
                    break;   // trailing (or doubled) separator: current is the target
                var next = WalkSegment(session.Content, session.Properties, keys, current, segment);
                if (next == null)
                {
                    Release(keys);   // 0x80070002 ERROR_FILE_NOT_FOUND
                    FreeSession(session);
                    return null;
                }
                current = next;
                if (offset < subPath.Length)
                    offset++;   // skip the separator
            }
            Release(keys);
            session.ObjectId = current;
            return session;
        }

        /// <summary>Walks one path segment among the children of parentObjectId
        /// (exact name match first, then case-insensitive; duplicate names resolve
        /// to the first match). Returns the matched child id, null = no match.</summary>
        private static string WalkSegment(IntPtr content, IntPtr properties, IntPtr keys,
            string parentObjectId, string segment)
        {
            var enumerator = EnumObjects(content, parentObjectId ?? DeviceObjectId);
            if (enumerator == IntPtr.Zero)
                return null;

            string exact = null;
            string insensitive = null;
            string childId;
            while ((childId = EnumNext(enumerator)) != null)
            {
                var values = GetObjectValues(properties, keys, childId);
                if (values != IntPtr.Zero)
                {
                    var name = ReadObjectName(values, childId);
                    if (name == segment)
                    {
                        exact = childId;
                        Release(values);
                        break;   // exact wins: no device round-trips draining the rest
                    }
                    if (insensitive == null &&
                        string.Compare(name, segment, StringComparison.OrdinalIgnoreCase) == 0)
                        insensitive = childId;
                    Release(values);
                }
                // unreadable child: skip it
            }
            Release(enumerator);
            return exact ?? insensitive;   // may be null — no match at all
        }

        /// <summary>An object's display name: WPD_OBJECT_NAME, falling back to
        /// WPD_OBJECT_ORIGINAL_FILE_NAME, then the object id itself.</summary>
        private static string ReadObjectName(IntPtr values, string objectId)
        {
            var name = GetStringValueOrNull(values, MakeKeyName());
            if (!string.IsNullOrEmpty(name)) return name;
            name = GetStringValueOrNull(values, MakeKeyOriginalFileName());
            if (!string.IsNullOrEmpty(name)) return name;
            return objectId;
        }

        /// <summary>A FILETIME-valued property as raw ticks; 0 when absent. Only
        /// VT_FILETIME is consumed (WPD's documented date form). The out variant
        /// is cleared unconditionally: VT_FILETIME owns no memory, but a
        /// schema-violating driver returning a string/blob for a date property
        /// must not leak.</summary>
        private static ulong ReadDateValue(IntPtr values, PROPERTYKEY key)
        {
            var variant = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(PROPVARIANT_WPD)));
            try
            {
                // Memory::Zero's managed form: a zeroed struct written out whole.
                Marshal.StructureToPtr(new PROPVARIANT_WPD(), variant, false);
                var fileTime = 0ul;
                if (Bind<IPortableDeviceValuesVtbl.GetValueDelegate>(
                        values, IPortableDeviceValuesVtbl.GetValue)(values, ref key, variant) == 0)
                {
                    var prop = (PROPVARIANT_WPD)Marshal.PtrToStructure(variant, typeof(PROPVARIANT_WPD));
                    if (prop.Vt == VtFileTime)
                        fileTime = ((ulong)prop.FileTime.dwHighDateTime << 32) | prop.FileTime.dwLowDateTime;
                }
                // Cleared unconditionally: VT_FILETIME owns no memory, but a
                // schema-violating driver returning a string/blob for a date
                // property must not leak.
                Com.PropVariantClear(variant);
                return fileTime;
            }
            finally { Marshal.FreeHGlobal(variant); }
        }

        /// <summary>Emits the next root-listing device entry (manager phase).</summary>
        private static int NextRootEntry(IteratorState state, ref DirectoryEntry entry)
        {
            while (state.DeviceIndex < state.DeviceIds.Length)
            {
                var deviceId = state.DeviceIds[state.DeviceIndex++];

                // Same physical stick twice: its volume row (letter + serial) already
                // covers it — skip the persona (only under the count inference).
                if (state.SkipVolumePersonas && IsVolumePersonaId(deviceId))
                    continue;

                var token = Djb2Hash(deviceId);
                var friendly = FetchFriendlyName(state.Manager, deviceId);

                entry = new DirectoryEntry();
                entry.Name = FormatDeviceName(token, friendly);
                entry.IsDirectory = true;
                entry.IsDrive = true;
                entry.Type = DriveRemovable;
                entry.VolumeSerial = token;
                return 1;
            }
            return 0;
        }

        /// <summary>Emits the next object entry (object phase).</summary>
        private static int NextObjectEntry(IteratorState state, ref DirectoryEntry entry)
        {
            if (state.Enumerator == IntPtr.Zero)
                return 0;

            var objectId = EnumNext(state.Enumerator);
            if (objectId == null)
                return 0;   // clean end

            var values = GetObjectValues(state.Properties, state.Keys, objectId);
            if (values == IntPtr.Zero)
            {
                // One unreadable object must not end the listing: emit it with the
                // object id as its name and zeroed metadata.
                entry = new DirectoryEntry();
                entry.Name = objectId;
                entry.IsDirectory = state.AtDeviceRoot;
                return 1;
            }

            entry = new DirectoryEntry();
            entry.Name = ReadObjectName(values, objectId);

            // Storages are FUNCTIONAL_OBJECT children of the device root, and some
            // devices omit their content type: root children are always directories.
            if (state.AtDeviceRoot)
            {
                entry.IsDirectory = true;
            }
            else
            {
                GUID contentType;
                entry.IsDirectory = GetGuidValue(values, MakeKeyContentType(), out contentType) &&
                    (SameGuid(contentType, MakeContentTypeFolder()) ||
                     SameGuid(contentType, MakeContentTypeFunctionalObject()));
            }

            ulong size;
            if (GetUnsignedLargeIntegerValue(values, MakeKeySize(), out size))
                entry.Size = size;
            entry.CreationTime = ReadDateValue(values, MakeKeyDateCreated());
            entry.LastModifiedTime = ReadDateValue(values, MakeKeyDateModified());

            Release(values);
            return 1;
        }

        /// <summary>Formats ::mtp-&lt;16 lowercase hex&gt;[-&lt;sanitized friendly&gt;].</summary>
        private static string FormatDeviceName(ulong token, string friendly)
        {
            var sb = new StringBuilder(80);
            sb.Append(Scheme);
            var hex = "0123456789abcdef";
            for (var i = 15; i >= 0; i--)
                sb.Append(hex[(int)((token >> (i * 4)) & 0xF)]);
            if (!string.IsNullOrEmpty(friendly))
            {
                sb.Append('-');
                for (var i = 0; i < friendly.Length && sb.Length + 1 < 255; i++)
                    sb.Append(SanitizeNameChar(friendly[i]));
            }
            return sb.ToString();
        }

        /// <summary>Maps a friendly-name character to its wire-safe form (drive-root
        /// grammar characters and control chars become '_').</summary>
        private static char SanitizeNameChar(char c)
        {
            switch (c)
            {
                case '\\':
                case '/':
                case ':':
                case '*':
                case '?':
                case '"':
                case '<':
                case '>':
                case '|':
                    return '_';
                default:
                    return c < 0x20 ? '_' : c;
            }
        }

        /// <summary>Two-call GetDeviceFriendlyName; null when the device names
        /// nothing or the name does not fit (the pseudo-root still lists, just
        /// without a label).</summary>
        private static string FetchFriendlyName(IntPtr manager, string deviceId)
        {
            return GetDeviceFriendlyName(manager, deviceId);
        }

        /// <summary>Djb2::Hash — the reference's case-folding variant over the UTF-16
        /// code units of a PnP device id.</summary>
        private static ulong Djb2Hash(string pnpId)
        {
            ulong hash = 5381;
            for (var i = 0; i < pnpId.Length; i++)
            {
                var c = pnpId[i];
                if (c >= 'A' && c <= 'Z') c = (char)(c + 0x20);   // case-folding
                hash = hash * 33 + c;
            }
            return hash;
        }

        /// <summary>TRUE when the device id is a WPDBusEnum volume wrapper — the
        /// port of portable_device_id.h. That enumerator (swd\wpdbusenum) creates
        /// devices as alternate faces of mounted removable mass-storage volumes;
        /// the wrapper id carries an opaque {guid} — no serial, no inquiry
        /// identity — so the enumerator prefix is the discriminator. GetDevices
        /// ids carry the \\?\ device-interface prefix: strip it so the check is
        /// exactly "the first two #-segments name swd and wpdbusenum", and the
        /// segment must END there ("wpdbusenumfoo" is a different enumerator).</summary>
        private static bool IsVolumePersonaId(string deviceId)
        {
            if (deviceId == null)
                return false;
            var start = 0;
            if (deviceId.Length >= 4 && deviceId[0] == '\\' && deviceId[1] == '\\'
                && deviceId[2] == '?' && deviceId[3] == '\\')
                start = 4;   // strip the \\?\ device-interface prefix
            const string prefix = "swd#wpdbusenum";
            var i = 0;
            while (i < prefix.Length)
            {
                if (start + i >= deviceId.Length)
                    return false;
                var c = deviceId[start + i];
                if (c >= 'A' && c <= 'Z') c = (char)(c + 0x20);   // ToLowerCase
                if (c != prefix[i])
                    return false;
                i++;
            }
            var tail = start + i;
            return tail == deviceId.Length || deviceId[tail] == '#';
        }

        private static int CountVolumePersonas(string[] deviceIds)
        {
            var count = 0;
            for (var i = 0; i < deviceIds.Length; i++)
                if (IsVolumePersonaId(deviceIds[i]))
                    count++;
            return count;
        }

        private static int CountUsbLetteredVolumes(int volumePersonaCount)
        {
            if (volumePersonaCount == 0)
                return 0;   // no wrapper persona exists — the volume count cannot matter

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return 0;
            uint driveMap;
            byte[] driveTypes;
            if (!DirectoryIterator.QueryDriveMap(nt, out driveMap, out driveTypes))
                return 0;
            var usbVolumeCount = 0;
            var volumeSerials = new List<uint>();   // distinct-volume dedup
            for (var i = 0; i < 26; i++)
            {
                if ((driveMap & (1u << i)) == 0) continue;
                var type = driveTypes[i];
                // Remote letters would stall the volume open (the redirector
                // hazard) and CD-ROMs never carry a WPD persona.
                if (type == DriveRemote || type == DriveCdrom) continue;

                if (!IsUsbRemovableVolume(nt, (char)('A' + i)))
                    continue;

                uint serial;
                var serialKnown = QueryLetterVolumeSerial(nt, i, out serial);
                if (serialKnown && volumeSerials.Contains(serial))
                    continue;   // alias of an already counted volume
                if (serialKnown)
                    volumeSerials.Add(serial);
                usbVolumeCount++;
                if (usbVolumeCount >= volumePersonaCount)
                    break;   // decision locked: count >= personas cannot flip back
            }
            return usbVolumeCount;
        }

        private static bool IsUsbRemovableVolume(NtdllApi nt, char letter)
        {
            // A hand-built "\??\X:" UNICODE_STRING — the bare device link.
            var bare = "\\??\\" + letter + ":";
            var bufferPtr = Marshal.StringToHGlobalUni(bare);
            try
            {
                var barePath = new UNICODE_STRING();
                barePath.Buffer = bufferPtr;
                barePath.Length = (ushort)(bare.Length * 2);
                barePath.MaximumLength = (ushort)((bare.Length + 1) * 2);
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(barePath, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    IntPtr deviceHandle;
                    var openStatus = nt.ZwOpenFile(out deviceHandle,
                        FileInformation.FILE_READ_ATTRIBUTES | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, FileInformation.FILE_SHARE_ALL,
                        FileInformation.FILE_SYNCHRONOUS_IO_NONALERT);
                    if (openStatus != 0)
                        return false;
                    try
                    {
                        var querySize = Marshal.SizeOf(typeof(STORAGE_PROPERTY_QUERY));          // 12 — natural layout
                        var descriptorSize = Marshal.SizeOf(typeof(STORAGE_DEVICE_DESCRIPTOR)); // 40 — fixed header
                        var query = Marshal.AllocHGlobal(querySize);
                        var descriptor = Marshal.AllocHGlobal(2048);
                        try
                        {
                            // Zeroed fields select StorageDeviceProperty / PropertyStandardQuery.
                            Marshal.StructureToPtr(new STORAGE_PROPERTY_QUERY(), query, false);
                            uint returned;
                            var ioctlStatus = nt.ZwDeviceIoControlFile(deviceHandle, IntPtr.Zero,
                                IntPtr.Zero, IntPtr.Zero, ref ioStatusBlock, IoctlStorageQueryProperty,
                                query, (uint)querySize, descriptor, 2048, out returned);
                            if (ioctlStatus != 0)
                                return false;
                            // The IO_STATUS_BLOCK's Information proves the kernel wrote
                            // the fixed header — no pre-zeroing needed.
                            if (ioStatusBlock.Information.ToInt64() < descriptorSize)
                                return false;
                            var storageDescriptor = (STORAGE_DEVICE_DESCRIPTOR)Marshal.PtrToStructure(
                                descriptor, typeof(STORAGE_DEVICE_DESCRIPTOR));
                            return storageDescriptor.BusType == BusTypeUsb && storageDescriptor.RemovableMedia != 0;
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(descriptor);
                            Marshal.FreeHGlobal(query);
                        }
                    }
                    finally { nt.ZwClose(deviceHandle); }
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { Marshal.FreeHGlobal(bufferPtr); }
        }

        private static bool QueryLetterVolumeSerial(NtdllApi nt, int letter, out uint serial)
        {
            serial = 0;
            var root = ((char)('A' + letter)) + ":\\";
            var handle = OpenVolumeRoot(nt, root);
            if (handle == IntPtr.Zero)
                return false;
            try
            {
                var info = Marshal.AllocHGlobal(128);
                try
                {
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    var status = nt.ZwQueryVolumeInformationFile(handle, ref ioStatusBlock, info, 128,
                        1 /*FileFsVolumeInformation*/);
                    // STATUS_BUFFER_OVERFLOW still fills the fixed header (the serial).
                    if (status != 0 && status != unchecked((int)0x80000005))
                        return false;
                    serial = (uint)Marshal.ReadInt32(info, 8);
                    return true;
                }
                finally { Marshal.FreeHGlobal(info); }
            }
            finally { nt.ZwClose(handle); }
        }

        private static IntPtr OpenVolumeRoot(NtdllApi nt, string root)
        {
            var uniPath = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(root, ref uniPath, IntPtr.Zero, IntPtr.Zero) == 0)
                return IntPtr.Zero;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(uniPath, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    IntPtr handle;
                    var status = nt.ZwOpenFile(out handle,
                        FileInformation.FILE_READ_ATTRIBUTES | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, FileInformation.FILE_SHARE_ALL,
                        FileInformation.FILE_DIRECTORY_FILE | FileInformation.FILE_SYNCHRONOUS_IO_NONALERT);
                    return status == 0 ? handle : IntPtr.Zero;
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniPath); }
        }

        /// <summary>Sequential-only device streams: re-opens the resource stream (a
        /// fresh stream starts at 0) and discards forward to the target offset.
        /// Hitting EOF first means the offset is beyond the end of the object.</summary>
        private static bool DiscardToOffset(StreamState state, ulong target)
        {
            Release(state.Stream);
            state.Stream = GetStream(state.Resources, state.ObjectId ?? DeviceObjectId, MakeKeyResourceDefault());
            if (state.Stream == IntPtr.Zero)
                return false;
            state.Position = 0;
            var discard = new byte[8192];
            while (state.Position < target)
            {
                var remaining = target - state.Position;
                var chunk = remaining > (ulong)discard.Length ? discard.Length : (int)remaining;
                var fetched = StreamRead(state.Stream, discard, chunk);
                if (fetched < 0)
                    return false;
                if (fetched == 0)
                    return false;   // 0x80070026 ERROR_HANDLE_EOF — offset beyond the object
                state.Position += (ulong)fetched;
            }
            return true;
        }

        // =========================================================================
        // The WPD interface layer — wpd.h's hand-declared interfaces in C# form:
        // the Vtbl slot classes at the top of this file name every SDK slot in
        // declaration order; each wrapper below binds its slot's delegate and
        // invokes it through the object pointer. The runtime plumbing (the five
        // exports in Com below) is separate, exactly like PIA's
        // platform/kernel/windows/com.{h,cc} split.
        // =========================================================================

        private static T Bind<T>(IntPtr comObject, int slot) where T : class
        {
            var vtbl = Marshal.ReadIntPtr(comObject);
            var function = Marshal.ReadIntPtr(vtbl, slot * IntPtr.Size);
            return Marshal.GetDelegateForFunctionPointer(function, typeof(T)) as T;
        }

        // SafeRelease's shared core: Release is IUnknown slot 2 in EVERY vtable
        // and takes only self, so one delegate serves all interfaces.
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate uint ReleaseDelegate(IntPtr self);

        private static void Release(IntPtr comObject)
        {
            Bind<ReleaseDelegate>(comObject, 2)(comObject);
        }

        private static string[] GetDevices(IntPtr manager)
        {
            var getDevices = Bind<IPortableDeviceManagerVtbl.GetDevicesDelegate>(
                manager, IPortableDeviceManagerVtbl.GetDevices);
            uint count = 0;
            var hr = getDevices(manager, IntPtr.Zero, ref count);
            if (hr < 0 || count == 0)
                return hr < 0 ? null : new string[0];
            var array = Marshal.AllocHGlobal((int)(count * (uint)IntPtr.Size));
            try
            {
                hr = getDevices(manager, array, ref count);
                if (hr < 0)
                    return null;
                var ids = new string[count];
                for (var i = 0; i < count; i++)
                {
                    var pwsz = Marshal.ReadIntPtr(PebWalker.IntPtrAdd(array, i * IntPtr.Size));
                    ids[i] = pwsz == IntPtr.Zero ? "" : Marshal.PtrToStringUni(pwsz);
                }
                return ids;
            }
            finally
            {
                for (var i = 0; i < count; i++)
                {
                    var pwsz = Marshal.ReadIntPtr(PebWalker.IntPtrAdd(array, i * IntPtr.Size));
                    if (pwsz != IntPtr.Zero) Com.FreeMemory(pwsz);
                }
                Com.FreeMemory(array);
            }
        }

        private static string GetDeviceFriendlyName(IntPtr manager, string deviceId)
        {
            var getFriendly = Bind<IPortableDeviceManagerVtbl.GetDeviceFriendlyNameDelegate>(
                manager, IPortableDeviceManagerVtbl.GetDeviceFriendlyName);
            uint size = 0;
            var hr = getFriendly(manager, deviceId, IntPtr.Zero, ref size);
            if (hr < 0 || size == 0)
                return null;
            if (size > 128) size = 128;   // the reference's 128-WCHAR name buffer
            var buffer = Marshal.AllocHGlobal((int)(size * 2 + 2));
            try
            {
                hr = getFriendly(manager, deviceId, buffer, ref size);
                if (hr < 0)
                    return null;
                var units = size > 0 ? (int)size - 1 : 0;
                if (units <= 0)
                    return null;
                return Marshal.PtrToStringUni(buffer, units);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        private static bool DeviceOpen(IntPtr device, string pnpId, IntPtr clientInfo)
        {
            return Bind<IPortableDeviceVtbl.OpenDelegate>(device, IPortableDeviceVtbl.Open)
                (device, pnpId, clientInfo) == 0;
        }

        private static IntPtr DeviceContent(IntPtr device)
        {
            IntPtr content;
            return Bind<IPortableDeviceVtbl.ContentDelegate>(device, IPortableDeviceVtbl.Content)
                (device, out content) == 0 ? content : IntPtr.Zero;
        }

        private static void DeviceClose(IntPtr device)
        {
            Bind<IPortableDeviceVtbl.CloseDelegate>(device, IPortableDeviceVtbl.Close)(device);
        }

        private static IntPtr EnumObjects(IntPtr content, string parentObjectId)
        {
            IntPtr enumerator;
            return Bind<IPortableDeviceContentVtbl.EnumObjectsDelegate>(content, IPortableDeviceContentVtbl.EnumObjects)
                (content, 0, parentObjectId, IntPtr.Zero, out enumerator) == 0
                ? enumerator : IntPtr.Zero;
        }

        private static IntPtr ContentProperties(IntPtr content)
        {
            IntPtr properties;
            return Bind<IPortableDeviceContentVtbl.PropertiesDelegate>(content, IPortableDeviceContentVtbl.Properties)
                (content, out properties) == 0 ? properties : IntPtr.Zero;
        }

        private static IntPtr Transfer(IntPtr content)
        {
            IntPtr resources;
            return Bind<IPortableDeviceContentVtbl.TransferDelegate>(content, IPortableDeviceContentVtbl.Transfer)
                (content, out resources) == 0 ? resources : IntPtr.Zero;
        }

        private static string EnumNext(IntPtr enumerator)
        {
            var slot = Marshal.AllocHGlobal(IntPtr.Size);
            try
            {
                uint fetched;
                var hr = Bind<IEnumPortableDeviceObjectIDsVtbl.NextDelegate>(
                    enumerator, IEnumPortableDeviceObjectIDsVtbl.Next)(enumerator, 1, slot, out fetched);
                if (hr != 0 || fetched == 0)
                    return null;
                var pwsz = Marshal.ReadIntPtr(slot);
                if (pwsz == IntPtr.Zero) return null;
                var id = Marshal.PtrToStringUni(pwsz);
                Com.FreeMemory(pwsz);
                return id;
            }
            finally { Marshal.FreeHGlobal(slot); }
        }

        private static IntPtr GetValues(IntPtr properties, string objectId, IntPtr keys)
        {
            IntPtr values;
            return Bind<IPortableDevicePropertiesVtbl.GetValuesDelegate>(
                properties, IPortableDevicePropertiesVtbl.GetValues)(properties, objectId, keys, out values) == 0
                ? values : IntPtr.Zero;
        }

        private static bool KeyCollectionAdd(IntPtr keys, PROPERTYKEY key)
        {
            return Bind<IPortableDeviceKeyCollectionVtbl.AddDelegate>(
                keys, IPortableDeviceKeyCollectionVtbl.Add)(keys, ref key) == 0;
        }

        private static bool SetStringValue(IntPtr values, PROPERTYKEY key, string value)
        {
            return Bind<IPortableDeviceValuesVtbl.SetStringValueDelegate>(
                values, IPortableDeviceValuesVtbl.SetStringValue)(values, ref key, value) == 0;
        }

        private static bool SetUnsignedIntegerValue(IntPtr values, PROPERTYKEY key, uint value)
        {
            return Bind<IPortableDeviceValuesVtbl.SetUnsignedIntegerValueDelegate>(
                values, IPortableDeviceValuesVtbl.SetUnsignedIntegerValue)(values, ref key, value) == 0;
        }

        private static string GetStringValueOrNull(IntPtr values, PROPERTYKEY key)
        {
            IntPtr pwsz;
            if (Bind<IPortableDeviceValuesVtbl.GetStringValueDelegate>(
                    values, IPortableDeviceValuesVtbl.GetStringValue)(values, ref key, out pwsz) != 0
                || pwsz == IntPtr.Zero)
                return null;
            var value = Marshal.PtrToStringUni(pwsz);
            Com.FreeMemory(pwsz);
            return value;
        }

        private static bool GetUnsignedLargeIntegerValue(IntPtr values, PROPERTYKEY key, out ulong value)
        {
            return Bind<IPortableDeviceValuesVtbl.GetUnsignedLargeIntegerValueDelegate>(
                values, IPortableDeviceValuesVtbl.GetUnsignedLargeIntegerValue)(values, ref key, out value) == 0;
        }

        private static bool GetGuidValue(IntPtr values, PROPERTYKEY key, out GUID value)
        {
            return Bind<IPortableDeviceValuesVtbl.GetGuidValueDelegate>(
                values, IPortableDeviceValuesVtbl.GetGuidValue)(values, ref key, out value) == 0;
        }

        private static IntPtr GetStream(IntPtr resources, string objectId, PROPERTYKEY resource)
        {
            uint optimal = 0;
            IntPtr stream;
            return Bind<IPortableDeviceResourcesVtbl.GetStreamDelegate>(
                resources, IPortableDeviceResourcesVtbl.GetStream)(resources, objectId, ref resource, StgmRead, ref optimal, out stream) == 0
                ? stream : IntPtr.Zero;
        }

        private static int StreamRead(IntPtr stream, byte[] buffer, int count)
        {
            uint read;
            var hr = Bind<IStreamVtbl.ReadDelegate>(stream, IStreamVtbl.Read)(stream, buffer, (uint)count, out read);
            if (hr < 0)
                return -1;
            return (int)read;
        }

        /// <summary>IStream::Seek(absolute, STREAM_SEEK_SET) — also the
        /// seekability probe (a failed probe marks the stream sequential-only;
        /// the position is reset to 0 either way before use).</summary>
        private static bool StreamSeek(IntPtr stream, ulong absoluteOffset)
        {
            ulong newPosition;
            return Bind<IStreamVtbl.SeekDelegate>(stream, IStreamVtbl.Seek)
                (stream, (long)absoluteOffset, StreamSeekSet, out newPosition) == 0;
        }

        // =========================================================================
        // Com — the port of platform/kernel/windows/com.{h,cc}: COM runtime
        // plumbing ONLY (the five exports the WPD layer needs). Every method
        // resolves its export per call — combase.dll first, ole32.dll fallback —
        // nothing cached, no static state, no import table.
        // =========================================================================

        private static class Com
        {
            private const uint CoinitMultithreaded = 0;   // concurrency + no message pump dependency
            private const uint ClsctxInprocServer = 1;    // in-process server — the only context WPD supports here
            private const uint SOk = 0;
            private const uint SFalse = 1;

            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            private delegate int CoInitializeExDelegate(IntPtr reserved, uint model);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            private delegate void CoUninitializeDelegate();
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            private delegate int CoCreateInstanceDelegate(ref GUID clsid, IntPtr outer, uint context, ref GUID iid, out IntPtr instance);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            private delegate void CoTaskMemFreeDelegate(IntPtr pv);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            private delegate int PropVariantClearDelegate(IntPtr variant);

            /// <summary>ResolveComExport — per call: combase.dll (Windows 7+)
            /// first, then the ole32.dll fallback. No caching — the address is
            /// re-walked on every use.</summary>
            private static T Resolve<T>(string export) where T : class
            {
                var d = PebWalker.ResolveDelegate<T>("combase.dll", export);
                if (d == null)
                    d = PebWalker.ResolveDelegate<T>("ole32.dll", export);
                return d;
            }

            /// <summary>Initializes COM for the calling thread — S_OK and S_FALSE
            /// are both success (S_FALSE: already initialized); each success owes
            /// exactly one Uninitialize().</summary>
            internal static bool Initialize()
            {
                var fn = Resolve<CoInitializeExDelegate>("CoInitializeEx");
                if (fn == null)
                    return false;   // E_FAIL: no COM runtime export
                var hr = fn(IntPtr.Zero, CoinitMultithreaded);
                return hr == SOk || hr == SFalse;
            }

            internal static void Uninitialize()
            {
                var fn = Resolve<CoUninitializeDelegate>("CoUninitialize");
                if (fn != null)
                    fn();
            }

            internal static IntPtr CreateInstance(GUID clsid, GUID iid)
            {
                var fn = Resolve<CoCreateInstanceDelegate>("CoCreateInstance");
                if (fn == null)
                    return IntPtr.Zero;
                IntPtr instance;
                var hr = fn(ref clsid, IntPtr.Zero, ClsctxInprocServer, ref iid, out instance);
                return hr == SOk ? instance : IntPtr.Zero;
            }

            internal static void FreeMemory(IntPtr pv)
            {
                var fn = Resolve<CoTaskMemFreeDelegate>("CoTaskMemFree");
                if (fn != null && pv != IntPtr.Zero)
                    fn(pv);
            }

            /// <summary>Clears a PROPVARIANT's payload — VT_FILETIME/VT_EMPTY
            /// clear harmlessly; a schema-violating driver that returned a
            /// string/blob for a date property must not leak.</summary>
            internal static void PropVariantClear(IntPtr variant)
            {
                var fn = Resolve<PropVariantClearDelegate>("PropVariantClear");
                if (fn != null)
                    fn(variant);
            }
        }
    }
}
