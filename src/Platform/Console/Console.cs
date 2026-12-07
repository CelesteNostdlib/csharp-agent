using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class Console
    {
        private static readonly int ProcessParametersOffset = IntPtr.Size == 8 ? 0x20 : 0x10;
        private static readonly int StandardOutputOffset = IntPtr.Size == 8 ? 0x28 : 0x1C;

        public static uint Write(byte[] message, uint length)
        {
            if (message == null || length == 0)
                return 0;

            var peb = PebWalker.GetPebAddress();
            if (peb == IntPtr.Zero)
                return 0;

            var parameters = Marshal.ReadIntPtr(peb, ProcessParametersOffset);
            if (parameters == IntPtr.Zero)
                return 0;

            var standardOutput = Marshal.ReadIntPtr(parameters, StandardOutputOffset);

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return 0;

            var statusBlock = new IO_STATUS_BLOCK();
            var result = nt.ZwWriteFile(standardOutput, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                ref statusBlock, message, length, IntPtr.Zero, IntPtr.Zero);

            if (result != 0)
            {
                Kernel32 k;
                if (!Kernel32.TryCreateKernel32(out k))
                    return 0;

                uint written;
                if (k.WriteFile(standardOutput, message, length, out written, IntPtr.Zero) == 0)
                    return 0;
                return written;
            }
            return (uint)statusBlock.Information.ToInt64();
        }

        public static uint Write(string text)
        {
            if (string.IsNullOrEmpty(text))
                return 0;

            const int BufferSize = 256;
            var buffer = new byte[BufferSize];

            uint totalWritten = 0;
            int inputIndex = 0, bufIndex = 0;

            while (inputIndex < text.Length)
            {
                var bytes = new byte[4];
                var n = WireListing.CodepointToUtf8(text, ref inputIndex, bytes, 0);

                if (n == 0)
                {
                    continue;
                }

                if (bufIndex + n > BufferSize)
                {
                    totalWritten += Write(buffer, (uint)bufIndex);
                    bufIndex = 0;
                }

                for (int i = 0; i < n; i++)
                    buffer[bufIndex++] = bytes[i];
            }

            if (bufIndex > 0)
                totalWritten += Write(buffer, (uint)bufIndex);

            return totalWritten;
        }

        public static uint WriteFormatted(string format, params object[] args)
        {
            if (string.IsNullOrEmpty(format))
                return 0;

            var text = Formatter.Format(format, args);
            return Write(text);
        }
    }
}
   
