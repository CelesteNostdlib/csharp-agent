namespace CSharpAgent
{
    internal static class BinaryReader
    {
        internal static uint ReadU32(byte[] buffer, int offset)
        {
            return (uint)(buffer[offset] | (buffer[offset + 1] << 8) | (buffer[offset + 2] << 16) | (buffer[offset + 3] << 24));
        }

        internal static ulong ReadU64(byte[] buffer, int offset)
        {
            return ReadU32(buffer, offset) | ((ulong)ReadU32(buffer, offset + 4) << 32);
        }

        internal static ushort ReadU16BE(byte[] buffer, int offset)
        {
            return (ushort)((buffer[offset] << 8) | buffer[offset + 1]);
        }

        internal static uint ReadU32BE(byte[] buffer, int offset)
        {
            return ((uint)buffer[offset] << 24) | ((uint)buffer[offset + 1] << 16)
                | ((uint)buffer[offset + 2] << 8) | buffer[offset + 3];
        }

        internal static ulong ReadU64BE(byte[] buffer, int offset)
        {
            return ((ulong)ReadU32BE(buffer, offset) << 32) | ReadU32BE(buffer, offset + 4);
        }
    }
}
