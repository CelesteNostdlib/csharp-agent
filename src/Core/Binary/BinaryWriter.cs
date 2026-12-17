namespace CSharpAgent
{
    internal static class BinaryWriter
    {
        internal static void WriteU16(byte[] buffer, int offset, ushort value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
        }

        internal static void WriteU32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }

        internal static void WriteU64(byte[] buffer, int offset, ulong value)
        {
            WriteU32(buffer, offset, (uint)value);
            WriteU32(buffer, offset + 4, (uint)(value >> 32));
        }

        internal static void WriteU16BE(byte[] buffer, int offset, ushort value)
        {
            buffer[offset] = (byte)(value >> 8);
            buffer[offset + 1] = (byte)value;
        }

        internal static void WriteU32BE(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }

        internal static void WriteU64BE(byte[] buffer, int offset, ulong value)
        {
            WriteU32BE(buffer, offset, (uint)(value >> 32));
            WriteU32BE(buffer, offset + 4, (uint)value);
        }
    }
}
