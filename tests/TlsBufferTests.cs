using System;

namespace CSharpAgentTests
{
    // TlsBuffer, the TLS layer's one buffer type: the byte container alone, no socket. Every
    // handshake message and every record passes through it, and a fresh or cleared buffer
    // owns nothing - its first bytes always take the growth path.
    internal static class TlsBufferTests
    {
        private static byte[] Pattern(int count, int seed)
        {
            byte[] data = new byte[count];
            for (var i = 0; i < count; i++) data[i] = (byte)(i * 7 + seed);
            return data;
        }

        private static bool Holds(byte[] buffer, int from, byte[] data)
        {
            if (buffer.Length < from + data.Length) return false;
            for (var i = 0; i < data.Length; i++)
                if (buffer[from + i] != data[i]) return false;
            return true;
        }

        internal static void AFreshBufferTakesItsFirstBytes()
        {
            CSharpAgent.TlsBuffer fresh = new CSharpAgent.TlsBuffer();
            TestProgram.Eq(0, fresh.GetSize(), "a fresh buffer is empty");
            // Every append answers the index its bytes start at.
            TestProgram.Eq(0, fresh.Append((byte)0x16), "a fresh buffer takes its first byte");
            TestProgram.Eq(1, fresh.Append<short>(unchecked((short)0x0303)), "then a short");
            TestProgram.Eq(3, fresh.AppendSize(2), "then a reserved pair");
            TestProgram.Eq(5, fresh.Append(Pattern(40, 1)), "then an array");
            TestProgram.Eq(45, fresh.GetSize(), "the size counts all of it");
            TestProgram.Eq((byte)0x16, fresh.GetBuffer()[0], "the first byte is where it was put");
        }

        internal static void AClearedBufferGrowsAgain()
        {
            CSharpAgent.TlsBuffer buffer = new CSharpAgent.TlsBuffer();
            buffer.Append(Pattern(700, 3));
            buffer.Clear();
            TestProgram.Eq(0, buffer.GetSize(), "a cleared buffer is empty");
            TestProgram.Eq(0, buffer.GetStartPos(), "and starts at zero");
            TestProgram.Eq(0, buffer.Append((byte)0x01), "a cleared buffer takes its first byte");
            buffer.Append(Pattern(300, 5));
            TestProgram.Check(Holds(buffer.GetBuffer(), 1, Pattern(300, 5)), "and what follows it");
            TestProgram.Eq(301, buffer.GetSize(), "counted from nothing");
        }

        internal static void GrowthCarriesTheLiveBytes()
        {
            // 700 bytes grow the buffer more than once: the first growth is 256 bytes.
            CSharpAgent.TlsBuffer buffer = new CSharpAgent.TlsBuffer();
            byte[] data = Pattern(700, 11);
            TestProgram.Eq(0, buffer.Append(data), "700 bytes start at zero");
            TestProgram.Eq(700, buffer.GetSize(), "all of them are in");
            TestProgram.Check(Holds(buffer.GetBuffer(), 0, data), "in order, across every growth");
        }

        internal static void GrowthLeavesTheConsumedBytesBehind()
        {
            CSharpAgent.TlsBuffer buffer = new CSharpAgent.TlsBuffer();
            byte[] first = Pattern(200, 13);
            buffer.Append((byte)0xAA);
            buffer.Append(first);                               // 201 bytes, capacity 256
            buffer.Consume(100);                                // 101 live from index 100
            TestProgram.Eq(101, buffer.GetSize(), "101 bytes live after the consume");
            TestProgram.Eq(100, buffer.GetStartPos(), "they start where the consume left them");
            TestProgram.Eq(101, buffer.Append(Pattern(200, 17)), "200 more start at 101");
            // 201 + 200 overflows a 256-byte buffer, and so does 101 + 200: it grew, carrying
            // the live bytes - not the consumed ones - over to index zero.
            TestProgram.Eq(0, buffer.GetStartPos(), "a growth moves the live bytes to zero");
            TestProgram.Eq(301, buffer.GetSize(), "101 + 200");
            // 100 bytes of the 201 went: what is left is the tail of the pattern, 101 bytes.
            TestProgram.Check(Holds(buffer.GetBuffer(), 0, Slice(first, 99, 101)), "the bytes not consumed came along");
            TestProgram.Check(Holds(buffer.GetBuffer(), 101, Pattern(200, 17)), "then the new ones");
        }

        internal static void AConsumePastTheHalfCompacts()
        {
            CSharpAgent.TlsBuffer buffer = new CSharpAgent.TlsBuffer();
            byte[] first = Pattern(200, 13);
            buffer.Append((byte)0xAA);
            buffer.Append(first);                               // 201 bytes, capacity 256
            buffer.Consume(150);                                // past the half: the rest moves to zero
            TestProgram.Eq(51, buffer.GetSize(), "51 bytes live after the consume");
            TestProgram.Eq(0, buffer.GetStartPos(), "a consume past the half moves them to zero");
            TestProgram.Check(Holds(buffer.GetBuffer(), 0, Slice(first, 149, 51)), "and keeps every one of them");
        }

        private static byte[] Slice(byte[] data, int from, int count)
        {
            byte[] part = new byte[count];
            Array.Copy(data, from, part, 0, count);
            return part;
        }

        internal static void SetSizeOnAFreshBufferSizesIt()
        {
            // How the handshake takes the server's key share: size first, then a read into it.
            CSharpAgent.TlsBuffer buffer = new CSharpAgent.TlsBuffer();
            buffer.SetSize(65);
            TestProgram.Eq(65, buffer.GetSize(), "a fresh buffer takes a size");
            TestProgram.Check(buffer.GetBuffer() != null && buffer.GetBuffer().Length >= 65, "and owns room for it");
            buffer.GetBuffer()[64] = 0xEE;
            TestProgram.Eq((byte)0xEE, buffer.GetBuffer()[64], "the sized room is writable");
            buffer.SetSize(32);
            TestProgram.Eq(32, buffer.GetSize(), "a smaller size replaces it");
            buffer.SetSize(0);
            TestProgram.Eq(0, buffer.GetSize(), "so does none");
        }

        internal static void ABorrowedBufferNeverGrows()
        {
            byte[] own = Pattern(8, 0);
            CSharpAgent.TlsBuffer whole = new CSharpAgent.TlsBuffer(own);
            TestProgram.Eq(8, whole.GetSize(), "a buffer over an array holds the whole array");
            TestProgram.Eq(-1, whole.Append((byte)1), "and refuses one byte more");

            byte[] whole16 = Pattern(16, 0);
            CSharpAgent.TlsBuffer part = new CSharpAgent.TlsBuffer(whole16, 4, 4);
            TestProgram.Check(Holds(part.GetBuffer(), 0, Slice(whole16, 4, 4)), "a buffer over a slice holds the slice's bytes");
            TestProgram.Eq(4, part.GetSize(), "and its size");
            TestProgram.Eq(-1, part.Append((byte)1), "and refuses to grow");
            part.SetSize(2);
            TestProgram.Eq(2, part.GetSize(), "a smaller size fits");
        }

        internal static void ReadsStopAtTheEnd()
        {
            CSharpAgent.TlsBuffer buffer = new CSharpAgent.TlsBuffer();
            buffer.Append(Pattern(5, 0));
            TestProgram.Eq((byte)0, (byte)buffer.Read<byte>(), "the first byte reads back");
            // The pattern's bytes are 0, 7, 14, 21, 28: the middle three read as one number.
            TestProgram.Eq(0x070E15u, buffer.ReadU24BE(), "the next three as a 24-bit big-endian value");
            TestProgram.Eq((byte)28, (byte)buffer.Read<byte>(), "the last");
            TestProgram.Eq((byte)0, (byte)buffer.Read<byte>(), "a read past the end answers the default");
            TestProgram.Eq(5, buffer.GetReadPosition(), "and leaves the position at the end");
            TestProgram.Eq(0u, buffer.ReadU24BE(), "so does a 24-bit one");
        }
    }
}
