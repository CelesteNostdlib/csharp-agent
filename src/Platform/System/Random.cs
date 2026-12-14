using System;

namespace CSharpAgent
{
    internal class Prng
    {
        private ulong state;

        internal const int Max = 0x7FFFFFFF;

        internal Prng()
        {
            state = 0;
        }

        internal Prng(ulong seed)
        {
            state = seed;
        }

        internal void Seed(ulong seed) { state = seed; }

        internal bool IsSeeded() { return state != 0; }

        internal int Get()
        {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            return (int)(state & 0x7FFFFFFF);
        }

        internal void GetArray(byte[] buffer, int offset, int count)
        {
            for (var i = 0; i < count; i++)
                buffer[offset + i] = (byte)(Get() & 0xFF);
        }
    }

    internal sealed class Random
    {
        private readonly Prng prng = new Prng();
        private bool seeded;

        private void EnsureSeeded()
        {
            if (seeded)
                return;
            ulong seed = (ulong)DateTime.UtcNow.Ticks ^ ((ulong)Environment.TickCount << 32);
            if (seed == 0)
                seed = 0x9E3779B97F4A7C15UL; // non-zero fallback
            prng.Seed(seed);
            seeded = true;
        }

        public int Get()
        {
            EnsureSeeded();
            return prng.Get();
        }

        public void GetArray(byte[] buffer, int offset, int count)
        {
            EnsureSeeded();
            prng.GetArray(buffer, offset, count);
        }
    }
}
