using System;

namespace CSharpAgent
{
    public class TlsHash
    {
        private TlsBuffer cache = new TlsBuffer();

        // Reset the hash cache
        public void Reset()
        {
            cache.Clear();
        }

        // Append data to the hash cache
        public void Append(byte[] buffer)
        {
            cache.Append(buffer, 0, buffer.Length);
        }

        public void Append(byte[] buffer, int offset, int count)
        {
            cache.Append(buffer, offset, count);
        }

        // Get the hash value from the cache; dispatch on count (32 = SHA-256, 48 = SHA-384)
        public void GetHash(byte[] output, int offset, int count)
        {
            if (count == SHA256Traits.DigestSize)
            {
                Logger.Debug("Computing SHA256 hash with size: {0} bytes", count);
                var ctx = new SHA256();
                if (cache.GetSize() > 0)
                    ctx.Update(cache.GetBuffer(), 0, cache.GetSize());
                ctx.Final(output, offset);
            }
            else
            {
                Logger.Debug("Computing SHA384 hash with size: {0} bytes", count);
                var ctx = new SHA384();
                if (cache.GetSize() > 0)
                    ctx.Update(cache.GetBuffer(), 0, cache.GetSize());
                ctx.Final(output, offset);
            }
        }
    }
}
