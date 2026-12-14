using System;

namespace CSharpAgent
{
    internal static class SHA256Traits
    {
        internal const int DigestSize = 256 / 8;   
        internal const int BlockSize = 512 / 8; 
        internal const int RoundCount = 64;
        internal const int OutputWords = 8;
        internal const int BlockShift = 6;
        internal const int WordShift = 2;
        internal const int PaddingOffset = 9;

        internal static void FillH0(uint[] h)
        {
            var embedded = new uint[]
            {
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            };
            for (var i = 0; i < 8; i++)
                h[i] = embedded[i];
        }

        internal static void FillK(uint[] k)
        {
            var embedded = new uint[]
            {
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
                0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
                0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
                0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
                0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
                0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
                0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
                0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
                0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
            };
            for (var i = 0; i < RoundCount; i++)
                k[i] = embedded[i];
        }

        internal static uint Rotr(uint x, int n)
        {
            return (x >> n) | (x << (32 - n));
        }

        // Sigma0: ROTR(x,2) ^ ROTR(x,13) ^ ROTR(x,22)
        internal static uint F1(uint x) { return Rotr(x, 2) ^ Rotr(x, 13) ^ Rotr(x, 22); }

        // Sigma1: ROTR(x,6) ^ ROTR(x,11) ^ ROTR(x,25)
        internal static uint F2(uint x) { return Rotr(x, 6) ^ Rotr(x, 11) ^ Rotr(x, 25); }

        // sigma0: ROTR(x,7) ^ ROTR(x,18) ^ SHR(x,3)
        internal static uint F3(uint x) { return Rotr(x, 7) ^ Rotr(x, 18) ^ (x >> 3); }

        // sigma1: ROTR(x,17) ^ ROTR(x,19) ^ SHR(x,10)
        internal static uint F4(uint x) { return Rotr(x, 17) ^ Rotr(x, 19) ^ (x >> 10); }
    }

    internal class SHA256
    {
        private ulong _totLen;                                
        private ulong _len;
        private readonly byte[] _block = new byte[2 * SHA256Traits.BlockSize];
        private readonly uint[] _h = new uint[8];

        public SHA256()
        {
            SHA256Traits.FillH0(_h);
            _totLen = 0;
            _len = 0;
        }

        private static uint Ch(uint x, uint y, uint z) { return (x & y) ^ (~x & z); }
        private static uint Maj(uint x, uint y, uint z) { return (x & y) ^ (x & z) ^ (y & z); }

        private static void Transform(SHA256 ctx, byte[] message, int offset, int count, uint[] k)
        {
            var w = new uint[SHA256Traits.RoundCount];
            var wv = new uint[8];
            uint t1, t2;

            for (var i = 0; i < (count >> SHA256Traits.BlockShift); i++)
            {
                var sub = offset + (i << SHA256Traits.BlockShift);

                for (var j = 0; j < 16; j++)
                {
                    // Pack — big-endian word load
                    var p = sub + (j << SHA256Traits.WordShift);
                    w[j] = ((uint)message[p + 3])
                         | ((uint)message[p + 2] << 8)
                         | ((uint)message[p + 1] << 16)
                         | ((uint)message[p] << 24);
                }

                for (var j = 16; j < SHA256Traits.RoundCount; j++)
                    w[j] = SHA256Traits.F4(w[j - 2]) + w[j - 7] + SHA256Traits.F3(w[j - 15]) + w[j - 16];

                for (var j = 0; j < 8; j++)
                    wv[j] = ctx._h[j];

                for (var j = 0; j < SHA256Traits.RoundCount; j++)
                {
                    t1 = wv[7] + SHA256Traits.F2(wv[4]) + Ch(wv[4], wv[5], wv[6]) + k[j] + w[j];
                    t2 = SHA256Traits.F1(wv[0]) + Maj(wv[0], wv[1], wv[2]);
                    wv[7] = wv[6];
                    wv[6] = wv[5];
                    wv[5] = wv[4];
                    wv[4] = wv[3] + t1;
                    wv[3] = wv[2];
                    wv[2] = wv[1];
                    wv[1] = wv[0];
                    wv[0] = t1 + t2;
                }

                for (var j = 0; j < 8; j++)
                    ctx._h[j] += wv[j];
            }
        }

        public void Update(byte[] message, int offset, int count)
        {
            var tmpLen = SHA256Traits.BlockSize - (int)_len;
            var remLen = count < tmpLen ? count : tmpLen;

            for (var i = 0; i < remLen; i++)
                _block[(int)_len + i] = message[offset + i];

            if ((ulong)_len + (ulong)count < (ulong)SHA256Traits.BlockSize)
            {
                _len += (ulong)count;
                return;
            }

            var newLen = count - remLen;
            var blockNb = newLen / SHA256Traits.BlockSize;
            var shifted = offset + remLen;

            var k = new uint[SHA256Traits.RoundCount];
            SHA256Traits.FillK(k);

            Transform(this, _block, 0, SHA256Traits.BlockSize, k);
            Transform(this, message, shifted, blockNb << SHA256Traits.BlockShift, k);

            remLen = newLen % SHA256Traits.BlockSize;

            var tail = shifted + (blockNb << SHA256Traits.BlockShift);
            for (var i = 0; i < remLen; i++)
                _block[i] = message[tail + i];

            _len = (ulong)remLen;
            _totLen += (ulong)((blockNb + 1) << SHA256Traits.BlockShift);
        }

        public void Update(byte[] message)
        {
            Update(message, 0, message.Length);
        }

        public void Final(byte[] digest, int digestOffset)
        {
            var blockNb = 1 + ((SHA256Traits.BlockSize - SHA256Traits.PaddingOffset) < (int)(_len % SHA256Traits.BlockSize) ? 1 : 0);

            var totalLen = _totLen + _len;
            _totLen = totalLen;

            var lenB = totalLen << 3;
            var pmLen = blockNb << SHA256Traits.BlockShift;

            for (var i = (int)_len; i < pmLen; i++)
                _block[i] = 0;
            _block[(int)_len] = 0x80;

            var lenPtr = pmLen - 8;
            _block[lenPtr + 7] = (byte)(lenB);
            _block[lenPtr + 6] = (byte)(lenB >> 8);
            _block[lenPtr + 5] = (byte)(lenB >> 16);
            _block[lenPtr + 4] = (byte)(lenB >> 24);
            _block[lenPtr + 3] = (byte)(lenB >> 32);
            _block[lenPtr + 2] = (byte)(lenB >> 40);
            _block[lenPtr + 1] = (byte)(lenB >> 48);
            _block[lenPtr] = (byte)(lenB >> 56);

            var k = new uint[SHA256Traits.RoundCount];
            SHA256Traits.FillK(k);

            Transform(this, _block, 0, blockNb << SHA256Traits.BlockShift, k);

            for (var i = 0; i < SHA256Traits.OutputWords; i++)
            {
                // Unpack — big-endian word store
                var x = _h[i];
                var d = digestOffset + (i << SHA256Traits.WordShift);
                digest[d + 3] = (byte)(x);
                digest[d + 2] = (byte)(x >> 8);
                digest[d + 1] = (byte)(x >> 16);
                digest[d] = (byte)(x >> 24);
            }
        }

        public static void Hash(byte[] message, int offset, int count, byte[] digest, int digestOffset)
        {
            var ctx = new SHA256();
            ctx.Update(message, offset, count);
            ctx.Final(digest, digestOffset);
        }

        public void CopyStateFrom(SHA256 src)
        {
            _totLen = src._totLen;
            _len = src._len;
            for (var i = 0; i < _block.Length; i++)
                _block[i] = src._block[i];
            for (var i = 0; i < 8; i++)
                _h[i] = src._h[i];
        }
    }

    internal static class SHA384Traits
    {
        internal const int DigestSize = 384 / 8;
        internal const int BlockSize = 1024 / 8;
        internal const int RoundCount = 80;
        internal const int OutputWords = 6;   // truncated from the 512-bit state
        internal const int BlockShift = 7;
        internal const int WordShift = 3;
        internal const int PaddingOffset = 17;

        internal static void FillH0(ulong[] h)
        {
            var embedded = new ulong[]
            {
                0xcbbb9d5dc1059ed8UL, 0x629a292a367cd507UL,
                0x9159015a3070dd17UL, 0x152fecd8f70e5939UL,
                0x67332667ffc00b31UL, 0x8eb44a8768581511UL,
                0xdb0c2e0d64f98fa7UL, 0x47b5481dbefa4fa4UL
            };
            for (var i = 0; i < 8; i++)
                h[i] = embedded[i];
        }

        internal static void FillK(ulong[] k)
        {
            var embedded = new ulong[]
            {
                0x428a2f98d728ae22UL, 0x7137449123ef65cdUL,
                0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
                0x3956c25bf348b538UL, 0x59f111f1b605d019UL,
                0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
                0xd807aa98a3030242UL, 0x12835b0145706fbeUL,
                0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
                0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL,
                0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
                0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL,
                0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
                0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL,
                0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
                0x983e5152ee66dfabUL, 0xa831c66d2db43210UL,
                0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
                0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL,
                0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
                0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL,
                0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
                0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL,
                0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
                0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL,
                0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
                0xd192e819d6ef5218UL, 0xd69906245565a910UL,
                0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
                0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL,
                0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
                0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL,
                0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
                0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL,
                0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
                0x90befffa23631e28UL, 0xa4506cebde82bde9UL,
                0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
                0xca273eceea26619cUL, 0xd186b8c721c0c207UL,
                0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
                0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL,
                0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
                0x28db77f523047d84UL, 0x32caab7b40c72493UL,
                0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
                0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL,
                0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL
            };
            for (var i = 0; i < RoundCount; i++)
                k[i] = embedded[i];
        }

        internal static ulong Rotr(ulong x, int n)
        {
            return (x >> n) | (x << (64 - n));
        }

        // Sigma0: ROTR(x,28) ^ ROTR(x,34) ^ ROTR(x,39)
        internal static ulong F1(ulong x) { return Rotr(x, 28) ^ Rotr(x, 34) ^ Rotr(x, 39); }

        // Sigma1: ROTR(x,14) ^ ROTR(x,18) ^ ROTR(x,41)
        internal static ulong F2(ulong x) { return Rotr(x, 14) ^ Rotr(x, 18) ^ Rotr(x, 41); }

        // sigma0: ROTR(x,1) ^ ROTR(x,8) ^ SHR(x,7)
        internal static ulong F3(ulong x) { return Rotr(x, 1) ^ Rotr(x, 8) ^ (x >> 7); }

        // sigma1: ROTR(x,19) ^ ROTR(x,61) ^ SHR(x,6)
        internal static ulong F4(ulong x) { return Rotr(x, 19) ^ Rotr(x, 61) ^ (x >> 6); }
    }

    internal class SHA384
    {
        private ulong _totLen;
        private ulong _len;
        private readonly byte[] _block = new byte[2 * SHA384Traits.BlockSize];
        private readonly ulong[] _h = new ulong[8];

        public SHA384()
        {
            SHA384Traits.FillH0(_h);
            _totLen = 0;
            _len = 0;
        }

        private static ulong Ch(ulong x, ulong y, ulong z) { return (x & y) ^ (~x & z); }
        private static ulong Maj(ulong x, ulong y, ulong z) { return (x & y) ^ (x & z) ^ (y & z); }

        private static void Transform(SHA384 ctx, byte[] message, int offset, int count, ulong[] k)
        {
            var w = new ulong[SHA384Traits.RoundCount];
            var wv = new ulong[8];
            ulong t1, t2;

            for (var i = 0; i < (count >> SHA384Traits.BlockShift); i++)
            {
                var sub = offset + (i << SHA384Traits.BlockShift);

                for (var j = 0; j < 16; j++)
                {
                    // Pack — big-endian word load
                    var p = sub + (j << SHA384Traits.WordShift);
                    w[j] = ((ulong)message[p + 7])
                         | ((ulong)message[p + 6] << 8)
                         | ((ulong)message[p + 5] << 16)
                         | ((ulong)message[p + 4] << 24)
                         | ((ulong)message[p + 3] << 32)
                         | ((ulong)message[p + 2] << 40)
                         | ((ulong)message[p + 1] << 48)
                         | ((ulong)message[p] << 56);
                }

                for (var j = 16; j < SHA384Traits.RoundCount; j++)
                    w[j] = SHA384Traits.F4(w[j - 2]) + w[j - 7] + SHA384Traits.F3(w[j - 15]) + w[j - 16];

                for (var j = 0; j < 8; j++)
                    wv[j] = ctx._h[j];

                for (var j = 0; j < SHA384Traits.RoundCount; j++)
                {
                    t1 = wv[7] + SHA384Traits.F2(wv[4]) + Ch(wv[4], wv[5], wv[6]) + k[j] + w[j];
                    t2 = SHA384Traits.F1(wv[0]) + Maj(wv[0], wv[1], wv[2]);
                    wv[7] = wv[6];
                    wv[6] = wv[5];
                    wv[5] = wv[4];
                    wv[4] = wv[3] + t1;
                    wv[3] = wv[2];
                    wv[2] = wv[1];
                    wv[1] = wv[0];
                    wv[0] = t1 + t2;
                }

                for (var j = 0; j < 8; j++)
                    ctx._h[j] += wv[j];
            }
        }

        public void Update(byte[] message, int offset, int count)
        {
            var tmpLen = SHA384Traits.BlockSize - (int)_len;
            var remLen = count < tmpLen ? count : tmpLen;

            for (var i = 0; i < remLen; i++)
                _block[(int)_len + i] = message[offset + i];

            if ((ulong)_len + (ulong)count < (ulong)SHA384Traits.BlockSize)
            {
                _len += (ulong)count;
                return;
            }

            var newLen = count - remLen;
            var blockNb = newLen / SHA384Traits.BlockSize;
            var shifted = offset + remLen;

            var k = new ulong[SHA384Traits.RoundCount];
            SHA384Traits.FillK(k);

            Transform(this, _block, 0, SHA384Traits.BlockSize, k);
            Transform(this, message, shifted, blockNb << SHA384Traits.BlockShift, k);

            remLen = newLen % SHA384Traits.BlockSize;

            var tail = shifted + (blockNb << SHA384Traits.BlockShift);
            for (var i = 0; i < remLen; i++)
                _block[i] = message[tail + i];

            _len = (ulong)remLen;
            _totLen += (ulong)((blockNb + 1) << SHA384Traits.BlockShift);
        }

        public void Update(byte[] message)
        {
            Update(message, 0, message.Length);
        }

        public void Final(byte[] digest, int digestOffset)
        {
            var blockNb = 1 + ((SHA384Traits.BlockSize - SHA384Traits.PaddingOffset) < (int)(_len % SHA384Traits.BlockSize) ? 1 : 0);

            var totalLen = _totLen + _len;
            _totLen = totalLen;

            var lenB = totalLen << 3;
            var pmLen = blockNb << SHA384Traits.BlockShift;

            for (var i = (int)_len; i < pmLen; i++)
                _block[i] = 0;
            _block[(int)_len] = 0x80;

            var lenPtr = pmLen - 8;
            _block[lenPtr + 7] = (byte)(lenB);
            _block[lenPtr + 6] = (byte)(lenB >> 8);
            _block[lenPtr + 5] = (byte)(lenB >> 16);
            _block[lenPtr + 4] = (byte)(lenB >> 24);
            _block[lenPtr + 3] = (byte)(lenB >> 32);
            _block[lenPtr + 2] = (byte)(lenB >> 40);
            _block[lenPtr + 1] = (byte)(lenB >> 48);
            _block[lenPtr] = (byte)(lenB >> 56);

            var k = new ulong[SHA384Traits.RoundCount];
            SHA384Traits.FillK(k);

            Transform(this, _block, 0, blockNb << SHA384Traits.BlockShift, k);

            for (var i = 0; i < SHA384Traits.OutputWords; i++)
            {
                // Unpack — big-endian word store
                var x = _h[i];
                var d = digestOffset + (i << SHA384Traits.WordShift);
                digest[d + 7] = (byte)(x);
                digest[d + 6] = (byte)(x >> 8);
                digest[d + 5] = (byte)(x >> 16);
                digest[d + 4] = (byte)(x >> 24);
                digest[d + 3] = (byte)(x >> 32);
                digest[d + 2] = (byte)(x >> 40);
                digest[d + 1] = (byte)(x >> 48);
                digest[d] = (byte)(x >> 56);
            }
        }

        public static void Hash(byte[] message, int offset, int count, byte[] digest, int digestOffset)
        {
            var ctx = new SHA384();
            ctx.Update(message, offset, count);
            ctx.Final(digest, digestOffset);
        }

        public void CopyStateFrom(SHA384 src)
        {
            _totLen = src._totLen;
            _len = src._len;
            for (var i = 0; i < _block.Length; i++)
                _block[i] = src._block[i];
            for (var i = 0; i < 8; i++)
                _h[i] = src._h[i];
        }
    }

    internal class HmacSha256
    {
        private readonly SHA256 _ctxInside = new SHA256();
        private readonly SHA256 _ctxOutside = new SHA256();
        private readonly SHA256 _ctxInsideReinit = new SHA256();
        private readonly SHA256 _ctxOutsideReinit = new SHA256();
        private readonly byte[] _blockIpad = new byte[SHA256Traits.BlockSize];
        private readonly byte[] _blockOpad = new byte[SHA256Traits.BlockSize];

        public void Init(byte[] key, int keyOffset, int keyCount)
        {
            byte[] used;
            if (keyCount > SHA256Traits.BlockSize)
            {
                used = new byte[SHA256Traits.DigestSize];
                SHA256.Hash(key, keyOffset, keyCount, used, 0);
            }
            else
            {
                used = new byte[keyCount];
                for (var i = 0; i < keyCount; i++)
                    used[i] = key[keyOffset + i];
            }

            var num = used.Length;
            var fill = SHA256Traits.BlockSize - num;
            for (var i = 0; i < fill; i++)
            {
                _blockIpad[num + i] = 0x36;
                _blockOpad[num + i] = 0x5c;
            }
            for (var i = 0; i < num; i++)
            {
                _blockIpad[i] = (byte)(used[i] ^ 0x36);
                _blockOpad[i] = (byte)(used[i] ^ 0x5c);
            }

            _ctxInside.Update(_blockIpad, 0, _blockIpad.Length);
            _ctxOutside.Update(_blockOpad, 0, _blockOpad.Length);

            _ctxInsideReinit.CopyStateFrom(_ctxInside);
            _ctxOutsideReinit.CopyStateFrom(_ctxOutside);
        }

        public void Init(byte[] key)
        {
            Init(key, 0, key.Length);
        }

        // Another MAC with the same key: restore the post-key-setup state.
        public void Reinit()
        {
            _ctxInside.CopyStateFrom(_ctxInsideReinit);
            _ctxOutside.CopyStateFrom(_ctxOutsideReinit);
        }

        public void Update(byte[] message, int offset, int count)
        {
            _ctxInside.Update(message, offset, count);
        }

        public void Update(byte[] message)
        {
            Update(message, 0, message.Length);
        }

        // The mac may be shorter than the digest (truncation per RFC 2104).
        public void Final(byte[] mac, int macOffset, int macCount)
        {
            var digestInside = new byte[SHA256Traits.DigestSize];
            var macTemp = new byte[SHA256Traits.DigestSize];

            _ctxInside.Final(digestInside, 0);
            _ctxOutside.Update(digestInside, 0, SHA256Traits.DigestSize);
            _ctxOutside.Final(macTemp, 0);

            var count = macCount < SHA256Traits.DigestSize ? macCount : SHA256Traits.DigestSize;
            for (var i = 0; i < count; i++)
                mac[macOffset + i] = macTemp[i];
        }

        public static void Compute(byte[] key, byte[] message, byte[] mac)
        {
            var ctx = new HmacSha256();
            ctx.Init(key, 0, key.Length);
            ctx.Update(message, 0, message.Length);
            ctx.Final(mac, 0, mac.Length);
        }
    }

    // HMAC over SHA-384 — the same construction on the 128-byte block.
    internal sealed class HmacSha384
    {
        private readonly SHA384 _ctxInside = new SHA384();
        private readonly SHA384 _ctxOutside = new SHA384();
        private readonly SHA384 _ctxInsideReinit = new SHA384();
        private readonly SHA384 _ctxOutsideReinit = new SHA384();
        private readonly byte[] _blockIpad = new byte[SHA384Traits.BlockSize];
        private readonly byte[] _blockOpad = new byte[SHA384Traits.BlockSize];

        public void Init(byte[] key, int keyOffset, int keyCount)
        {
            byte[] used;
            if (keyCount > SHA384Traits.BlockSize)
            {
                used = new byte[SHA384Traits.DigestSize];
                SHA384.Hash(key, keyOffset, keyCount, used, 0);
            }
            else
            {
                used = new byte[keyCount];
                for (var i = 0; i < keyCount; i++)
                    used[i] = key[keyOffset + i];
            }

            var num = used.Length;
            var fill = SHA384Traits.BlockSize - num;
            for (var i = 0; i < fill; i++)
            {
                _blockIpad[num + i] = 0x36;
                _blockOpad[num + i] = 0x5c;
            }
            for (var i = 0; i < num; i++)
            {
                _blockIpad[i] = (byte)(used[i] ^ 0x36);
                _blockOpad[i] = (byte)(used[i] ^ 0x5c);
            }

            _ctxInside.Update(_blockIpad, 0, _blockIpad.Length);
            _ctxOutside.Update(_blockOpad, 0, _blockOpad.Length);

            _ctxInsideReinit.CopyStateFrom(_ctxInside);
            _ctxOutsideReinit.CopyStateFrom(_ctxOutside);
        }

        public void Init(byte[] key)
        {
            Init(key, 0, key.Length);
        }

        public void Reinit()
        {
            _ctxInside.CopyStateFrom(_ctxInsideReinit);
            _ctxOutside.CopyStateFrom(_ctxOutsideReinit);
        }

        public void Update(byte[] message, int offset, int count)
        {
            _ctxInside.Update(message, offset, count);
        }

        public void Update(byte[] message)
        {
            Update(message, 0, message.Length);
        }

        public void Final(byte[] mac, int macOffset, int macCount)
        {
            var digestInside = new byte[SHA384Traits.DigestSize];
            var macTemp = new byte[SHA384Traits.DigestSize];

            _ctxInside.Final(digestInside, 0);
            _ctxOutside.Update(digestInside, 0, SHA384Traits.DigestSize);
            _ctxOutside.Final(macTemp, 0);

            var count = macCount < SHA384Traits.DigestSize ? macCount : SHA384Traits.DigestSize;
            for (var i = 0; i < count; i++)
                mac[macOffset + i] = macTemp[i];
        }

        public static void Compute(byte[] key, byte[] message, byte[] mac)
        {
            var ctx = new HmacSha384();
            ctx.Init(key, 0, key.Length);
            ctx.Update(message, 0, message.Length);
            ctx.Final(mac, 0, mac.Length);
        }
    }
}
