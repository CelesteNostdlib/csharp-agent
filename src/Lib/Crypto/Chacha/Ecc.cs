using System;

namespace CSharpAgent
{
    internal sealed class EccPoint
    {
        internal readonly ulong[] X = new ulong[Ecc.MaxDigits];
        internal readonly ulong[] Y = new ulong[Ecc.MaxDigits];
    }

    internal struct U128
    {
        internal ulong Low;
        internal ulong High;
    }

    internal sealed class Ecc
    {
        internal const int MaxDigits = 384 / 64;     // P-384 = 6 words
        internal const int ProductDigits = 2 * MaxDigits;

        private const int SECP256R1 = 32;
        private const int SECP384R1 = 48;
        private const int MAX_TRIES = 16;

        private int eccBytes;                          // Key size in bytes (32 or 48)
        private int numEccDigits;                      // 64-bit words per coordinate
        private readonly ulong[] curveP = new ulong[MaxDigits];   // Prime field modulus p
        private readonly ulong[] curveB = new ulong[MaxDigits];   // Curve coefficient b
        private readonly EccPoint curveG = new EccPoint();        // Base point G
        private readonly ulong[] curveN = new ulong[MaxDigits];   // Order of base point n
        private readonly ulong[] privateKey = new ulong[MaxDigits]; // Private key d
        private readonly EccPoint publicKey = new EccPoint();     // Public key Q = d * G


        private static bool IsVliEven(ulong[] v, int o)
        {
            return (v[o] & 1) == 0;
        }

        private void VliClear(ulong[] vli, int o)
        {
            for (int i = 0; i < numEccDigits; ++i)
                vli[o + i] = 0;
        }

        private bool VliIsZero(ulong[] vli, int o)
        {
            ulong acc = 0;
            for (int i = 0; i < numEccDigits; ++i)
                acc |= vli[o + i];
            return acc == 0;
        }

        private static ulong VliTestBit(ulong[] vli, int o, int bit)
        {
            return (vli[o + (bit >> 6)] & (1UL << (bit & 63)));
        }

        private int VliNumDigits(ulong[] vli, int o)
        {
            int i;
            // Search from the end until we find a non-zero digit.
            for (i = numEccDigits - 1; i >= 0 && vli[o + i] == 0; --i)
            {
            }

            return (i + 1);
        }

        private int VliNumBits(ulong[] vli, int o)
        {
            int numDigits = VliNumDigits(vli, o);
            if (numDigits == 0)
            {
                return 0;
            }

            ulong digit = vli[o + numDigits - 1];
            // Count leading zeros of the top digit (__builtin_clzll equivalent)
            int lz = 64;
            while (digit != 0)
            {
                digit >>= 1;
                lz--;
            }
            return ((numDigits - 1) * 64 + (64 - lz));
        }

        private void VliSet(ulong[] dest, int destOff, ulong[] src, int srcOff)
        {
            for (int i = 0; i < numEccDigits; ++i)
                dest[destOff + i] = src[srcOff + i];
        }

        private int VliCmp(ulong[] left, int lo, ulong[] right, int ro)
        {
            for (int i = numEccDigits - 1; i >= 0; --i)
            {
                if (left[lo + i] > right[ro + i])
                {
                    return 1;
                }
                else if (left[lo + i] < right[ro + i])
                {
                    return -1;
                }
            }
            return 0;
        }

        // Computes result = in << c, returning carry. Can modify in place. 0 < shift < 64.
        private ulong VliLShift(ulong[] result, int ro, ulong[] input, int io, uint shift)
        {
            ulong carry = 0;
            for (int i = 0; i < numEccDigits; ++i)
            {
                ulong temp = input[io + i];
                result[ro + i] = (temp << (int)shift) | carry;
                carry = temp >> (int)(64 - shift);
            }

            return carry;
        }

        // Computes vli >>= 1
        private void VliRShift1(ulong[] vli, int o)
        {
            ulong carry = 0;

            for (int i = numEccDigits - 1; i >= 0; --i)
            {
                ulong temp = vli[o + i];
                vli[o + i] = (temp >> 1) | carry;
                carry = temp << 63;
            }
        }

        private ulong VliAdd(ulong[] result, int ro, ulong[] left, int lo, ulong[] right, int rio)
        {
            ulong carry = 0;
            for (int i = 0; i < numEccDigits; ++i)
            {
                ulong s1 = left[lo + i] + right[rio + i];
                ulong c1 = (s1 < left[lo + i]) ? 1UL : 0UL;
                ulong s2 = s1 + carry;
                ulong c2 = (s2 < s1) ? 1UL : 0UL;
                result[ro + i] = s2;
                carry = c1 | c2;
            }
            return carry;
        }

        private ulong VliSub(ulong[] result, int ro, ulong[] left, int lo, ulong[] right, int rio)
        {
            ulong borrow = 0;
            for (int i = 0; i < numEccDigits; ++i)
            {
                ulong d1 = left[lo + i] - right[rio + i];
                ulong b1 = (left[lo + i] < right[rio + i]) ? 1UL : 0UL;
                ulong d2 = d1 - borrow;
                ulong b2 = (d1 < borrow) ? 1UL : 0UL;
                result[ro + i] = d2;
                borrow = b1 | b2;
            }
            return borrow;
        }

        // 64x64 -> 128 bit multiplication
        private static U128 Mul64_64(ulong left, ulong right)
        {
            uint a0 = (uint)left;
            uint a1 = (uint)(left >> 32);
            uint b0 = (uint)right;
            uint b1 = (uint)(right >> 32);

            ulong m0 = (ulong)a0 * b0;
            ulong m1 = (ulong)a0 * b1;
            ulong m2 = (ulong)a1 * b0;
            ulong m3 = (ulong)a1 * b1;

            ulong mid = (m0 >> 32) + (uint)m1 + (uint)m2;

            U128 result;
            result.Low = (m0 & 0xffffffffUL) | (mid << 32);
            result.High = m3 + (m1 >> 32) + (m2 >> 32) + (mid >> 32);
            return result;
        }

        // 128-bit addition
        private static U128 Add128_128(U128 a, U128 b)
        {
            U128 result;
            result.Low = a.Low + b.Low;
            result.High = a.High + b.High + (result.Low < a.Low ? 1UL : 0UL);

            return result;
        }

        // Full multiplication: result (2N words) = left * right (N words each)
        private void VliMult(ulong[] result, int ro, ulong[] left, int lo, ulong[] right, int rio)
        {
            U128 r01 = new U128();
            ulong r2 = 0;

            int i, k;

            // Compute each digit of result in sequence, maintaining the carries.
            for (k = 0; k < numEccDigits * 2 - 1; ++k)
            {
                int minIdx = (k < numEccDigits ? 0 : (k + 1) - numEccDigits);
                for (i = minIdx; i <= k && i < numEccDigits; ++i)
                {
                    U128 product = Mul64_64(left[lo + i], right[rio + (k - i)]);
                    r01 = Add128_128(r01, product);
                    r2 += (r01.High < product.High) ? 1UL : 0UL;
                }
                result[ro + k] = r01.Low;
                r01.Low = r01.High;
                r01.High = r2;
                r2 = 0;
            }

            result[ro + numEccDigits * 2 - 1] = r01.Low;
        }

        // Squaring: result (2N words) = left^2
        private void VliSquare(ulong[] result, int ro, ulong[] left, int lo)
        {
            U128 r01 = new U128();
            ulong r2 = 0;

            int i, k;
            for (k = 0; k < numEccDigits * 2 - 1; ++k)
            {
                int minIdx = (k < numEccDigits ? 0 : (k + 1) - numEccDigits);
                for (i = minIdx; i <= k && i <= k - i; ++i)
                {
                    U128 product = Mul64_64(left[lo + i], left[lo + (k - i)]);
                    if (i < k - i)
                    {
                        r2 += product.High >> 63;
                        product.High = (product.High << 1) | (product.Low >> 63);
                        product.Low <<= 1;
                    }
                    r01 = Add128_128(r01, product);
                    r2 += (r01.High < product.High) ? 1UL : 0UL;
                }
                result[ro + k] = r01.Low;
                r01.Low = r01.High;
                r01.High = r2;
                r2 = 0;
            }

            result[ro + numEccDigits * 2 - 1] = r01.Low;
        }

        private void VliModAdd(ulong[] result, int ro, ulong[] left, int lo, ulong[] right, int rio, ulong[] modulus, int mo)
        {
            ulong carry = VliAdd(result, ro, left, lo, right, rio);
            if (carry != 0 || VliCmp(result, ro, modulus, mo) >= 0)
            {
                // result > mod (result = mod + remainder), so subtract mod to get remainder.
                VliSub(result, ro, result, ro, modulus, mo);
            }
        }

        private void VliModSub(ulong[] result, int ro, ulong[] left, int lo, ulong[] right, int rio, ulong[] modulus, int mo)
        {
            ulong borrow = VliSub(result, ro, left, lo, right, rio);
            if (borrow != 0)
            {
                VliAdd(result, ro, result, ro, modulus, mo);
            }
        }

        private void VliMmodFast256(ulong[] result, int ro, ulong[] product, int po)
        {
            var tmp = new ulong[MaxDigits];
            long carry;

            // t
            VliSet(result, ro, product, po);

            // s1
            tmp[0] = 0;
            tmp[1] = product[po + 5] & 0xffffffff00000000UL;
            tmp[2] = product[po + 6];
            tmp[3] = product[po + 7];
            carry = (long)VliLShift(tmp, 0, tmp, 0, 1);
            carry += (long)VliAdd(result, ro, result, ro, tmp, 0);

            // s2
            tmp[1] = product[po + 6] << 32;
            tmp[2] = (product[po + 6] >> 32) | (product[po + 7] << 32);
            tmp[3] = product[po + 7] >> 32;
            carry += (long)VliLShift(tmp, 0, tmp, 0, 1);
            carry += (long)VliAdd(result, ro, result, ro, tmp, 0);

            // s3
            tmp[0] = product[po + 4];
            tmp[1] = product[po + 5] & 0xffffffff;
            tmp[2] = 0;
            tmp[3] = product[po + 7];
            carry += (long)VliAdd(result, ro, result, ro, tmp, 0);
            // s4
            tmp[0] = (product[po + 4] >> 32) | (product[po + 5] << 32);
            tmp[1] = (product[po + 5] >> 32) | (product[po + 6] & 0xffffffff00000000UL);
            tmp[2] = product[po + 7];
            tmp[3] = (product[po + 6] >> 32) | (product[po + 4] << 32);
            carry += (long)VliAdd(result, ro, result, ro, tmp, 0);

            // d1
            tmp[0] = (product[po + 5] >> 32) | (product[po + 6] << 32);
            tmp[1] = product[po + 6] >> 32;
            tmp[2] = 0;
            tmp[3] = (product[po + 4] & 0xffffffff) | (product[po + 5] << 32);
            carry -= (long)VliSub(result, ro, result, ro, tmp, 0);

            // d2
            tmp[0] = product[po + 6];
            tmp[1] = product[po + 7];
            tmp[2] = 0;
            tmp[3] = (product[po + 4] >> 32) | (product[po + 5] & 0xffffffff00000000UL);
            carry -= (long)VliSub(result, ro, result, ro, tmp, 0);
            // d3
            tmp[0] = (product[po + 6] >> 32) | (product[po + 7] << 32);
            tmp[1] = (product[po + 7] >> 32) | (product[po + 4] << 32);
            tmp[2] = (product[po + 4] >> 32) | (product[po + 5] << 32);
            tmp[3] = product[po + 6] << 32;
            carry -= (long)VliSub(result, ro, result, ro, tmp, 0);
            // d4
            tmp[0] = product[po + 7];
            tmp[1] = product[po + 4] & 0xffffffff00000000UL;
            tmp[2] = product[po + 5];
            tmp[3] = product[po + 6] & 0xffffffff00000000UL;
            carry -= (long)VliSub(result, ro, result, ro, tmp, 0);
            if (carry < 0)
            {
                do
                {
                    carry += (long)VliAdd(result, ro, result, ro, curveP, 0);
                } while (carry < 0);
            }
            else
            {
                while (carry != 0 || VliCmp(curveP, 0, result, ro) != 1)
                {
                    carry -= (long)VliSub(result, ro, result, ro, curveP, 0);
                }
            }
        }

        // Helper for P-384 reduction: result (2N words) = right * (2^128 + 2^96 - 2^32 + 1)
        private void OmegaMult384(ulong[] result, int ro, ulong[] right, int rgo)
        {
            var tmp = new ulong[MaxDigits];
            ulong carry, diff;

            // Multiply by (2^128 + 2^96 - 2^32 + 1).
            VliSet(result, ro, right, rgo); // 1
            carry = VliLShift(tmp, 0, right, rgo, 32);
            result[ro + 1 + numEccDigits] = carry + VliAdd(result, ro + 1, result, ro + 1, tmp, 0); // 2^96 + 1
            result[ro + 2 + numEccDigits] = VliAdd(result, ro + 2, result, ro + 2, right, rgo);      // 2^128 + 2^96 + 1
            carry += VliSub(result, ro, result, ro, tmp, 0);                                           // 2^128 + 2^96 - 2^32 + 1
            diff = result[ro + numEccDigits] - carry;
            if (diff > result[ro + numEccDigits])
            {
                // Propagate borrow if necessary.
                int i;
                for (i = 1 + numEccDigits; ; ++i)
                {
                    --result[ro + i];
                    if (result[ro + i] != unchecked((ulong)-1))
                    {
                        break;
                    }
                }
            }
            result[ro + numEccDigits] = diff;
        }

        private void VliMmodFast384(ulong[] result, int ro, ulong[] product, int po)
        {
            var tmp = new ulong[2 * MaxDigits];

            while (!VliIsZero(product, po + numEccDigits)) // While c1 != 0
            {
                ulong carry = 0;
                int i;

                VliClear(tmp, 0);
                VliClear(tmp, numEccDigits);
                OmegaMult384(tmp, 0, product, po + numEccDigits);   // tmp = w * c1
                VliClear(product, po + numEccDigits);               // p = c0

                // (c1, c0) = c0 + w * c1
                for (i = 0; i < numEccDigits + 3; ++i)
                {
                    ulong sum = product[po + i] + tmp[i] + carry;
                    if (sum != product[po + i])
                    {
                        carry = (sum < product[po + i]) ? 1UL : 0UL;
                    }
                    product[po + i] = sum;
                }
            }

            while (VliCmp(product, po, curveP, 0) > 0)
            {
                VliSub(product, po, product, po, curveP, 0);
            }
            VliSet(result, ro, product, po);
        }

        // Dispatches to the curve-specific fast reduction.
        private void MmodFast(ulong[] result, int ro, ulong[] product, int po)
        {
            if (eccBytes == SECP256R1)
                VliMmodFast256(result, ro, product, po);
            else if (eccBytes == SECP384R1)
                VliMmodFast384(result, ro, product, po);
        }

        // Computes result = (left * right) % curveP.
        private void VliModMultFast(ulong[] result, int ro, ulong[] left, int lo, ulong[] right, int rio)
        {
            var product = new ulong[2 * MaxDigits];
            VliMult(product, 0, left, lo, right, rio);
            MmodFast(result, ro, product, 0);
        }

        // Computes result = left^2 % curveP.
        private void VliModSquareFast(ulong[] result, int ro, ulong[] left, int lo)
        {
            var product = new ulong[2 * MaxDigits];
            VliSquare(product, 0, left, lo);
            MmodFast(result, ro, product, 0);
        }

        private void VliModInv(ulong[] result, int ro, ulong[] input, int io, ulong[] modulus, int mo)
        {
            var a = new ulong[MaxDigits];
            var b = new ulong[MaxDigits];
            var u = new ulong[MaxDigits];
            var v = new ulong[MaxDigits];
            ulong carry;
            int cmpResult;

            if (VliIsZero(input, io))
            {
                VliClear(result, ro);
                return;
            }

            VliSet(a, 0, input, io);
            VliSet(b, 0, modulus, mo);
            VliClear(u, 0);
            u[0] = 1;
            VliClear(v, 0);

            while ((cmpResult = VliCmp(a, 0, b, 0)) != 0)
            {
                carry = 0;
                if (IsVliEven(a, 0))
                {
                    VliRShift1(a, 0);
                    if (!IsVliEven(u, 0))
                    {
                        carry = VliAdd(u, 0, u, 0, modulus, mo);
                    }
                    VliRShift1(u, 0);
                    if (carry != 0)
                    {
                        u[numEccDigits - 1] |= 0x8000000000000000UL;
                    }
                }
                else if (IsVliEven(b, 0))
                {
                    VliRShift1(b, 0);
                    if (!IsVliEven(v, 0))
                    {
                        carry = VliAdd(v, 0, v, 0, modulus, mo);
                    }
                    VliRShift1(v, 0);
                    if (carry != 0)
                    {
                        v[numEccDigits - 1] |= 0x8000000000000000UL;
                    }
                }
                else if (cmpResult > 0)
                {
                    VliSub(a, 0, a, 0, b, 0);
                    VliRShift1(a, 0);
                    if (VliCmp(u, 0, v, 0) < 0)
                    {
                        VliAdd(u, 0, u, 0, modulus, mo);
                    }
                    VliSub(u, 0, u, 0, v, 0);
                    if (!IsVliEven(u, 0))
                    {
                        carry = VliAdd(u, 0, u, 0, modulus, mo);
                    }
                    VliRShift1(u, 0);
                    if (carry != 0)
                    {
                        u[numEccDigits - 1] |= 0x8000000000000000UL;
                    }
                }
                else
                {
                    VliSub(b, 0, b, 0, a, 0);
                    VliRShift1(b, 0);
                    if (VliCmp(v, 0, u, 0) < 0)
                    {
                        VliAdd(v, 0, v, 0, modulus, mo);
                    }
                    VliSub(v, 0, v, 0, u, 0);
                    if (!IsVliEven(v, 0))
                    {
                        carry = VliAdd(v, 0, v, 0, modulus, mo);
                    }
                    VliRShift1(v, 0);
                    if (carry != 0)
                    {
                        v[numEccDigits - 1] |= 0x8000000000000000UL;
                    }
                }
            }

            VliSet(result, ro, u, 0);
        }

        private bool IsZero(EccPoint point)
        {
            return (VliIsZero(point.X, 0) && VliIsZero(point.Y, 0));
        }


        // Double in place
        private void DoubleJacobian(ulong[] x1, int xo, ulong[] y1, int yo, ulong[] z1, int zo)
        {
            // t1 = X, t2 = Y, t3 = Z
            var t4 = new ulong[MaxDigits];
            var t5 = new ulong[MaxDigits];

            if (VliIsZero(z1, zo))
            {
                return;
            }

            VliModSquareFast(t4, 0, y1, yo);              // t4 = y1^2
            VliModMultFast(t5, 0, x1, xo, t4, 0);         // t5 = x1*y1^2 = A
            VliModSquareFast(t4, 0, t4, 0);                // t4 = y1^4
            VliModMultFast(y1, yo, y1, yo, z1, zo);       // t2 = y1*z1 = z3
            VliModSquareFast(z1, zo, z1, zo);              // t3 = z1^2

            VliModAdd(x1, xo, x1, xo, z1, zo, curveP, 0); // t1 = x1 + z1^2
            VliModAdd(z1, zo, z1, zo, z1, zo, curveP, 0); // t3 = 2*z1^2
            VliModSub(z1, zo, x1, xo, z1, zo, curveP, 0); // t3 = x1 - z1^2
            VliModMultFast(x1, xo, x1, xo, z1, zo);       // t1 = x1^2 - z1^4

            VliModAdd(z1, zo, x1, xo, x1, xo, curveP, 0); // t3 = 2*(x1^2 - z1^4)
            VliModAdd(x1, xo, x1, xo, z1, zo, curveP, 0); // t1 = 3*(x1^2 - z1^4)
            if (VliTestBit(x1, xo, 0) != 0)
            {
                ulong carry = VliAdd(x1, xo, x1, xo, curveP, 0);
                VliRShift1(x1, xo);
                x1[xo + numEccDigits - 1] |= carry << 63;
            }
            else
            {
                VliRShift1(x1, xo);
            }
            // t1 = 3/2*(x1^2 - z1^4) = B

            VliModSquareFast(z1, zo, x1, xo);              // t3 = B^2
            VliModSub(z1, zo, z1, zo, t5, 0, curveP, 0);   // t3 = B^2 - A
            VliModSub(z1, zo, z1, zo, t5, 0, curveP, 0);   // t3 = B^2 - 2A = x3
            VliModSub(t5, 0, t5, 0, z1, zo, curveP, 0);    // t5 = A - x3
            VliModMultFast(x1, xo, x1, xo, t5, 0);         // t1 = B * (A - x3)
            VliModSub(t4, 0, x1, xo, t4, 0, curveP, 0);    // t4 = B * (A - x3) - y1^4 = y3
            VliSet(x1, xo, z1, zo);
            VliSet(z1, zo, y1, yo);
            VliSet(y1, yo, t4, 0);
        }

        // Modify (x1, y1) => (x1 * z^2, y1 * z^3)
        private void ApplyZ(ulong[] x1, int xo, ulong[] y1, int yo, ulong[] z, int zo)
        {
            var t1 = new ulong[MaxDigits];

            VliModSquareFast(t1, 0, z, zo);            // z^2
            VliModMultFast(x1, xo, x1, xo, t1, 0);     // x1 * z^2
            VliModMultFast(t1, 0, t1, 0, z, zo);       // z^3
            VliModMultFast(y1, yo, y1, yo, t1, 0);     // y1 * z^3
        }

        // P = (x1, y1) => 2P, (x2, y2) => P'
        private void XYcZInitialDouble(ulong[] x1, int xo, ulong[] y1, int yo, ulong[] x2, int xo2, ulong[] y2, int yo2, ulong[] initialZ)
        {
            var z = new ulong[MaxDigits];

            VliSet(x2, xo2, x1, xo);
            VliSet(y2, yo2, y1, yo);

            VliClear(z, 0);
            z[0] = 1;
            if (initialZ != null)
            {
                VliSet(z, 0, initialZ, 0);
            }

            ApplyZ(x1, xo, y1, yo, z, 0);

            DoubleJacobian(x1, xo, y1, yo, z, 0);

            ApplyZ(x2, xo2, y2, yo2, z, 0);
        }

        // Input P = (x1, y1, Z), Q = (x2, y2, Z)
        // Output P' = (x1', y1', Z3), P + Q = (x3, y3, Z3)
        private void XYcZAdd(ulong[] x1, int xo, ulong[] y1, int yo, ulong[] x2, int xo2, ulong[] y2, int yo2)
        {
            // t1 = X1, t2 = Y1, t3 = X2, t4 = Y2
            var t5 = new ulong[MaxDigits];

            VliModSub(t5, 0, x2, xo2, x1, xo, curveP, 0);  // t5 = x2 - x1
            VliModSquareFast(t5, 0, t5, 0);                // t5 = (x2 - x1)^2 = A
            VliModMultFast(x1, xo, x1, xo, t5, 0);         // t1 = x1*A = B
            VliModMultFast(x2, xo2, x2, xo2, t5, 0);       // t3 = x2*A = C
            VliModSub(y2, yo2, y2, yo2, y1, yo, curveP, 0);// t4 = y2 - y1
            VliModSquareFast(t5, 0, y2, yo2);              // t5 = (y2 - y1)^2 = D

            VliModSub(t5, 0, t5, 0, x1, xo, curveP, 0);    // t5 = D - B
            VliModSub(t5, 0, t5, 0, x2, xo2, curveP, 0);   // t5 = D - B - C = x3
            VliModSub(x2, xo2, x2, xo2, x1, xo, curveP, 0);// t3 = C - B
            VliModMultFast(y1, yo, y1, yo, x2, xo2);       // t2 = y1*(C - B)
            VliModSub(x2, xo2, x1, xo, t5, 0, curveP, 0);  // t3 = B - x3
            VliModMultFast(y2, yo2, y2, yo2, x2, xo2);     // t4 = (y2 - y1)*(B - x3)
            VliModSub(y2, yo2, y2, yo2, y1, yo, curveP, 0);// t4 = y3
            VliSet(x2, xo2, t5, 0);
        }

        // Input P = (x1, y1, Z), Q = (x2, y2, Z)
        // Output P + Q = (x3, y3, Z3), P - Q = (x3', y3', Z3)
        private void XYcZAddC(ulong[] x1, int xo, ulong[] y1, int yo, ulong[] x2, int xo2, ulong[] y2, int yo2)
        {
            // t1 = X1, t2 = Y1, t3 = X2, t4 = Y2
            var t5 = new ulong[MaxDigits];
            var t6 = new ulong[MaxDigits];
            var t7 = new ulong[MaxDigits];

            VliModSub(t5, 0, x2, xo2, x1, xo, curveP, 0);  // t5 = x2 - x1
            VliModSquareFast(t5, 0, t5, 0);                // t5 = (x2 - x1)^2 = A
            VliModMultFast(x1, xo, x1, xo, t5, 0);         // t1 = x1*A = B
            VliModMultFast(x2, xo2, x2, xo2, t5, 0);       // t3 = x2*A = C
            VliModAdd(t5, 0, y2, yo2, y1, yo, curveP, 0);  // t4 = y2 + y1
            VliModSub(y2, yo2, y2, yo2, y1, yo, curveP, 0);// t4 = y2 - y1

            VliModSub(t6, 0, x2, xo2, x1, xo, curveP, 0);  // t6 = C - B
            VliModMultFast(y1, yo, y1, yo, t6, 0);         // t2 = y1 * (C - B)
            VliModAdd(t6, 0, x1, xo, x2, xo2, curveP, 0);  // t6 = B + C
            VliModSquareFast(x2, xo2, y2, yo2);            // t3 = (y2 - y1)^2
            VliModSub(x2, xo2, x2, xo2, t6, 0, curveP, 0); // t3 = x3

            VliModSub(t7, 0, x1, xo, x2, xo2, curveP, 0);  // t7 = B - x3
            VliModMultFast(y2, yo2, y2, yo2, t7, 0);       // t4 = (y2 - y1)*(B - x3)
            VliModSub(y2, yo2, y2, yo2, y1, yo, curveP, 0);// t4 = y3

            VliModSquareFast(t7, 0, t5, 0);                // t7 = (y2 + y1)^2 = F
            VliModSub(t7, 0, t7, 0, t6, 0, curveP, 0);     // t7 = x3'
            VliModSub(t6, 0, t7, 0, x1, xo, curveP, 0);    // t6 = x3' - B
            VliModMultFast(t6, 0, t6, 0, t5, 0);           // t6 = (y2 + y1)*(x3' - B)
            VliModSub(y1, yo, t6, 0, y1, yo, curveP, 0);   // t2 = y3'

            VliSet(x1, xo, t7, 0);
        }

        // Scalar multiplication: result = scalar * point (constant-time ladder)
        private void Mult(EccPoint result, EccPoint point, ulong[] scalar, ulong[] initialZ)
        {
            // R0 and R1, each a (X, Y) pair — stored as two double-length arrays
            var rx = new ulong[2 * MaxDigits];
            var ry = new ulong[2 * MaxDigits];
            var z = new ulong[MaxDigits];

            int nb;

            VliSet(rx, MaxDigits, point.X, 0);
            VliSet(ry, MaxDigits, point.Y, 0);

            XYcZInitialDouble(rx, MaxDigits, ry, MaxDigits, rx, 0, ry, 0, initialZ);

            // Constant-time: always iterate over all bits to prevent timing leaks
            for (int i = numEccDigits * 64 - 2; i > 0; --i)
            {
                nb = VliTestBit(scalar, 0, i) != 0 ? 0 : 1;
                XYcZAddC(rx, (1 - nb) * MaxDigits, ry, (1 - nb) * MaxDigits, rx, nb * MaxDigits, ry, nb * MaxDigits);
                XYcZAdd(rx, nb * MaxDigits, ry, nb * MaxDigits, rx, (1 - nb) * MaxDigits, ry, (1 - nb) * MaxDigits);
            }

            nb = VliTestBit(scalar, 0, 0) != 0 ? 0 : 1;
            XYcZAddC(rx, (1 - nb) * MaxDigits, ry, (1 - nb) * MaxDigits, rx, nb * MaxDigits, ry, nb * MaxDigits);
            // Find final 1/Z value.
            VliModSub(z, 0, rx, MaxDigits, rx, 0, curveP, 0);     // X1 - X0
            VliModMultFast(z, 0, z, 0, ry, (1 - nb) * MaxDigits); // Yb * (X1 - X0)
            VliModMultFast(z, 0, z, 0, point.X, 0);               // xP * Yb * (X1 - X0)
            VliModInv(z, 0, z, 0, curveP, 0);                     // 1 / (xP * Yb * (X1 - X0))
            VliModMultFast(z, 0, z, 0, point.Y, 0);               // yP / (xP * Yb * (X1 - X0))
            VliModMultFast(z, 0, z, 0, rx, (1 - nb) * MaxDigits); // Xb * yP / (xP * Yb * (X1 - X0))
            // End 1/Z calculation

            XYcZAdd(rx, nb * MaxDigits, ry, nb * MaxDigits, rx, (1 - nb) * MaxDigits, ry, (1 - nb) * MaxDigits);

            ApplyZ(rx, 0, ry, 0, z, 0);

            VliSet(result.X, 0, rx, 0);
            VliSet(result.Y, 0, ry, 0);
        }

        // Converts big-endian bytes to native VLI format
        private void Bytes2Native(ulong[] native, int no, byte[] bytes, int bo)
        {
            for (int i = 0; i < numEccDigits; ++i)
            {
                int digit = bo + 8 * (numEccDigits - 1 - i);
                native[no + i] = ((ulong)bytes[digit + 0] << 56) | ((ulong)bytes[digit + 1] << 48) | ((ulong)bytes[digit + 2] << 40) | ((ulong)bytes[digit + 3] << 32) |
                                 ((ulong)bytes[digit + 4] << 24) | ((ulong)bytes[digit + 5] << 16) | ((ulong)bytes[digit + 6] << 8) | (ulong)bytes[digit + 7];
            }
        }

        // Converts native VLI format to big-endian bytes
        private void Native2Bytes(byte[] bytes, int bo, ulong[] native, int no)
        {
            for (int i = 0; i < numEccDigits; ++i)
            {
                int digit = bo + 8 * (numEccDigits - 1 - i);
                bytes[digit + 0] = (byte)(native[no + i] >> 56);
                bytes[digit + 1] = (byte)(native[no + i] >> 48);
                bytes[digit + 2] = (byte)(native[no + i] >> 40);
                bytes[digit + 3] = (byte)(native[no + i] >> 32);
                bytes[digit + 4] = (byte)(native[no + i] >> 24);
                bytes[digit + 5] = (byte)(native[no + i] >> 16);
                bytes[digit + 6] = (byte)(native[no + i] >> 8);
                bytes[digit + 7] = (byte)native[no + i];
            }
        }

        // Compute a = sqrt(a) (mod curveP).
        private void ModSqrt(ulong[] a, int ao)
        {
            var p1 = new ulong[MaxDigits];
            var modResult = new ulong[MaxDigits];
            p1[0] = 1;
            modResult[0] = 1;

            // Since curveP == 3 (mod 4) for all supported curves, we can
            // compute sqrt(a) = a^((curveP + 1) / 4) (mod curveP).
            VliAdd(p1, 0, curveP, 0, p1, 0); // p1 = curveP + 1
            for (int i = VliNumBits(p1, 0) - 1; i > 1; --i)
            {
                VliModSquareFast(modResult, 0, modResult, 0);
                if (VliTestBit(p1, 0, i) != 0)
                {
                    VliModMultFast(modResult, 0, modResult, 0, a, ao);
                }
            }
            VliSet(a, ao, modResult, 0);
        }

        // Decompresses point from compressed format (02/03 || x)
        private void PointDecompress(EccPoint point, byte[] compressed, int co)
        {
            var negA = new ulong[MaxDigits];
            negA[0] = 3; // -a = 3
            Bytes2Native(point.X, 0, compressed, co + 1);

            VliModSquareFast(point.Y, 0, point.X, 0);                 // y = x^2
            VliModSub(point.Y, 0, point.Y, 0, negA, 0, curveP, 0);    // y = x^2 - 3
            VliModMultFast(point.Y, 0, point.Y, 0, point.X, 0);       // y = x^3 - 3x
            VliModAdd(point.Y, 0, point.Y, 0, curveB, 0, curveP, 0);  // y = x^3 - 3x + b

            ModSqrt(point.Y, 0);

            if ((point.Y[0] & 0x01) != (ulong)(compressed[co] & 0x01))
            {
                VliSub(point.Y, 0, curveP, 0, point.Y, 0);
            }
        }


        internal bool Initialize(int bytes)
        {
            eccBytes = bytes;
            numEccDigits = bytes >> 3;
            if (bytes == SECP256R1)
            {
                var pEmbed = new ulong[] { 0xFFFFFFFFFFFFFFFF, 0x00000000FFFFFFFF, 0x0000000000000000, 0xFFFFFFFF00000001 };
                var bEmbed = new ulong[] { 0x3BCE3C3E27D2604B, 0x651D06B0CC53B0F6, 0xB3EBBD55769886BC, 0x5AC635D8AA3A93E7 };
                var gxEmbed = new ulong[] { 0xF4A13945D898C296, 0x77037D812DEB33A0, 0xF8BCE6E563A440F2, 0x6B17D1F2E12C4247 };
                var gyEmbed = new ulong[] { 0xCBB6406837BF51F5, 0x2BCE33576B315ECE, 0x8EE7EB4A7C0F9E16, 0x4FE342E2FE1A7F9B };
                var nEmbed = new ulong[] { 0xF3B9CAC2FC632551, 0xBCE6FAADA7179E84, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF00000000 };
                Array.Copy(pEmbed, curveP, pEmbed.Length);
                Array.Copy(bEmbed, curveB, bEmbed.Length);
                Array.Copy(gxEmbed, curveG.X, gxEmbed.Length);
                Array.Copy(gyEmbed, curveG.Y, gyEmbed.Length);
                Array.Copy(nEmbed, curveN, nEmbed.Length);
            }
            else if (bytes == SECP384R1)
            {
                var pEmbed = new ulong[] { 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF };
                var bEmbed = new ulong[] { 0x2A85C8EDD3EC2AEF, 0xC656398D8A2ED19D, 0x0314088F5013875A, 0x181D9C6EFE814112, 0x988E056BE3F82D19, 0xB3312FA7E23EE7E4 };
                var gxEmbed = new ulong[] { 0x3A545E3872760AB7, 0x5502F25DBF55296C, 0x59F741E082542A38, 0x6E1D3B628BA79B98, 0x8EB1C71EF320AD74, 0xAA87CA22BE8B0537 };
                var gyEmbed = new ulong[] { 0x7A431D7C90EA0E5F, 0x0A60B1CE1D7E819D, 0xE9DA3113B5F0B8C0, 0xF8F41DBD289A147C, 0x5D9E98BF9292DC29, 0x3617DE4A96262C6F };
                var nEmbed = new ulong[] { 0xECEC196ACCC52973, 0x581A0DB248B0A77A, 0xC7634D81F4372DDF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF };
                Array.Copy(pEmbed, curveP, pEmbed.Length);
                Array.Copy(bEmbed, curveB, bEmbed.Length);
                Array.Copy(gxEmbed, curveG.X, gxEmbed.Length);
                Array.Copy(gyEmbed, curveG.Y, gyEmbed.Length);
                Array.Copy(nEmbed, curveN, nEmbed.Length);
            }
            else
            {
                return false;
            }

            int tries = 0;

            do
            {
                var random = new Random();
                var scratch = new byte[numEccDigits * 8];
                random.GetArray(scratch, 0, scratch.Length);
                Buffer.BlockCopy(scratch, 0, privateKey, 0, scratch.Length);
                if (tries++ >= MAX_TRIES)
                    return false;
                if (VliIsZero(privateKey, 0))
                    continue;

                if (VliCmp(curveN, 0, privateKey, 0) != 1)
                    VliSub(privateKey, 0, privateKey, 0, curveN, 0);

                Mult(publicKey, curveG, privateKey, null);
            } while (IsZero(publicKey));
            return true;
        }

        internal int ExportPublicKey(byte[] publicKey, int offset, int capacity)
        {
            if (capacity < eccBytes * 2 + 1)
                return -1;
            publicKey[offset] = 0x04;
            Native2Bytes(publicKey, offset + 1, this.publicKey.X, 0);
            Native2Bytes(publicKey, offset + 1 + eccBytes, this.publicKey.Y, 0);
            return eccBytes * 2 + 1;
        }

        internal int ComputeSharedSecret(byte[] peerPublicKey, int peerOffset, int peerLength, byte[] secret, int secretOffset)
        {
            if (peerLength != eccBytes * 2 + 1 || peerPublicKey[peerOffset] != 0x04)
                return -1;

            var random = new Random();
            var peerPoint = new EccPoint();
            var randomData = new ulong[MaxDigits];

            var scratch = new byte[numEccDigits * 8];
            random.GetArray(scratch, 0, scratch.Length);
            Buffer.BlockCopy(scratch, 0, randomData, 0, scratch.Length);

            Bytes2Native(peerPoint.X, 0, peerPublicKey, peerOffset + 1);
            Bytes2Native(peerPoint.Y, 0, peerPublicKey, peerOffset + 1 + eccBytes);

            var product = new EccPoint();
            Mult(product, peerPoint, privateKey, randomData);
            Native2Bytes(secret, secretOffset, product.X, 0);

            if (IsZero(product))
                return -1;
            return eccBytes;
        }
    }
}
