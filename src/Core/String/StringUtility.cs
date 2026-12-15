namespace CSharpAgent
{
    public static class StringUtility
    {
        public static byte[] Ascii(string s)
        {
            var b = new byte[s.Length];
            for (var i = 0; i < s.Length; i++)
                b[i] = (byte)s[i];
            return b;
        }
    }
}