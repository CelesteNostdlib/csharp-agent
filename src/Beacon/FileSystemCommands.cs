using System;
using System.Text;

namespace CSharpAgent
{
    internal static class FileSystemCommands
    {
        private const ulong MaxFileChunkSize = 16UL * 1024 * 1024;
        private const ulong HashPassCeiling = 0xffff;
        private const int MaxPathUnits = 2048;

        // Get directory content
        internal static byte[] GetDirectoryContent(string path)
        {
            var entries = Directory.GetContent(path);
            if (entries == null)
                return null;
            
            var body = WireListing.Encode(entries, ListingTimeEncoding.FileTime);
            return body;
        }

        // Get file content
        internal static byte[] GetFileContent(string path, ulong offset, ulong count)
        {
            if (count > MaxFileChunkSize)
                count = MaxFileChunkSize;

            var file = File.Open(path, File.ModeRead);
            if (file == null)
            {
                return null;
            }
            try
            {
                if (!file.SetOffset(offset))
                    return null;
                
                var data = new byte[(int)count];
                ulong bytesRead = 0;
                if (count > 0)
                {
                    int read = file.Read(data);
                    if (read < 0)
                    {
                        return null;
                    }
                    bytesRead = (ulong)read;
                }
                var body = new byte[8 + (int)bytesRead];
                WireListing.StoreU64(body, 0, bytesRead);
                for (ulong i = 0; i < bytesRead; i++)
                    body[8 + (int)i] = data[i];
                return body;
            }
            finally { file.Close(); }
        }

        // Get file chunk hash
        internal static byte[] GetFileChunkHash(string path, ulong offset, ulong chunkSize)
        {
            if (chunkSize == 0)
                chunkSize = ulong.MaxValue;

            var file = File.Open(path, File.ModeRead);
            if (file == null)
                return null;
            
            try
            {
                var passSize = chunkSize < HashPassCeiling ? chunkSize : HashPassCeiling;
                var buffer = new byte[(int)passSize];
                ulong totalRead = 0;

                var sha = new SHA256();
                while (totalRead < chunkSize)
                {
                    var remaining = chunkSize - totalRead;
                    var toRead = remaining < passSize ? remaining : passSize;
                    if (!file.SetOffset(offset + totalRead))
                        return null;
                    int read = file.Read(buffer);
                    if (read < 0)
                        return null;
                    if (read == 0)
                        break;
                    if (read > (int)toRead)
                        read = (int)toRead;
                    sha.Update(buffer, 0, read);
                    totalRead += (ulong)read;
                }

                var digest = new byte[SHA256Traits.DigestSize];
                sha.Final(digest, 0);
                
                var body = new byte[SHA256Traits.DigestSize];
                for (var i = 0; i < SHA256Traits.DigestSize; i++)
                    body[i] = digest[i];

                return body;
            }
            finally { file.Close(); }
        }

        internal static string DecodePath(byte[] command, int offset)
        {
            char[] path = new char[MaxPathUnits];
            int length = 0;

            for (var i = offset; i + 1 < command.Length; i += 2)
            {
                var c = (char)(command[i] | (command[i + 1] << 8));
                if (c == '\0') break;
                path[length++] = c == '/' ? '\\' : c;
                if (length >= MaxPathUnits) return null;
            }
            return new string(path, 0, length);
        }
    }
}
