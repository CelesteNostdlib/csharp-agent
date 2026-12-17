using System;

namespace CSharpAgent
{
    internal interface IByteChannel
    {
        NetError Read(byte[] buffer, int offset, int count, int timeoutMs, out int read);

        NetError Write(byte[] buffer, int offset, int count, int timeoutMs);

        void Close();
    }

    internal interface IConnector
    {
        NetError Connect(IPAddress address, int port, string tlsServerName, int timeoutMs, out IByteChannel channel);
    }

    internal interface INameResolver
    {
        bool TryResolve(string host, int timeoutMs, out IPAddress address);
    }

    internal struct Deadline
    {
        private int _end;

        internal static Deadline FromNow(int timeoutMs)
        {
            Deadline deadline = new Deadline();
            deadline._end = unchecked(Environment.TickCount + timeoutMs);
            if (deadline._end == 0) deadline._end = -1;
            return deadline;
        }

        internal int RemainingMs()
        {
            if (_end == 0) return 0;
            int left = unchecked(_end - Environment.TickCount);
            return left < 0 ? 0 : left;
        }
    }
}
