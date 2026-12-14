using System;

namespace CSharpAgent
{
    internal sealed class AgentConnector : IConnector
    {
        NetError IConnector.Connect(IPAddress address, int port, string tlsServerName, int timeoutMs, out IByteChannel channel)
        {
            return Connect(address, port, tlsServerName, timeoutMs, out channel);
        }

        internal NetError Connect(IPAddress address, int port, string tlsServerName, int timeoutMs, out IByteChannel channel)
        {
            channel = null;
            if (tlsServerName != null) return NetError.TransportFailed;
            Socket socket;
            try
            {
                socket = Socket.Create(address, (ushort)port);
            }
            catch (Exception)
            {
                return NetError.TransportFailed;
            }
            if (socket == null) return NetError.TransportFailed;
            AgentSocketChannel opened = new AgentSocketChannel(socket);
            NetError code = opened.Open(timeoutMs);
            if (code != NetError.Ok) return code;
            channel = opened;
            return NetError.Ok;
        }
    }
}
