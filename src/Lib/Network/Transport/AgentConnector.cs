using System;

namespace CSharpAgent
{
    internal sealed class AgentConnector : IConnector
    {
        NetError IConnector.Connect(IPAddress address, int port, string tlsServerName, int timeoutMs, out IByteChannel channel)
        {
            channel = null;
            if (tlsServerName != null)
            {
                TlsClient tls;
                try
                {
                    tls = TlsClient.Create(tlsServerName, address, (ushort)port);
                }
                catch (Exception)
                {
                    return NetError.TransportFailed;
                }
                if (tls == null) return NetError.TransportFailed;
                if (!tls.Open())
                {
                    tls.Close();
                    return NetError.TransportFailed;
                }
                channel = tls;
                return NetError.Ok;
            }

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
