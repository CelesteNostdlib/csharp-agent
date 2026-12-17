using System;

namespace CSharpAgent
{
    internal sealed class AgentConnector : IConnector
    {
        NetError IConnector.Connect(IPAddress address, int port, string tlsServerName, int connectMs, int readMs, out IByteChannel channel)
        {
            channel = null;
            if (tlsServerName != null)
            {
                TlsClient tls;
                try
                {
                    tls = TlsClient.Create(tlsServerName, address, (ushort)port, connectMs, readMs);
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
            // The plain channel has no clock of its own for the connect: a caller passing 0
            // gets the socket layer's default here, not a wait of nothing.
            int openWaitMs = connectMs != 0 ? connectMs : Socket.DefaultConnectMs;
            AgentSocketChannel opened = new AgentSocketChannel(socket, openWaitMs);
            NetError code = opened.Open(openWaitMs);
            if (code != NetError.Ok) return code;
            channel = opened;
            return NetError.Ok;
        }
    }
}
