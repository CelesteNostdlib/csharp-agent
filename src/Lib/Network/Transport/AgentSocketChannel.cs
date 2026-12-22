using System;
using System.Collections.Generic;
using System.Threading;

namespace CSharpAgent
{
    internal sealed class AgentSocketChannel : IByteChannel
    {
        private const int StagingBytes = 16 * 1024;
        private const int PieceBytes = 64 * 1024;
        private const int QueueLimit = 256 * 1024;

        private Socket _socket;
        private object _sync;
        private Queue<byte[]> _chunks;
        private int _headAt;
        private int _queued;
        private bool _closed;
        private bool _broken;
        private bool _ended;
        private bool _socketClosed;
        private bool _openAnswered;
        private bool _openOk;
        private Thread _writer;
        private byte[] _writeJob;
        private bool _writeDone;
        private NetError _writeResult;
        private int _connectMs;

        internal AgentSocketChannel(Socket socket, int connectMs)
        {
            _socket = socket;
            _sync = new object();
            _chunks = new Queue<byte[]>();
            _connectMs = connectMs;
        }

        /// <summary>Start the reader thread, which connects the socket, and wait at most
        /// <paramref name="timeoutMs"/> for that connect. The socket is closed when the wait
        /// runs out, which also ends the connect still pending in the reader thread.</summary>
        internal NetError Open(int timeoutMs)
        {
            Deadline budget = Deadline.FromNow(timeoutMs);
            Thread reader = new Thread(new ThreadStart(ReaderLoop));
            reader.IsBackground = true;
            bool started = true;
            try
            {
                reader.Start();
            }
            catch (Exception)
            {
                started = false;
            }
            NetError code;
            bool release = false;
            lock (_sync)
            {
                code = started ? AwaitOpen(budget) : NetError.TransportFailed;
                if (code != NetError.Ok)
                {
                    _closed = true;
                    release = true;
                    Monitor.PulseAll(_sync);
                }
            }
            if (release) CloseSocket();
            return code;
        }

        NetError IByteChannel.Read(byte[] buffer, int offset, int count, int timeoutMs, out int read)
        {
            read = 0;
            Deadline budget = Deadline.FromNow(timeoutMs);
            lock (_sync)
            {
                while (true)
                {
                    if (_closed) return NetError.Closed;
                    if (_queued > 0)
                    {
                        read = Take(buffer, offset, count);
                        Monitor.PulseAll(_sync);
                        return NetError.Ok;
                    }
                    if (_broken) return NetError.TransportFailed;
                    if (_ended) return NetError.Ok;
                    int left = budget.RemainingMs();
                    if (left == 0) return NetError.Timeout;
                    Monitor.Wait(_sync, left);
                }
            }
        }

        NetError IByteChannel.Write(byte[] buffer, int offset, int count, int timeoutMs)
        {
            Deadline budget = Deadline.FromNow(timeoutMs);
            NetError code;
            bool release = false;
            lock (_sync)
            {
                if (_closed) return NetError.Closed;
                if (_broken) return NetError.TransportFailed;
                if (count == 0) return NetError.Ok;
                if (budget.RemainingMs() == 0)
                {
                    _broken = true;
                    Monitor.PulseAll(_sync);
                    release = true;
                    code = NetError.Timeout;
                }
                else
                {
                    _writeJob = new byte[count];
                    Array.Copy(buffer, offset, _writeJob, 0, count);
                    _writeDone = false;
                    Monitor.PulseAll(_sync);
                    code = StartWriter();
                    if (code == NetError.Ok)
                    {
                        code = AwaitWrite(budget);
                        release = code == NetError.Timeout;
                    }
                    else
                    {
                        release = true;
                    }
                }
            }
            if (release) CloseSocket();
            return code;
        }

        void IByteChannel.Close()
        {
            lock (_sync)
            {
                if (_closed) return;
                _closed = true;
                Monitor.PulseAll(_sync);
            }
            CloseSocket();
        }

        private NetError AwaitOpen(Deadline budget)
        {
            while (!_openAnswered && !_closed)
            {
                int left = budget.RemainingMs();
                if (left == 0) return NetError.Timeout;
                Monitor.Wait(_sync, left);
            }
            if (!_openAnswered) return NetError.TransportFailed;
            return _openOk && !_closed ? NetError.Ok : NetError.TransportFailed;
        }

        private int Take(byte[] buffer, int offset, int count)
        {
            int want = count < _queued ? count : _queued;
            int taken = 0;
            while (taken < want)
            {
                byte[] chunk = _chunks.Peek();
                int available = chunk.Length - _headAt;
                int piece = want - taken;
                if (piece > available) piece = available;
                Array.Copy(chunk, _headAt, buffer, offset + taken, piece);
                _headAt += piece;
                taken += piece;
                if (_headAt == chunk.Length)
                {
                    _chunks.Dequeue();
                    _headAt = 0;
                }
            }
            _queued -= taken;
            return taken;
        }

        private NetError StartWriter()
        {
            if (_writer != null) return NetError.Ok;
            try
            {
                Thread writer = new Thread(new ThreadStart(WriterLoop));
                writer.IsBackground = true;
                writer.Start();
                _writer = writer;
                return NetError.Ok;
            }
            catch (Exception)
            {
                _writeJob = null;
                _broken = true;
                Monitor.PulseAll(_sync);
                return NetError.TransportFailed;
            }
        }

        private NetError AwaitWrite(Deadline budget)
        {
            while (true)
            {
                if (_closed) return NetError.Closed;
                if (_writeDone) return _writeResult;
                int left = budget.RemainingMs();
                if (left == 0) break;
                Monitor.Wait(_sync, left);
            }
            _broken = true;
            Monitor.PulseAll(_sync);
            return NetError.Timeout;
        }

        private void CloseSocket()
        {
            lock (_sync)
            {
                if (_socketClosed) return;
                _socketClosed = true;
            }
            try
            {
                _socket.Close();
            }
            catch (Exception)
            {
            }
        }

        private NetError Send(byte[] job)
        {
            int at = 0;
            while (at < job.Length)
            {
                int piece = job.Length - at;
                if (piece > PieceBytes) piece = PieceBytes;
                byte[] part = job;
                if (at > 0 || piece != job.Length)
                {
                    part = new byte[piece];
                    Array.Copy(job, at, part, 0, piece);
                }
                uint sent;
                try
                {
                    sent = _socket.Write(part);
                }
                catch (Exception)
                {
                    return NetError.TransportFailed;
                }
                lock (_sync)
                {
                    if (_closed) return NetError.Closed;
                    if (_broken) return NetError.TransportFailed;
                }
                if (sent != (uint)piece) return NetError.TransportFailed;
                at += piece;
            }
            return NetError.Ok;
        }

        private void ReaderLoop()
        {
            lock (_sync)
            {
                if (_closed) return;
            }
            bool opened;
            try
            {
                opened = _socket.Open(_connectMs) >= 0;
            }
            catch (Exception)
            {
                opened = false;
            }
            lock (_sync)
            {
                _openOk = opened;
                _openAnswered = true;
                if (_closed) return;
                Monitor.PulseAll(_sync);
            }
            if (!opened) return;
            byte[] staging = new byte[StagingBytes];
            while (true)
            {
                lock (_sync)
                {
                    if (_closed || _broken) return;
                }
                int n;
                try
                {
                    n = _socket.Read(staging, 0);
                }
                catch (Exception)
                {
                    n = -1;
                }
                bool release = false;
                bool again = false;
                lock (_sync)
                {
                    if (_closed) return;
                    if (n < 0)
                    {
                        _broken = true;
                        release = true;
                    }
                    else if (n > 0)
                    {
                        byte[] chunk = new byte[n];
                        Array.Copy(staging, chunk, n);
                        _chunks.Enqueue(chunk);
                        _queued += n;
                        Monitor.PulseAll(_sync);
                        while (_queued >= QueueLimit)
                        {
                            if (_closed || _broken) return;
                            Monitor.Wait(_sync);
                        }
                        again = true;
                    }
                    else
                    {
                        _ended = true;
                    }
                    Monitor.PulseAll(_sync);
                }
                if (release)
                {
                    CloseSocket();
                    return;
                }
                if (!again) return;
            }
        }

        private void WriterLoop()
        {
            while (true)
            {
                byte[] job;
                lock (_sync)
                {
                    while (_writeJob == null)
                    {
                        if (_closed || _broken) return;
                        Monitor.Wait(_sync);
                    }
                    job = _writeJob;
                    _writeJob = null;
                }
                NetError code = Send(job);
                bool release = false;
                bool again = false;
                lock (_sync)
                {
                    _writeResult = code;
                    _writeDone = true;
                    if (code == NetError.TransportFailed)
                    {
                        _broken = true;
                        release = true;
                    }
                    Monitor.PulseAll(_sync);
                    again = code == NetError.Ok;
                }
                if (release) CloseSocket();
                if (!again) return;
            }
        }
    }
}
