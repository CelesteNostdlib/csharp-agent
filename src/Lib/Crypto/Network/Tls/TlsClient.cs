using System;

namespace CSharpAgent
{
    internal struct TlsState
    {
        internal int ContentType;   // TLS content type
        internal int HandshakeType; // TLS handshake type
    }

    public sealed class TlsClient
    {
        private const int TLS_CHACHA20_POLY1305_SHA256 = 0x1303;
        private const int CONTENT_CHANGECIPHERSPEC = 0x14;
        private const int CONTENT_ALERT = 0x15;
        private const int CONTENT_HANDSHAKE = 0x16;
        private const int MSG_CLIENT_HELLO = 0x01;
        private const int MSG_SERVER_HELLO = 0x02;
        private const int MSG_ENCRYPTED_EXTENSIONS = 0x08; 
        private const int MSG_CERTIFICATE = 0x0B;
        private const int MSG_SERVER_HELLO_DONE = 0x0E;  
        private const int MSG_CERTIFICATE_VERIFY = 0x0F;
        private const int MSG_CLIENT_KEY_EXCHANGE = 0x10;
        private const int MSG_FINISHED = 0x14;

        private const int MSG_CHANGE_CIPHER_SPEC = 0x01;
        private const int EXT_SERVER_NAME = 0x0000;
        private const int EXT_SUPPORTED_GROUPS = 0x000A;
        private const int EXT_EC_POINT_FORMATS = 0x000B;
        private const int EXT_SIGNATURE_ALGORITHMS = 0x000D;
        private const int EXT_SUPPORTED_VERSION = 0x002B;
        private const int EXT_PSK_KEY_EXCHANGE_MODES = 0x002D;
        private const int EXT_KEY_SHARE = 0x0033;

        private const int RAND_SIZE = 32;
        private const int MAX_HASH_LEN = 64;
        private const int CIPHER_HASH_SIZE = 32;
        private const int ECC_COUNT = TlsCipher.ECC_COUNT;
        private const int TLS1_3 = 0x0304;

        private static void AppendU16BE(TlsBuffer buf, int val)
        {
            buf.Append<short>(unchecked((short)ByteOrder.Swap16((ushort)val)));
        }

        private readonly string host;
        private readonly IPAddress ip;
        private readonly Socket context;
        private readonly TlsCipher crypto = new TlsCipher();
        private readonly bool secure;              // Whether to use TLS handshake or plain TCP
        private int stateIndex;                    // Current state index
        private readonly TlsBuffer sendBuffer = new TlsBuffer();    // Send buffer
        private readonly TlsBuffer recvBuffer = new TlsBuffer();    // Receive buffer
        private readonly TlsBuffer channelBuffer = new TlsBuffer(); // Channel buffer for received data
        private int channelBytesRead;              // Number of bytes read from channel buffer
        private readonly byte[] readStaging = new byte[4096 * 4];   // Socket read staging (Socket.Read takes a whole array)

        private TlsClient(string host, IPAddress ipAddress, Socket socket, bool secure)
        {
            this.host = host;
            this.ip = ipAddress;
            this.context = socket;
            this.secure = secure;
            this.stateIndex = 0;
            this.channelBytesRead = 0;
        }

        public static TlsClient Create(string host, IPAddress ipAddress, ushort port, bool secure)
        {
            Socket socket = Socket.Create(ipAddress, port);
            if (socket == null)
                return null;
            return new TlsClient(host, ipAddress, socket, secure);
        }

        public bool IsValid() { return context != null && context.IsValid(); }
        public bool IsSecure() { return secure; }

        // Send packet data over TLS connection
        private bool SendPacket(int packetType, int ver, TlsBuffer buf)
        {
            if (packetType == CONTENT_HANDSHAKE && buf.GetSize() > 0)
            {
                Logger.Debug("Sending handshake packet with type: {0}, version: {1}, size: {2} bytes", packetType, ver, buf.GetSize());
                crypto.UpdateHash(buf.GetBuffer(), 0, buf.GetSize());
            }
            Logger.Debug("Sending packet with type: {0}, version: {1}, size: {2} bytes", packetType, ver, buf.GetSize());

            // Initialize a temporary buffer to construct the TLS record
            var tempBuffer = new TlsBuffer();
            tempBuffer.Append((byte)packetType);
            tempBuffer.Append<short>((short)ver);
            int bodySizeIndex = tempBuffer.AppendSize(2); // tls body size

            bool keepOriginal = packetType == CONTENT_CHANGECIPHERSPEC || packetType == CONTENT_ALERT;
            if (!keepOriginal && crypto.GetEncoding())
            {
                Logger.Debug("Encoding packet with type: {0}, size: {1} bytes", packetType, buf.GetSize());
                buf.Append((byte)packetType);
                tempBuffer.GetBuffer()[0] = TlsCipher.CONTENT_APPLICATION_DATA;
            }
            Logger.Debug("Encoding buffer with size: {0} bytes, keepOriginal: {1}", buf.GetSize(), keepOriginal);
            crypto.Encode(tempBuffer, buf.GetBuffer(), 0, buf.GetSize(), keepOriginal);

            ushort bodySize = ByteOrder.Swap16((ushort)(tempBuffer.GetSize() - bodySizeIndex - 2));
            tempBuffer.GetBuffer()[bodySizeIndex] = (byte)(bodySize & 0xff);
            tempBuffer.GetBuffer()[bodySizeIndex + 1] = (byte)(bodySize >> 8);

            // Write it to the socket (exact-size copy: Socket.Write sends the whole array)
            int total = tempBuffer.GetSize();
            var outBytes = new byte[total];
            Array.Copy(tempBuffer.GetBuffer(), 0, outBytes, 0, total);
            uint written = context.Write(outBytes);
            if (written != (uint)total)
            {
                Logger.Debug("Failed to write packet to socket");
                return false;
            }
            Logger.Debug("Packet sent successfully, bytesWritten: {0}", (uint)written);
            return true;
        }

        // Send a ClientHello message to initiate the TLS handshake with the server
        private bool SendClientHello(string host)
        {
            Logger.Debug("Sending ClientHello for host: {0}", host);

            sendBuffer.Clear();

            bool hastls13 = false;

            sendBuffer.Append((byte)MSG_CLIENT_HELLO);
            int handshakeSizeIndex = sendBuffer.AppendSize(3); // tls handshake body size
            Logger.Debug("Appending ClientHello with handshake size index: {0}", handshakeSizeIndex);

            sendBuffer.Append<short>(0x0303);
            Logger.Debug("Appending ClientHello with version: 0x0303");
            sendBuffer.Append(crypto.CreateClientRand(), 0, RAND_SIZE);
            Logger.Debug("Appending ClientHello with client random data");
            sendBuffer.Append((byte)0);
            Logger.Debug("Client has {0} ciphers to append", crypto.GetCipherCount());
            int cipherCountIndex = sendBuffer.AppendSize(2);
            Logger.Debug("Appending ClientHello with cipher count index: {0}", cipherCountIndex);
            for (int i = 0; i < crypto.GetCipherCount(); i++)
            {
                AppendU16BE(sendBuffer, TLS_CHACHA20_POLY1305_SHA256);
                hastls13 = true;
            }
            Logger.Debug("Appending ClientHello with {0} ciphers", crypto.GetCipherCount());
            ushort cipherSize = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - cipherCountIndex - 2));
            sendBuffer.GetBuffer()[cipherCountIndex] = (byte)(cipherSize & 0xff);
            sendBuffer.GetBuffer()[cipherCountIndex + 1] = (byte)(cipherSize >> 8);
            sendBuffer.Append((byte)1);
            sendBuffer.Append((byte)0);

            int extSizeIndex = sendBuffer.AppendSize(2);
            Logger.Debug("Appending ClientHello with extension size index: {0}", extSizeIndex);
            AppendU16BE(sendBuffer, EXT_SERVER_NAME);
            var hostBytes = Ascii(host);
            int hostLen = hostBytes.Length;
            Logger.Debug("Appending ClientHello with host length: {0}", hostLen);
            AppendU16BE(sendBuffer, hostLen + 5);
            AppendU16BE(sendBuffer, hostLen + 3);
            sendBuffer.Append((byte)0);
            AppendU16BE(sendBuffer, hostLen);
            sendBuffer.Append(hostBytes, 0, hostLen);

            AppendU16BE(sendBuffer, EXT_SUPPORTED_GROUPS);
            AppendU16BE(sendBuffer, ECC_COUNT * 2 + 2);   
            AppendU16BE(sendBuffer, ECC_COUNT * 2);
            Logger.Debug("Appending ClientHello with supported groups, count: {0}", ECC_COUNT);
            AppendU16BE(sendBuffer, (int)TlsCipher.EccGroup.Secp256R1);
            AppendU16BE(sendBuffer, (int)TlsCipher.EccGroup.Secp384R1);

            if (hastls13)
            {
                Logger.Debug("Appending ClientHello with TLS 1.3 specific extensions");
                AppendU16BE(sendBuffer, EXT_SUPPORTED_VERSION);
                AppendU16BE(sendBuffer, 3);
                sendBuffer.Append((byte)2);

                AppendU16BE(sendBuffer, TLS1_3);

                AppendU16BE(sendBuffer, EXT_SIGNATURE_ALGORITHMS);
                AppendU16BE(sendBuffer, 24);
                AppendU16BE(sendBuffer, 22);
                AppendU16BE(sendBuffer, 0x0403);
                AppendU16BE(sendBuffer, 0x0503);
                AppendU16BE(sendBuffer, 0x0603);
                AppendU16BE(sendBuffer, 0x0804);
                AppendU16BE(sendBuffer, 0x0805);
                AppendU16BE(sendBuffer, 0x0806);
                AppendU16BE(sendBuffer, 0x0401);
                AppendU16BE(sendBuffer, 0x0501);
                AppendU16BE(sendBuffer, 0x0601);
                AppendU16BE(sendBuffer, 0x0203);
                AppendU16BE(sendBuffer, 0x0201);

                AppendU16BE(sendBuffer, EXT_KEY_SHARE); // ext type
                int shareSize = sendBuffer.AppendSize(2);
                sendBuffer.AppendSize(2);
                var eccIanaList = new int[] { (int)TlsCipher.EccGroup.Secp256R1, (int)TlsCipher.EccGroup.Secp384R1 };

                for (int i = 0; i < ECC_COUNT; i++)
                {
                    int eccIana = eccIanaList[i];
                    AppendU16BE(sendBuffer, eccIana);
                    int shareSizeSub = sendBuffer.AppendSize(2);
                    if (!crypto.ComputePublicKey(i, sendBuffer))
                    {
                        Logger.Debug("Failed to compute public key for ECC group {0}", i);
                        return false;
                    }
                    Logger.Debug("Computed public key for ECC group {0}, size: {1} bytes", i, sendBuffer.GetSize() - shareSizeSub - 2);
                    ushort shareSizeVal = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - shareSizeSub - 2));
                    sendBuffer.GetBuffer()[shareSizeSub] = (byte)(shareSizeVal & 0xff);
                    sendBuffer.GetBuffer()[shareSizeSub + 1] = (byte)(shareSizeVal >> 8);
                }
                ushort shareTotal = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - shareSize - 2));
                sendBuffer.GetBuffer()[shareSize] = (byte)(shareTotal & 0xff);
                sendBuffer.GetBuffer()[shareSize + 1] = (byte)(shareTotal >> 8);
                ushort shareInner = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - shareSize - 4));
                sendBuffer.GetBuffer()[shareSize + 2] = (byte)(shareInner & 0xff);
                sendBuffer.GetBuffer()[shareSize + 3] = (byte)(shareInner >> 8);
            }
            Logger.Debug("Appending ClientHello with extensions, size: {0} bytes", sendBuffer.GetSize() - extSizeIndex - 2);

            ushort extSizeVal = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - extSizeIndex - 2));
            sendBuffer.GetBuffer()[extSizeIndex] = (byte)(extSizeVal & 0xff);
            sendBuffer.GetBuffer()[extSizeIndex + 1] = (byte)(extSizeVal >> 8);
            sendBuffer.GetBuffer()[handshakeSizeIndex] = 0;
            ushort handshakeSize = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - handshakeSizeIndex - 3));
            sendBuffer.GetBuffer()[handshakeSizeIndex + 1] = (byte)(handshakeSize & 0xff);
            sendBuffer.GetBuffer()[handshakeSizeIndex + 2] = (byte)(handshakeSize >> 8);

            return SendPacket(CONTENT_HANDSHAKE, 0x303, sendBuffer);
        }

        private static byte[] Ascii(string s)
        {
            var b = new byte[s.Length];
            for (var i = 0; i < s.Length; i++)
                b[i] = (byte)s[i];
            return b;
        }

        // Send a Client Finished message to complete the TLS handshake
        private bool SendClientFinished()
        {
            var verify = new TlsBuffer();
            sendBuffer.Clear();
            Logger.Debug("Sending Client Finished");
            if (!crypto.ComputeVerify(verify, CIPHER_HASH_SIZE, 0))
                return false;

            Logger.Debug("Computed verify data for Client Finished, size: {0} bytes", verify.GetSize());
            sendBuffer.Append((byte)MSG_FINISHED);
            sendBuffer.Append((byte)0);
            sendBuffer.Append<short>(unchecked((short)ByteOrder.Swap16((ushort)verify.GetSize())));
            sendBuffer.Append(verify.GetBuffer(), 0, verify.GetSize());

            return SendPacket(CONTENT_HANDSHAKE, 0x303, sendBuffer);
        }

        // Send a Client Key Exchange message (TLS 1.2 path; not used in TLS 1.3)
        private bool SendClientExchange()
        {
            sendBuffer.Clear();
            TlsBuffer pubkey = crypto.GetPubKey();
            Logger.Debug("Sending Client Key Exchange, public key size: {0} bytes", pubkey.GetSize());
            sendBuffer.Append((byte)MSG_CLIENT_KEY_EXCHANGE);
            sendBuffer.Append((byte)0);
            sendBuffer.Append<short>(unchecked((short)ByteOrder.Swap16((ushort)(pubkey.GetSize() + 1))));
            sendBuffer.Append((byte)pubkey.GetSize()); // tls body size
            sendBuffer.Append(pubkey.GetBuffer(), 0, pubkey.GetSize());
            return SendPacket(CONTENT_HANDSHAKE, 0x303, sendBuffer);
        }

        // Send a Change Cipher Spec message
        private bool SendChangeCipherSpec()
        {
            sendBuffer.Clear();
            sendBuffer.Append((byte)1);
            return SendPacket(CONTENT_CHANGECIPHERSPEC, 0x303, sendBuffer);
        }

        // Process the ServerHello message and advance the TLS handshake state
        private bool OnServerHello(TlsBuffer reader)
        {
            var serverRand = new byte[RAND_SIZE];

            Logger.Debug("Processing ServerHello");
            reader.ReadU24BE();          // handshake body size (already bounded by TLS record)
            reader.Read<short>();        // version (skip)
            reader.Read(serverRand);
            int sessionLen = reader.Read<sbyte>();
            Logger.Debug("ServerHello session length: {0}", sessionLen);
            reader.AdvanceReadPosition(sessionLen);
            reader.Read<short>(); // cur_cipher
            reader.Read<sbyte>();
            if (!crypto.UpdateServerInfo())
            {
                Logger.Debug("Failed to update server info");
                return false;
            }

            if (reader.GetReadPosition() >= reader.GetSize())
            {
                Logger.Debug("ServerHello reader has reached the end of buffer, no extensions found");
                return true;
            }
            Logger.Debug("ServerHello has extensions, processing them");

            int extSize = ByteOrder.Swap16((ushort)reader.Read<short>());
            int extStart = reader.GetReadPosition();
            int tlsVer = 0;
            Logger.Debug("ServerHello extensions size: {0} bytes, start index: {1}", extSize, extStart);
            var pubkey = new TlsBuffer();
            var eccgroup = TlsCipher.EccGroup.None;
            while (reader.GetReadPosition() < extStart + extSize)
            {
                int type = ByteOrder.Swap16((ushort)reader.Read<short>());
                if (type == EXT_SUPPORTED_VERSION)
                {
                    Logger.Debug("Processing EXT_SUPPORTED_VERSION extension");
                    reader.Read<short>();
                    tlsVer = ByteOrder.Swap16((ushort)reader.Read<short>());
                }
                else if (type == EXT_KEY_SHARE)
                {
                    Logger.Debug("Processing EXT_KEY_SHARE extension");
                    int size = ByteOrder.Swap16((ushort)reader.Read<short>());
                    eccgroup = (TlsCipher.EccGroup)ByteOrder.Swap16((ushort)reader.Read<short>());
                    if (size > 4)
                    {
                        Logger.Debug("Reading public key from EXT_KEY_SHARE, size: {0} bytes", size);
                        pubkey.SetSize(ByteOrder.Swap16((ushort)reader.Read<short>()));
                        reader.Read(pubkey.GetBuffer(), 0, pubkey.GetSize());
                    }
                    Logger.Debug("EXT_KEY_SHARE processed, ECC group: {0}, public key size: {1} bytes", (int)eccgroup, pubkey.GetSize());
                }
                else
                {
                    // Skip unknown extensions
                    int extLen = ByteOrder.Swap16((ushort)reader.Read<short>());
                    reader.AdvanceReadPosition(extLen);
                }
            }
            if (tlsVer != 0)
            {
                Logger.Debug("TLS version from ServerHello: {0}", tlsVer);
                if (tlsVer != TLS1_3 || pubkey.GetSize() <= 0 || eccgroup == TlsCipher.EccGroup.None)
                {
                    Logger.Debug("Invalid TLS version or public key size, tlsVer: {0}, pubkey.size: {1}, eccgroup: {2}", tlsVer, pubkey.GetSize(), (int)eccgroup);
                    return false;
                }

                Logger.Debug("Valid TLS version and public key size, tlsVer: {0}, pubkey.size: {1}, eccgroup: {2}", tlsVer, pubkey.GetSize(), (int)eccgroup);

                if (!crypto.ComputeKey(eccgroup, pubkey.GetBuffer(), 0, pubkey.GetSize(), null))
                {
                    Logger.Debug("Failed to compute TLS 1.3 key, ECC group: {0}, public key size: {1} bytes", (int)eccgroup, pubkey.GetSize());
                    return false;
                }
                Logger.Debug("Computed TLS 1.3 key, ECC group: {0}, public key size: {1} bytes", (int)eccgroup, pubkey.GetSize());
                crypto.SetEncoding(true);
            }
            Logger.Debug("ServerHello processed successfully, ECC group: {0}, public key size: {1} bytes", (int)eccgroup, pubkey.GetSize());
            return true;
        }

        // Process the ServerHelloDone message (TLS 1.2 path; not used in TLS 1.3)
        private bool OnServerHelloDone()
        {
            if (!SendClientExchange())
            {
                Logger.Debug("Failed to send Client Key Exchange");
                return false;
            }
            Logger.Debug("Client Key Exchange sent successfully");
            if (!SendChangeCipherSpec())
            {
                Logger.Debug("Failed to send Change Cipher Spec");
                return false;
            }
            Logger.Debug("Change Cipher Spec sent successfully");
            crypto.SetEncoding(true);
            if (!SendClientFinished())
            {
                Logger.Debug("Failed to send Client Finished");
                return false;
            }
            Logger.Debug("Client Finished sent successfully");

            return true;
        }

        private bool VerifyFinished(TlsBuffer reader)
        {
            int serverFinishedSize = (int)reader.ReadU24BE();
            if (serverFinishedSize < 0 || serverFinishedSize > reader.GetSize() - reader.GetReadPosition())
                return false;
            Logger.Debug("Verifying Finished, size: {0} bytes", serverFinishedSize);
            var verify = new TlsBuffer();
            if (!crypto.ComputeVerify(verify, serverFinishedSize, 1))
                return false;
            Logger.Debug("Computed verify data for Finished, size: {0} bytes", verify.GetSize());

            var expected = verify.GetBuffer();
            byte[] actual = reader.GetBuffer();
            int actualOffset = reader.GetStartPos() + reader.GetReadPosition();
            bool mismatch = false;
            for (int i = 0; i < serverFinishedSize; i++)
            {
                if (expected[i] != actual[actualOffset + i])
                {
                    mismatch = true;
                    break;
                }
            }
            if (mismatch)
            {
                Logger.Debug("Finished verification failed, expected size: {0}, actual size: {1}", verify.GetSize(), serverFinishedSize);
                return false;
            }
            Logger.Debug("Finished verification succeeded");
            return true;
        }

        private bool OnServerFinished()
        {
            Logger.Debug("Processing Server Finished");
            var finishedHash = new byte[MAX_HASH_LEN];
            crypto.GetHash(finishedHash, 0, CIPHER_HASH_SIZE);
            if (!SendChangeCipherSpec())
            {
                Logger.Debug("Failed to send Change Cipher Spec");
                return false;
            }
            Logger.Debug("Change Cipher Spec sent successfully");
            if (!SendClientFinished())
            {
                Logger.Debug("Failed to send Client Finished");
                return false;
            }
            Logger.Debug("Client Finished sent successfully");
            crypto.ResetSequenceNumber();
            if (!crypto.ComputeKey(TlsCipher.EccGroup.None, null, 0, 0, finishedHash))
            {
                Logger.Debug("Failed to compute TLS 1.3 application key");
                return false;
            }

            Logger.Debug("Server Finished processed successfully");
            return true;
        }


        private bool OnPacket(int packetType, int version, TlsBuffer TlsReader)
        {
            if (packetType != CONTENT_CHANGECIPHERSPEC && packetType != CONTENT_ALERT)
            {
                Logger.Debug("Processing packet with type: {0}, version: {1}, size: {2} bytes", packetType, version, TlsReader.GetSize());
                if (!crypto.Decode(TlsReader, version))
                {
                    Logger.Debug("Failed to Decode packet, type: {0}, version: {1}", packetType, version);
                    return false;
                }
                Logger.Debug("Packet decoded successfully, type: {0}, version: {1}", packetType, version);
                if (crypto.GetEncoding() && TlsReader.GetSize() > 0)
                {
                    Logger.Debug("Removing last byte from buffer, packet type: {0}", packetType);
                    packetType = TlsReader.GetBuffer()[TlsReader.GetStartPos() + TlsReader.GetSize() - 1];
                    TlsReader.SetSize(TlsReader.GetSize() - 1);
                }
                Logger.Debug("Packet type after processing: {0}, buffer size: {1} bytes", packetType, TlsReader.GetSize());
            }

            var stateSeq = new TlsState[6];
            stateSeq[0].ContentType = CONTENT_HANDSHAKE; stateSeq[0].HandshakeType = MSG_SERVER_HELLO;
            stateSeq[1].ContentType = CONTENT_CHANGECIPHERSPEC; stateSeq[1].HandshakeType = MSG_CHANGE_CIPHER_SPEC;
            stateSeq[2].ContentType = CONTENT_HANDSHAKE; stateSeq[2].HandshakeType = MSG_ENCRYPTED_EXTENSIONS;
            stateSeq[3].ContentType = CONTENT_HANDSHAKE; stateSeq[3].HandshakeType = MSG_CERTIFICATE;
            stateSeq[4].ContentType = CONTENT_HANDSHAKE; stateSeq[4].HandshakeType = MSG_CERTIFICATE_VERIFY;
            stateSeq[5].ContentType = CONTENT_HANDSHAKE; stateSeq[5].HandshakeType = MSG_FINISHED;

            while (TlsReader.GetReadPosition() < TlsReader.GetSize())
            {
                int segSize;
                if (packetType == CONTENT_HANDSHAKE)
                {
                    int remaining = TlsReader.GetSize() - TlsReader.GetReadPosition();
                    if (remaining < 4)
                        return false;
                    byte[] seg = TlsReader.GetBuffer();
                    int segOff = TlsReader.GetStartPos() + TlsReader.GetReadPosition();
                    segSize = 4 + (((int)seg[segOff + 1] << 16) | ((int)seg[segOff + 2] << 8) | (int)seg[segOff + 3]);
                    if (segSize > remaining)
                        return false;
                }
                else
                {
                    segSize = TlsReader.GetSize();
                }
                var readerSig = new TlsBuffer(TlsReader.GetBuffer(), TlsReader.GetStartPos() + TlsReader.GetReadPosition(), segSize);

                if (stateIndex < 6 && packetType != CONTENT_ALERT)
                {
                    Logger.Debug("Checking state sequence, state index: {0}, packet type: {1}, handshake type: {2}", stateIndex, packetType, readerSig.GetBuffer()[0]);
                    if (stateSeq[stateIndex].ContentType != packetType || stateSeq[stateIndex].HandshakeType != readerSig.GetBuffer()[0])
                    {
                        Logger.Debug("State sequence mismatch, expected type: {0}, expected handshake type: {1}, actual type: {2}, actual handshake type: {3}",
                          stateSeq[stateIndex].ContentType, stateSeq[stateIndex].HandshakeType, packetType, readerSig.GetBuffer()[0]);
                        return false;
                    }
                    Logger.Debug("State sequence matches, state index: {0}, packet type: {1}, handshake type: {2}", stateIndex, packetType, readerSig.GetBuffer()[0]);
                    stateIndex++;
                }

                if (packetType == CONTENT_HANDSHAKE && readerSig.GetSize() > 0 && readerSig.GetBuffer()[0] != MSG_FINISHED)
                {
                    Logger.Debug("Updating hash, packet type: {0}, size: {1} bytes", packetType, readerSig.GetSize());
                    crypto.UpdateHash(readerSig.GetBuffer(), 0, readerSig.GetSize());
                }
                if (packetType == CONTENT_HANDSHAKE)
                {
                    Logger.Debug("Processing handshake packet, handshake type: {0}", readerSig.GetBuffer()[0]);
                    int handshakeType = readerSig.Read<sbyte>();
                    Logger.Debug("Handshake type: {0}", handshakeType);
                    if (handshakeType == MSG_SERVER_HELLO)
                    {
                        Logger.Debug("Processing ServerHello");
                        if (!OnServerHello(readerSig))
                        {
                            Logger.Debug("Failed to process handshake packet, handshake type: {0}", handshakeType);
                            Close();
                            return false;
                        }
                    }

                    else if (handshakeType == MSG_CERTIFICATE)
                    {
                        Logger.Debug("Processing Server Certificate");
                    }

                    else if (handshakeType == MSG_CERTIFICATE_VERIFY)
                    {
                        Logger.Debug("Processing Server Certificate Verify");
                    }
                    else if (handshakeType == MSG_SERVER_HELLO_DONE)
                    {
                        Logger.Debug("Processing Server Hello Done");
                        if (!OnServerHelloDone())
                        {
                            Logger.Debug("Failed to process Server Hello Done");
                            return false;
                        }
                    }
                    else if (handshakeType == MSG_FINISHED)
                    {
                        Logger.Debug("Processing Server Finished");
                        if (!VerifyFinished(readerSig))
                        {
                            Logger.Debug("Failed to verify Finished");
                            return false;
                        }
                        Logger.Debug("Server Finished verified successfully");
                        crypto.UpdateHash(readerSig.GetBuffer(), 0, readerSig.GetSize());
                        if (!OnServerFinished())
                        {
                            Logger.Debug("Failed to process Server Finished");
                            return false;
                        }
                        Logger.Debug("Server Finished processed successfully");
                    }
                }
                else if (packetType == CONTENT_CHANGECIPHERSPEC)
                {
                }
                else if (packetType == CONTENT_ALERT)
                {
                    Logger.Debug("Processing Alert");
                    if (readerSig.GetSize() >= 2)
                    {
                        int level = readerSig.Read<sbyte>();
                        int code = readerSig.Read<sbyte>();
                        Logger.Error("TLS Alert received, level: {0}, code: {1}", level, code);
                        return false;
                    }
                    Logger.Debug("TLS Alert received, but buffer size is less than 2 bytes");
                }
                else if (packetType == TlsCipher.CONTENT_APPLICATION_DATA)
                {
                    Logger.Debug("Processing Application Data, size: {0} bytes", readerSig.GetSize());
                    channelBuffer.Append(readerSig.GetBuffer(), 0, readerSig.GetSize());
                }
                TlsReader.AdvanceReadPosition(segSize);
            }

            return true;
        }

        private bool ProcessReceive()
        {
            Logger.Debug("Processing received data, current state index: {0}", stateIndex);
            if (!recvBuffer.CheckSize(4096 * 4))
                return false;

            int n = context.Read(readStaging);
            if (n < 0)
            {
                Logger.Debug("Failed to read data from socket");
                Close();
                return false;
            }
            if (n == 0)
            {
                Logger.Debug("Read returned 0 bytes from socket");
                Close();
                return false;
            }
            Logger.Debug("Received {0} bytes from socket", n);
            recvBuffer.Append(readStaging, 0, n);

            int baseOff = recvBuffer.GetStartPos();
            int total = recvBuffer.GetSize();
            byte[] raw = recvBuffer.GetBuffer();
            int cur = 0; // cursor relative to the live region

            while (total - cur >= 5)
            {
                int headerStart = cur;

                int contentType = raw[baseOff + cur];
                // Native (little-endian) byte order — matches OnPacket's version handling
                int version = raw[baseOff + cur + 1] | (raw[baseOff + cur + 2] << 8);
                int packetSize = (raw[baseOff + cur + 3] << 8) | raw[baseOff + cur + 4];
                cur += 5;

                if (total - cur < packetSize)
                {
                    cur = headerStart;
                    break;
                }

                Logger.Debug("Processing packet, current index: {0}, packet size: {1}", headerStart, packetSize);

                var packet = new TlsBuffer(raw, baseOff + cur, packetSize);

                if (!OnPacket(contentType, version, packet))
                {
                    Logger.Debug("Failed to process packet, current index: {0}, packet size: {1}", headerStart, packetSize);
                    Close();
                    return false;
                }
                Logger.Debug("Packet processed successfully, current index: {0}, packet size: {1}", headerStart, packetSize);

                cur += packetSize;
            }

            recvBuffer.Consume(cur);
            return true;
        }

        // Read data from the channel buffer into output. Returns bytes read, or -1.
        private int ReadChannel(byte[] output, int offset, int count)
        {
            int movesize = Math.Min(count, channelBuffer.GetSize() - channelBytesRead);
            Logger.Debug("Reading from channel, requested size: {0}, available size: {1}, read size: {2}",
              count, channelBuffer.GetSize() - channelBytesRead, channelBytesRead);
            Array.Copy(channelBuffer.GetBuffer(), channelBuffer.GetStartPos() + channelBytesRead, output, offset, movesize);
            channelBytesRead += movesize;

            channelBuffer.Consume(channelBytesRead);
            channelBytesRead = 0;
            Logger.Debug("Read {0} bytes from channel, new read size: {1}, total size: {2}",
              movesize, channelBytesRead, channelBuffer.GetSize());
            if (movesize == 0)
            {
                Logger.Error("recv channel size is 0, maybe error");
                return -1;
            }
            Logger.Debug("Returning movesize: {0}", movesize);
            return movesize;
        }

        public bool Open()
        {
            Logger.Debug("Connecting to host: {0}, secure: {1}", host, secure);

            crypto.Reset();

            if (!context.Open())
            {
                return false;
            }
            Logger.Debug("Connected to host: {0}", host);

            if (!secure)
            {
                Logger.Debug("Non-secure connection opened");
                return true;
            }

            if (!SendClientHello(host))
            {
                Logger.Error("Failed to send TLS ClientHello to host {0}", host);
                return false;
            }
            Logger.Debug("Client Hello sent successfully");

            while (stateIndex < 6)
            {
                if (!ProcessReceive())
                {
                    Logger.Error("TLS 1.3 handshake with host {0} failed", host);
                    return false;
                }
            }

            return true;
        }

        public bool Close()
        {
            stateIndex = 0;
            channelBytesRead = 0;

            recvBuffer.Clear();
            channelBuffer.Clear();
            sendBuffer.Clear();
            if (secure)
            {
                crypto.Destroy();
            }

            Logger.Debug("Closing socket");
            context.Close();
            return true;
        }

        public int Write(byte[] buffer, int offset, int count)
        {
            Logger.Debug("Sending data, size: {0} bytes", count);

            if (!secure)
            {
                // Socket.Write sends a whole array: exact-size copy per write
                var plain = new byte[count];
                Array.Copy(buffer, offset, plain, 0, count);
                return (int)context.Write(plain);
            }

            if (stateIndex < 6)
            {
                Logger.Debug("send error, state index is {0}", stateIndex);
                return -1;
            }

            sendBuffer.SetSize(0);
            for (int i = 0; i < count; )
            {
                int sendSize = Math.Min(count - i, 1024 * 16);
                sendBuffer.SetSize(sendSize);
                Array.Copy(buffer, offset + i, sendBuffer.GetBuffer(), 0, sendSize);
                if (!SendPacket(TlsCipher.CONTENT_APPLICATION_DATA, 0x303, sendBuffer))
                {
                    Logger.Debug("Failed to send packet, size: {0} bytes", sendSize);
                    return -1;
                }

                i += sendSize;
            }

            Logger.Debug("Data sent successfully, total size: {0} bytes", count);
            return count;
        }

        public int Read(byte[] buffer, int offset, int count)
        {
            if (!secure)
            {
                // Socket.Read fills the whole array: stage an exact-size read
                var plain = count == readStaging.Length ? readStaging : new byte[count];
                int n = context.Read(plain);
                if (n < 0)
                    return -1;
                Array.Copy(plain, 0, buffer, offset, n);
                return n;
            }

            if (stateIndex < 6)
            {
                Logger.Debug("recv error, state index is {0}", stateIndex);
                return -1;
            }
            Logger.Debug("Reading data, requested size: {0}", count);
            while (channelBuffer.GetSize() <= channelBytesRead)
            {
                if (!ProcessReceive())
                {
                    Logger.Debug("recv error, maybe close socket");
                    return -1;
                }
            }

            int channelResult = ReadChannel(buffer, offset, count);
            if (channelResult < 0)
                return -1;
            return channelResult;
        }
    }
}
