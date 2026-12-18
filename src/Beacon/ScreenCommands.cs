using System;

namespace CSharpAgent
{
    internal sealed class JpegBuffer
    {
        private byte[] _data;
        private uint _offset;
        internal bool AllocationFailed;

        internal uint Offset
        {
            get { return _offset; }
        }

        internal byte[] Data
        {
            get { return _data; }
        }

        internal void Reset()
        {
            _offset = 0;
            AllocationFailed = false;
        }

        internal void ReserveForImage(uint width, uint height)
        {
            EnsureCapacity((uint)((width * height * 3) / 8 + 4096));
        }

        private void EnsureCapacity(uint needed)
        {
            if ((_data != null && (uint)_data.Length >= needed) || AllocationFailed)
                return;
            var grown = new byte[needed];
            if (_data != null)
                Array.Copy(_data, grown, _offset);
            _data = grown;
        }

        internal void Append(byte[] chunk, int offset, int count)
        {
            if (AllocationFailed)
                return;
            if ((long)_offset + count > (_data == null ? 0 : _data.Length))
            {
                var newSize = Math.Max((long)(_data == null ? 0 : _data.Length) * 2, (long)_offset + count);
                if (newSize > 0xFFFFFFFF)
                    newSize = 0xFFFFFFFF;
                if (newSize <= (_data == null ? 0 : _data.Length))
                {
                    AllocationFailed = true; // already at the 4 GB ceiling
                    return;
                }
                EnsureCapacity((uint)newSize);
                if (AllocationFailed)
                    return;
            }
            Array.Copy(chunk, offset, _data, _offset, count);
            _offset += (uint)count;
        }
    }

    internal sealed class ScreenGraphics
    {
        internal byte[] CurrentScreenshot; // the frame just captured (w*h*3)
        internal byte[] Screenshot;        // the diff base the receiver is believed to hold
        internal readonly JpegBuffer JpegBuffer = new JpegBuffer();
        internal byte[] Packet;            // persistent incremental-reply body (count + rects)
        internal int PacketSize;
        internal WinCaptureState CaptureState;
        internal int DeviceLeft;  // identity of the display the capture state was built for
        internal int DeviceTop;
        internal bool DeviceKnown;
        internal bool LastFrameClean; // previous frame had no dirty rects; enables the change gate
        internal bool BaseInvalid;    // diff base was reallocated; next reply must be a full frame
        internal uint StoredWidth;
        internal uint StoredHeight;

        // Drop the persistent capture state; the next capture re-creates it
        internal void ReleaseCaptureState()
        {
            if (CaptureState != null)
            {
                Screen.DestroyCaptureState(CaptureState);
                CaptureState = null;
            }
        }

        internal void SwapFrames()
        {
            var previous = CurrentScreenshot;
            CurrentScreenshot = Screenshot;
            Screenshot = previous;
        }

        internal bool IsInitialized()
        {
            return CurrentScreenshot != null && Screenshot != null;
        }

        internal void Init(ref ScreenDevice device)
        {
            if (device.Width == 0 || device.Height == 0 ||
                device.Width > 32768 || device.Height > 32768)
                return;
            var pixelBytes = (long)device.Width * device.Height * 3;
            if (CurrentScreenshot == null || StoredWidth != device.Width || StoredHeight != device.Height)
            {
                CurrentScreenshot = new byte[pixelBytes];
                Screenshot = new byte[pixelBytes];
                StoredWidth = device.Width;
                StoredHeight = device.Height;
                BaseInvalid = true;
            }
        }

        internal void PacketEnsure(long capacity)
        {
            if (Packet != null && Packet.LongLength >= capacity)
                return;
            var grown = new byte[capacity];
            if (Packet != null)
                Array.Copy(Packet, grown, PacketSize);
            Packet = grown;
        }

        internal bool PacketAppend(byte[] chunk, int offset, int count)
        {
            PacketEnsure((long)PacketSize + count);
            Array.Copy(chunk, offset, Packet, PacketSize, count);
            PacketSize += count;
            return true;
        }

        internal void PacketReset(int size)
        {
            PacketEnsure(size);
            PacketSize = size;
        }
    }

    internal static class ScreenCommands
    {
        private const uint CaptureDepthQualityThreshold = 60;
        private const uint TileSize = 64;
        private const uint DiffThreshold = 24;

        private static ScreenDevice[] _devices;
        private static ScreenGraphics[] _graphics;

        private static byte[] IdleBody()
        {
            var body = new byte[4];
            BinaryWriter.WriteU32(body, 0, 0);
            return body;
        }

        internal static byte[] GetDisplays()
        {
            var devices = Screen.GetDevices();
            if (devices == null)
            {
                Logger.Error("[screen] 0x08 - display enumeration failed");
                return null;
            }
            _devices = devices;

            var body = new byte[4 + devices.Length * 20];
            BinaryWriter.WriteU32(body, 0, (uint)devices.Length);
            var offset = 4;
            for (var i = 0; i < devices.Length; i++)
            {
                BinaryWriter.WriteU32(body, offset, (uint)devices[i].Left);
                BinaryWriter.WriteU32(body, offset + 4, (uint)devices[i].Top);
                BinaryWriter.WriteU32(body, offset + 8, devices[i].Width);
                BinaryWriter.WriteU32(body, offset + 12, devices[i].Height);
                BinaryWriter.WriteU32(body, offset + 16, (uint)devices[i].Primary);
                offset += 20;
            }
            Logger.Info("[screen] 0x08 GetDisplays: {0} display(s)", devices.Length);
            return body;
        }

        internal static byte[] GetScreenshot(byte[] command)
        {
            if (command.Length < 5 + 3 * 4)
                return null;
            var displayIndex = BinaryReader.ReadU32(command, 5);
            uint quality = BinaryReader.ReadU32(command, 9);
            var isFullScreen = BinaryReader.ReadU32(command, 13);
            Logger.Debug("[screen] 0x09 GetScreenshot display {0} quality {1} full {2}",
                displayIndex, quality, isFullScreen);

            if (_devices == null || _devices.Length == 0)
            {
                _devices = Screen.GetDevices();
                if (_devices == null)
                {
                    Logger.Error("[screen] 0x09 - display enumeration failed");
                    return null;
                }
            }

            if (displayIndex >= (uint)_devices.Length)
            {
                Logger.Error("[screen] 0x09 - display index {0} out of range ({1} displays)",
                    displayIndex, _devices.Length);
                return null;
            }

            var device = _devices[displayIndex];

            if (_graphics == null || _graphics.Length != _devices.Length)
                _graphics = new ScreenGraphics[_devices.Length];

            var graphics = _graphics[displayIndex];
            if (graphics == null)
            {
                graphics = new ScreenGraphics();
                _graphics[displayIndex] = graphics;
            }

            graphics.Init(ref device);

            if (!graphics.IsInitialized())
            {
                Logger.Error("[screen] 0x09 - screenshot buffers unavailable for display {0}", displayIndex);
                return null;
            }

            if (graphics.CaptureState == null || !graphics.DeviceKnown ||
                graphics.DeviceLeft != device.Left || graphics.DeviceTop != device.Top)
            {
                if (graphics.DeviceKnown &&
                    (graphics.DeviceLeft != device.Left || graphics.DeviceTop != device.Top))
                {
                    graphics.BaseInvalid = true;
                    graphics.LastFrameClean = false;
                }
                graphics.ReleaseCaptureState();
                graphics.CaptureState = Screen.CreateCaptureState(device);
                graphics.DeviceLeft = device.Left;
                graphics.DeviceTop = device.Top;
                graphics.DeviceKnown = true;
            }

            var forceFullFrame = isFullScreen != 0 || graphics.BaseInvalid;

            var captureOptions = new CaptureOptions();
            captureOptions.BitsPerPixel = (uint)(quality < CaptureDepthQualityThreshold ? 16 : 32);
            captureOptions.AllowSkip = !forceFullFrame && graphics.LastFrameClean;
            var captureStatus = new CaptureStatus();

            if (!Screen.Capture(device, graphics.CurrentScreenshot, graphics.CaptureState,
                    captureOptions, captureStatus))
            {
                Logger.Error("[screen] 0x09 - capture failed for display {0}", displayIndex);
                graphics.LastFrameClean = false;
                return null;
            }

            if (captureStatus.FrameUnchanged)
            {
                graphics.LastFrameClean = true;
                return IdleBody();
            }

            if (forceFullFrame || captureStatus.DepthChanged)
            {
                graphics.JpegBuffer.Reset();
                graphics.JpegBuffer.ReserveForImage(device.Width, device.Height);
                var jpeg = graphics.JpegBuffer;
                var encoded = JpegEncoder.Encode(delegate(byte[] chunk, int offset, int count)
                    {
                        jpeg.Append(chunk, offset, count);
                    },
                    (int)quality, (int)device.Width, (int)device.Height, 3,
                    graphics.CurrentScreenshot, 0, (int)device.Width);
                if (!encoded || graphics.JpegBuffer.AllocationFailed)
                {
                    Logger.Error("[screen] 0x09 - full-frame encode failed for display {0}", displayIndex);
                    return null;
                }

                graphics.LastFrameClean = false;
                graphics.SwapFrames();
                graphics.BaseInvalid = false; // full frame shipped - base now matches the receiver

                var jpegLength = (int)graphics.JpegBuffer.Offset;
                var body = new byte[4 + 12 + jpegLength];
                BinaryWriter.WriteU32(body, 0, 1); // one segment
                BinaryWriter.WriteU32(body, 4, 0); // x = 0
                BinaryWriter.WriteU32(body, 8, 0); // y = 0
                BinaryWriter.WriteU32(body, 12, (uint)jpegLength);
                Array.Copy(graphics.JpegBuffer.Data, 0, body, 16, jpegLength);
                return body;
            }

            var dirtyRects = ImageProcessor.FindDirtyRects(graphics.CurrentScreenshot, graphics.Screenshot,
                device.Width, device.Height, TileSize, DiffThreshold);

            if (dirtyRects.Length == 0)
            {
                graphics.LastFrameClean = true;
                return IdleBody();
            }

            graphics.LastFrameClean = false;
            var packetCapacity = 4L;

            for (var i = 0; i < dirtyRects.Length; i++)
            {
                var dr = dirtyRects[i];
                packetCapacity += (long)dr.Width * dr.Height * 3 / 8 + 4096 + 12;
            }
            graphics.PacketReset(4);

            for (var i = 0; i < dirtyRects.Length; i++)
            {
                var dr = dirtyRects[i];
                var rectWidth = (int)dr.Width;
                var rectHeight = (int)dr.Height;

                var headerOffset = graphics.PacketSize;
                var rectHeader = new byte[12];
                BinaryWriter.WriteU32(rectHeader, 0, dr.X);
                BinaryWriter.WriteU32(rectHeader, 4, dr.Y);
                BinaryWriter.WriteU32(rectHeader, 8, 0);
                graphics.PacketAppend(rectHeader, 0, rectHeader.Length);

                var packet = graphics;
                var encodeFailed = false;
                var encoded = JpegEncoder.Encode(delegate(byte[] chunk, int offset, int count)
                    {
                        if (!packet.PacketAppend(chunk, offset, count))
                            encodeFailed = true;
                    },
                    (int)quality, rectWidth, rectHeight, 3,
                    graphics.CurrentScreenshot, (int)((dr.Y * device.Width + dr.X) * 3),
                    (int)device.Width);
                if (!encoded || encodeFailed)
                {
                    Logger.Error("[screen] 0x09 - rect encode failed for display {0}", displayIndex);
                    return null;
                }

                var jpegLength2 = (uint)(graphics.PacketSize - headerOffset - rectHeader.Length);
                BinaryWriter.WriteU32(graphics.Packet, headerOffset + 8, jpegLength2);
            }

            graphics.SwapFrames();

            var finished = new byte[graphics.PacketSize];
            Array.Copy(graphics.Packet, 0, finished, 0, graphics.PacketSize);
            BinaryWriter.WriteU32(finished, 0, (uint)dirtyRects.Length);
            return finished;
        }
    }
}
