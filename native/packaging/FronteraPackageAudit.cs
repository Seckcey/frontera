using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Frontera.Packaging
{
    public static class PackageAudit
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh;
            internal uint WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);

        public static SafeFileHandle HoldDirectory(string path)
        {
            // BACKUP_SEMANTICS and OPEN_REPARSE_POINT open the directory itself, without share-delete.
            var handle = CreateFile(path, 0x80, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            try { RequireLocal(handle, path, true); return handle; }
            catch { handle.Dispose(); throw; }
        }

        public static void RequireOrdinaryFile(FileStream file, string path)
        {
            RequireLocal(file.SafeFileHandle, path, false);
        }

        private static void RequireLocal(SafeFileHandle handle, string path, bool directory)
        {
            FileInformation info;
            if (handle.IsInvalid || !GetFileInformationByHandle(handle, out info) ||
                (info.Attributes & (uint)(FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
                ((info.Attributes & (uint)FileAttributes.Directory) != 0) != directory || (!directory && info.Links != 1))
                throw new IOException("Package and payload inputs must be ordinary local files and directories without aliases.");
            var actual = new StringBuilder(32768);
            uint size = GetFinalPathNameByHandle(handle, actual, (uint)actual.Capacity, 0);
            if (size == 0 || size >= actual.Capacity ||
                !string.Equals(actual.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Package input resolves outside its inspected path.");
        }

        public static void RequireCabinet(byte[] contents, FileStream exe, FileStream index, FileStream main, FileStream style)
        {
            RequireCabinet(contents, exe, index, main, style, null);
        }

        public static void RequireCabinet(byte[] contents, FileStream exe, FileStream index, FileStream main, FileStream style, FileStream provider)
        {
            var inputs = new Dictionary<string, FileStream>(StringComparer.Ordinal)
            {
                { "FronteraExe", exe }, { "FronteraIndex", index }, { "FronteraMain", main }, { "FronteraStyle", style },
            };
            if (provider != null) inputs.Add("FronteraDll", provider);
            CheckCabinetLayout(contents, inputs);
            new CabinetComparison(contents, inputs).Run();
        }

        private static void CheckCabinetLayout(byte[] cabinet, Dictionary<string, FileStream> inputs)
        {
            if (cabinet.Length < 44 || cabinet.Length > 24 * 1024 * 1024 || U32(cabinet, 0) != 0x4643534d ||
                U32(cabinet, 4) != 0 || U32(cabinet, 8) != cabinet.Length || U32(cabinet, 12) != 0 ||
                U32(cabinet, 20) != 0 || cabinet[24] != 3 || cabinet[25] != 1 ||
                U16(cabinet, 28) != inputs.Count || U16(cabinet, 30) != 0 || U16(cabinet, 34) != 0)
                throw new InvalidDataException("Expected one inline cabinet with the expected members and no continuation or reserve area.");
            int folders = U16(cabinet, 26);
            int cursor = 36 + 8 * folders;
            if (folders < 1 || folders > inputs.Count || U32(cabinet, 16) != cursor)
                throw new InvalidDataException("Cabinet folder layout is unexpected.");

            var expanded = new long[folders];
            var names = new HashSet<string>(StringComparer.Ordinal);
            for (int member = 0; member < inputs.Count; ++member)
            {
                if (cursor > cabinet.Length - 16) throw new InvalidDataException("Cabinet member header is truncated.");
                uint length = U32(cabinet, cursor);
                uint offset = U32(cabinet, cursor + 4);
                int folder = U16(cabinet, cursor + 8);
                int flags = U16(cabinet, cursor + 14);
                cursor += 16;
                int end = Array.IndexOf(cabinet, (byte)0, cursor, Math.Min(16, cabinet.Length - cursor));
                if (end < 0) throw new InvalidDataException("Cabinet member name is unexpected.");
                var name = Encoding.ASCII.GetString(cabinet, cursor, end - cursor);
                FileStream input;
                if (!inputs.TryGetValue(name, out input) || !names.Add(name) || input.Length != length ||
                    folder >= folders || offset != expanded[folder] || (flags & ~(0x20 | 0x80)) != 0)
                    throw new InvalidDataException("Cabinet member name, length, order or attributes differ from the payload contract.");
                expanded[folder] += length;
                cursor = end + 1;
            }

            // Bound expansion before FDI sees the cabinet, including blocks it might skip to seek to a member.
            for (int folder = 0; folder < folders; ++folder)
            {
                int header = 36 + 8 * folder;
                int blocks = U16(cabinet, header + 4);
                if (expanded[folder] == 0 || U32(cabinet, header) != cursor || blocks == 0)
                    throw new InvalidDataException("Cabinet data is not contiguous with its member headers.");
                long total = 0;
                for (int block = 0; block < blocks; ++block)
                {
                    if (cursor > cabinet.Length - 8) throw new InvalidDataException("Cabinet data block is truncated.");
                    int compressed = U16(cabinet, cursor + 4);
                    int uncompressed = U16(cabinet, cursor + 6);
                    total += uncompressed;
                    cursor += 8 + compressed;
                    if (compressed == 0 || uncompressed == 0 || uncompressed > 32768 ||
                        total > expanded[folder] || cursor > cabinet.Length)
                        throw new InvalidDataException("Cabinet data block exceeds the payload bounds.");
                }
                if (total != expanded[folder]) throw new InvalidDataException("Cabinet expansion differs from the payload bounds.");
            }
            if (cursor != cabinet.Length) throw new InvalidDataException("Cabinet has trailing data.");
        }

        private static uint U32(byte[] bytes, int offset) { return BitConverter.ToUInt32(bytes, offset); }
        private static ushort U16(byte[] bytes, int offset) { return BitConverter.ToUInt16(bytes, offset); }

        // Windows FDI writes into a comparison callback, never to an extracted filesystem path.
        private sealed class CabinetComparison
        {
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate IntPtr Allocate(uint size);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void Free(IntPtr allocation);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate IntPtr Open(IntPtr name, int mode, int permissions);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate uint Transfer(IntPtr handle, IntPtr buffer, uint count);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int Close(IntPtr handle);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int Seek(IntPtr handle, int offset, int origin);
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate IntPtr Notify(int kind, ref Notification data);

            [StructLayout(LayoutKind.Sequential)]
            private struct FdiError { internal int Operation, Type, Error; }

            [StructLayout(LayoutKind.Sequential)]
            private struct Notification
            {
                internal int Size;
                internal IntPtr Name, Text2, Text3, Context, Handle;
                internal ushort Date, Time, Flags, SetId, Cabinet, Folder;
                internal int Error;
            }

            [DllImport("cabinet.dll", CallingConvention = CallingConvention.Cdecl)]
            private static extern IntPtr FDICreate(Allocate allocate, Free free, Open open, Transfer read, Transfer write,
                Close close, Seek seek, int cpu, IntPtr error);
            [DllImport("cabinet.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, ExactSpelling = true)]
            private static extern bool FDICopy(IntPtr fdi, string name, string path, int flags, Notify notify, IntPtr decrypt, IntPtr context);
            [DllImport("cabinet.dll", CallingConvention = CallingConvention.Cdecl)]
            private static extern bool FDIDestroy(IntPtr fdi);

            private static readonly IntPtr Abort = new IntPtr(-1), Output = new IntPtr(5);
            private readonly byte[] cabinet, unpacked = new byte[32768], original = new byte[32768];
            private readonly Dictionary<string, FileStream> files;
            private readonly HashSet<string> done = new HashSet<string>(StringComparer.Ordinal);
            private FileStream matching;
            private string member;
            private readonly int[] offsets = { -1, -1, -1, -1 };
            private bool mismatch;

            internal CabinetComparison(byte[] cabinet, Dictionary<string, FileStream> files)
            {
                this.cabinet = cabinet;
                this.files = files;
            }

            internal void Run()
            {
                Allocate allocate = size =>
                {
                    if (size == 0 || size > 16 * 1024 * 1024) return IntPtr.Zero;
                    try { return Marshal.AllocHGlobal((int)size); }
                    catch (OutOfMemoryException) { return IntPtr.Zero; }
                };
                Free free = Marshal.FreeHGlobal;
                Open open = OpenInput;
                Transfer read = ReadInput, write = CompareOutput;
                Close close = CloseInput;
                Seek seek = SeekInput;
                var error = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FdiError)));
                Marshal.StructureToPtr(new FdiError(), error, false);
                var fdi = IntPtr.Zero;
                try
                {
                    fdi = FDICreate(allocate, free, open, read, write, close, seek, -1, error);
                    if (fdi == IntPtr.Zero || !FDICopy(fdi, "frontera.cab", "", 0, OnCabinet, IntPtr.Zero, IntPtr.Zero) ||
                        matching != null || done.Count != files.Count)
                        throw new InvalidDataException(mismatch ? "Cabinet member bytes differ from the original payload."
                            : "Cabinet decoding did not compare exactly the original payload files (FDI status " +
                              ((FdiError)Marshal.PtrToStructure(error, typeof(FdiError))).Operation + ").");
                }
                finally
                {
                    if (fdi != IntPtr.Zero) FDIDestroy(fdi);
                    Marshal.FreeHGlobal(error);
                    GC.KeepAlive(allocate); GC.KeepAlive(free); GC.KeepAlive(open); GC.KeepAlive(read);
                    GC.KeepAlive(write); GC.KeepAlive(close); GC.KeepAlive(seek);
                    foreach (var file in files.Values) file.Position = 0;
                }
            }

            private IntPtr OpenInput(IntPtr name, int mode, int permissions)
            {
                int slot = Array.IndexOf(offsets, -1);
                if (slot < 0 || Marshal.PtrToStringAnsi(name) != "frontera.cab") return Abort;
                offsets[slot] = 0;
                return new IntPtr(slot + 1);
            }

            private int CloseInput(IntPtr handle)
            {
                if (handle == Output) { matching = null; return 0; }
                int slot = InputSlot(handle);
                if (slot < 0) return -1;
                offsets[slot] = -1;
                return 0;
            }

            private uint ReadInput(IntPtr handle, IntPtr buffer, uint count)
            {
                int slot = InputSlot(handle);
                if (slot < 0) return uint.MaxValue;
                var length = (int)Math.Min(count, (uint)(cabinet.Length - offsets[slot]));
                Marshal.Copy(cabinet, offsets[slot], buffer, length);
                offsets[slot] += length;
                return (uint)length;
            }

            private int SeekInput(IntPtr handle, int distance, int origin)
            {
                int slot = InputSlot(handle);
                if (slot < 0 || origin < 0 || origin > 2) return -1;
                long next = (long)distance + (origin == 0 ? 0 : origin == 1 ? offsets[slot] : cabinet.Length);
                if (next < 0 || next > cabinet.Length) return -1;
                return offsets[slot] = (int)next;
            }

            private int InputSlot(IntPtr handle)
            {
                long value = handle.ToInt64();
                return value >= 1 && value <= offsets.Length && offsets[value - 1] >= 0 ? (int)value - 1 : -1;
            }

            private uint CompareOutput(IntPtr handle, IntPtr buffer, uint count)
            {
                try
                {
                    if (handle != Output || matching == null || count > matching.Length - matching.Position) return uint.MaxValue;
                    for (int start = 0; start < count;)
                    {
                        int length = (int)Math.Min((uint)unpacked.Length, count - (uint)start);
                        Marshal.Copy(IntPtr.Add(buffer, start), unpacked, 0, length);
                        int read = 0;
                        while (read < length)
                        {
                            int bytes = matching.Read(original, read, length - read);
                            if (bytes == 0) return uint.MaxValue;
                            read += bytes;
                        }
                        for (int i = 0; i < length; ++i)
                        {
                            if (unpacked[i] == original[i]) continue;
                            mismatch = true;
                            return uint.MaxValue;
                        }
                        start += length;
                    }
                    return count;
                }
                catch (Exception) { return uint.MaxValue; }
            }

            private IntPtr OnCabinet(int kind, ref Notification data)
            {
                try
                {
                    switch (kind)
                    {
                        case 0: // fdintCABINET_INFO: the primary header was already checked.
                        case 5: // fdintENUMERATE
                            return IntPtr.Zero;
                        case 2: // fdintCOPY_FILE
                            var name = Marshal.PtrToStringAnsi(data.Name);
                            FileStream file;
                            if (matching != null || name == null || done.Contains(name) ||
                                !files.TryGetValue(name, out file) || file.Length != data.Size) return Abort;
                            member = name;
                            matching = file;
                            matching.Position = 0;
                            return Output;
                        case 3: // fdintCLOSE_FILE_INFO
                            if (data.Handle != Output || data.Size != 0 || matching == null || matching.Position != matching.Length ||
                                Marshal.PtrToStringAnsi(data.Name) != member || !done.Add(member)) return Abort;
                            matching = null;
                            return new IntPtr(1);
                        default: // No continuation or alternative source.
                            return Abort;
                    }
                }
                catch (Exception) { return Abort; }
            }
        }
    }
}
