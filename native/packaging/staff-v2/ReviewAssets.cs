using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Frontera.Packaging.StaffV2
{
    public static class ReviewAssets
    {
        public static SafeFileHandle HoldDirectory(string path)
            { return Open(path, true); }

        public static FileStream OpenFile(string path)
        {
            var handle = Open(path, false);
            try { return new FileStream(handle, FileAccess.Read); }
            catch { handle.Dispose(); throw; }
        }

        private static SafeFileHandle Open(string path, bool directory)
        {
            // ListDirectory participates in delete sharing. The leaf denies write and delete sharing.
            const uint listDirectory = 1, genericRead = 0x80000000, shareRead = 1, shareWrite = 2;
            const uint openExisting = 3, openReparse = 0x00200000, backupSemantics = 0x02000000;
            var handle = CreateFile(path, directory ? listDirectory : genericRead, directory ? shareRead | shareWrite : shareRead,
                IntPtr.Zero, openExisting, openReparse | (directory ? backupSemantics : 0), IntPtr.Zero);
            try
            {
                FileInformation info;
                const uint invalid = (uint)(FileAttributes.ReparsePoint | FileAttributes.Device);
                Require(!handle.IsInvalid && GetFileInformationByHandle(handle, out info)
                    && (info.Attributes & invalid) == 0
                    && ((info.Attributes & (uint)FileAttributes.Directory) != 0) == directory
                    && (directory || info.Links == 1), "Path is missing, in use, or is not an ordinary unique entry.");
                var resolved = new StringBuilder(32768);
                var size = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
                Require(size > 0 && size < resolved.Capacity
                    && string.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase),
                    "Path alias resolved to a different location.");
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        public static byte[] ReadNeutralResource(string path, int id, int limit)
        {
            const uint dataFileExclusive = 0x40, imageResource = 0x20;
            const uint enumerateLocal = 0x01, validate = 0x08;
            var module = LoadLibraryEx(path, IntPtr.Zero, dataFileExclusive | imageResource);
            Require(module != IntPtr.Zero, "Could not map the inspected helper as resource data.");
            try
            {
                Require((module.ToInt64() & 3) != 0, "The inspected helper is already loaded as code.");
                var type = new IntPtr(10); // RT_RCDATA
                var name = new IntPtr(id);
                var languages = new List<ushort>();
                EnumLanguage callback = delegate(IntPtr m, IntPtr t, IntPtr n, ushort language, IntPtr state)
                {
                    languages.Add(language);
                    return languages.Count == 1 && language == 0;
                };
                Require(EnumResourceLanguagesEx(module, type, name, callback, IntPtr.Zero, enumerateLocal | validate, 0)
                    && languages.Count == 1 && languages[0] == 0, "Expected one neutral staff RCDATA resource " + id + ".");
                var resource = FindResourceEx(module, type, name, 0);
                Require(resource != IntPtr.Zero, "The neutral staff resource is absent.");
                var length = SizeofResource(module, resource);
                Require(length > 0 && length <= limit, "The neutral staff resource exceeds its bound.");
                var view = LockResource(LoadResource(module, resource));
                Require(view != IntPtr.Zero, "The neutral staff resource could not be read.");
                var bytes = new byte[length];
                Marshal.Copy(view, bytes, 0, bytes.Length);
                return bytes;
            }
            finally { FreeLibrary(module); }
        }

        // The review MSI uses a stored cabinet. Decode its blocks without creating files from cabinet names.
        public static void RequireCabinet(byte[] bytes, string[] names, FileStream[] files)
        {
            Require(names.Length == 5 && files.Length == names.Length, "Expected the exact five-member payload.");
            Require(bytes.Length >= 44 && bytes.Length <= 24 * 1024 * 1024 && U32(bytes, 0) == 0x4643534d
                && U32(bytes, 4) == 0 && U32(bytes, 8) == bytes.Length && U32(bytes, 12) == 0
                && U32(bytes, 20) == 0 && bytes[24] == 3 && bytes[25] == 1
                && U16(bytes, 28) == names.Length && U16(bytes, 30) == 0 && U16(bytes, 34) == 0,
                "Unexpected cabinet header or file count.");
            int folderCount = U16(bytes, 26);
            int cursor = 36 + 8 * folderCount;
            Require(folderCount > 0 && folderCount <= names.Length && U32(bytes, 16) == cursor,
                "Unexpected cabinet folder layout.");

            var folders = Enumerable.Range(0, folderCount).Select(_ => new List<FileStream>()).ToArray();
            var lengths = new long[folderCount];
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < names.Length; i++)
            {
                Require(cursor <= bytes.Length - 16, "Truncated cabinet member.");
                uint length = U32(bytes, cursor), offset = U32(bytes, cursor + 4);
                int folder = U16(bytes, cursor + 8), flags = U16(bytes, cursor + 14);
                cursor += 16;
                int end = Array.IndexOf(bytes, (byte)0, cursor, Math.Min(40, bytes.Length - cursor));
                Require(end >= cursor, "Invalid cabinet member name.");
                string name = Encoding.ASCII.GetString(bytes, cursor, end - cursor);
                int file = Array.IndexOf(names, name);
                Require(file >= 0 && seen.Add(name) && length == files[file].Length
                    && folder < folderCount && offset == lengths[folder] && (flags & ~(0x20 | 0x80)) == 0,
                    "Cabinet member identity, size, or offset differs.");
                folders[folder].Add(files[file]);
                lengths[folder] += length;
                files[file].Position = 0;
                cursor = end + 1;
            }

            var buffer = new byte[32768];
            for (int i = 0; i < folders.Length; i++)
            {
                int header = 36 + i * 8, blocks = U16(bytes, header + 4);
                Require(lengths[i] > 0 && U32(bytes, header) == cursor && blocks > 0 && U16(bytes, header + 6) == 0,
                    "Expected contiguous stored cabinet blocks.");
                int member = 0;
                for (int j = 0; j < blocks; j++)
                {
                    Require(cursor <= bytes.Length - 8, "Truncated cabinet block header.");
                    uint checksum = U32(bytes, cursor);
                    int stored = U16(bytes, cursor + 4), unpacked = U16(bytes, cursor + 6);
                    cursor += 8;
                    Require(stored == unpacked && stored > 0 && stored <= buffer.Length && stored <= bytes.Length - cursor,
                        "Invalid stored cabinet block size.");
                    Require(checksum == 0 || checksum == (CabinetChecksum(bytes, cursor, stored)
                        ^ ((uint)unpacked << 16) ^ (uint)stored), "Invalid cabinet block checksum.");
                    int end = cursor + stored;
                    while (cursor < end)
                    {
                        Require(member < folders[i].Count, "Cabinet expands beyond its pinned files.");
                        FileStream input = folders[i][member];
                        int count = (int)Math.Min(input.Length - input.Position, end - cursor);
                        int read = input.Read(buffer, 0, count);
                        Require(count > 0 && read == count, "Truncated pinned payload.");
                        for (var k = 0; k < count; k++)
                            Require(buffer[k] == bytes[cursor + k], "Decompressed cabinet member bytes differ.");
                        cursor += count;
                        if (input.Position == input.Length) member++;
                    }
                }
                Require(member == folders[i].Count, "Cabinet member data is incomplete.");
            }
            Require(cursor == bytes.Length, "Cabinet contains trailing data.");
            foreach (var file in files) file.Position = 0;
        }

        // MS-CAB uses four-byte parity with the remaining 1 to 3 bytes in big-endian order.
        private static uint CabinetChecksum(byte[] bytes, int offset, int length)
        {
            uint checksum = 0;
            int end = offset + length;
            while (offset <= end - 4)
            {
                checksum ^= U32(bytes, offset);
                offset += 4;
            }
            uint remainder = 0;
            while (offset < end) remainder = (remainder << 8) | bytes[offset++];
            return checksum ^ remainder;
        }

        private static uint U32(byte[] bytes, int offset) { return BitConverter.ToUInt32(bytes, offset); }
        private static ushort U16(byte[] bytes, int offset) { return BitConverter.ToUInt16(bytes, offset); }
        private static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidDataException(message);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal uint Attributes, CreateLow, CreateHigh, ReadLow, ReadHigh, WriteLow, WriteHigh;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryEx(string path, IntPtr reserved, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeLibrary(IntPtr module);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate bool EnumLanguage(IntPtr module, IntPtr type, IntPtr name, ushort language, IntPtr parameter);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool EnumResourceLanguagesEx(IntPtr module, IntPtr type, IntPtr name, EnumLanguage callback,
            IntPtr parameter, uint flags, ushort language);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindResourceEx(IntPtr module, IntPtr type, IntPtr name, ushort language);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint SizeofResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LockResource(IntPtr resource);
    }
}
