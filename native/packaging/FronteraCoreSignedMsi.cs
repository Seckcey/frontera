using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using STATSTG = System.Runtime.InteropServices.ComTypes.STATSTG;

namespace Frontera.Packaging
{
    public static class CoreSignedMsi
    {
        private const int FileLimit = 30000000, ConsoleFileLimit = 60000000, StreamLimit = 256, ReadBlock = 65536;
        private const int ReadDenyWrite = 0x20, ReadExclusive = 0x10;
        private const string Summary = "\u0005SummaryInformation", Signature = "\u0005DigitalSignature",
            SignatureEx = "\u0005MsiDigitalSignatureEx";
        private static readonly Guid DatabaseClass = new Guid("000c1084-0000-0000-c000-000000000046");
        private static readonly string Cabinet = PackedName("core.cab");
        private static readonly string[] CoreFiles =
        {
            "EightWestAgentExe", "SharpSnmpLibDll", "RustDeskSetup", "CuaRuntimeLicense", "CuaRuntimeNotice",
            "CodexRuntimeLicense", "CodexRuntimeNotice", "WestyWebViewCore", "WestyWebViewForms",
            "WestyWebViewLoader", "WestyDesktopExe", "WestyDesktopConfig"
        };
        // Only in the private pilot with the programs for the Windows screen. It goes to no Agent that has the lower size limit.
        private static readonly string[] ConsoleFiles =
        {
            "FronteraPeerExe", "FronteraConsoleExe", "FronteraConsoleManifest", "FronteraConsoleCatalog", "FronteraSodiumLicense"
        };

        [ComImport, Guid("0000000b-0000-0000-c000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IStorage
        {
            // Unused slots retain the native IStorage vtable order.
            void CreateStream();
            void OpenStream([MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr reserved, int mode,
                int zero, out IStream stream);
            void CreateStorage();
            void OpenStorage();
            void CopyTo();
            void MoveElementTo();
            void Commit();
            void Revert();
            void EnumElements(int zero, IntPtr reserved, int zero2, out IEnumStorage elements);
            void DestroyElement();
            void RenameElement();
            void SetElementTimes();
            void SetClass();
            void SetStateBits();
            void Stat(out STATSTG stat, int flags);
        }

        [ComImport, Guid("0000000d-0000-0000-c000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IEnumStorage
        {
            [PreserveSig]
            int Next(int count, out STATSTG stat, out int fetched);
        }

        [DllImport("ole32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int StgOpenStorage(string path, IntPtr priority, int mode,
            IntPtr exclude, int zero, out IStorage storage);

        // The caller pins and holds both files and their directory chains throughout these read-only opens.
        public static int Compare(string unsignedPath, long unsignedLength, string signedPath, long signedLength, bool console = false)
        {
            IStorage original = null, signed = null;
            IntPtr transferred = Marshal.AllocHGlobal(sizeof(int));
            try
            {
                Require(StgOpenStorage(unsignedPath, IntPtr.Zero, ReadDenyWrite, IntPtr.Zero, 0, out original) == 0
                    && StgOpenStorage(signedPath, IntPtr.Zero, ReadDenyWrite, IntPtr.Zero, 0, out signed) == 0,
                    "Could not open read-only MSI compound storage.");
                var baseline = Inventory(original, unsignedLength, console);
                var candidate = Inventory(signed, signedLength, console);
                Require(!HasSignatureName(baseline.Keys), "The pinned unsigned MSI contains signature streams.");
                Require(candidate.ContainsKey(Signature) && candidate[Signature] > 0
                    && candidate.ContainsKey(SignatureEx) && candidate[SignatureEx] > 0,
                    "The signed MSI lacks the two expected Authenticode signature streams.");
                Require(candidate.Count == baseline.Count + 2 && baseline.ContainsKey(Summary) && baseline[Summary] > 0
                    && baseline.ContainsKey(Cabinet) && baseline[Cabinet] > 0,
                    "Unexpected MSI logical stream inventory.");
                RequireCoreCabinet(original, baseline[Cabinet], transferred, console);

                var left = new byte[ReadBlock];
                var right = new byte[ReadBlock];
                foreach (var item in baseline)
                {
                    long length;
                    Require(candidate.TryGetValue(item.Key, out length) && length == item.Value,
                        "Logical MSI stream is missing or has a different size.");
                    CompareStream(original, signed, item.Key, length, left, right, transferred);
                }
                return baseline.Count;
            }
            finally
            {
                Marshal.FreeHGlobal(transferred);
                Release(signed);
                Release(original);
            }
        }

        private static Dictionary<string, long> Inventory(IStorage storage, long fileLength, bool console)
        {
            const string badStorage = "Unexpected MSI compound storage class or element inventory.";
            Require(storage != null && fileLength > 0 && fileLength < (console ? ConsoleFileLimit : FileLimit), badStorage);
            STATSTG root;
            storage.Stat(out root, 1);
            Require(root.type == 1 && root.clsid == DatabaseClass, badStorage);

            var streams = new Dictionary<string, long>(StringComparer.Ordinal);
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            IEnumStorage reader = null;
            try
            {
                storage.EnumElements(0, IntPtr.Zero, 0, out reader);
                long remaining = fileLength;
                while (true)
                {
                    STATSTG item;
                    int fetched;
                    int status = reader.Next(1, out item, out fetched);
                    if (status == 1 && fetched == 0) break;
                    Require(status == 0 && fetched == 1 && item.type == 2 && streams.Count < StreamLimit
                        && !String.IsNullOrEmpty(item.pwcsName) && item.pwcsName.Length <= 31
                        && names.Add(item.pwcsName) && item.cbSize >= 0 && item.cbSize <= remaining, badStorage);
                    remaining -= item.cbSize;
                    streams.Add(item.pwcsName, item.cbSize);
                }
            }
            finally { Release(reader); }
            return streams;
        }

        private static bool HasSignatureName(IEnumerable<string> names)
        {
            foreach (string name in names)
                if (StringComparer.OrdinalIgnoreCase.Equals(name, Signature)
                    || StringComparer.OrdinalIgnoreCase.Equals(name, SignatureEx)) return true;
            return false;
        }

        private static void CompareStream(IStorage original, IStorage signed, string name, long length,
            byte[] left, byte[] right, IntPtr transferred)
        {
            IStream first = null, second = null;
            try
            {
                original.OpenStream(name, IntPtr.Zero, ReadExclusive, 0, out first);
                signed.OpenStream(name, IntPtr.Zero, ReadExclusive, 0, out second);
                while (length > 0)
                {
                    int take = (int)Math.Min(left.Length, length);
                    Read(first, left, take, transferred);
                    Read(second, right, take, transferred);
                    for (int i = 0; i < take; i++)
                        Require(left[i] == right[i], "Logical MSI stream contents differ.");
                    length -= take;
                }
            }
            finally
            {
                Release(second);
                Release(first);
            }
        }

        private static void RequireCoreCabinet(IStorage storage, long length, IntPtr transferred, bool console)
        {
            var expected = new List<string>(CoreFiles);
            if (console) expected.AddRange(ConsoleFiles);
            string invalid = "Expected one embedded cabinet with the " + expected.Count + " Milepost core members.";
            Require(length >= 36, invalid);
            var prefix = new byte[(int)Math.Min(4096, length)];
            IStream stream = null;
            try
            {
                storage.OpenStream(Cabinet, IntPtr.Zero, ReadExclusive, 0, out stream);
                Read(stream, prefix, prefix.Length, transferred);
            }
            finally { Release(stream); }
            int folders = BitConverter.ToUInt16(prefix, 26);
            int offset = 36 + 8 * folders;
            Require(BitConverter.ToUInt32(prefix, 0) == 0x4643534d
                && BitConverter.ToUInt32(prefix, 8) == length && BitConverter.ToUInt32(prefix, 16) == offset
                && prefix[24] == 3 && prefix[25] == 1 && folders > 0 && folders <= expected.Count
                && BitConverter.ToUInt16(prefix, 28) == expected.Count && BitConverter.ToUInt16(prefix, 30) == 0
                && BitConverter.ToUInt16(prefix, 34) == 0, invalid);
            var remaining = new HashSet<string>(expected, StringComparer.Ordinal);
            for (int i = 0; i < expected.Count; i++)
            {
                Require(offset <= prefix.Length - 17 && BitConverter.ToUInt32(prefix, offset) > 0
                    && BitConverter.ToUInt16(prefix, offset + 8) < folders, invalid);
                offset += 16;
                int end = Array.IndexOf(prefix, (byte)0, offset);
                Require(end > offset && end - offset <= 64
                    && remaining.Remove(Encoding.ASCII.GetString(prefix, offset, end - offset)), invalid);
                offset = end + 1;
            }
        }

        private static string PackedName(string name)
        {
            const string alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
            var encoded = new StringBuilder();
            for (int i = 0; i < name.Length; i += 2)
                encoded.Append((char)(alphabet.IndexOf(name[i]) + (i + 1 == name.Length
                    ? 0x4800 : 0x3800 + 64 * alphabet.IndexOf(name[i + 1]))));
            return encoded.ToString();
        }

        private static void Read(IStream stream, byte[] bytes, int count, IntPtr transferred)
        {
            Marshal.WriteInt32(transferred, -1);
            stream.Read(bytes, count, transferred);
            Require(Marshal.ReadInt32(transferred) == count, "Could not read an exact MSI stream extent.");
        }

        private static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidDataException(message);
        }

        private static void Release(object value)
        {
            if (value != null) Marshal.FinalReleaseComObject(value);
        }
    }
}
