using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Frontera.Packaging
{
    public enum HelperUpgradeState
    {
        Clear,
        HelperRunning,
        InstallerBusy,
        InstallerExecuteMutexPresent,
        IdleIndeterminate,
        PendingHelperOperation,
        PendingIndeterminate,
        RegistrationMismatch,
        RegistrationIndeterminate
    }

    public static class HelperUpgradeProbe
    {
        // The installable helper family, not the noninstallable review package.
        private const string HelperUpgradeCode = "{F53D597C-7D26-49FF-ABFE-8F630B069BDB}";
        private const string SessionManager = @"SYSTEM\CurrentControlSet\Control\Session Manager";
        private const int FileNotFound = 2, PathNotFound = 3, NoMoreItems = 259;
        private const int UnknownProduct = 1605, InstallAlreadyRunning = 1618;
        private const uint MachineContext = 4, MultiString = 7;
        private const int MaxPendingBytes = 1024 * 1024;
        private static readonly Encoding StrictUnicode = new UnicodeEncoding(false, false, true);
        private static readonly Regex LocalVolume = new Regex(@"\A\\Device\\HarddiskVolume[0-9]+\z",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
        private static readonly Regex DosDevice = new Regex(@"\A(?:CON|NUL|PRN|AUX|COM[1-9]|LPT[1-9])(?:\.|$)",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

        public static HelperUpgradeState InspectIdle(bool? helper, bool? installerProcess, bool? installerMutex)
        {
            if (helper == true) return HelperUpgradeState.HelperRunning;
            if (installerMutex == true) return HelperUpgradeState.InstallerExecuteMutexPresent;
            // A process can be the idle Installer service or an install outside its execute sequence.
            return helper == false && installerProcess == false && installerMutex == false
                ? HelperUpgradeState.Clear : HelperUpgradeState.IdleIndeterminate;
        }

        public static HelperUpgradeState ReadIdle()
        {
            bool? helper = ProcessPresent("Frontera");
            if (helper == true) return HelperUpgradeState.HelperRunning;
            bool? machine = InstallerMutexPresent(@"Global\_MSIExecute");
            bool? session = InstallerMutexPresent("_MSIExecute");
            bool? mutexPresent = machine == true || session == true ? (bool?)true
                : machine == false && session == false ? (bool?)false : null;
            return InspectIdle(helper, ProcessPresent("msiexec"), mutexPresent);
        }

        private static bool? ProcessPresent(string name)
        {
            try
            {
                Process[] processes = Process.GetProcessesByName(name);
                try { return processes.Length != 0; }
                finally { foreach (Process process in processes) process.Dispose(); }
            }
            catch (Win32Exception) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        private static bool? InstallerMutexPresent(string name)
        {
            // Opening an existing synchronization object does not wait on it or acquire it.
            using (SafeWaitHandle mutex = OpenMutexW(0x00100000, false, name))
            {
                if (!mutex.IsInvalid) return true;
                return Marshal.GetLastWin32Error() == FileNotFound ? (bool?)false : null;
            }
        }

        public static HelperUpgradeState InspectRegistration(string[] products, string[] versions,
            string expectedProduct, string expectedVersion)
        {
            Guid expected;
            Version version;
            if (!Guid.TryParseExact(expectedProduct, "B", out expected) || expected == Guid.Empty ||
                !TryInstallerVersion(expectedVersion, out version) || products == null || versions == null ||
                products.Length != versions.Length)
                return HelperUpgradeState.RegistrationIndeterminate;

            if (products.Length != 1) return HelperUpgradeState.RegistrationMismatch;
            Guid product;
            Version actualVersion;
            if (!Guid.TryParseExact(products[0], "B", out product) || product == Guid.Empty ||
                !TryInstallerVersion(versions[0], out actualVersion))
                return HelperUpgradeState.RegistrationIndeterminate;
            return product == expected && actualVersion.Equals(version)
                ? HelperUpgradeState.Clear : HelperUpgradeState.RegistrationMismatch;
        }

        private static bool TryInstallerVersion(string input, out Version version)
        {
            return Version.TryParse(input, out version) && version.Build >= 0 && version.Revision == -1 &&
                version.Major <= 255 && version.Minor <= 255 && version.Build <= 65535 &&
                string.Equals(input, version.ToString(3), StringComparison.Ordinal);
        }

        public static HelperUpgradeState ReadRegistration(string expectedProduct, string expectedVersion)
        {
            var machineProducts = new List<string>();
            var versions = new List<string>();
            // Enumerate the fixed upgrade family on one thread, then query the machine context only.
            for (uint index = 0; index < 128; index++)
            {
                var product = new StringBuilder(39);
                uint result = MsiEnumRelatedProductsW(HelperUpgradeCode, 0, index, product);
                if (result == NoMoreItems)
                    return InspectRegistration(machineProducts.ToArray(), versions.ToArray(), expectedProduct, expectedVersion);
                if (result != 0) return InstallationResult(result);
                string code = product.ToString();
                Guid id;
                if (!Guid.TryParseExact(code, "B", out id) || id == Guid.Empty)
                    return HelperUpgradeState.RegistrationIndeterminate;
                string state;
                result = ReadMachineProperty(code, "State", out state);
                if (result == UnknownProduct) continue; // Related product has no machine instance.
                if (result != 0) return InstallationResult(result);
                if (state == "1") return HelperUpgradeState.RegistrationMismatch; // Advertised only.
                if (state != "5") return HelperUpgradeState.RegistrationIndeterminate;
                string version;
                result = ReadMachineProperty(code, "VersionString", out version);
                if (result != 0) return InstallationResult(result);
                machineProducts.Add(code);
                versions.Add(version);
            }
            return HelperUpgradeState.RegistrationIndeterminate;
        }

        private static uint ReadMachineProperty(string product, string property, out string value)
        {
            var buffer = new StringBuilder(128);
            uint size = (uint)buffer.Capacity;
            uint result = MsiGetProductInfoExW(product, null, MachineContext, property, buffer, ref size);
            value = result == 0 ? buffer.ToString() : null;
            return result;
        }

        private static HelperUpgradeState InstallationResult(uint result)
        {
            return result == InstallAlreadyRunning ? HelperUpgradeState.InstallerBusy
                : HelperUpgradeState.RegistrationIndeterminate;
        }

        public static HelperUpgradeState ReadPendingOperations(string helperRoot)
        {
            SafeRegistryHandle key;
            const int keyQueryValue64 = 0x0101;
            int result = RegOpenKeyExW(new IntPtr(unchecked((int)0x80000002)), SessionManager, 0, keyQueryValue64, out key);
            using (key)
            {
                if (result != 0 || key.IsInvalid) return HelperUpgradeState.PendingIndeterminate;
                var local = new LocalQueuePaths(helperRoot);
                var primary = ReadPendingValue(key, "PendingFileRenameOperations", helperRoot, local);
                if (primary == HelperUpgradeState.PendingHelperOperation) return primary;
                var secondary = ReadPendingValue(key, "PendingFileRenameOperations2", helperRoot, local);
                return secondary == HelperUpgradeState.Clear ? primary : secondary;
            }
        }

        private static HelperUpgradeState ReadPendingValue(SafeRegistryHandle key, string name, string helperRoot, LocalQueuePaths local)
        {
            uint kind, size = 0;
            int result = RegQueryValueExW(key, name, IntPtr.Zero, out kind, null, ref size);
            if (result == FileNotFound) return HelperUpgradeState.Clear;
            if (result != 0 || kind != MultiString || size < 2 || size > MaxPendingBytes || (size & 1) != 0)
                return HelperUpgradeState.PendingIndeterminate;
            var data = new byte[size];
            result = RegQueryValueExW(key, name, IntPtr.Zero, out kind, data, ref size);
            if (result != 0 || kind != MultiString || size != data.Length)
                return HelperUpgradeState.PendingIndeterminate;
            return InspectPendingBuffer(data, helperRoot, local.Resolve);
        }

        public static HelperUpgradeState InspectPendingBuffer(byte[] data, string helperRoot)
        {
            return InspectPendingBuffer(data, helperRoot, null);
        }

        private static HelperUpgradeState InspectPendingBuffer(byte[] data, string helperRoot, Func<string, string> resolve)
        {
            var root = DosPath(helperRoot, false);
            if (root == null || data == null || data.Length < 2 || data.Length > MaxPendingBytes || (data.Length & 1) != 0)
                return HelperUpgradeState.PendingIndeterminate;
            string text;
            try { text = StrictUnicode.GetString(data); }
            catch (DecoderFallbackException) { return HelperUpgradeState.PendingIndeterminate; }
            if (!text.EndsWith("\0", StringComparison.Ordinal)) return HelperUpgradeState.PendingIndeterminate;
            if (text == "\0" || text == "\0\0") return HelperUpgradeState.Clear;

            var entries = text.Split(new[] { '\0' }, StringSplitOptions.None);
            int count = entries.Length - 1;
            // Keep each empty destination. Remove only an extra MULTI_SZ terminator after the pairs.
            if ((count & 1) != 0 && entries[count - 1].Length == 0) count--;
            if ((count & 1) != 0 || count > 4096) return HelperUpgradeState.PendingIndeterminate;
            for (int i = 0; i < count; i += 2)
                if (entries[i].Length == 0) return HelperUpgradeState.PendingIndeterminate;

            bool uncertain = false;
            for (int i = 0; i < count; i++)
            {
                bool destination = (i & 1) != 0;
                if (destination && entries[i].Length == 0) continue;
                string path = DosPath(entries[i], destination);
                // Windows can prefix a queued deletion source with a literal *1 or *2. Assign neither a meaning: beside an
                // empty destination, check only an exact DOS path inside the root's own drive. Other forms still hold.
                if (path == null && !destination && entries[i + 1].Length == 0 &&
                    (entries[i].StartsWith(@"*1\??\", StringComparison.Ordinal) ||
                     entries[i].StartsWith(@"*2\??\", StringComparison.Ordinal)))
                {
                    string marked = entries[i].Substring(6); // After the marker and \??\.
                    if (marked.Length > 3 && marked[0] == root[0] &&
                        string.Equals(DosPath(marked, false), marked, StringComparison.Ordinal)) path = marked;
                }
                if (path != null && Touches(path, root)) return HelperUpgradeState.PendingHelperOperation;
                if (path != null && resolve != null) path = resolve(path);
                if (path == null) uncertain = true;
                else if (Touches(path, root)) return HelperUpgradeState.PendingHelperOperation;
            }
            return uncertain ? HelperUpgradeState.PendingIndeterminate : HelperUpgradeState.Clear;
        }

        private static bool Touches(string path, string root)
        {
            path = path.TrimEnd('\\');
            root = root.TrimEnd('\\');
            return string.Equals(path, root, StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase) ||
                root.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase);
        }

        private static string DosPath(string path, bool destination)
        {
            if (string.IsNullOrEmpty(path)) return null;
            if (destination && path[0] == '!') path = path.Substring(1);
            foreach (string prefix in new[] { @"\??\", @"\\?\", @"\DosDevices\" })
            {
                if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                path = path.Substring(prefix.Length);
                break;
            }
            if (path.Length < 3 || path.Length >= 32767 || path[1] != ':' || path[2] != '\\' ||
                !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')))
                return null;
            path = path.Length > 3 && path[path.Length - 1] == '\\' ? path.Substring(0, path.Length - 1) : path;
            if (path.Length > 3)
            {
                foreach (string segment in path.Substring(3).Split('\\'))
                {
                    // Ambiguous namespaces, short names, traversal and streams cannot be proved unrelated.
                    if (segment.Length == 0 || segment.EndsWith(".", StringComparison.Ordinal) ||
                        segment.EndsWith(" ", StringComparison.Ordinal) || DosDevice.IsMatch(segment)) return null;
                    foreach (char character in segment)
                        if (char.IsControl(character) || "/:*?\"<>|~".IndexOf(character) >= 0) return null;
                }
            }
            return char.ToUpperInvariant(path[0]) + path.Substring(1);
        }

        private sealed class LocalQueuePaths
        {
            private readonly Dictionary<string, string> volumes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            private readonly string helperDrive;
            private readonly string helperVolume;

            public LocalQueuePaths(string root)
            {
                string path = DosPath(root, false);
                if (path == null) return;
                helperDrive = path.Substring(0, 2);
                helperVolume = Volume(helperDrive);
            }

            private string Volume(string drive)
            {
                string target;
                if (volumes.TryGetValue(drive, out target)) return target;
                var name = new StringBuilder(1024);
                if (QueryDosDeviceW(drive, name, (uint)name.Capacity) == 0)
                {
                    volumes[drive] = null;
                    return null;
                }
                // The first string is the current mapping; a SUBST, network or unfamiliar mapping is ambiguous.
                target = name.ToString().Split('\0')[0];
                volumes[drive] = LocalVolume.IsMatch(target) ? target : null;
                return volumes[drive];
            }

            public string Resolve(string path)
            {
                string mounted = Volume(path.Substring(0, 2));
                if (mounted == null || helperVolume == null) return null;
                if (string.Equals(mounted, helperVolume, StringComparison.OrdinalIgnoreCase))
                    path = helperDrive + path.Substring(2);
                // Read attributes only, and never walk through an existing reparse point.
                for (int end = 3; ; )
                {
                    uint attributes = GetFileAttributesW(path.Substring(0, end));
                    if (attributes == uint.MaxValue)
                    {
                        int error = Marshal.GetLastWin32Error();
                        return error == FileNotFound || error == PathNotFound ? path : null;
                    }
                    if ((attributes & (uint)FileAttributes.ReparsePoint) != 0) return null;
                    if (end == path.Length) return path;
                    int separator = path.IndexOf('\\', end == 3 ? end : end + 1);
                    end = separator < 0 ? path.Length : separator;
                }
            }
        }

        public static FileStream OpenExclusiveRead(string path)
        {
            // OPEN_EXISTING, GENERIC_READ, FileShare.None and OPEN_REPARSE_POINT.
            SafeFileHandle handle = CreateFileW(path, 0x80000000, 0, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try { return new FileStream(handle, FileAccess.Read); }
            catch { handle.Dispose(); throw; }
        }

        public static string FileIdentity(FileStream file)
        {
            FileId id;
            const int fileIdInfo = 18;
            if (!GetFileInformationByHandleEx(file.SafeFileHandle, fileIdInfo, out id, (uint)Marshal.SizeOf(typeof(FileId))))
                throw new IOException("The local file identity could not be checked.");
            return id.Volume.ToString("X16") + id.Low.ToString("X16") + id.High.ToString("X16");
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileId { public ulong Volume, Low, High; }

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeWaitHandle OpenMutexW(uint access, bool inheritHandle, string name);
        [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint MsiEnumRelatedProductsW(string upgradeCode, uint reserved, uint index, StringBuilder product);
        [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint MsiGetProductInfoExW(string product, string userSid, uint context, string property,
            StringBuilder value, ref uint characters);
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyExW(IntPtr key, string subKey, uint options, int access, out SafeRegistryHandle result);
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key, string value, IntPtr reserved, out uint kind,
            [Out] byte[] data, ref uint size);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDeviceW(string name, StringBuilder target, uint capacity);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string path);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition,
            uint flags, IntPtr template);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int fileInformationClass,
            out FileId information, uint size);
    }
}
