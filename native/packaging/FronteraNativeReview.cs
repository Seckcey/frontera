using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Frontera.Packaging
{
    public static class NativeReview
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateDirectory(string path, IntPtr securityAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(
            Microsoft.Win32.SafeHandles.SafeFileHandle handle, StringBuilder path, uint capacity, uint flags);

        public static void CreateNewDirectory(string path)
        {
            if (!CreateDirectory(path, IntPtr.Zero))
                throw new IOException("Could not create a new review directory. Windows error " + Marshal.GetLastWin32Error());
        }

        public static void RequireLocalFileIdentity(FileStream stream, string expectedPath)
        {
            var path = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandle(stream.SafeFileHandle, path, (uint)path.Capacity, 0);
            const string prefix = @"\\?\";
            var resolved = path.ToString();
            if (length == 0 || length >= path.Capacity || !resolved.StartsWith(prefix, StringComparison.Ordinal)
                || !string.Equals(resolved.Substring(prefix.Length), expectedPath, StringComparison.OrdinalIgnoreCase))
                throw new IOException("A payload file resolved outside its inspected path.");
        }

        public static FileStream OpenPublisherEvidenceFile(string path)
        {
            // Read only, share-read only, and open the final reparse point itself if present.
            var handle = CreateFile(path, 0x80000000, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            try
            {
                if (handle.IsInvalid) throw new IOException("Could not open the local signature input.");
                var stream = new FileStream(handle, FileAccess.Read);
                try { RequireLocalFileIdentity(stream, path); return stream; }
                catch { stream.Dispose(); throw; }
            }
            catch { handle.Dispose(); throw; }
        }

        private struct ImageLayout
        {
            internal long Checksum, SecurityDirectory, Certificate;
        }

        private enum ImageKind { Frontera, MilepostAgent, WestyDesktop, FronteraPeer }

        private struct Section
        {
            internal long VirtualAddress, VirtualSize, RawOffset, RawSize;
            internal uint Flags;
        }

        public static void RequireImage(FileStream stream, bool signed)
        {
            ReadImage(stream, signed, ImageKind.Frontera);
        }

        public static void RequireUnsignedAgentImage(FileStream stream)
        {
            ReadImage(stream, false, ImageKind.MilepostAgent);
        }

        public static void RequireUnsignedCompanionImage(FileStream stream)
        {
            ReadImage(stream, false, ImageKind.WestyDesktop);
        }

        public static void RequireEmbeddedUi(FileStream executable, FileStream index, FileStream script, FileStream style)
        {
            ReadImage(executable, false, ImageKind.Frontera, new[] { index, script, style });
        }

        public static void RequireConfiguredEmbeddedUi(FileStream executable, FileStream index, FileStream script, FileStream style)
        {
            ReadImage(executable, false, ImageKind.Frontera, new[] { index, script, style }, true);
        }

        public static void RequireSignedConfiguredEmbeddedUi(FileStream executable, FileStream index, FileStream script, FileStream style)
        {
            ReadImage(executable, true, ImageKind.Frontera, new[] { index, script, style }, true);
        }

        public static void RequireStaffPayload(FileStream executable, FileStream index, FileStream script,
            FileStream style, FileStream provider, bool signed)
        {
            using (var sha = SHA256.Create())
            {
                provider.Position = 0;
                try
                {
                    if (provider.Length != 4885392 || BitConverter.ToString(sha.ComputeHash(provider)).Replace("-", "") !=
                        "4F96977E9C67334742C683410B3A361258219F0D3084A5E0BC10FBA96CF23A0D")
                        throw new InvalidDataException("Expected the reviewed Bouncy Castle 2.7.0 net461 provider.");
                }
                finally { provider.Position = 0; }
            }
            ReadImage(executable, signed, ImageKind.Frontera, new[] { index, script, style }, true, true);
        }

        private static ImageLayout ReadImage(FileStream stream, bool signed, ImageKind image,
            FileStream[] ui = null, bool requireAvailability = false, bool staff = false)
        {
            bool agent = image == ImageKind.MilepostAgent;
            bool companion = image == ImageKind.WestyDesktop;
            bool managed = agent || companion;
            int directories = agent ? 96 : 112;
            int requiredDirectories = managed ? 15 : 5;
            try
            {
                using (var reader = new BinaryReader(stream, Encoding.UTF8, true))
                {
                    stream.Position = 0;
                    long length = stream.Length;
                    Require(length >= 64 && reader.ReadUInt16() == 0x5a4d, image);
                    stream.Position = 0x3c;
                    long header = reader.ReadUInt32();
                    Require(header >= 64 && header <= length - 24, image);
                    stream.Position = header;
                    Require(reader.ReadUInt32() == 0x00004550 && reader.ReadUInt16() == (agent ? 0x014c : 0x8664), image);
                    int sections = reader.ReadUInt16();
                    Require(sections >= 1 && sections <= 96, image);
                    stream.Position = header + 20;
                    int optionalLength = reader.ReadUInt16();
                    int characteristics = reader.ReadUInt16();
                    long optional = header + 24;
                    long sectionTable = optional + optionalLength;
                    Require((characteristics & 0x2002) == 0x0002 && optionalLength >= directories + 8 * requiredDirectories
                        && sectionTable + 40L * sections <= length && reader.ReadUInt16() == (agent ? 0x010b : 0x020b), image);

                    stream.Position = optional + 16;
                    long entry = reader.ReadUInt32();
                    stream.Position = optional + 60;
                    long headers = reader.ReadUInt32();
                    stream.Position = optional + 68;
                    Require((entry != 0 || companion) && headers >= sectionTable + 40L * sections && headers <= length
                        && reader.ReadUInt16() == (agent || image == ImageKind.FronteraPeer ? 3 : 2), image);
                    stream.Position = optional + directories - 4;
                    uint directoryCount = reader.ReadUInt32();
                    Require(directoryCount >= requiredDirectories, image);
                    long securityDirectory = optional + directories + 4 * 8;
                    stream.Position = securityDirectory; // Directory 4 carries a file offset in both image formats.
                    long certificate = reader.ReadUInt32();
                    long certificateLength = reader.ReadUInt32();
                    if (signed)
                    {
                        Require(certificate >= headers && certificate % 8 == 0 && certificateLength >= 8
                            && certificate + certificateLength == length, image);
                        stream.Position = certificate;
                        long recordLength = reader.ReadUInt32();
                        Require(recordLength >= 8 && ((recordLength + 7) & ~7L) == certificateLength
                            && reader.ReadUInt16() == 0x0200 && reader.ReadUInt16() == 0x0002, image);
                    }
                    else Require(certificate == 0 && certificateLength == 0, image);

                    var mappedSections = managed || ui != null ? new Section[sections] : null;
                    bool executableEntry = false;
                    for (int index = 0; index < sections; index++)
                    {
                        stream.Position = sectionTable + 40L * index + 8;
                        long virtualSize = reader.ReadUInt32();
                        long address = reader.ReadUInt32();
                        long rawSize = reader.ReadUInt32();
                        long raw = reader.ReadUInt32();
                        stream.Position = sectionTable + 40L * index + 36;
                        uint flags = reader.ReadUInt32();
                        if (rawSize != 0)
                            Require(raw >= headers && raw + rawSize <= (signed ? certificate : length), image);
                        if (mappedSections != null)
                            mappedSections[index] = new Section
                            {
                                VirtualAddress = address, VirtualSize = virtualSize, RawOffset = raw, RawSize = rawSize,
                                Flags = flags,
                            };
                        if ((flags & 0x20000000) != 0 && entry >= address && entry - address < rawSize
                            && (virtualSize == 0 || entry - address < virtualSize))
                            executableEntry = true;
                    }
                    // The x64 IL-only Companion can have no native entry point.
                    Require(executableEntry || (companion && entry == 0), image);
                    if (directoryCount >= 15)
                    {
                        Require(optionalLength >= directories + 15 * 8, image);
                        stream.Position = optional + directories + 14 * 8;
                        long clrRva = reader.ReadUInt32();
                        long clrSize = reader.ReadUInt32();
                        if (managed) RequireManagedImage(reader, mappedSections, clrRva, clrSize, image);
                        else Require(clrRva == 0 && clrSize == 0, image);
                    }
                    if (ui != null)
                    {
                        stream.Position = optional + 32;
                        long alignment = reader.ReadUInt32();
                        stream.Position = optional + 56;
                        long imageSize = reader.ReadUInt32();
                        stream.Position = optional + directories + 2 * 8;
                        long resourceRva = reader.ReadUInt32();
                        long resourceSize = reader.ReadUInt32();
                        long resourceFile = ResolveResourceRegion(mappedSections, resourceRva, resourceSize, alignment, imageSize, headers);
                        new UiResourceTable(reader, resourceFile, resourceRva, resourceSize).RequireMatch(ui, requireAvailability, staff);
                    }
                    return new ImageLayout
                    {
                        Checksum = optional + 64,
                        SecurityDirectory = securityDirectory,
                        Certificate = certificate,
                    };
                }
            }
            finally { stream.Position = 0; }
        }

        private static void RequireResource(bool condition)
        {
            if (!condition)
                throw new InvalidDataException("Expected an unambiguous read-only embedded Frontera UI resource bundle.");
        }

        private static long ResolveResourceRegion(Section[] sections, long rva, long size, long alignment, long imageSize, long headers)
        {
            RequireResource(rva != 0 && rva % 4 == 0 && size >= 16 && rva + size <= imageSize
                && alignment >= 4096 && (alignment & (alignment - 1)) == 0);
            long position = -1;
            int owner = -1;
            for (int index = 0; index < sections.Length; index++)
            {
                var section = sections[index];
                long mappedSize = (Math.Max(section.VirtualSize, section.RawSize) + alignment - 1) & ~(alignment - 1);
                if (mappedSize == 0) continue;
                RequireResource(section.VirtualAddress % alignment == 0);
                long offset = rva - section.VirtualAddress;
                if (offset >= mappedSize || offset + size <= 0) continue;
                RequireResource(owner == -1 && section.VirtualAddress >= headers && offset >= 0 && size <= section.VirtualSize - offset
                    && size <= section.RawSize - offset && (section.Flags & 0xe0000000) == 0x40000000);
                owner = index;
                position = section.RawOffset + offset;
            }
            RequireResource(owner != -1);
            for (int index = 0; index < sections.Length; index++)
            {
                var section = sections[index];
                RequireResource(index == owner || section.RawSize == 0 || section.RawOffset >= position + size
                    || section.RawOffset + section.RawSize <= position);
            }
            return position;
        }

        private sealed class UiResourceTable
        {
            private const uint DirectoryFlag = 0x80000000;
            private const int AssetLimit = 1024 * 1024;
            private readonly BinaryReader reader;
            private readonly long file, rva, size;
            private readonly List<KeyValuePair<long, long>> spans = new List<KeyValuePair<long, long>>();

            internal UiResourceTable(BinaryReader reader, long file, long rva, long size)
            {
                this.reader = reader;
                this.file = file;
                this.rva = rva;
                this.size = size;
            }

            private void Bound(long offset, long length)
            {
                RequireResource(offset >= 0 && length <= size - offset);
            }

            private void Claim(long offset, long length)
            {
                Bound(offset, length);
                foreach (var span in spans)
                    RequireResource(offset >= span.Value || offset + length <= span.Key);
                spans.Add(new KeyValuePair<long, long>(offset, offset + length));
            }

            private uint[] Directory(uint offset, bool branches, params uint[] ids)
            {
                Bound(offset, 16);
                reader.BaseStream.Position = file + offset;
                RequireResource(reader.ReadUInt32() == 0); // Reserved characteristics.
                reader.BaseStream.Position += 8;
                int named = reader.ReadUInt16();
                int count = reader.ReadUInt16();
                if (!branches) RequireResource(named == 0 && count == 1);
                Claim(offset, 16L + 8L * (named + count));
                var found = new uint[ids.Length];
                uint previous = 0;
                for (int index = 0; index < named + count; index++)
                {
                    uint name = reader.ReadUInt32();
                    uint child = reader.ReadUInt32();
                    RequireResource(((child & DirectoryFlag) != 0) == branches);
                    child &= ~DirectoryFlag;
                    RequireResource(child != 0 && child % 4 == 0);
                    Bound(child, 16);
                    if (index < named)
                    {
                        RequireResource((name & DirectoryFlag) != 0);
                        long nameOffset = name & ~DirectoryFlag;
                        RequireResource(nameOffset % 2 == 0);
                        Bound(nameOffset, 2);
                        long next = reader.BaseStream.Position;
                        reader.BaseStream.Position = file + nameOffset;
                        Bound(nameOffset, 2L + 2L * reader.ReadUInt16());
                        reader.BaseStream.Position = next;
                        continue;
                    }
                    RequireResource(name <= ushort.MaxValue && (index == named || name > previous));
                    previous = name;
                    for (int target = 0; target < ids.Length; target++)
                        if (name == ids[target]) found[target] = child;
                }
                foreach (uint child in found) RequireResource(child != 0);
                return found;
            }

            internal void RequireMatch(FileStream[] ui, bool requireAvailability, bool staff)
            {
                uint rcdata = Directory(0, true, 10)[0];
                uint[] entries = staff ? Directory(rcdata, true, 201, 202, 203, 42002, 42003, 42004) : requireAvailability
                    ? Directory(rcdata, true, 201, 202, 203, 204)
                    : Directory(rcdata, true, 201, 202, 203);
                var embedded = new byte[32768];
                var sidecar = new byte[32768];
                for (int index = 0; index < ui.Length; index++)
                {
                    int length = SeekPayload(entries[index]);
                    if (ui[index].Length != length)
                        throw new InvalidDataException("The embedded Frontera UI differs from its locked sidecar.");
                    try
                    {
                        ui[index].Position = 0;
                        if (!EqualBytes((FileStream)reader.BaseStream, ui[index], length, embedded, sidecar))
                            throw new InvalidDataException("The embedded Frontera UI differs from its locked sidecar.");
                    }
                    finally { ui[index].Position = 0; }
                }
                if (requireAvailability)
                {
                    var marker = Encoding.ASCII.GetBytes(staff ? "FRONTERA-TUNNEL-2 STAFF-MEDIA 1" : "FRONTERA-AVAILABLE-1");
                    int length = SeekPayload(entries[3]);
                    if (length != marker.Length || !marker.SequenceEqual(reader.ReadBytes(length)))
                        throw new InvalidDataException(staff ? "Staff media marker differs." :
                            "The embedded Frontera availability marker differs from FRONTERA-AVAILABLE-1.");
                    if (staff)
                    {
                        // Bind the production viewer and relay origins as well as the embedded script.
                        RequireStaffResource(entries[4], 768, "276ECE3EA96F44342F2D844FB5D60E45F26EA41BBD4E83EA2076FEC2312B3574");
                        RequireStaffResource(entries[5], 595034, "FD18E6C560A7AAF3CA054B2D3CAF6A202FA835D5B70A1C3429FFFD620854091A");
                    }
                }
            }

            private void RequireStaffResource(uint entry, int limit, string digest)
            {
                int length = SeekPayload(entry);
                RequireResource(length <= limit);
                using (var sha = SHA256.Create())
                    RequireResource(BitConverter.ToString(sha.ComputeHash(reader.ReadBytes(length))).Replace("-", "") == digest);
            }

            private int SeekPayload(uint entry)
            {
                uint dataEntry = Directory(entry, false, 0)[0];
                Claim(dataEntry, 16);
                reader.BaseStream.Position = file + dataEntry;
                long data = reader.ReadUInt32() - rva;
                int length = reader.ReadInt32();
                reader.BaseStream.Position += 4; // Resource code page does not change the bytes.
                RequireResource(reader.ReadUInt32() == 0 && length > 0 && length <= AssetLimit);
                Claim(data, length);
                reader.BaseStream.Position = file + data;
                return length;
            }
        }

        private static long ResolveRva(Section[] sections, long rva, long size, ImageKind kind)
        {
            long position = -1;
            foreach (var section in sections)
            {
                long offset = rva - section.VirtualAddress;
                if (offset < 0 || size > section.RawSize - offset
                    || (section.VirtualSize != 0 && size > section.VirtualSize - offset))
                    continue;
                Require(position == -1, kind);
                position = section.RawOffset + offset;
            }
            Require(position != -1, kind);
            return position;
        }

        private static void RequireManagedImage(BinaryReader reader, Section[] sections, long clrRva, long clrSize, ImageKind kind)
        {
            Require(clrRva != 0 && clrSize >= 72, kind);
            var stream = reader.BaseStream;
            stream.Position = ResolveRva(sections, clrRva, clrSize, kind);
            long headerSize = reader.ReadUInt32();
            Require(headerSize >= 72 && headerSize <= clrSize, kind);
            stream.Position += 4; // CLR major and minor version.
            long metadataRva = reader.ReadUInt32();
            long metadataSize = reader.ReadUInt32();
            uint flags = reader.ReadUInt32();
            uint managedEntry = reader.ReadUInt32();
            Require((flags & 0x11) == 0x01 && (managedEntry & 0xff000000) == 0x06000000
                && (managedEntry & 0xffffff) != 0 && metadataRva != 0 && metadataSize >= 16, kind);
            if (kind == ImageKind.WestyDesktop) Require((flags & 0x20002) == 0, kind);
            stream.Position = ResolveRva(sections, metadataRva, metadataSize, kind);
            Require(reader.ReadUInt32() == 0x424a5342, kind); // Managed metadata signature "BSJB".
        }

        private static void Require(bool condition, ImageKind image)
        {
            if (!condition)
                throw new InvalidDataException(image == ImageKind.MilepostAgent
                    ? "Expected a valid PE32 i386 console managed Milepost agent with the required embedded signature state."
                    : image == ImageKind.WestyDesktop
                        ? "Expected a valid PE32+ x64 Windows GUI managed WestyDesktop with the required embedded signature state."
                    : image == ImageKind.FronteraPeer
                        ? "Expected a valid x64 console PE image for the native Frontera media peer with the required embedded signature state."
                        : "Expected a valid x64 Windows GUI PE image for the native Frontera helper with the required embedded signature state.");
        }

        public static void RequireSigningOnlyChanges(FileStream reviewed, FileStream signed)
        {
            RequireSigningOnlyChanges(reviewed, signed, ImageKind.Frontera);
        }

        public static void RequireAgentSigningOnlyChanges(FileStream reviewed, FileStream signed)
        {
            RequireSigningOnlyChanges(reviewed, signed, ImageKind.MilepostAgent);
        }

        public static void RequireCompanionSigningOnlyChanges(FileStream reviewed, FileStream signed)
        {
            RequireSigningOnlyChanges(reviewed, signed, ImageKind.WestyDesktop);
        }

        public static void RequirePeerSigningOnlyChanges(FileStream reviewed, FileStream signed)
        {
            RequireSigningOnlyChanges(reviewed, signed, ImageKind.FronteraPeer);
        }

        private static void RequireSigningOnlyChanges(FileStream reviewed, FileStream signed, ImageKind image)
        {
            var before = ReadImage(reviewed, false, image);
            var after = ReadImage(signed, true, image);
            long alignedLength = (reviewed.Length + 7) & ~7L;
            if (after.Checksum != before.Checksum || after.SecurityDirectory != before.SecurityDirectory
                || after.Certificate != alignedLength)
                throw new InvalidDataException("The signed image layout does not match the reviewed executable.");

            try
            {
                var reviewedBytes = new byte[32768];
                var signedBytes = new byte[32768];
                CompareRange(reviewed, signed, 0, before.Checksum, reviewedBytes, signedBytes);
                CompareRange(reviewed, signed, before.Checksum + 4, before.SecurityDirectory, reviewedBytes, signedBytes);
                CompareRange(reviewed, signed, before.SecurityDirectory + 8, reviewed.Length, reviewedBytes, signedBytes);
                signed.Position = reviewed.Length;
                for (long position = reviewed.Length; position < alignedLength; position++)
                {
                    if (signed.ReadByte() != 0)
                        throw new InvalidDataException("The signing alignment padding must contain only zero bytes.");
                }
            }
            finally
            {
                reviewed.Position = 0;
                signed.Position = 0;
            }
        }

        private static void CompareRange(FileStream reviewed, FileStream signed, long start, long end,
            byte[] reviewedBytes, byte[] signedBytes)
        {
            reviewed.Position = signed.Position = start;
            if (!EqualBytes(reviewed, signed, end - start, reviewedBytes, signedBytes))
                throw new InvalidDataException("A signed executable byte differs outside the allowed signing fields.");
        }

        private static bool EqualBytes(FileStream first, FileStream second, long remaining, byte[] firstBytes, byte[] secondBytes)
        {
            while (remaining > 0)
            {
                int count = (int)Math.Min(remaining, firstBytes.Length);
                ReadExactly(first, firstBytes, count);
                ReadExactly(second, secondBytes, count);
                for (int index = 0; index < count; index++)
                {
                    if (firstBytes[index] != secondBytes[index]) return false;
                }
                remaining -= count;
            }
            return true;
        }

        private static void ReadExactly(FileStream stream, byte[] buffer, int count)
        {
            for (int offset = 0; offset < count;)
            {
                int read = stream.Read(buffer, offset, count - offset);
                if (read == 0) throw new EndOfStreamException();
                offset += read;
            }
        }

        private const uint Verify = 1, Close = 2;
        private const uint RevocationExcludeRoot = 0x80, CacheOnly = 0x1000, DisableWeakHashes = 0x2000;
        private const uint TimestampSigner = 0x10;
        private const uint CertificateRevoked = 0x00000004;
        private const uint MissingEvidence = 0x00000040 | 0x01000000; // REVOCATION_STATUS_UNKNOWN | OFFLINE_REVOCATION
        private const uint CryptRevoked = 0x80092010, CertRevoked = 0x800b010c;
        private const uint NoRevocationCheck = 0x80092012, RevocationOffline = 0x80092013;

        public sealed class SignatureEvidence
        {
            private readonly byte[] publisherLeafDer;

            internal SignatureEvidence(string timestampUtc, byte[] publisherLeafDer)
            {
                TimestampUtc = timestampUtc;
                this.publisherLeafDer = (byte[])publisherLeafDer.Clone();
                using (var sha = SHA256.Create())
                    PublisherLeafDerSha256 = BitConverter.ToString(sha.ComputeHash(this.publisherLeafDer)).Replace("-", "").ToLowerInvariant();
            }

            public string TimestampUtc { get; private set; }
            public string PublisherLeafDerSha256 { get; private set; }

            internal bool MatchesLeaf(SignatureEvidence other)
            {
                return other != null && publisherLeafDer.SequenceEqual(other.publisherLeafDer);
            }
        }

        public enum PublisherEvidenceOutcome
        {
            VerifiedOffline,
            VerifiedAfterRefresh,
            MissingRevocationEvidence,
            SignedPinMismatch,
            PublisherPinMismatch,
            SignatureRejected,
            RefreshFailed
        }

        private sealed class SignatureInspection
        {
            internal SignatureEvidence Evidence;
            internal DateTime VerificationTime;
            internal byte[] PublisherToRefresh, TimestampToRefresh;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustFile
        {
            internal uint Size;
            [MarshalAs(UnmanagedType.LPWStr)]
            internal string Path;
            internal IntPtr Handle, KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData
        {
            internal uint Size;
            internal IntPtr Policy, Sip;
            internal uint UI, Revocation, Choice;
            internal IntPtr File;
            internal uint Action;
            internal IntPtr State, Url;
            internal uint Flags, Context;
            internal IntPtr SignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Signer
        {
            internal uint Size, TimeLow, TimeHigh, CertificateCount;
            internal IntPtr Certificates;
            internal uint Type;
            internal IntPtr Info;
            internal uint Error, CounterSignerCount;
            internal IntPtr CounterSigners, Chain;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProviderCertificate
        {
            internal uint Size;
            internal IntPtr Context;
        }

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(
            IntPtr provider, uint signer, [MarshalAs(UnmanagedType.Bool)] bool counter, uint counterIndex);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);

        public static string VerifySignatureOffline(FileStream stream, string path)
        {
            return VerifySignatureEvidenceOffline(stream, path).TimestampUtc;
        }

        public static SignatureEvidence VerifySignatureEvidenceOffline(FileStream stream, string path)
        {
            return InspectSignatureOffline(stream, path, false).Evidence;
        }

        public static PublisherEvidenceOutcome UpdatePublisherEvidence(FileStream stream, string path,
            string expectedSignedSha256, string expectedPublisherLeafDerSha256, bool refresh)
        {
            if (!MatchesSignedFilePin(stream, path, expectedSignedSha256))
                return PublisherEvidenceOutcome.SignedPinMismatch;

            SignatureInspection inspection;
            try { inspection = InspectSignatureOffline(stream, path, true); }
            catch (InvalidDataException) { return PublisherEvidenceOutcome.SignatureRejected; }
            catch (CryptographicException) { return PublisherEvidenceOutcome.SignatureRejected; }
            catch (ArgumentException) { return PublisherEvidenceOutcome.SignatureRejected; }

            if (!string.Equals(inspection.Evidence.PublisherLeafDerSha256, expectedPublisherLeafDerSha256,
                StringComparison.OrdinalIgnoreCase))
                return PublisherEvidenceOutcome.PublisherPinMismatch;
            if (inspection.PublisherToRefresh == null && inspection.TimestampToRefresh == null)
                return MatchesSignedFilePin(stream, path, expectedSignedSha256)
                    ? PublisherEvidenceOutcome.VerifiedOffline : PublisherEvidenceOutcome.SignedPinMismatch;
            if (!refresh) return PublisherEvidenceOutcome.MissingRevocationEvidence;

            try
            {
                if (!RefreshSignerRevocation(inspection.PublisherToRefresh, inspection.VerificationTime) ||
                    !RefreshSignerRevocation(inspection.TimestampToRefresh, inspection.VerificationTime))
                    return PublisherEvidenceOutcome.RefreshFailed;
                var verified = VerifySignatureEvidenceOffline(stream, path);
                return inspection.Evidence.MatchesLeaf(verified) && MatchesSignedFilePin(stream, path, expectedSignedSha256)
                    ? PublisherEvidenceOutcome.VerifiedAfterRefresh : PublisherEvidenceOutcome.RefreshFailed;
            }
            catch (InvalidDataException) { return PublisherEvidenceOutcome.RefreshFailed; }
            catch (IOException) { return PublisherEvidenceOutcome.RefreshFailed; }
            catch (CryptographicException) { return PublisherEvidenceOutcome.RefreshFailed; }
            catch (ArgumentException) { return PublisherEvidenceOutcome.RefreshFailed; }
        }

        private static bool MatchesSignedFilePin(FileStream stream, string path, string expected)
        {
            RequireLocalFileIdentity(stream, path);
            using (var sha = SHA256.Create())
            {
                stream.Position = 0;
                try
                {
                    string actual = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
                    return string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase);
                }
                finally { stream.Position = 0; }
            }
        }

        private static bool RefreshSignerRevocation(byte[] leafDer, DateTime verificationTime)
        {
            if (leafDer == null) return true;
            using (var leaf = new X509Certificate2(leafDer))
            using (var chain = new X509Chain())
            {
                chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                chain.ChainPolicy.VerificationTime = verificationTime;
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                return chain.Build(leaf);
            }
        }

        private static SignatureInspection InspectSignatureOffline(FileStream stream, string path, bool classifyRevocationGap)
        {
            var trustFile = new TrustFile
            {
                Size = (uint)Marshal.SizeOf(typeof(TrustFile)), Path = path,
                Handle = stream.SafeFileHandle.DangerousGetHandle(),
            };
            var pointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
            Marshal.StructureToPtr(trustFile, pointer, false);
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            var trust = new TrustData
            {
                Size = (uint)Marshal.SizeOf(typeof(TrustData)), UI = 2, Revocation = 1, Choice = 1,
                File = pointer, Action = Verify, Flags = RevocationExcludeRoot | CacheOnly | DisableWeakHashes,
            };
            try
            {
                int status = WinVerifyTrust(new IntPtr(-1), ref action, ref trust);
                if (status != 0 || trust.State == IntPtr.Zero)
                    throw new InvalidDataException("Offline Authenticode verification failed (0x" + status.ToString("X8") + ").");
                IntPtr provider = WTHelperProvDataFromStateData(trust.State);
                if (provider == IntPtr.Zero) throw new InvalidDataException("No verified Authenticode provider result.");
                IntPtr primary = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                bool publisherGap = false, timestampGap = false;
                var signer = classifyRevocationGap
                    ? InspectSignerChain(primary, "publisher", true, out publisherGap)
                    : RequireTrustedSigner(primary, "publisher");
                if (signer.CounterSignerCount != 1)
                    throw new InvalidDataException("A single trusted Authenticode timestamp is required.");
                IntPtr counter = WTHelperGetProvSignerFromChain(provider, 0, true, 0);
                var timestamp = classifyRevocationGap
                    ? InspectSignerChain(counter, "timestamp", true, out timestampGap)
                    : RequireTrustedSigner(counter, "timestamp");
                if ((timestamp.Type & TimestampSigner) == 0)
                    throw new InvalidDataException("The verified counter-signer is not a timestamp signer.");

                byte[] publisherLeaf;
                using (var leaf = ReadSignerCertificate(primary, "publisher"))
                {
                    if (!string.Equals(leaf.GetNameInfo(X509NameType.SimpleName, false), "8 West Ventures, LLC", StringComparison.Ordinal))
                        throw new InvalidDataException("The verified publisher is not 8 West Ventures, LLC.");
                    publisherLeaf = leaf.RawData;
                }

                long fileTime = (long)((ulong)signer.TimeHigh << 32 | signer.TimeLow);
                if (fileTime <= 0) throw new InvalidDataException("The verified Authenticode timestamp is invalid.");
                var verifiedTime = DateTime.FromFileTimeUtc(fileTime);
                if (verifiedTime > DateTime.UtcNow)
                    throw new InvalidDataException("The verified Authenticode timestamp is invalid.");
                var inspection = new SignatureInspection
                {
                    Evidence = new SignatureEvidence(
                        verifiedTime.ToString("o", System.Globalization.CultureInfo.InvariantCulture), publisherLeaf),
                    VerificationTime = verifiedTime,
                    PublisherToRefresh = publisherGap ? publisherLeaf : null
                };
                if (timestampGap)
                    using (var leaf = ReadSignerCertificate(counter, "timestamp"))
                        inspection.TimestampToRefresh = leaf.RawData;
                return inspection;
            }
            finally
            {
                if (trust.State != IntPtr.Zero)
                {
                    trust.Action = Close;
                    WinVerifyTrust(new IntPtr(-1), ref action, ref trust);
                }
                Marshal.DestroyStructure(pointer, typeof(TrustFile));
                Marshal.FreeHGlobal(pointer);
                GC.KeepAlive(stream);
            }
        }

        private static X509Certificate2 ReadSignerCertificate(IntPtr signer, string role)
        {
            IntPtr pointer = WTHelperGetProvCertFromChain(signer, 0);
            if (pointer != IntPtr.Zero && Marshal.ReadInt32(pointer) >= Marshal.SizeOf(typeof(ProviderCertificate)))
            {
                var certificate = Marshal.PtrToStructure<ProviderCertificate>(pointer);
                if (certificate.Context != IntPtr.Zero)
                    return new X509Certificate2(certificate.Context);
            }
            throw new InvalidDataException("No verified " + role + " certificate.");
        }

        public static void RequireSamePublisherLeaf(SignatureEvidence helper, SignatureEvidence agent)
        {
            if (helper == null || !helper.MatchesLeaf(agent))
                throw new InvalidDataException("The executable pair must have the same verified publisher leaf certificate.");
        }

        public static void RequireSamePublisherLeaf(SignatureEvidence helper, SignatureEvidence agent, SignatureEvidence companion)
        {
            RequireSamePublisherLeaf(helper, agent);
            if (!helper.MatchesLeaf(companion))
                throw new InvalidDataException("WestyDesktop must have the same verified publisher leaf certificate as Frontera and Milepost.");
        }

        private static Signer RequireTrustedSigner(IntPtr pointer, string role)
        {
            bool ignored;
            return InspectSignerChain(pointer, role, false, out ignored);
        }

        private static Signer InspectSignerChain(IntPtr pointer, string role, bool classifyRevocationGap, out bool revocationGap)
        {
            revocationGap = false;
            if (pointer == IntPtr.Zero || Marshal.ReadInt32(pointer) < Marshal.SizeOf(typeof(Signer)))
                throw new InvalidDataException("No verified Authenticode " + role + " signer.");
            var signer = Marshal.PtrToStructure<Signer>(pointer);
            // CERT_CHAIN_CONTEXT starts with cbSize followed by the CERT_TRUST_STATUS error DWORD.
            uint? chainError = signer.Chain != IntPtr.Zero && Marshal.ReadInt32(signer.Chain) >= 12
                ? unchecked((uint?)Marshal.ReadInt32(signer.Chain, 4))
                : null;
            uint flags = chainError.GetValueOrDefault();
            if ((flags & CertificateRevoked) != 0 || signer.Error == CryptRevoked || signer.Error == CertRevoked)
                throw SignerFailure(role, "a certificate is revoked", chainError, signer.Error);
            if (signer.CertificateCount == 0 || !chainError.HasValue)
                throw SignerFailure(role, "no verified certificate chain is available", chainError, signer.Error);
            if (signer.Error != 0 || flags != 0)
            {
                revocationGap = IsOfflineRevocationGap(flags, signer.Error);
                if (!revocationGap || !classifyRevocationGap)
                {
                    string reason = revocationGap ? "missing offline revocation evidence" : "certificate chain verification failed";
                    throw SignerFailure(role, reason, chainError, signer.Error);
                }
            }
            return signer;
        }

        private static bool IsOfflineRevocationGap(uint flags, uint signerError)
        {
            return (flags != 0 || signerError != 0) && (flags & ~MissingEvidence) == 0 &&
                (signerError == 0 || signerError == NoRevocationCheck || signerError == RevocationOffline);
        }

        private static InvalidDataException SignerFailure(string role, string reason, uint? chainError, uint signerError)
        {
            string chain = chainError.HasValue ? "chain error 0x" + chainError.Value.ToString("X8") : "chain unavailable";
            return new InvalidDataException("The Authenticode " + role + " failed offline verification: " + reason
                + " (" + chain + ", signer error 0x" + signerError.ToString("X8") + ").");
        }
    }
}
