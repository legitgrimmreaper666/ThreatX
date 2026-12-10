// MOTW - Mark-of-the-Web viewer for Windows
// Written in C# 5 so it compiles with the csc.exe that ships with Windows (.NET Framework 4.x).
// Build: run build.cmd. Install context menu: run install.cmd (or "MOTW.exe --register").

using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

[assembly: AssemblyTitle("MOTW")]
[assembly: AssemblyProduct("MOTW - Mark of the Web viewer")]
// Version attributes are generated into Version.g.cs by build.cmd from msix\package-identity.json.

namespace Motw
{
    // ------------------------------------------------------------------ Win32
    static class Native
    {
        public const uint GENERIC_READ = 0x80000000;
        public const uint FILE_SHARE_ALL = 0x00000007; // read | write | delete
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const int ERROR_HANDLE_EOF = 38;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WIN32_FIND_STREAM_DATA
        {
            public long StreamSize;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
            public string cStreamName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr FindFirstStreamW(string fileName, int infoLevel,
            out WIN32_FIND_STREAM_DATA data, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindNextStreamW(IntPtr handle, out WIN32_FIND_STREAM_DATA data);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindClose(IntPtr handle);

        public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        // Prefix long paths so the Win32 calls accept them.
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern int GetCurrentPackageFullName(ref int length, StringBuilder name);

        static int packaged = -1;
        // True when running as the installed MSIX/Store package.
        public static bool IsPackaged()
        {
            if (packaged < 0)
            {
                try
                {
                    int len = 0;
                    int r = GetCurrentPackageFullName(ref len, null);
                    packaged = (r == 0 || r == 122) ? 1 : 0;   // 122 = buffer too small: has a package; 15700 = none
                }
                catch { packaged = 0; }
            }
            return packaged == 1;
        }

        public static string Long(string path)
        {
            if (path.Length < 250 || path.StartsWith(@"\\?\")) return path;
            if (path.StartsWith(@"\\")) return @"\\?\UNC\" + path.Substring(2);
            return @"\\?\" + path;
        }
    }

    // ------------------------------------------------------------ MOTW model
    class MotwInfo
    {
        public string Path;
        public bool HasMotw;
        public int ZoneId = -1;            // -1 = not present / unparsable
        public string Raw;                 // raw Zone.Identifier text
        public List<KeyValuePair<string, string>> Fields = new List<KeyValuePair<string, string>>();
        public string Error;

        public string Get(string key)
        {
            foreach (KeyValuePair<string, string> kv in Fields)
                if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase)) return kv.Value;
            return null;
        }
    }

    static class MotwReader
    {
        public static string ZoneName(int zone)
        {
            switch (zone)
            {
                case 0: return "Local Machine";
                case 1: return "Local Intranet";
                case 2: return "Trusted Sites";
                case 3: return "Internet";
                case 4: return "Restricted Sites";
                default: return zone < 0 ? "Unknown" : "Custom zone";
            }
        }

        public static string ZoneShort(MotwInfo info)
        {
            if (info.Error != null) return "error";
            if (!info.HasMotw) return "";
            if (info.ZoneId < 0) return "MOTW (no zone)";
            return info.ZoneId + " - " + ZoneName(info.ZoneId);
        }

        public static MotwInfo Read(string path)
        {
            MotwInfo info = new MotwInfo();
            info.Path = path;
            bool isDir = Directory.Exists(path);
            SafeFileHandle h = Native.CreateFileW(Native.Long(path) + ":Zone.Identifier:$DATA",
                Native.GENERIC_READ, Native.FILE_SHARE_ALL, IntPtr.Zero, Native.OPEN_EXISTING,
                isDir ? Native.FILE_FLAG_BACKUP_SEMANTICS : 0, IntPtr.Zero);
            if (h.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                h.Dispose();
                // 2 = file not found (no stream), 3 = path not found, 123 = bad name (non-NTFS etc.)
                if (err != 2 && err != 3 && err != 123 && err != 1)
                    info.Error = new System.ComponentModel.Win32Exception(err).Message;
                return info;
            }
            try
            {
                using (FileStream fs = new FileStream(h, FileAccess.Read))
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true))
                {
                    info.Raw = sr.ReadToEnd();
                }
            }
            catch (Exception ex)
            {
                info.Error = ex.Message;
                return info;
            }

            info.HasMotw = true;
            foreach (string rawLine in info.Raw.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.Trim().Trim('\0');
                if (line.Length == 0 || line.StartsWith("[") || line.StartsWith(";")) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim();
                string val = line.Substring(eq + 1).Trim();
                info.Fields.Add(new KeyValuePair<string, string>(key, val));
                int z;
                if (key.Equals("ZoneId", StringComparison.OrdinalIgnoreCase) && int.TryParse(val, out z))
                    info.ZoneId = z;
            }
            return info;
        }

        public static List<KeyValuePair<string, long>> Streams(string path)
        {
            List<KeyValuePair<string, long>> list = new List<KeyValuePair<string, long>>();
            Native.WIN32_FIND_STREAM_DATA d;
            IntPtr h = Native.FindFirstStreamW(Native.Long(path), 0, out d, 0);
            if (h == Native.INVALID_HANDLE_VALUE) return list;
            try
            {
                do { list.Add(new KeyValuePair<string, long>(d.cStreamName, d.StreamSize)); }
                while (Native.FindNextStreamW(h, out d));
            }
            finally { Native.FindClose(h); }
            return list;
        }

        public static string Size(long bytes)
        {
            string[] u = { "bytes", "KB", "MB", "GB", "TB" };
            double v = bytes; int i = 0;
            while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
            return i == 0 ? bytes.ToString("N0") + " bytes" : v.ToString("0.##") + " " + u[i];
        }
    }

    // ---------------------------------------------------- context menu setup
    static class ShellIntegration
    {
        const string Label = "Display MOTW Info";
        static readonly string[] Keys = {
            @"Software\Classes\*\shell\MOTW",
            @"Software\Classes\Directory\shell\MOTW"
        };

        public static bool IsRegistered()
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Keys[0] + @"\command"))
            {
                if (k == null) return false;
                string cmd = k.GetValue("") as string;
                return cmd != null && cmd.IndexOf(Application.ExecutablePath, StringComparison.OrdinalIgnoreCase) >= 0;
            }
        }

        public static void Register()
        {
            string exe = Application.ExecutablePath;
            foreach (string key in Keys)
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(key))
                {
                    k.SetValue("MUIVerb", Label);
                    k.SetValue("Icon", "\"" + exe + "\",0");
                }
                using (RegistryKey c = Registry.CurrentUser.CreateSubKey(key + @"\command"))
                {
                    c.SetValue("", "\"" + exe + "\" \"%1\"");
                }
            }
        }

        public static void Unregister()
        {
            foreach (string key in Keys)
                Registry.CurrentUser.DeleteSubKeyTree(key, false);
        }
    }

    // --------------------------------------------------------- view modes
    enum ViewMode { Details, List, SmallIcons, Tiles, MediumIcons, LargeIcons, ExtraLargeIcons }

    // ------------------------------------------------- shell icons/thumbnails
    static class ShellImages
    {
        [ComImport, Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellItemImageFactory
        {
            [PreserveSig] int GetImage(SIZE size, int flags, out IntPtr phbm);
        }

        [StructLayout(LayoutKind.Sequential)]
        struct SIZE { public int cx, cy; }

        [StructLayout(LayoutKind.Sequential)]
        struct BITMAP
        {
            public int bmType, bmWidth, bmHeight, bmWidthBytes;
            public ushort bmPlanes, bmBitsPixel;
            public IntPtr bmBits;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct BITMAPINFOHEADER
        {
            public int biSize, biWidth, biHeight;
            public short biPlanes, biBitCount;
            public int biCompression, biSizeImage, biXPelsPerMeter, biYPelsPerMeter, biClrUsed, biClrImportant;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct DIBSECTION
        {
            public BITMAP dsBm;
            public BITMAPINFOHEADER dsBmih;
            public uint bf0, bf1, bf2;
            public IntPtr dshSection;
            public uint dsOffset;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SHFILEINFO
        {
            public IntPtr hIcon;
            public int iIcon;
            public uint dwAttributes;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern int SHCreateItemFromParsingName(string path, IntPtr pbc, ref Guid riid,
            [MarshalAs(UnmanagedType.Interface)] out IShellItemImageFactory ppv);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr SHGetFileInfoW(string path, uint attrs, ref SHFILEINFO info, uint size, uint flags);

        [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr h);
        [DllImport("gdi32.dll")] static extern int GetObject(IntPtr h, int size, ref DIBSECTION ds);
        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);

        const int SIIGBF_RESIZETOFIT = 0x0, SIIGBF_ICONONLY = 0x4;
        static Guid IID_IShellItemImageFactory = new Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b");
        static readonly Color BadgeColor = Color.FromArgb(232, 110, 20);

        // Thumbnail (images, videos, PDFs...) or icon for a file/folder, at roughly 'size' pixels.
        public static Bitmap Get(string path, int size, bool iconOnly)
        {
            IShellItemImageFactory f = null;
            IntPtr hbm = IntPtr.Zero;
            try
            {
                Guid iid = IID_IShellItemImageFactory;
                if (SHCreateItemFromParsingName(path, IntPtr.Zero, ref iid, out f) != 0 || f == null) return null;
                SIZE sz; sz.cx = size; sz.cy = size;
                if (f.GetImage(sz, iconOnly ? SIIGBF_ICONONLY : SIIGBF_RESIZETOFIT, out hbm) != 0 || hbm == IntPtr.Zero) return null;
                return FromHBitmap(hbm);
            }
            catch { return null; }
            finally
            {
                if (hbm != IntPtr.Zero) DeleteObject(hbm);
                if (f != null) Marshal.ReleaseComObject(f);
            }
        }

        // Converts a shell HBITMAP keeping its alpha channel (Image.FromHbitmap drops it).
        static Bitmap FromHBitmap(IntPtr hbm)
        {
            DIBSECTION ds = new DIBSECTION();
            int got = GetObject(hbm, Marshal.SizeOf(typeof(DIBSECTION)), ref ds);
            if (got == 0 || ds.dsBm.bmBitsPixel != 32 || ds.dsBm.bmBits == IntPtr.Zero)
                return Image.FromHbitmap(hbm);

            int w = ds.dsBm.bmWidth, h = ds.dsBm.bmHeight, stride = ds.dsBm.bmWidthBytes;
            bool topDown = ds.dsBmih.biHeight < 0;
            byte[] data = new byte[stride * h];
            Marshal.Copy(ds.dsBm.bmBits, data, 0, data.Length);
            bool hasAlpha = false;
            for (int i = 3; i < data.Length; i += 4) if (data[i] != 0) { hasAlpha = true; break; }

            Bitmap bmp = new Bitmap(w, h, hasAlpha ? PixelFormat.Format32bppPArgb : PixelFormat.Format32bppRgb);
            BitmapData bd = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, bmp.PixelFormat);
            try
            {
                for (int y = 0; y < h; y++)
                {
                    int src = (topDown ? y : h - 1 - y) * stride;
                    Marshal.Copy(data, src, new IntPtr(bd.Scan0.ToInt64() + (long)y * bd.Stride), w * 4);
                }
            }
            finally { bmp.UnlockBits(bd); }
            return bmp;
        }

        // ImageList stretches images to a square, so centre the picture on a square canvas.
        // Items carrying Mark-of-the-Web get an orange badge in the bottom-right corner.
        public static Bitmap Square(Image src, int size, bool motw)
        {
            Bitmap b = new Bitmap(size, size, PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(b))
            {
                g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = System.Drawing.Drawing2D.PixelOffsetMode.HighQuality;
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                if (src != null)
                {
                    float sc = Math.Min(1f, Math.Min((float)size / src.Width, (float)size / src.Height));
                    int w = Math.Max(1, (int)(src.Width * sc)), h = Math.Max(1, (int)(src.Height * sc));
                    g.DrawImage(src, new Rectangle((size - w) / 2, (size - h) / 2, w, h));
                }
                if (motw)
                {
                    int d = Math.Min(40, Math.Max(7, size / 4));
                    Rectangle r = new Rectangle(size - d - 1, size - d - 1, d, d);
                    using (SolidBrush br = new SolidBrush(BadgeColor)) g.FillEllipse(br, r);
                    using (Pen p = new Pen(Color.White, Math.Max(1f, d / 8f))) g.DrawEllipse(p, r);
                }
            }
            return b;
        }

        // Generic file/folder icon, used until the real icon or thumbnail arrives.
        public static Bitmap Placeholder(bool folder, int size, bool motw)
        {
            const uint SHGFI_ICON = 0x100, SHGFI_LARGEICON = 0x0, SHGFI_SMALLICON = 0x1, SHGFI_USEFILEATTRIBUTES = 0x10;
            const uint FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_NORMAL = 0x80;
            SHFILEINFO info = new SHFILEINFO();
            uint flags = SHGFI_ICON | SHGFI_USEFILEATTRIBUTES | (size <= 20 ? SHGFI_SMALLICON : SHGFI_LARGEICON);
            Bitmap icon = null;
            try
            {
                SHGetFileInfoW(folder ? "folder" : "file", folder ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL,
                    ref info, (uint)Marshal.SizeOf(typeof(SHFILEINFO)), flags);
                if (info.hIcon != IntPtr.Zero)
                {
                    using (Icon ic = Icon.FromHandle(info.hIcon)) icon = ic.ToBitmap();
                    DestroyIcon(info.hIcon);
                }
            }
            catch { }
            Bitmap result = Square(icon, size, motw);
            if (icon != null) icon.Dispose();
            return result;
        }
    }

    // Loads icons/thumbnails on a background STA thread so the list stays responsive.
    class ThumbnailWorker : IDisposable
    {
        class Job { public int Gen; public string Path; public int Size; public bool IconOnly; public bool Motw; public object Tag; }

        readonly BlockingCollection<Job> queue = new BlockingCollection<Job>();
        readonly Control owner;
        readonly Action<object, Bitmap, int> done;
        int gen;

        public ThumbnailWorker(Control owner, Action<object, Bitmap, int> done)
        {
            this.owner = owner;
            this.done = done;
            Thread t = new Thread(Run);
            t.IsBackground = true;
            t.Name = "MOTW thumbnails";
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }

        // Cancels everything queued so far; returns the new generation number.
        public int Reset()
        {
            Job j;
            while (queue.TryTake(out j)) { }
            return Interlocked.Increment(ref gen);
        }

        public void Enqueue(int generation, string path, int size, bool iconOnly, bool motw, object tag)
        {
            Job j = new Job();
            j.Gen = generation; j.Path = path; j.Size = size; j.IconOnly = iconOnly; j.Motw = motw; j.Tag = tag;
            try { queue.Add(j); } catch (InvalidOperationException) { }
        }

        void Run()
        {
            foreach (Job j in queue.GetConsumingEnumerable())
            {
                if (j.Gen != Thread.VolatileRead(ref gen)) continue;
                Bitmap result = null;
                Bitmap raw = ShellImages.Get(j.Path, j.Size, j.IconOnly);
                if (raw != null)
                {
                    try { result = ShellImages.Square(raw, j.Size, j.Motw); } catch { }
                    raw.Dispose();
                }
                if (result == null) continue;
                try { owner.BeginInvoke(done, j.Tag, result, j.Gen); }
                catch { result.Dispose(); }
            }
        }

        public void Dispose()
        {
            Reset();
            queue.CompleteAdding();
        }
    }

    // ------------------------------------------------------------- list rows
    class Row
    {
        public string Path;
        public string Name;
        public bool IsDir;
        public bool IsParent;
        public long Size;
        public DateTime Modified;
        public MotwInfo Motw;
    }

    class RowComparer : IComparer
    {
        public int Column;
        public bool Asc = true;
        public int Compare(object x, object y)
        {
            Row a = (Row)((ListViewItem)x).Tag, b = (Row)((ListViewItem)y).Tag;
            if (a.IsParent) return -1;
            if (b.IsParent) return 1;
            if (a.IsDir != b.IsDir) return a.IsDir ? -1 : 1;
            int r;
            switch (Column)
            {
                case 1: r = a.Motw.ZoneId.CompareTo(b.Motw.ZoneId);
                        if (r == 0) r = a.Motw.HasMotw.CompareTo(b.Motw.HasMotw); break;
                case 2: r = a.Size.CompareTo(b.Size); break;
                case 3: r = a.Modified.CompareTo(b.Modified); break;
                default: r = string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase); break;
            }
            if (r == 0 && Column != 0) r = string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
            return Asc ? r : -r;
        }
    }

    // ------------------------------------------------------------ main form
    class MainForm : Form
    {
        TextBox pathBox;
        ListView list;
        RichTextBox details;
        CheckBox hoverCheck;
        ToolStripStatusLabel status;
        ToolStripMenuItem registerItem;
        RowComparer comparer = new RowComparer();
        ListViewItem hoverItem;
        string currentDir;
        bool selectionPending;
        float scale = 1f;

        ViewMode view = ViewMode.Details;
        ThumbnailWorker thumbs;
        ImageList images;
        int thumbGen;
        ComboBox viewBox;
        readonly Dictionary<ViewMode, ToolStripMenuItem> viewItems = new Dictionary<ViewMode, ToolStripMenuItem>();
        readonly Dictionary<int, ToolStripMenuItem> sortItems = new Dictionary<int, ToolStripMenuItem>();
        bool syncingView;

        static readonly ViewMode[] ViewOrder = {
            ViewMode.Details, ViewMode.List, ViewMode.SmallIcons, ViewMode.Tiles,
            ViewMode.MediumIcons, ViewMode.LargeIcons, ViewMode.ExtraLargeIcons };
        static readonly string[] ViewNames = {
            "Details", "List", "Small icons", "Tiles", "Medium icons", "Large icons", "Extra large icons" };
        const string SettingsKey = @"Software\MOTW";

        static readonly Color HoverBack = Color.FromArgb(229, 243, 255);
        static readonly Color MotwFore = Color.FromArgb(176, 72, 0);
        static readonly Color DirFore = Color.FromArgb(40, 70, 140);

        public MainForm(string[] startPaths)
        {
            using (Graphics g = CreateGraphics()) scale = g.DpiX / 96f;
            Text = "MOTW - Mark of the Web viewer";
            Font = new Font("Segoe UI", 9f);
            Size = new Size(S(1180), S(720));
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            thumbs = new ThumbnailWorker(this, OnThumbnail);
            FormClosed += delegate { thumbs.Dispose(); };
            BuildUi();
            SetView(LoadSavedView(), false);

            // Paths come from the command line or the Explorer right-click entry (one or many).
            // A single folder opens that folder; otherwise open the first item's parent folder
            // and select every passed item that lives there.
            string dir = null;
            string[] select = null;
            List<string> paths = new List<string>();
            if (startPaths != null)
                foreach (string sp in startPaths)
                {
                    string t = sp.Trim().Trim('"');
                    if (t.Length > 3) t = t.TrimEnd('\\');
                    if (t.Length > 0 && (File.Exists(t) || Directory.Exists(t))) paths.Add(t);
                }
            if (paths.Count == 1 && Directory.Exists(paths[0]))
                dir = paths[0];
            else if (paths.Count > 0)
            {
                dir = Path.GetDirectoryName(paths[0]);
                if (dir == null) dir = paths[0]; // a drive root such as C:\
                List<string> same = new List<string>();
                foreach (string pth in paths)
                    if (string.Equals(Path.GetDirectoryName(pth), dir, StringComparison.OrdinalIgnoreCase)) same.Add(pth);
                select = same.ToArray();
            }
            if (dir == null) dir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + @"\Downloads";
            if (!Directory.Exists(dir)) dir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            // Wait for the window handle so background thumbnails can be posted back to it.
            Load += delegate { Navigate(dir, select); };
        }

        int S(int px) { return (int)(px * scale); }

        void BuildUi()
        {
            // Menu
            MenuStrip menu = new MenuStrip();
            ToolStripMenuItem file = new ToolStripMenuItem("&File");
            file.DropDownItems.Add("&Browse for folder...", null, delegate { Browse(); });
            file.DropDownItems.Add("&Refresh", null, delegate { Navigate(currentDir, null); });
            file.DropDownItems.Add(new ToolStripSeparator());
            file.DropDownItems.Add("E&xit", null, delegate { Close(); });
            ToolStripMenuItem tools = new ToolStripMenuItem("&Tools");
            registerItem = new ToolStripMenuItem("Add \"Display MOTW Info\" to Explorer right-click menu");
            registerItem.Click += delegate { ToggleRegistration(); };
            if (Native.IsPackaged())
            {
                // The Store (MSIX) version gets its right-click entry from the package itself.
                registerItem.Text = "\"Display MOTW Info\" right-click entry is installed with the app";
                registerItem.Enabled = false;
            }
            tools.DropDownItems.Add(registerItem);
            tools.DropDownItems.Add("&Copy details", null, delegate { if (details.TextLength > 0) Clipboard.SetText(details.Text); });
            tools.DropDownOpening += delegate { UpdateRegisterItem(); };
            ToolStripMenuItem viewMenu = new ToolStripMenuItem("&View");
            // Same shortcuts as File Explorer: Ctrl+Shift+1..7
            Keys[] keys = { Keys.D6, Keys.D5, Keys.D4, Keys.D7, Keys.D3, Keys.D2, Keys.D1 };
            for (int i = 0; i < ViewOrder.Length; i++)
            {
                ViewMode vm = ViewOrder[i];
                ToolStripMenuItem mi = new ToolStripMenuItem(ViewNames[i]);
                mi.ShortcutKeys = Keys.Control | Keys.Shift | keys[i];
                mi.Click += delegate { SetView(vm, true); };
                viewItems[vm] = mi;
                viewMenu.DropDownItems.Add(mi);
            }
            viewMenu.DropDownItems.Add(new ToolStripSeparator());
            ToolStripMenuItem sortMenu = new ToolStripMenuItem("&Sort by");
            string[] sortNames = { "Name", "Zone", "Size", "Date modified" };
            for (int i = 0; i < sortNames.Length; i++)
            {
                int col = i;
                ToolStripMenuItem si = new ToolStripMenuItem(sortNames[i]);
                si.Click += delegate { SortBy(col); };
                sortItems[col] = si;
                sortMenu.DropDownItems.Add(si);
            }
            sortMenu.DropDownOpening += delegate
            {
                foreach (KeyValuePair<int, ToolStripMenuItem> kv in sortItems)
                {
                    kv.Value.Checked = kv.Key == comparer.Column;
                    kv.Value.Text = (new[] { "Name", "Zone", "Size", "Date modified" })[kv.Key] +
                        (kv.Key == comparer.Column ? (comparer.Asc ? "   (ascending)" : "   (descending)") : "");
                }
            };
            viewMenu.DropDownItems.Add(sortMenu);
            ToolStripMenuItem help = new ToolStripMenuItem("&Help");
            help.DropDownItems.Add("&About MOTW", null, delegate { About(); });
            menu.Items.AddRange(new ToolStripItem[] { file, viewMenu, tools, help });

            // Path bar
            TableLayoutPanel bar = new TableLayoutPanel();
            bar.Dock = DockStyle.Top;
            bar.AutoSize = true;
            bar.Padding = new Padding(S(6), S(6), S(6), S(4));
            bar.ColumnCount = 7;
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            Button up = new Button(); up.Text = "Up"; up.AutoSize = true;
            up.Click += delegate { GoUp(); };
            pathBox = new TextBox(); pathBox.Dock = DockStyle.Fill; pathBox.Margin = new Padding(S(4), S(4), S(4), S(4));
            pathBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; Navigate(pathBox.Text.Trim().Trim('"'), null); }
            };
            Button browse = new Button(); browse.Text = "Browse..."; browse.AutoSize = true;
            browse.Click += delegate { Browse(); };
            Button refresh = new Button(); refresh.Text = "Refresh"; refresh.AutoSize = true;
            refresh.Click += delegate { Navigate(currentDir, null); };
            hoverCheck = new CheckBox(); hoverCheck.Text = "Show info on hover"; hoverCheck.AutoSize = true;
            hoverCheck.Checked = true; hoverCheck.Anchor = AnchorStyles.Left; hoverCheck.Margin = new Padding(S(10), S(7), 0, 0);
            hoverCheck.CheckedChanged += delegate { ClearHover(); ShowSelection(); };
            bar.Controls.Add(up, 0, 0);
            bar.Controls.Add(pathBox, 1, 0);
            bar.Controls.Add(browse, 2, 0);
            bar.Controls.Add(refresh, 3, 0);
            Label viewLabel = new Label(); viewLabel.Text = "View:"; viewLabel.AutoSize = true;
            viewLabel.Anchor = AnchorStyles.Left; viewLabel.Margin = new Padding(S(10), S(8), 0, 0);
            viewBox = new ComboBox(); viewBox.DropDownStyle = ComboBoxStyle.DropDownList; viewBox.Width = S(130);
            viewBox.Margin = new Padding(S(4), S(5), S(4), S(4));
            viewBox.Items.AddRange(ViewNames);
            viewBox.SelectedIndexChanged += delegate
            {
                if (!syncingView && viewBox.SelectedIndex >= 0) SetView(ViewOrder[viewBox.SelectedIndex], true);
            };
            bar.Controls.Add(viewLabel, 4, 0);
            bar.Controls.Add(viewBox, 5, 0);
            bar.Controls.Add(hoverCheck, 6, 0);

            // File list (left)
            list = new ListView();
            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.FullRowSelect = true;
            list.HideSelection = false;
            list.MultiSelect = true;
            list.BorderStyle = BorderStyle.None;
            list.Columns.Add("Name", S(260));
            list.Columns.Add("Zone", S(130));
            list.Columns.Add("Size", S(80), HorizontalAlignment.Right);
            list.Columns.Add("Modified", S(130));
            list.ListViewItemSorter = comparer;
            list.SelectedIndexChanged += delegate { QueueSelection(); };
            list.MouseMove += OnListMouseMove;
            list.MouseLeave += delegate { ClearHover(); ShowSelection(); };
            list.DoubleClick += delegate { OpenFocused(); };
            list.MouseWheel += delegate(object s, MouseEventArgs e)
            {
                if ((ModifierKeys & Keys.Control) == 0) return;
                HandledMouseEventArgs he = e as HandledMouseEventArgs;
                if (he != null) he.Handled = true;
                int i = Array.IndexOf(ViewOrder, view) + (e.Delta > 0 ? 1 : -1);
                if (i >= 0 && i < ViewOrder.Length) SetView(ViewOrder[i], true);
            };
            list.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; OpenFocused(); }
                else if (e.KeyCode == Keys.Back) { e.SuppressKeyPress = true; GoUp(); }
                else if (e.KeyCode == Keys.F5) { Navigate(currentDir, null); }
                else if (e.Control && e.KeyCode == Keys.A) { foreach (ListViewItem it in list.Items) it.Selected = true; }
            };
            list.ColumnClick += delegate(object s, ColumnClickEventArgs e) { SortBy(e.Column); };

            // Details (right)
            details = new RichTextBox();
            details.Dock = DockStyle.Fill;
            details.ReadOnly = true;
            details.BorderStyle = BorderStyle.None;
            details.BackColor = SystemColors.Window;
            details.Font = new Font("Consolas", 10f);
            details.WordWrap = true;
            details.DetectUrls = false;

            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.BorderStyle = BorderStyle.Fixed3D;
            split.Panel1.Controls.Add(list);
            split.Panel2.Controls.Add(details);
            split.Panel2.Padding = new Padding(S(8));
            split.Panel2.BackColor = SystemColors.Window;

            StatusStrip strip = new StatusStrip();
            status = new ToolStripStatusLabel();
            status.Spring = true; status.TextAlign = ContentAlignment.MiddleLeft;
            strip.Items.Add(status);

            Controls.Add(split);
            Controls.Add(bar);
            Controls.Add(menu);
            Controls.Add(strip);
            MainMenuStrip = menu;

            Shown += delegate { split.SplitterDistance = (int)(split.Width * 0.5); Activate(); };
        }

        // ---------------------------------------------------------- navigation
        void Browse()
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Choose a folder to inspect for Mark-of-the-Web";
                dlg.SelectedPath = currentDir;
                dlg.ShowNewFolderButton = false;
                if (dlg.ShowDialog(this) == DialogResult.OK) Navigate(dlg.SelectedPath, null);
            }
        }

        void GoUp()
        {
            if (currentDir == null) return;
            DirectoryInfo p = Directory.GetParent(currentDir);
            if (p != null) Navigate(p.FullName, currentDir);
        }

        void OpenFocused()
        {
            ListViewItem it = list.FocusedItem;
            if (it == null) return;
            Row r = (Row)it.Tag;
            if (r.IsParent) GoUp();
            else if (r.IsDir) Navigate(r.Path, null);
        }

        void Navigate(string dir, params string[] select)
        {
            if (string.IsNullOrEmpty(dir)) return;
            if (!Directory.Exists(dir))
            {
                MessageBox.Show(this, "Folder not found:\n" + dir, "MOTW", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                pathBox.Text = currentDir;
                return;
            }
            Cursor = Cursors.WaitCursor;
            hoverItem = null;
            list.BeginUpdate();
            try
            {
                list.Items.Clear();
                DirectoryInfo di = new DirectoryInfo(dir);
                currentDir = di.FullName;
                pathBox.Text = currentDir;
                Text = "MOTW - " + currentDir;

                if (di.Parent != null)
                {
                    Row pr = new Row(); pr.Path = di.Parent.FullName; pr.Name = ".."; pr.IsDir = true; pr.IsParent = true;
                    pr.Motw = new MotwInfo();
                    list.Items.Add(MakeItem(pr));
                }

                FileSystemInfo[] entries;
                string readError = null;
                try { entries = di.GetFileSystemInfos(); }
                catch (Exception ex)
                {
                    entries = new FileSystemInfo[0];
                    readError = "Cannot read folder: " + ex.Message;
                }

                int files = 0, marked = 0;
                List<ListViewItem> toSelect = new List<ListViewItem>();
                HashSet<string> wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (select != null) foreach (string sel in select) if (!string.IsNullOrEmpty(sel)) wanted.Add(sel);
                foreach (FileSystemInfo fi in entries)
                {
                    Row r = new Row();
                    r.Path = fi.FullName; r.Name = fi.Name;
                    r.IsDir = (fi.Attributes & FileAttributes.Directory) != 0;
                    try { r.Modified = fi.LastWriteTime; } catch { }
                    if (!r.IsDir) { try { r.Size = ((FileInfo)fi).Length; } catch { } files++; }
                    r.Motw = MotwReader.Read(r.Path);
                    if (r.Motw.HasMotw) marked++;
                    ListViewItem it = MakeItem(r);
                    list.Items.Add(it);
                    if (wanted.Contains(r.Path)) toSelect.Add(it);
                }
                list.Sort();
                LoadImages();
                status.Text = readError ?? string.Format("{0} files, {1} folders   |   {2} item(s) carry Mark-of-the-Web",
                        files, entries.Length - files, marked);

                if (toSelect.Count > 0)
                {
                    foreach (ListViewItem sel in toSelect) sel.Selected = true;
                    toSelect[0].Focused = true;
                    toSelect[0].EnsureVisible();
                }
            }
            finally
            {
                list.EndUpdate();
                Cursor = Cursors.Default;
            }
            ShowSelection();
            list.Focus();
        }

        ListViewItem MakeItem(Row r)
        {
            ListViewItem it = new ListViewItem(r.IsParent ? ".. (up one level)" : r.Name);
            it.Tag = r;
            it.SubItems.Add(r.IsParent ? "" : MotwReader.ZoneShort(r.Motw));
            it.SubItems.Add(r.IsDir ? "" : MotwReader.Size(r.Size));
            it.SubItems.Add(r.IsParent || r.Modified == DateTime.MinValue ? "" : r.Modified.ToString("g"));
            if (r.Motw.HasMotw) it.ForeColor = MotwFore;
            else if (r.IsDir) it.ForeColor = DirFore;
            return it;
        }

        // ------------------------------------------------------------ views
        void SortBy(int column)
        {
            if (comparer.Column == column) comparer.Asc = !comparer.Asc;
            else { comparer.Column = column; comparer.Asc = true; }
            list.Sort();
        }

        int ImageSizeFor(ViewMode m)
        {
            switch (m)
            {
                case ViewMode.Tiles: return Math.Min(256, S(48));
                case ViewMode.MediumIcons: return Math.Min(256, S(64));
                case ViewMode.LargeIcons: return Math.Min(256, S(128));
                case ViewMode.ExtraLargeIcons: return 256;
                default: return Math.Min(256, S(16));
            }
        }

        bool UsesLargeList(ViewMode m)
        {
            return m == ViewMode.Tiles || m == ViewMode.MediumIcons || m == ViewMode.LargeIcons || m == ViewMode.ExtraLargeIcons;
        }

        void SetView(ViewMode m, bool save)
        {
            view = m;
            syncingView = true;
            viewBox.SelectedIndex = Array.IndexOf(ViewOrder, m);
            syncingView = false;
            foreach (KeyValuePair<ViewMode, ToolStripMenuItem> kv in viewItems) kv.Value.Checked = kv.Key == m;

            ClearHover();
            list.BeginUpdate();
            try
            {
                int size = ImageSizeFor(m);
                ImageList old = images;
                images = new ImageList();
                images.ColorDepth = ColorDepth.Depth32Bit;
                images.ImageSize = new Size(size, size);
                IntPtr forceHandle = images.Handle; // added images are copied straight into the native list

                list.SmallImageList = UsesLargeList(m) ? null : images;
                list.LargeImageList = UsesLargeList(m) ? images : null;
                switch (m)
                {
                    case ViewMode.Details: list.View = View.Details; break;
                    case ViewMode.List: list.View = View.List; break;
                    case ViewMode.SmallIcons: list.View = View.SmallIcon; break;
                    case ViewMode.Tiles:
                        list.View = View.Tile;
                        list.TileSize = new Size(S(300), Math.Max(S(56), size + S(10)));
                        break;
                    default: list.View = View.LargeIcon; break;
                }
                if (old != null) old.Dispose();
                LoadImages();
            }
            finally { list.EndUpdate(); }

            if (save)
            {
                try { using (RegistryKey k = Registry.CurrentUser.CreateSubKey(SettingsKey)) k.SetValue("View", (int)m); }
                catch { }
            }
        }

        ViewMode LoadSavedView()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(SettingsKey))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("View");
                        if (v is int && Enum.IsDefined(typeof(ViewMode), (int)v)) return (ViewMode)(int)v;
                    }
                }
            }
            catch { }
            return ViewMode.Details;
        }

        // Fills the image list: generic placeholders first, then real icons/thumbnails in the background.
        void LoadImages()
        {
            if (images == null || thumbs == null) return;
            thumbGen = thumbs.Reset();
            int size = images.ImageSize.Width;
            images.Images.Clear();
            // 0 file, 1 folder, 2 file with MOTW, 3 folder with MOTW
            foreach (bool motw in new[] { false, true })
                foreach (bool folder in new[] { false, true })
                    using (Bitmap b = ShellImages.Placeholder(folder, size, motw)) images.Images.Add(b);

            // Small views only need icons; medium and bigger ask Windows for real thumbnails.
            bool iconOnly = !UsesLargeList(view) || view == ViewMode.Tiles;
            foreach (ListViewItem it in list.Items)
            {
                Row r = (Row)it.Tag;
                it.ImageIndex = (r.IsDir ? 1 : 0) + (r.Motw.HasMotw ? 2 : 0);
                if (!r.IsParent) thumbs.Enqueue(thumbGen, r.Path, size, iconOnly, r.Motw.HasMotw, it);
            }
        }

        void OnThumbnail(object tag, Bitmap bmp, int generation)
        {
            ListViewItem it = tag as ListViewItem;
            if (generation != thumbGen || images == null || it == null || it.ListView != list)
            {
                bmp.Dispose();
                return;
            }
            images.Images.Add(bmp);
            it.ImageIndex = images.Images.Count - 1;
            bmp.Dispose();
        }

        // --------------------------------------------------- selection / hover
        void QueueSelection()
        {
            // SelectedIndexChanged fires once per item; coalesce into one update.
            if (selectionPending) return;
            selectionPending = true;
            BeginInvoke((MethodInvoker)delegate { selectionPending = false; ShowSelection(); });
        }

        void OnListMouseMove(object sender, MouseEventArgs e)
        {
            if (!hoverCheck.Checked) return;
            ListViewItem it = list.GetItemAt(e.X, e.Y);
            if (it == hoverItem) return;
            ClearHover();
            if (it == null) { ShowSelection(); return; }
            hoverItem = it;
            it.BackColor = HoverBack;
            Row r = (Row)it.Tag;
            ShowRows(new List<Row> { r }, true);
        }

        void ClearHover()
        {
            if (hoverItem != null && hoverItem.ListView != null) hoverItem.BackColor = list.BackColor;
            hoverItem = null;
        }

        void ShowSelection()
        {
            List<Row> rows = new List<Row>();
            foreach (ListViewItem it in list.SelectedItems)
            {
                Row r = (Row)it.Tag;
                if (!r.IsParent) rows.Add(r);
            }
            ShowRows(rows, false);
        }

        // ------------------------------------------------------- details pane
        void ShowRows(List<Row> rows, bool hovering)
        {
            details.SuspendLayout();
            details.Clear();
            if (rows.Count == 0)
            {
                Add("Select a file on the left", true, SystemColors.GrayText, 11f);
                Add("", false, null, 0);
                Add("Click a file (Ctrl/Shift-click for several) or hover over one to see its Mark-of-the-Web information.", false, SystemColors.GrayText, 0);
                details.ResumeLayout();
                return;
            }

            const int MaxShown = 25;
            if (rows.Count > 1)
            {
                int marked = 0;
                foreach (Row r in rows) if (r.Motw.HasMotw) marked++;
                Add(string.Format("{0} items selected - {1} with Mark-of-the-Web", rows.Count, marked), true, null, 11f);
                if (rows.Count > MaxShown) Add("(showing the first " + MaxShown + ")", false, SystemColors.GrayText, 0);
                Add("", false, null, 0);
            }

            for (int i = 0; i < rows.Count && i < MaxShown; i++)
            {
                if (i > 0) Add(new string('─', 60), false, SystemColors.GrayText, 0);
                WriteRow(rows[i], hovering && i == 0);
            }
            details.SelectionStart = 0;
            details.ScrollToCaret();
            details.ResumeLayout();
        }

        void WriteRow(Row r, bool hovering)
        {
            // Re-read so the pane always reflects the file as it is now.
            MotwInfo m = MotwReader.Read(r.Path);
            r.Motw = m;

            Add((r.IsDir ? "Folder:  " : "File:    ") + r.Name, true, null, 11f);
            if (hovering) Add("(hover preview)", false, SystemColors.GrayText, 0);
            Add("Path:    " + r.Path, false, SystemColors.GrayText, 0);
            if (!r.IsDir) Add("Size:    " + MotwReader.Size(r.Size), false, SystemColors.GrayText, 0);
            if (r.Modified != DateTime.MinValue) Add("Changed: " + r.Modified.ToString("F"), false, SystemColors.GrayText, 0);
            Add("", false, null, 0);

            if (m.Error != null)
            {
                Add("Could not read Zone.Identifier: " + m.Error, true, Color.Firebrick, 0);
            }
            else if (!m.HasMotw)
            {
                Add("No Mark-of-the-Web", true, Color.SeaGreen, 0);
                Add("This item has no Zone.Identifier stream.", false, null, 0);
            }
            else
            {
                Add("Mark-of-the-Web PRESENT", true, MotwFore, 0);
                Add("", false, null, 0);
                Field("ZoneId", m.ZoneId >= 0 ? m.ZoneId + "  (" + MotwReader.ZoneName(m.ZoneId) + ")" : "(not set)");
                string[] known = { "ReferrerUrl", "HostUrl", "HostIpAddress", "AppZoneId", "AppDefinedZoneId", "LastWriterPackageFamilyName" };
                foreach (string k in known)
                {
                    string v = m.Get(k);
                    if (v != null) Field(k, v);
                }
                foreach (KeyValuePair<string, string> kv in m.Fields)
                {
                    if (kv.Key.Equals("ZoneId", StringComparison.OrdinalIgnoreCase)) continue;
                    if (Array.Exists(known, delegate(string k) { return k.Equals(kv.Key, StringComparison.OrdinalIgnoreCase); })) continue;
                    Field(kv.Key, kv.Value);
                }
                if (m.Get("ReferrerUrl") == null && m.Get("HostUrl") == null)
                    Add("No source URL recorded.", false, SystemColors.GrayText, 0);

                Add("", false, null, 0);
                Add("Raw Zone.Identifier stream:", true, null, 0);
                Add(m.Raw.TrimEnd('\r', '\n', '\0'), false, SystemColors.ControlDarkDark, 0);
            }

            List<KeyValuePair<string, long>> streams = MotwReader.Streams(r.Path);
            Add("", false, null, 0);
            Add("NTFS data streams:", true, null, 0);
            if (streams.Count == 0) Add("  (none reported)", false, SystemColors.GrayText, 0);
            foreach (KeyValuePair<string, long> s in streams)
            {
                string name = s.Key == "::$DATA" ? "::$DATA  (main content)" : s.Key;
                Add("  " + name + "   " + MotwReader.Size(s.Value), false,
                    s.Key.StartsWith(":Zone.Identifier", StringComparison.OrdinalIgnoreCase) ? MotwFore : (Color?)null, 0);
            }
            Add("", false, null, 0);
        }

        void Field(string key, string value)
        {
            details.SelectionFont = new Font(details.Font, FontStyle.Bold);
            details.SelectionColor = SystemColors.WindowText;
            details.AppendText(key.PadRight(15) + " ");
            details.SelectionFont = details.Font;
            details.SelectionColor = SystemColors.WindowText;
            details.AppendText(value + "\n");
        }

        void Add(string text, bool bold, Color? color, float size)
        {
            Font f = details.Font;
            if (bold || size > 0)
                f = new Font(size > 0 ? new Font(details.Font.FontFamily, size) : details.Font, bold ? FontStyle.Bold : FontStyle.Regular);
            details.SelectionFont = f;
            details.SelectionColor = color.HasValue ? color.Value : SystemColors.WindowText;
            details.AppendText(text + "\n");
        }

        // ------------------------------------------------------ registration
        void UpdateRegisterItem()
        {
            if (Native.IsPackaged()) return;
            bool reg = false;
            try { reg = ShellIntegration.IsRegistered(); } catch { }
            registerItem.Text = reg
                ? "Remove \"Display MOTW Info\" from Explorer right-click menu"
                : "Add \"Display MOTW Info\" to Explorer right-click menu";
            registerItem.Tag = reg;
        }

        void ToggleRegistration()
        {
            try
            {
                if (registerItem.Tag is bool && (bool)registerItem.Tag)
                {
                    ShellIntegration.Unregister();
                    MessageBox.Show(this, "\"Display MOTW Info\" was removed from the Explorer right-click menu.", "MOTW");
                }
                else
                {
                    ShellIntegration.Register();
                    MessageBox.Show(this, "\"Display MOTW Info\" was added to the Explorer right-click menu for files and folders.\n\n" +
                        "On Windows 11 it appears under \"Show more options\" (or press Shift+F10).\n\n" +
                        "The menu points at this copy of MOTW.exe:\n" + Application.ExecutablePath, "MOTW");
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not update the registry:\n" + ex.Message, "MOTW", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        static string AppVersion()
        {
            Version v = Assembly.GetExecutingAssembly().GetName().Version;
            return v.Major + "." + v.Minor + "." + v.Build;
        }

        void About()
        {
            MessageBox.Show(this,
                "MOTW " + AppVersion() + "\n\nShows the Mark-of-the-Web (the NTFS Zone.Identifier stream) that Windows adds to files " +
                "downloaded from the internet or extracted from downloaded archives.\n\n" +
                "Zones: 0 Local Machine, 1 Local Intranet, 2 Trusted Sites, 3 Internet, 4 Restricted Sites.\n\n" +
                "Command line:\n  MOTW.exe [files or folder]\n  MOTW.exe --register\n  MOTW.exe --unregister",
                "About MOTW", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    // --------------------------------------------------------------- entry
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length > 0)
            {
                string a = args[0].ToLowerInvariant();
                if ((a == "--register" || a == "/register" || a == "--unregister" || a == "/unregister") && Native.IsPackaged())
                {
                    if (!Quiet(args)) MessageBox.Show("This is the Store version of MOTW: its \"Display MOTW Info\" right-click entry is installed and removed with the app.", "MOTW");
                    return 0;
                }
                if (a == "--register" || a == "/register")
                {
                    try { ShellIntegration.Register(); if (!Quiet(args)) MessageBox.Show("\"Display MOTW Info\" added to the Explorer right-click menu.", "MOTW"); return 0; }
                    catch (Exception ex) { MessageBox.Show("Registration failed:\n" + ex.Message, "MOTW"); return 1; }
                }
                if (a == "--unregister" || a == "/unregister")
                {
                    try { ShellIntegration.Unregister(); if (!Quiet(args)) MessageBox.Show("\"Display MOTW Info\" removed from the Explorer right-click menu.", "MOTW"); return 0; }
                    catch (Exception ex) { MessageBox.Show("Unregistration failed:\n" + ex.Message, "MOTW"); return 1; }
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            List<string> paths = new List<string>();
            foreach (string arg in args)
                if (!arg.StartsWith("--") && !(arg.StartsWith("/") && !arg.StartsWith("//"))) paths.Add(arg);
            Application.Run(new MainForm(paths.ToArray()));
            return 0;
        }

        static bool Quiet(string[] args)
        {
            foreach (string s in args) if (s.Equals("--quiet", StringComparison.OrdinalIgnoreCase) || s == "/q") return true;
            return false;
        }
    }
}
