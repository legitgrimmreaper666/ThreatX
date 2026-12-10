# MOTW – Mark-of-the-Web viewer

Shows the Mark-of-the-Web (the NTFS `Zone.Identifier` alternate data stream) on files and folders.

## Install
1. Unzip anywhere.
2. Double-click **install.cmd**. It compiles `MOTW.exe` using the C# compiler that ships with Windows (no Visual Studio/SDK needed), copies it to `%LOCALAPPDATA%\Programs\MOTW`, adds the right-click entry and a Start menu shortcut. No admin rights needed.

To just build: `build.cmd`. To remove everything: `uninstall.cmd`.

## Build a Setup.exe installer
1. Install Inno Setup 6 (free): `winget install JRSoftware.InnoSetup`
2. Double-click **make-installer.cmd**.
3. Your installer is `Output\MOTW-Setup-<version>.exe`. It installs MOTW, adds the right-click entry (optional), Start menu/desktop shortcuts, and an uninstaller under *Settings → Apps*.

## Microsoft Store (MSIX) build – right-click menu included
The Store version can't use the registry-based right-click entry, so it ships its own Explorer handler
(`shell\MotwShell.dll`, prebuilt; source in `shell\MotwShell.cpp`). It puts **Display MOTW Info** on the
Windows 11 main right-click menu (no "Show more options" needed) for files and folders.

**Test on your PC first**
1. Turn on Developer Mode: *Settings → System → Advanced → For developers → Developer Mode* (on older Windows 11: *System → For developers*).
2. Uninstall any non-Store MOTW (Settings → Apps, or `uninstall.cmd`) so you don't get two menu entries.
3. Double-click **test-install.cmd**. MOTW appears in the Start menu and on the right-click menu.
   Remove it with **test-uninstall.cmd**.

**Build the Store package**
1. Install the Windows SDK once (provides MakeAppx): `winget install Microsoft.WindowsSDK.10.0.26100`
2. Edit `msix\package-identity.json`: put in Name, Publisher and PublisherDisplayName from
   *Partner Center → your app → Product management → Product identity*. Raise `Version` for each update (last digit must stay 0).
3. Double-click **build-msix.cmd** → `Output\MOTW_<version>_x64.msix`. Upload that in your submission's *Packages* page
   (the Store signs it). You can open it in the MSIX Packaging Tool's *Package editor* to inspect it.

## Use
- **Right-click a file → Display MOTW Info** (Windows 11: under *Show more options* / Shift+F10). MOTW opens on that file's folder with the file selected.
- Or launch MOTW, then **Browse…** / type a path / double-click folders (`..` or Backspace goes up).
- Left: files in the folder. Items with MOTW are shown in orange with their zone and get an orange badge on their icon.
- **View** (menu, toolbar box, Ctrl+mouse wheel, or Ctrl+Shift+1–7 like Explorer): Details, List, Small icons, Tiles, Medium icons, Large icons, Extra large icons. Medium and larger show real thumbnails for photos, videos, PDFs etc. Your choice is remembered. *View → Sort by* sorts in any view.
- Right: MOTW details for the clicked file(s) – ZoneId and zone name, ReferrerUrl, HostUrl, other fields, the raw stream and all NTFS data streams. Hovering over a file previews it (turn off with *Show info on hover*). Ctrl/Shift-click to inspect several files at once.
- Tools menu: add/remove the right-click entry, copy the details text.

## Command line
```
MOTW.exe [file-or-folder]
MOTW.exe --register   [--quiet]
MOTW.exe --unregister [--quiet]
```

## Zones
0 Local Machine · 1 Local Intranet · 2 Trusted Sites · 3 Internet · 4 Restricted Sites
