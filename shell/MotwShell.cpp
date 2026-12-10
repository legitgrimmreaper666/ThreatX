// MotwShell.dll - File Explorer "Display MOTW Info" command for the packaged (MSIX) MOTW app.
//
// Implements IExplorerCommand. The package manifest registers this class as a COM surrogate
// server and attaches it to files ("*") and folders ("Directory") through
// desktop4:FileExplorerContextMenus, so it appears on the Windows 11 main right-click menu
// (and on the classic menu / Windows 10).
//
// Invoke() starts MOTW.exe (in the same package folder as this DLL) with the selected paths.
//
// Build (prebuilt copy is included):
//   MinGW-w64:  x86_64-w64-mingw32-g++ -O2 -shared -static -municode -o MotwShell.dll MotwShell.cpp MotwShell.def -lole32 -luuid -lshlwapi
//   MSVC:       cl /O2 /LD /DUNICODE /D_UNICODE MotwShell.cpp /link /DEF:MotwShell.def ole32.lib uuid.lib shlwapi.lib

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <new>

// {9F741D42-69E8-47CA-9BE3-8D05181E4273}  - must match the Clsid in AppxManifest.xml
static const CLSID CLSID_MotwCommand =
    { 0x9f741d42, 0x69e8, 0x47ca, { 0x9b, 0xe3, 0x8d, 0x05, 0x18, 0x1e, 0x42, 0x73 } };

static const IID IID_IExplorerCommand_ =
    { 0xa08ce4d0, 0xfa25, 0x44ab, { 0xb5, 0x7c, 0xc7, 0xb1, 0xc3, 0x23, 0xe0, 0xb9 } };

static HMODULE g_module = NULL;
static volatile LONG g_objects = 0;
static volatile LONG g_locks = 0;

static const wchar_t kTitle[] = L"Display MOTW Info";
static const UINT kMaxItems = 200;          // keeps the command line well under 32K chars
static const size_t kMaxCmdChars = 32000;

// Full path of MOTW.exe next to this DLL.
static bool GetExePath(wchar_t* buf, DWORD cch)
{
    DWORD n = GetModuleFileNameW(g_module, buf, cch);
    if (n == 0 || n >= cch) return false;
    wchar_t* slash = NULL;
    for (wchar_t* p = buf; *p; ++p) if (*p == L'\\') slash = p;
    if (!slash) return false;
    slash[1] = L'\0';
    if (lstrlenW(buf) + 9 >= (int)cch) return false;
    lstrcatW(buf, L"MOTW.exe");
    return true;
}

// Growable command-line buffer.
struct CmdLine
{
    wchar_t* data;
    size_t len, cap;
    CmdLine() : data(NULL), len(0), cap(0) {}
    ~CmdLine() { if (data) HeapFree(GetProcessHeap(), 0, data); }

    bool Reserve(size_t need)
    {
        if (need + 1 <= cap) return true;
        size_t ncap = cap ? cap * 2 : 1024;
        while (ncap < need + 1) ncap *= 2;
        void* p = data ? HeapReAlloc(GetProcessHeap(), 0, data, ncap * sizeof(wchar_t))
                       : HeapAlloc(GetProcessHeap(), 0, ncap * sizeof(wchar_t));
        if (!p) return false;
        data = (wchar_t*)p; cap = ncap;
        return true;
    }
    bool Append(const wchar_t* s)
    {
        int ln = lstrlenW(s);
        if (ln <= 0) return ln == 0;
        size_t n = (size_t)ln;
        if (!Reserve(len + n)) return false;
        CopyMemory(data + len, s, n * sizeof(wchar_t));
        len += n; data[len] = L'\0';
        return true;
    }
    // Appends " \"path\"", doubling a trailing backslash so "C:\" isn't read as an escaped quote.
    bool AppendQuoted(const wchar_t* s)
    {
        size_t n = (size_t)lstrlenW(s);
        bool trailingSlash = n > 0 && s[n - 1] == L'\\';
        if (!Append(L" \"") || !Append(s)) return false;
        if (trailingSlash && !Append(L"\\")) return false;
        return Append(L"\"");
    }
};

class MotwCommand : public IExplorerCommand
{
    LONG m_ref;
public:
    MotwCommand() : m_ref(1) { InterlockedIncrement(&g_objects); }
    virtual ~MotwCommand() { InterlockedDecrement(&g_objects); }

    // IUnknown
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IExplorerCommand_))
        {
            *ppv = static_cast<IExplorerCommand*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() { return (ULONG)InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release()
    {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    // IExplorerCommand
    STDMETHODIMP GetTitle(IShellItemArray*, LPWSTR* name) { return SHStrDupW(kTitle, name); }

    STDMETHODIMP GetIcon(IShellItemArray*, LPWSTR* icon)
    {
        wchar_t path[MAX_PATH * 2];
        if (!GetExePath(path, MAX_PATH * 2 - 4)) { *icon = NULL; return E_FAIL; }
        lstrcatW(path, L",0");
        return SHStrDupW(path, icon);
    }

    STDMETHODIMP GetToolTip(IShellItemArray*, LPWSTR* tip) { *tip = NULL; return E_NOTIMPL; }
    STDMETHODIMP GetCanonicalName(GUID* guid) { *guid = CLSID_MotwCommand; return S_OK; }

    STDMETHODIMP GetState(IShellItemArray* items, BOOL, EXPCMDSTATE* state)
    {
        (void)items;
        *state = ECS_ENABLED;   // always offer the command; Invoke() skips items without a file path
        return S_OK;
    }

    STDMETHODIMP Invoke(IShellItemArray* items, IBindCtx*)
    {
        if (!items) return E_INVALIDARG;
        wchar_t exe[MAX_PATH * 2];
        if (!GetExePath(exe, MAX_PATH * 2)) return E_FAIL;

        CmdLine cmd;
        if (!cmd.Append(L"\"") || !cmd.Append(exe) || !cmd.Append(L"\"")) return E_OUTOFMEMORY;

        DWORD count = 0;
        items->GetCount(&count);
        UINT added = 0;
        for (DWORD i = 0; i < count && added < kMaxItems; ++i)
        {
            IShellItem* item = NULL;
            if (FAILED(items->GetItemAt(i, &item)) || !item) continue;
            LPWSTR path = NULL;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path)
            {
                if (cmd.len + (size_t)lstrlenW(path) + 4 < kMaxCmdChars && cmd.AppendQuoted(path)) ++added;
                CoTaskMemFree(path);
            }
            item->Release();
        }
        if (added == 0) return S_OK;   // nothing with a file-system path (e.g. virtual items)

        AllowSetForegroundWindow(ASFW_ANY);
        STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
        PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof(pi));
        if (!CreateProcessW(exe, cmd.data, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
            return HRESULT_FROM_WIN32(GetLastError());
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return S_OK;
    }

    STDMETHODIMP GetFlags(EXPCMDFLAGS* flags) { *flags = ECF_DEFAULT; return S_OK; }
    STDMETHODIMP EnumSubCommands(IEnumExplorerCommand** e) { *e = NULL; return E_NOTIMPL; }
};

class ClassFactory : public IClassFactory
{
    LONG m_ref;
public:
    ClassFactory() : m_ref(1) { InterlockedIncrement(&g_objects); }
    virtual ~ClassFactory() { InterlockedDecrement(&g_objects); }

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory))
        {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() { return (ULONG)InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release()
    {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    STDMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        *ppv = NULL;
        if (outer) return CLASS_E_NOAGGREGATION;
        MotwCommand* cmd = new (std::nothrow) MotwCommand();
        if (!cmd) return E_OUTOFMEMORY;
        HRESULT hr = cmd->QueryInterface(riid, ppv);
        cmd->Release();
        return hr;
    }
    STDMETHODIMP LockServer(BOOL lock)
    {
        if (lock) InterlockedIncrement(&g_locks); else InterlockedDecrement(&g_locks);
        return S_OK;
    }
};

extern "C" BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_module = instance;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}

extern "C" HRESULT __stdcall DllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!IsEqualCLSID(clsid, CLSID_MotwCommand)) return CLASS_E_CLASSNOTAVAILABLE;
    ClassFactory* f = new (std::nothrow) ClassFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

extern "C" HRESULT __stdcall DllCanUnloadNow()
{
    return (g_objects == 0 && g_locks == 0) ? S_OK : S_FALSE;
}
