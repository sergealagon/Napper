
#define APP_VERSION L"1.0.0"
#define REPO_URL L"https://github.com/sergealagon/Napper"
static const wchar_t *KEY = L"Software\\Napper";
static DWORD autoMinutes, showSystem;

static bool isProtected(DWORD pid, const wstring &name) {
    static const wchar_t *names[] = { L"System", L"Registry", L"Memory Compression", L"smss.exe", L"csrss.exe", L"wininit.exe",
        L"winlogon.exe", L"services.exe", L"lsass.exe", L"svchost.exe", L"dwm.exe", L"explorer.exe", L"fontdrvhost.exe",
        L"sihost.exe", L"ctfmon.exe", L"conhost.exe", L"taskhostw.exe", L"LogonUI.exe", L"audiodg.exe" };
    DWORD session = 0;

    if (!ProcessIdToSessionId(pid, &session) || session == 0) return true;

    for (const wchar_t *n : names) if (!lstrcmpiW(name.c_str(), n)) return true;
    return false;
}

static std::set<wstring> autoApps;
static std::map<DWORD, ULONGLONG> lastFront;
static std::set<DWORD> autoFrozen;
static ULONGLONG padTime;
static std::map<wstring, HICON> iconCache;

static HICON iconFor(DWORD pid) {
    wchar_t path[MAX_PATH] = L""; 
    DWORD n = MAX_PATH;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

    if (h) { 
        if (!QueryFullProcessImageNameW(h, 0, path, &n)) path[0] = 0; 
        CloseHandle(h); 
    }

    auto it = iconCache.find(path);
    if (it != iconCache.end()) return it->second;
    HICON icon = NULL;

    if (path[0]) ExtractIconExW(path, 0, NULL, &icon, 1);
    if (!icon) icon = LoadIconW(NULL, IDI_APPLICATION);

    return iconCache[path] = icon;
}

static void saveSettings() {
    RegSetKeyValueW(HKEY_CURRENT_USER, KEY, L"ShowSystem", REG_DWORD, &showSystem, sizeof(showSystem));
    wstring list;

    for (auto &a : autoApps) list += a + L'|';

    RegSetKeyValueW(HKEY_CURRENT_USER, KEY, L"Minutes", REG_DWORD, &autoMinutes, sizeof(autoMinutes));
    RegSetKeyValueW(HKEY_CURRENT_USER, KEY, L"Apps", REG_SZ, list.c_str(), (list.size() + 1) * sizeof(wchar_t));
}

static void loadSettings() {
    DWORD size = sizeof(autoMinutes);
    RegGetValueW(HKEY_CURRENT_USER, KEY, L"Minutes", RRF_RT_REG_DWORD, NULL, &autoMinutes, &size);

    size = sizeof(showSystem);
    RegGetValueW(HKEY_CURRENT_USER, KEY, L"ShowSystem", RRF_RT_REG_DWORD, NULL, &showSystem, &size);

    static wchar_t list[8192]; 
    size = sizeof(list);
    if (RegGetValueW(HKEY_CURRENT_USER, KEY, L"Apps", RRF_RT_REG_SZ, NULL, list, &size)) return;
    for (wchar_t *a = list, *end; (end = wcschr(a, L'|')); a = end + 1) autoApps.insert(wstring(a, end));
}

static void pollPads() {
    typedef DWORD (WINAPI *GetState)(DWORD, void *);

    static HMODULE dll = LoadLibraryExW(L"xinput1_4.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    static GetState get = dll ? (GetState)(void *)GetProcAddress(dll, "XInputGetState") : NULL;
    static DWORD last[4];

    for (DWORD i = 0; get && i < 4; i++) {
        DWORD state[4] = {};
        if (!get(i, state) && state[0] != last[i]) { 
            last[i] = state[0]; 
            padTime = GetTickCount64(); 
        }
    }
}

static HRESULT CALLBACK onLink(HWND, UINT msg, WPARAM, LPARAM lp, LONG_PTR) {
    if (msg == TDN_HYPERLINK_CLICKED) ShellExecuteW(NULL, L"open", (LPCWSTR)lp, NULL, NULL, SW_SHOWNORMAL);
    return S_OK;
}

static void about(HWND owner) {
    wstring body = L"Suspend apps so they stop using CPU while you're away.\n\n"
        L"Ctrl+Alt+Z suspends the app in front.\nCtrl+Alt+X resumes, newest first.\nRight-click a process for tree actions and auto-suspend.\n\n"
        L"\x00A9 2026 Sergy. MIT License.";

    if (*REPO_URL) body += wstring(L"\n\n<a href=\"" ) + REPO_URL + L"\">GitHub</a>";
    TASKDIALOGCONFIG c = {}; 

    c.cbSize = sizeof(c); 
    c.hwndParent = owner;
    c.dwFlags = TDF_ENABLE_HYPERLINKS | TDF_ALLOW_DIALOG_CANCELLATION;
    c.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    c.pszWindowTitle = L"About Napper";
    c.pszMainInstruction = L"Napper " APP_VERSION;
    c.pszContent = body.c_str();
    c.pfCallback = onLink;

    TaskDialogIndirect(&c, NULL, NULL, NULL);
}
