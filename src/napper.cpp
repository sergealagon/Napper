/* Copyright (c) 2026 Sergy. MIT License. */

#define UNICODE
#define _UNICODE
#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <shellapi.h>
#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>
using std::wstring;

typedef LONG (NTAPI *NtProc)(HANDLE);
typedef LONG (NTAPI *NtQuery)(int, void *, ULONG, ULONG *);
static NtProc ntSuspend, ntResume;
static NtQuery ntQuery;
static HWND gMain, gSearch, gList, gBtn[3];

struct Proc { 
    DWORD parent;
    ULONGLONG born;
    wstring name;
    bool sus;
};

struct Win { 
    HWND wnd;
    wstring title;
};

struct Napped { 
    HANDLE h;
    HWND wnd;
};

struct Row {
    DWORD pid;
    wstring name, title;
    bool sus, kids;

    bool operator==(const Row &o) const { 
        return pid == o.pid && name == o.name && title == o.title && sus == o.sus && kids == o.kids;
    }
};

static std::map<DWORD, Proc> procs;
static std::map<DWORD, std::vector<DWORD>> children;
static std::map<DWORD, Win> windows;
static std::map<DWORD, Napped> napped;
static std::set<DWORD> collapsed, seen;
static std::vector<Row> rows, shown;
static wstring query;
static std::vector<DWORD> hotStack;
static HFONT font;
static int dpi = 96;

static int S(int v) { 
    return MulDiv(v, dpi, 96);
}

static const COLORREF BG = RGB(23,27,38), SURFACE = RGB(33,39,56), SEL = RGB(48,58,84), TEXT = RGB(230,233,242), MUTED = RGB(139,147,169), FROST = RGB(124,196,232);

#include "features.h"

template <class T> static T at(const BYTE *p, size_t off) { 
    return *(const T *)(p + off);
}

static wstring lower(wstring s) { 
    if (!s.empty()) CharLowerBuffW(&s[0], s.size());
    return s;
}

static BOOL CALLBACK onWindow(HWND w, LPARAM) {
    wchar_t title[256];
    if (!IsWindowVisible(w) || GetWindow(w, GW_OWNER) || !GetWindowTextW(w, title, 256)) return TRUE;
    DWORD pid;
    GetWindowThreadProcessId(w, &pid);
    auto p = procs.find(pid);

    if (pid != GetCurrentProcessId() && p != procs.end() && lstrcmpiW(p->second.name.c_str(), L"explorer.exe"))
        windows.insert({ pid, { w, title } });
    return TRUE;
}

#ifdef _WIN64
    enum { 
        P_PID = 0x50, 
        P_PARENT = 0x58, 
        P_NAMEBUF = 0x40, 
        P_SIZE = 0x100, 
        T_SIZE = 0x50, 
        T_STATE = 0x44 
    };
#else
    enum { 
        P_PID = 0x44, 
        P_PARENT = 0x48,
        P_NAMEBUF = 0x3C, 
        P_SIZE = 0xB8, 
        T_SIZE = 0x40, 
        T_STATE = 0x34 
    };
#endif


static void snapshot() {
    static std::vector<BYTE> buf(1 << 20);
    ULONG need = 0;
    LONG st;

    while ((st = ntQuery(5, buf.data(), buf.size(), &need)) == (LONG)0xC0000004) buf.resize(need + 65536);

    if (st < 0) return;

    procs.clear();
    children.clear();
    windows.clear();

    for (const BYTE *p = buf.data();; p += at<ULONG>(p, 0)) {
        DWORD pid = (DWORD)at<ULONG_PTR>(p, P_PID);
        ULONG threads = at<ULONG>(p, 4), stopped = 0;

        for (ULONG i = 0; i < threads; i++) {0
            const BYTE *t = p + P_SIZE + i * T_SIZE;
            if (at<ULONG>(t, T_STATE) == 5 && at<ULONG>(t, T_STATE + 4) == 5) stopped++; // uhh waiting + suspended
        }

        const wchar_t *n = at<const wchar_t *>(p, P_NAMEBUF);
        if (pid) procs[pid] = { (DWORD)at<ULONG_PTR>(p, P_PARENT), at<ULONGLONG>(p, 0x20), n ? wstring(n, at<USHORT>(p, 0x38) / 2) : L"System", threads && stopped == threads };
        if (!at<ULONG>(p, 0)) break;
    }

    for (auto &c : procs) { 
        auto up = procs.find(c.second.parent);
        if (up != procs.end() && up->first != c.first && up->second.born <= c.second.born) children[up->first].push_back(c.first);
    }
    EnumWindows(onWindow, 0);
}

static bool matches(DWORD pid) {
    wstring hay = procs[pid].name + L" " + std::to_wstring(pid);
    if (windows.count(pid)) hay += L" " + windows[pid].title;
    return lower(hay).find(query) != wstring::npos;
}

static bool subtreeMatches(DWORD pid, std::set<DWORD> &path) {
    if (!path.insert(pid).second) return false;
    if (matches(pid)) return true;
    
    for (DWORD c : children[pid]) if (subtreeMatches(c, path)) return true;
    return false;
}

static void addTree(DWORD pid, int depth, bool underMatch) {
    if (pid == GetCurrentProcessId() || !seen.insert(pid).second) return;
    bool hit = !query.empty() && (underMatch || matches(pid));
    std::set<DWORD> path;

    if (!query.empty() && !hit && !subtreeMatches(pid, path)) return;

    bool kids = !children[pid].empty();
    bool open = !query.empty() || !collapsed.count(pid);

    wstring name = wstring(depth * 6, L' ') + (kids ? (open ? L"\x25BE " : L"\x25B8 ") : L"    ") + procs[pid].name;
    rows.push_back({ pid, name, windows.count(pid) ? windows[pid].title : L"", procs[pid].sus, kids });

    if (open) for (DWORD c : children[pid]) addTree(c, depth + 1, hit);
}

static std::set<DWORD> selected() {
    std::set<DWORD> out;
    for (int i = -1; (i = ListView_GetNextItem(gList, i, LVNI_SELECTED)) >= 0;)
        if (i < (int)shown.size()) out.insert(shown[i].pid);
    return out;
}

static void refresh() {
    for (auto it = napped.begin(); it != napped.end();) {
        if (WaitForSingleObject(it->second.h, 0) == WAIT_OBJECT_0) { 
            CloseHandle(it->second.h);
            it = napped.erase(it);
        }
        else ++it;
    }

    snapshot();
    auto windowedAbove = [](DWORD pid) {
        std::set<DWORD> loop;
        while (loop.insert(pid).second) {
            DWORD up = procs[pid].parent;
            auto &k = children[up];

            if (std::find(k.begin(), k.end(), pid) == k.end()) return false;
            if (windows.count(up)) return true;

            pid = up;
        }
        return false;
    };

    std::vector<std::pair<wstring, DWORD>> roots;
    for (auto &w : windows)
        if (!windowedAbove(w.first)) roots.push_back({ 
            lower(procs[w.first].name), w.first 
        });

    if (showSystem) {
        std::set<DWORD> nested;
        for (auto &c : children) nested.insert(c.second.begin(), c.second.end());
        roots.clear();
        for (auto &p : procs) if (!nested.count(p.first)) roots.push_back({ lower(p.second.name), p.first });
    }

    std::sort(roots.begin(), roots.end());
    rows.clear();
    seen.clear();

    for (auto &r : roots) addTree(r.second, 0, false);
    for (auto &p : napped) if (!showSystem && procs.count(p.first) && !windowedAbove(p.first)) addTree(p.first, 0, false);
    if (rows == shown) return;

    std::set<DWORD> sel = selected();
    int top = ListView_GetTopIndex(gList);
    SendMessageW(gList, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(gList);
    shown = rows;

    for (int i = 0; i < (int)rows.size(); i++) {
        LVITEMW it = {};
        it.mask = LVIF_TEXT;
        it.iItem = i;
        it.pszText = (LPWSTR)rows[i].name.c_str();

        ListView_InsertItem(gList, &it);
        if (sel.count(rows[i].pid)) ListView_SetItemState(gList, i, LVIS_SELECTED, LVIS_SELECTED);
    }

    if (top > 0 && !rows.empty()) {
        RECT rc;
        ListView_GetItemRect(gList, 0, &rc, LVIR_BOUNDS);
        ListView_Scroll(gList, 0, top * (rc.bottom - rc.top));
    }

    SendMessageW(gList, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(gList, NULL, TRUE);
}

static void toggle(int i) {
    if (i < 0 || i >= (int)shown.size() || !shown[i].kids || !query.empty()) return;
    DWORD pid = shown[i].pid;
    if (!collapsed.erase(pid)) collapsed.insert(pid);
    refresh();
}

static void act(bool suspend, std::set<DWORD> sel) {
    if (sel.empty()) return;
    snapshot();

    if (suspend) {
        bool any = false;
        for (DWORD pid : sel)
            if (windows.count(pid) && !procs[pid].sus) { 
                ShowWindowAsync(windows[pid].wnd, SW_MINIMIZE);
                any = true;
            }
        if (any) Sleep(700);
    }

    int failed = 0, blocked = 0;

    for (DWORD pid : sel) {
        if (!procs.count(pid) || (suspend && procs[pid].sus)) continue;
        if (suspend && isProtected(pid, procs[pid].name)) { 
            blocked++;
            continue;
        }

        auto found = napped.find(pid);
        HANDLE h = found != napped.end() ? found->second.h : OpenProcess(PROCESS_SUSPEND_RESUME | SYNCHRONIZE, FALSE, pid);

        if (!h) { 
            failed++;
            continue;
        }
        
        if (suspend) {
            if (ntSuspend(h) >= 0) napped[pid] = { h, windows.count(pid) ? windows[pid].wnd : NULL };
            else { 
                failed++;
                if (found == napped.end()) CloseHandle(h);
            }
            continue;
        }

        bool ok = false;
        for (int n = 0; n < 8; n++) {
            ok = ntResume(h) >= 0;
            if (!ok) break;
            snapshot();
            if (!procs.count(pid) || !procs[pid].sus) break;
        }
        
        if (!ok) failed++;
        if (found == napped.end()) CloseHandle(h);
        else if (ok) {
            if (found->second.wnd) ShowWindowAsync(found->second.wnd, SW_RESTORE);
            CloseHandle(h);
            napped.erase(found);
        }
    }
    refresh();
    if (blocked && sel.size() == 1)
        MessageBoxW(gMain, L"This is a system process. Suspending it could freeze Windows.", L"Napper", MB_ICONINFORMATION);

    if (failed) MessageBoxW(gMain, L"Some processes couldn't be changed. Try running as administrator.", L"Napper", MB_ICONWARNING);
}

static void addSubtree(DWORD pid, std::set<DWORD> &out) {
    if (pid == GetCurrentProcessId() || !out.insert(pid).second) return;
    for (DWORD c : children[pid]) addSubtree(c, out);
}

static void treeMenu() {
    std::set<DWORD> sel = selected(), all;
    if (sel.empty()) return;
    HMENU m = CreatePopupMenu();

    AppendMenuW(m, MF_STRING, 1, L"Suspend tree");
    AppendMenuW(m, MF_STRING, 2, L"Resume tree");

    wstring exe = lower(procs[*sel.begin()].name);

    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING | (autoApps.count(exe) ? MF_CHECKED : 0), 3, L"Auto-suspend this app");

    POINT p;
    GetCursorPos(&p);
    int c = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, gMain, NULL);

    DestroyMenu(m);
    if (!c) return;

    if (c == 3) {
        if (!autoApps.erase(exe)) autoApps.insert(exe);
        saveSettings();
        InvalidateRect(gList, NULL, TRUE);
        return;
    }

    for (DWORD pid : sel) addSubtree(pid, all);
    act(c == 1, all);
}


static void autoTick() {
    if (!autoMinutes) return;
    pollPads();
    ULONGLONG now = GetTickCount64(), limit = autoMinutes * 60000ULL;
    LASTINPUTINFO in = { sizeof(in) };

    GetLastInputInfo(&in);

    ULONGLONG idle = std::min<ULONGLONG>((DWORD)now - in.dwTime, padTime ? now - padTime : ~0ULL);
    DWORD front = 0;
    GetWindowThreadProcessId(GetForegroundWindow(), &front);

    if (autoFrozen.count(front) && idle < 2000) { 
        autoFrozen.erase(front);
        act(false, { front });
        return;
    }

    std::set<DWORD> due;
    for (auto &w : windows) {
        DWORD pid = w.first;
        if (!autoApps.count(lower(procs[pid].name))) continue;
        if (procs[pid].sus) continue;
        if (pid == front || !lastFront.count(pid)) lastFront[pid] = now;
        if (now - lastFront[pid] >= limit || idle >= limit) { 
            due.insert(pid);
            lastFront[pid] = now;
        }
    }

    if (due.empty()) return;
    autoFrozen.insert(due.begin(), due.end());
    act(true, due);
}

static void settingsMenu() {
    HMENU menu = CreatePopupMenu(), m = CreatePopupMenu();
    const DWORD times[] = { 0, 5, 10, 30, 60 };

    for (DWORD t : times) {
        wstring label = t ? L"After " + std::to_wstring(t) + L" minutes" : wstring(L"Off");
        AppendMenuW(m, MF_STRING | (t == autoMinutes ? MF_CHECKED : 0), t + 1, label.c_str());
    }

    AppendMenuW(menu, MF_POPUP, (UINT_PTR)m, L"Auto-suspend");
    AppendMenuW(menu, MF_STRING | (showSystem ? MF_CHECKED : 0), 100, L"Show system processes");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, 102, L"Expand all");
    AppendMenuW(menu, MF_STRING, 103, L"Collapse all");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, 101, L"About Napper");

    RECT r;
    
    GetWindowRect(gBtn[2], &r);

    int c = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTALIGN | TPM_BOTTOMALIGN, r.right, r.top, 0, gMain, NULL);
    DestroyMenu(menu);

    if (!c) return;

    if (c == 100) {
        showSystem = !showSystem;
        saveSettings();
        refresh();
        return;
    }

    if (c == 102 || c == 103) {
        collapsed.clear();
        if (c == 103) for (auto &p : children) if (!p.second.empty()) collapsed.insert(p.first);
        refresh();
        return;
    }

    if (c == 101) { 
        about(gMain);
        return;
    }

    autoMinutes = c - 1;
    lastFront.clear();
    saveSettings();


    if (autoMinutes && autoApps.empty()) MessageBoxW(gMain, L"Now right-click a game and choose \"Auto-suspend this app\".", L"Napper", MB_ICONINFORMATION);
}

static void hotkey(bool suspend) {
    snapshot();

    if (suspend) {
        DWORD pid = 0;
        GetWindowThreadProcessId(GetForegroundWindow(), &pid);

        if (pid == GetCurrentProcessId() || !windows.count(pid) || procs[pid].sus) { 
            MessageBeep(MB_ICONWARNING);
            return;
        }

        act(true, { pid });
        if (procs.count(pid) && procs[pid].sus) hotStack.push_back(pid);
        return;
    }

    while (!hotStack.empty()) {
        DWORD pid = hotStack.back();
        hotStack.pop_back();

        if (procs.count(pid) && procs[pid].sus) { 
            act(false, { pid });
            return;
        }
    }

    MessageBeep(MB_ICONWARNING);
}

static void fill(HDC dc, RECT r, COLORREF c) {
    SetDCBrushColor(dc, c);
    FillRect(dc, &r, (HBRUSH)GetStockObject(DC_BRUSH));
}

static void pill(HDC dc, RECT r, COLORREF c) {
    HGDIOBJ b = SelectObject(dc, GetStockObject(DC_BRUSH)), p = SelectObject(dc, GetStockObject(NULL_PEN));
    SetDCBrushColor(dc, c);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, S(10), S(10));
    SelectObject(dc, b);
    SelectObject(dc, p);
}

static void text(HDC dc, const wstring &t, RECT r, COLORREF c, UINT extra = DT_LEFT) {
    SetTextColor(dc, c);
    SetBkMode(dc, TRANSPARENT);
    SelectObject(dc, font);
    DrawTextW(dc, t.c_str(), -1, &r, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX | extra);
}

static void drawRow(NMLVCUSTOMDRAW *cd) {
    int i = (int)cd->nmcd.dwItemSpec;

    if (i >= (int)shown.size()) return;

    const Row &row = shown[i];
    HDC dc = cd->nmcd.hdc;
    RECT r;

    ListView_GetItemRect(gList, i, &r, LVIR_BOUNDS);
    fill(dc, r, BG);

    bool picked = ListView_GetItemState(gList, i, LVIS_SELECTED) != 0;
    if (picked || row.sus) pill(dc, { r.left + S(8), r.top + S(1), r.right - S(8), r.bottom - S(1) }, row.sus ? (picked ? RGB(54,92,122) : RGB(35,61,84)) : SEL);

    int x = r.left + S(20), w = r.right - r.left;
    const wstring &exe = procs[row.pid].name;
    wstring prefix = row.name.substr(0, row.name.size() > exe.size() ? row.name.size() - exe.size() : 0);
    SIZE sz = {};

    SelectObject(dc, font);
    GetTextExtentPoint32W(dc, prefix.c_str(), prefix.size(), &sz);

    text(dc, prefix, { x, r.top, x + sz.cx + S(4), r.bottom }, MUTED);

    DrawIconEx(dc, x + sz.cx, r.top + (r.bottom - r.top - S(16)) / 2, iconFor(row.pid), S(16), S(16), 0, NULL, DI_NORMAL);

    text(dc, exe, { x + sz.cx + S(23), r.top, x + w * 36 / 100, r.bottom }, row.sus ? FROST : TEXT);
    text(dc, std::to_wstring(row.pid), { x + w * 37 / 100, r.top, x + w * 45 / 100, r.bottom }, row.sus ? TEXT : MUTED);
    text(dc, row.title, { x + w * 47 / 100, r.top, r.right - S(115), r.bottom }, row.sus ? TEXT : MUTED);

    if (!row.sus && autoApps.count(lower(exe))) text(dc, L"Auto", { r.right - S(110), r.top, r.right - S(22), r.bottom }, MUTED, DT_RIGHT);
    if (row.sus) text(dc, L"Suspended", { r.right - S(110), r.top, r.right - S(22), r.bottom }, FROST, DT_RIGHT);
}

static LRESULT CALLBACK wndProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_SIZE: {
        int W = LOWORD(lp), H = HIWORD(lp);

        MoveWindow(gBtn[2], W - S(50), H - S(48), S(34), S(34), TRUE);
        MoveWindow(gSearch, S(26), S(21), W - S(52), S(20), TRUE);
        MoveWindow(gList, 0, S(58), W, H - S(116), TRUE);

        ListView_SetColumnWidth(gList, 0, W - GetSystemMetrics(SM_CXVSCROLL));

        for (int i = 0; i < 2; i++) MoveWindow(gBtn[i], S(16) + i * S(118), H - S(48), S(108), S(34), TRUE);

        InvalidateRect(w, NULL, TRUE);
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(w, &ps);
        RECT r;
        GetClientRect(w, &r);
        fill(dc, r, BG);
        pill(dc, { S(16), S(14), r.right - S(16), S(48) }, SURFACE);
        EndPaint(w, &ps);
        return 0;
    }
    case WM_CTLCOLOREDIT: {
        SetTextColor((HDC)wp, TEXT);
        SetBkColor((HDC)wp, SURFACE);
        SetDCBrushColor((HDC)wp, SURFACE);
        return (LRESULT)GetStockObject(DC_BRUSH);
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *d = (DRAWITEMSTRUCT *)lp;
        bool primary = d->CtlID == 1, down = d->itemState & ODS_SELECTED;
        wchar_t label[32];
        GetWindowTextW(d->hwndItem, label, 32);

        fill(d->hDC, d->rcItem, BG);
        pill(d->hDC, d->rcItem, down ? SEL : primary ? FROST : SURFACE);

        if (d->CtlID == 5) {  
            static HFONT icons = CreateFontW(-S(16), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe MDL2 Assets");
            SelectObject(d->hDC, icons);
            SetTextColor(d->hDC, TEXT);
            SetBkMode(d->hDC, TRANSPARENT);
            DrawTextW(d->hDC, L"\xE713", 1, &d->rcItem, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
        } else text(d->hDC, label, d->rcItem, primary && !down ? BG : TEXT, DT_CENTER);

        if (d->itemState & ODS_FOCUS && !(d->itemState & ODS_NOFOCUSRECT)) DrawFocusRect(d->hDC, &d->rcItem);
        return TRUE;
    }
    case WM_HOTKEY: 
        hotkey(wp == 1);
        return 0;
    case WM_TIMER: 
        refresh();
        autoTick();
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == 1) act(true, selected());
        if (LOWORD(wp) == 2) act(false, selected());
        if (LOWORD(wp) == 5) settingsMenu();
        if (LOWORD(wp) == 3 && HIWORD(wp) == EN_CHANGE) {
            wchar_t b[128];
            GetWindowTextW(gSearch, b, 128);
            query = lower(b);
            refresh();
        }
        return 0;
    case WM_NOTIFY: {
        NMHDR *n = (NMHDR *)lp;
        if (n->hwndFrom != gList) break;
        if (n->code == NM_CUSTOMDRAW) {
            NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *)lp;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
            if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) { 
                drawRow(cd);
                return CDRF_SKIPDEFAULT;
            }
        }

        if (n->code == NM_RCLICK) treeMenu();
        if (n->code == NM_DBLCLK) toggle(((NMITEMACTIVATE *)lp)->iItem);
        if (n->code == LVN_KEYDOWN) {
            WORD k = ((NMLVKEYDOWN *)lp)->wVKey;
            int i = ListView_GetNextItem(gList, -1, LVNI_FOCUSED);
            if (i >= 0 && i < (int)shown.size() && (k == VK_LEFT || k == VK_RIGHT) && (collapsed.count(shown[i].pid) != 0) == (k == VK_RIGHT)) toggle(i);
        }
        return 0;
    }
    case WM_ENDSESSION:
    case WM_DESTROY:
        for (auto &p : napped) ntResume(p.second.h);
        if (m == WM_DESTROY) PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static HWND child(const wchar_t *cls, const wchar_t *text, DWORD style, int id) {
    HWND h = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, gMain, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), 0);
    SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    return h;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int show) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    ntSuspend = (NtProc)(void *)GetProcAddress(nt, "NtSuspendProcess");
    ntResume = (NtProc)(void *)GetProcAddress(nt, "NtResumeProcess");
    ntQuery = (NtQuery)(void *)GetProcAddress(nt, "NtQuerySystemInformation");

    if (!ntSuspend || !ntResume || !ntQuery) return 1;

    CreateMutexW(NULL, TRUE, L"Local\\Napper.single");

    if (GetLastError() == ERROR_ALREADY_EXISTS) {  
        ShowWindow(FindWindowW(L"Napper", NULL), SW_RESTORE);
        SetForegroundWindow(FindWindowW(L"Napper", NULL));
        return 0;
    }

    InitCommonControls();
    loadSettings();

    HDC screen = GetDC(NULL);
    dpi = GetDeviceCaps(screen, LOGPIXELSX);
    ReleaseDC(NULL, screen);
    font = CreateFontW(-S(14), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    WNDCLASSW wc = {};

    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.lpszClassName = L"Napper";
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(101));
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.style = CS_HREDRAW | CS_VREDRAW;

    RegisterClassW(&wc);

    gMain = CreateWindowW(L"Napper", L"Napper", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, S(780), S(500), 0, 0, inst, 0);
    BOOL dark = TRUE;
    DwmSetWindowAttribute(gMain, 20, &dark, sizeof(dark));

    gSearch = child(L"EDIT", L"", ES_AUTOHSCROLL, 3);
    SendMessageW(gSearch, EM_SETCUEBANNER, TRUE, (LPARAM)L"Search name, PID or title");
    gList = child(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SHOWSELALWAYS | LVS_NOCOLUMNHEADER, 4);

    ListView_SetExtendedListViewStyle(gList, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    SetWindowTheme(gList, L"DarkMode_Explorer", NULL);
    ListView_SetBkColor(gList, BG);
    ListView_SetImageList(gList, ImageList_Create(1, S(30), ILC_COLOR, 1, 1), LVSIL_SMALL);

    LVCOLUMNW c = {};
    c.mask = LVCF_WIDTH;
    c.cx = S(700);

    ListView_InsertColumn(gList, 0, &c);

    gBtn[0] = child(L"BUTTON", L"Suspend", BS_OWNERDRAW, 1);
    gBtn[1] = child(L"BUTTON", L"Resume", BS_OWNERDRAW, 2);
    gBtn[2] = child(L"BUTTON", L"Settings", BS_OWNERDRAW, 5);

    if (!RegisterHotKey(gMain, 1, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'Z')) 
        MessageBoxW(gMain, L"Ctrl+Alt+Z is taken by another program, so the hotkey is off.", L"Napper", MB_ICONINFORMATION);

    if (!RegisterHotKey(gMain, 2, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'X'))
        MessageBoxW(gMain, L"Ctrl+Alt+X is taken by another program, so that hotkey is off.", L"Napper", MB_ICONINFORMATION);

    ShowWindow(gMain, show);

    RECT r;

    GetClientRect(gMain, &r);
    SendMessageW(gMain, WM_SIZE, 0, MAKELPARAM(r.right, r.bottom));
    refresh();
    SetTimer(gMain, 1, 1000, NULL);

    MSG msg;
    while (GetMessageW(&msg, 0, 0, 0) > 0) { 
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
