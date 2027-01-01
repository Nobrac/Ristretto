// The gate as it is stored, and the one rule that says whether it is open.
// Shared by ristretto_filter.cpp (inside lsass) and ristretto.exe, so the
// filter and /status cannot disagree. No CRT, no heap, nothing that can fail.
#pragma once
#include <windows.h>

namespace gate
{
    // One REG_BINARY per RID, under a VOLATILE key: it exists only in memory,
    // so a restart closes every gate. Earlier versions kept a REG_QWORD in a
    // permanent key called Gate. The new name matters: an existing key cannot
    // be made volatile, and a tool and a filter of different versions simply
    // find nothing, which means closed.
    const wchar_t kPath[]    = L"SOFTWARE\\TheAdminCafe\\Ristretto\\OpenGates";
    const wchar_t kOldPath[] = L"SOFTWARE\\TheAdminCafe\\Ristretto\\Gate";

    // Window bounds in seconds. The registry keys are SYSTEM/Administrators
    // only, so this is not a privilege boundary - it is a guard against a typo
    // turning the gate into a permanently open door.
    const DWORD kWindowDefault = 300;     // 5 min
    const DWORD kWindowMin     = 30;
    const DWORD kWindowMax     = 3600;    // 1 h

    const DWORD kVersion = 1;

    struct Record
    {
        ULONGLONG openedUnix;     // wall clock, UTC seconds since 1970
        ULONGLONG openedTick;     // GetTickCount64, ms since the system started
        DWORD     windowSec;      // the window that was promised when it opened
        DWORD     version;        // kVersion
    };
    static_assert(sizeof(Record) == 24, "gate::Record is stored as-is in the registry");

    inline DWORD ClampWindow(DWORD v)
    {
        return v < kWindowMin ? kWindowMin : v > kWindowMax ? kWindowMax : v;
    }

    // Open only if BOTH clocks say so. The wall clock can be set back, by an
    // administrator or by a time server, and would then bring an expired gate
    // back to life. The tick count cannot be set, but starts again at zero with
    // the system. Whichever says "older" wins.
    //
    // The window is the one from opening time, or the current one if that is
    // shorter: lowering WindowSec closes open gates earlier, raising it never
    // extends or reopens one.
    inline bool IsFresh(const Record& r, ULONGLONG nowUnix, ULONGLONG nowTick,
                        DWORD currentWindow, ULONGLONG& ageSec, DWORD& window)
    {
        ageSec = 0;
        window = 0;
        if (r.version != kVersion)
            return false;

        window = ClampWindow(r.windowSec);
        if (currentWindow < window)
            window = currentWindow;

        if (nowUnix < r.openedUnix || nowTick < r.openedTick)
            return false;                       // a clock moved back -> closed

        const ULONGLONG wall = nowUnix - r.openedUnix;
        const ULONGLONG tick = (nowTick - r.openedTick) / 1000;
        ageSec = wall > tick ? wall : tick;
        return ageSec <= window;
    }
}
