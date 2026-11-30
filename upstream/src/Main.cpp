#include <windows.h>
#include <cstdlib>
#include <cwchar>

#include "Hooks/Hooks.h"
#include "SDK/Logger/Logger.h"
#include "SDK/SDK.h"

static void SignalLauncher(const wchar_t* State)
{
    wchar_t Name[128] = {};
    _snwprintf_s(Name, _countof(Name), _TRUNCATE, L"Local\\DotaCosmetics.%ls.%lu", State, GetCurrentProcessId());
    HANDLE Event = OpenEventW(EVENT_MODIFY_STATE, FALSE, Name);
    if (Event)
    {
        SetEvent(Event);
        CloseHandle(Event);
    }
}

static DWORD WINAPI MainThread(LPVOID)
{
    if (!Logger::Init())
    {
        SignalLauncher(L"Failed");
        return 0;
    }

    Log("Loaded");

    if (!SDK::Init())
    {
        LogE("INITIALIZATION_FAILED: SDK initialization failed; hooks were not installed");
        SignalLauncher(L"Failed");
        return 0;
    }

    if (!Hooks::Install())
    {
        LogE("INITIALIZATION_FAILED: cosmetic hooks could not be installed");
        SignalLauncher(L"Failed");
        return 0;
    }
    Log("READY: cosmetic hooks installed");
    SignalLauncher(L"Ready");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE Instance, DWORD Reason, LPVOID Reserved)
{
    if (Reason == DLL_PROCESS_ATTACH)
    {
        // This build links the static CRT, which needs thread notifications.
        if (HANDLE Thread = CreateThread(nullptr, 0, MainThread, nullptr, 0, nullptr))
            CloseHandle(Thread);
    }
    else if (Reason == DLL_PROCESS_DETACH)
        LogW("Detach, process exit %d", Reserved != nullptr);
    return TRUE;
}
