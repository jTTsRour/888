#include "Hooks.h"

#include "EconWearableSpawnHook.h"
#include "GcRecvHook.h"
#include "GcSendHook.h"
#include "GemRulesHook.h"
#include "ItemInLoadoutHook.h"
#include "NetFilterHook.h"
#include "SequenceDataChangedHook.h"
#include "RunFrameHook.h"
#include "SDK/Logger/Logger.h"

#include <MinHook.h>

namespace
{
    void Rollback()
    {
        // Installation creates disabled hooks first, so no detour can run with
        // an incomplete set of initialized Original pointers.
        MH_DisableHook(MH_ALL_HOOKS);
        MH_RemoveHook(MH_ALL_HOOKS);
        MH_Uninitialize();
    }
}

bool Hooks::Install()
{
    MH_STATUS Status = MH_Initialize();
    if (Status != MH_OK)
    {
        LogE("MinHook initial state is unavailable: %s", MH_StatusToString(Status));
        return false;
    }

    if (!RunFrameHook::Install() || !GcSendHook::Install() || !GcRecvHook::Install() ||
        !EconWearableSpawnHook::Install() || !GemRulesHook::Install() ||
        !ItemInLoadoutHook::Install() || !NetFilterHook::Install() ||
        !SequenceDataChangedHook::Install())
    {
        Rollback();
        LogE("Cosmetic hook preparation failed; prepared hooks removed");
        return false;
    }

    Status = MH_EnableHook(MH_ALL_HOOKS);
    if (Status != MH_OK)
    {
        Rollback();
        LogE("Cosmetic hook activation failed: %s", MH_StatusToString(Status));
        return false;
    }
    return true;
}
