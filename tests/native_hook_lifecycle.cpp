// Exercises the real coordinator with inert hook and MinHook stubs. This
// executable neither opens a process nor installs or patches any real hook.
#include "Hooks/Hooks.h"
#include "SDK/Logger/Logger.h"

#include <MinHook.h>

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
    constexpr std::array<const char*, 8> HookNames{
        "RunFrame", "GcSend", "GcRecv", "EconWearableSpawn", "GemRules",
        "ItemInLoadout", "NetFilter", "SequenceDataChanged"};

    std::vector<std::string> Events;
    int FailureIndex = -1;
    int Prepared = 0;
    bool Active = false;
    bool Initialized = false;
    MH_STATUS InitResult = MH_OK;
    MH_STATUS EnableResult = MH_OK;

    void Require(bool Condition, const char* Explanation)
    {
        if (!Condition)
            throw std::runtime_error(Explanation);
    }

    void Reset()
    {
        Events.clear();
        FailureIndex = -1;
        Prepared = 0;
        Active = false;
        Initialized = false;
        InitResult = MH_OK;
        EnableResult = MH_OK;
    }

    bool Prepare(int Index)
    {
        Require(Initialized, "A hook was prepared before MinHook initialization");
        Require(!Active, "A hook was prepared after hooks became active");
        Require(Prepared == Index, "Hook preparation order changed or continued after a failure");
        Events.emplace_back(std::string("prepare:") + HookNames[Index]);
        if (Index == FailureIndex)
            return false;
        ++Prepared;
        return true;
    }

    std::vector<std::string> PreparationEvents(int Count)
    {
        std::vector<std::string> Expected{"initialize"};
        for (int Index = 0; Index < Count; ++Index)
            Expected.emplace_back(std::string("prepare:") + HookNames[Index]);
        return Expected;
    }

    void ExpectEvents(const std::vector<std::string>& Expected)
    {
        if (Events != Expected)
        {
            std::cerr << "Observed lifecycle:";
            for (const auto& Event : Events)
                std::cerr << ' ' << Event;
            std::cerr << '\n';
            throw std::runtime_error("Unexpected lifecycle operation order");
        }
    }

    void AppendRollback(std::vector<std::string>& Expected)
    {
        Expected.insert(Expected.end(), {"disable-all", "remove-all", "uninitialize"});
    }

    void TestSuccessfulActivation()
    {
        Reset();
        Require(Hooks::Install(), "Complete hook preparation should succeed");
        auto Expected = PreparationEvents(8);
        Expected.emplace_back("enable-all");
        ExpectEvents(Expected);
        Require(Prepared == 8 && Active && Initialized,
                "Success should leave exactly eight prepared hooks active");
    }

    void TestEveryPreparationFailure()
    {
        // Test early, middle, and last-target failures, not just one selected
        // branch: every incomplete setup must stop before global activation.
        for (int Index = 0; Index < 8; ++Index)
        {
            Reset();
            FailureIndex = Index;
            Require(!Hooks::Install(), "A failed hook preparation must fail initialization");
            auto Expected = PreparationEvents(Index + 1);
            AppendRollback(Expected);
            ExpectEvents(Expected);
            Require(!Active && !Initialized && Prepared == 0,
                    "A preparation failure must leave the fixture inactive and cleared");
        }
    }

    void TestActivationFailureRollback()
    {
        Reset();
        EnableResult = MH_ERROR_MEMORY_PROTECT;
        Require(!Hooks::Install(), "Failed global activation must fail initialization");
        auto Expected = PreparationEvents(8);
        Expected.emplace_back("enable-all");
        AppendRollback(Expected);
        ExpectEvents(Expected);
        Require(!Active && !Initialized && Prepared == 0,
                "A global activation failure must roll back every prepared hook");
    }

    void TestInitializationFailure()
    {
        Reset();
        InitResult = MH_ERROR_MEMORY_ALLOC;
        Require(!Hooks::Install(), "Failed MinHook initialization must be reported");
        ExpectEvents({"initialize"});
        Require(!Active && !Initialized && Prepared == 0,
                "Failed MinHook initialization must not prepare or activate hooks");
    }
}

namespace RunFrameHook { bool Install() { return Prepare(0); } }
namespace GcSendHook { bool Install() { return Prepare(1); } }
namespace GcRecvHook { bool Install() { return Prepare(2); } }
namespace EconWearableSpawnHook { bool Install() { return Prepare(3); } }
namespace GemRulesHook { bool Install() { return Prepare(4); } }
namespace ItemInLoadoutHook { bool Install() { return Prepare(5); } }
namespace NetFilterHook { bool Install() { return Prepare(6); } }
namespace SequenceDataChangedHook { bool Install() { return Prepare(7); } }

namespace Logger
{
    void Write(const char*, const char*, ...) {}
}

extern "C" MH_STATUS WINAPI MH_Initialize()
{
    Events.emplace_back("initialize");
    if (InitResult == MH_OK)
        Initialized = true;
    return InitResult;
}

extern "C" MH_STATUS WINAPI MH_EnableHook(LPVOID Target)
{
    Require(Target == MH_ALL_HOOKS, "Activation must be one operation over all prepared hooks");
    Require(Prepared == 8, "Hooks became enabled before all eight targets were prepared");
    Require(Initialized && !Active, "Unexpected global activation state");
    Events.emplace_back("enable-all");
    // Model even a partially successful activation before a reported error;
    // rollback must disable it before removing trampolines.
    Active = true;
    return EnableResult;
}

extern "C" MH_STATUS WINAPI MH_DisableHook(LPVOID Target)
{
    Require(Target == MH_ALL_HOOKS, "Rollback must disable all hooks");
    Events.emplace_back("disable-all");
    Active = false;
    return MH_OK;
}

extern "C" MH_STATUS WINAPI MH_RemoveHook(LPVOID Target)
{
    Require(Target == MH_ALL_HOOKS, "Rollback must remove all hooks");
    Require(!Active, "Rollback removed hooks before disabling active detours");
    Events.emplace_back("remove-all");
    Prepared = 0;
    return MH_OK;
}

extern "C" MH_STATUS WINAPI MH_Uninitialize()
{
    Require(!Active && Prepared == 0, "MinHook was uninitialized before hooks were removed");
    Events.emplace_back("uninitialize");
    Initialized = false;
    return MH_OK;
}

extern "C" const char* WINAPI MH_StatusToString(MH_STATUS)
{
    return "fixture-status";
}

int main()
{
    try
    {
        TestSuccessfulActivation();
        TestEveryPreparationFailure();
        TestActivationFailureRollback();
        TestInitializationFailure();
        std::cout << "PASS: hook activation ordering and ten failure paths\n";
        return 0;
    }
    catch (const std::exception& Error)
    {
        std::cerr << "FAIL: " << Error.what() << '\n';
        return 1;
    }
}
