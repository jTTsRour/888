#include "EmblemEffect.h"

#include "Changer/Inventory/FakeItems.h"
#include "Changer/Items/AssetPrecache.h"
#include "Changer/Items/FakeLoadout.h"
#include "Changer/Match/NetSkins.h"
#include "Changer/Match/ImpactEffects.h"
#include "Changer/Match/ParticleReplace.h"
#include "SDK/EntitySystem/CGameEntitySystem.h"
#include "SDK/EntitySystem/EntityUtils/C_BaseEntity.h"
#include "SDK/EntitySystem/EntityUtils/C_DOTAPlayerController.h"
#include "SDK/EntitySystem/EntityUtils/C_DOTA_BaseNPC_Hero.h"
#include "SDK/GameRules/C_DOTAGamerules.h"
#include "SDK/Logger/Logger.h"
#include "SDK/NetDelta/EntityWorld.h"
#include "SDK/NetDelta/ResourceId.h"
#include "SDK/Network/CNetMessage.h"
#include "SDK/Panorama/Panorama.h"
#include "SDK/Protobuf/CProtobufMessage.h"
#include "SDK/ResourceSystem/CResourceSystem.h"

#include "dota_usermessages.pb.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <limits>
#include <mutex>
#include <string>
#include <type_traits>

namespace
{
    constexpr const char* EmblemType = "diretide_effect";
    constexpr const char* EmblemAsset = "emblem_attack_effect";
    constexpr std::uint32_t PlayerLoadoutClass = 1000;
    constexpr std::uint32_t EmblemSlot = 13;
    constexpr std::uint32_t NetworkIndexMask = 0x3FFF;
    constexpr int ServerAdditionalLogLimit = 200;

    std::mutex PathMutex;
    std::string AttackPath;
    std::atomic<int> ServerAdditionalLogs{0};

    const char* AuraPath(std::uint32_t Definition)
    {
        switch (Definition)
        {
        case 13453: return "particles/econ/events/diretide_2020/emblem/fall20_emblem_effect.vpcf";
        case 18379: return "particles/econ/events/diretide_2020/emblem/fall20_emblem_v3_effect.vpcf";
        case 18393: return "particles/econ/events/diretide_2020/emblem/fall20_emblem_v2_effect.vpcf";
        case 18394: return "particles/econ/events/diretide_2020/emblem/fall20_emblem_v1_effect.vpcf";
        default: return nullptr;
        }
    }

    const char* SelectedAura()
    {
        const char* Path = nullptr;
        FakeItems::ForEach([&](CSOEconItem& Item) {
            for (const auto& State : Item.equipped_state())
                if (EmblemEffect::UsesPersonalAura(Item.def_index(), State.new_class(), State.new_slot()))
                    Path = AuraPath(Item.def_index());
        });
        return Path;
    }

    struct ActiveAura
    {
        const char* Path = nullptr;
        CHandle Hero;
        std::uint32_t Connection = 0;
        int Particle = -1;
    };

    ActiveAura Aura;
    std::chrono::steady_clock::time_point NextAuraAttempt;
    bool ReportedAuraFailure = false;

    bool HasParticleMethods(V8::Local Particles)
    {
        if (!Particles || !V8::IsObject(Particles))
            return false;
        constexpr const char* Methods[] = {"CreateParticle", "DestroyParticleEffect", "ReleaseParticleIndex"};
        for (const char* Name : Methods)
        {
            const auto Method = V8::Get(Panorama::Isolate(), Particles, Panorama::Context(), Name);
            if (!Method || !V8::IsFunction(Method))
                return false;
        }
        return true;
    }

    void UpdateAura()
    {
        const char* Path = C_DOTAGamerules::IsInGame() ? SelectedAura() : nullptr;
        const auto* Hero = Path ? C_DOTAPlayerController::LocalHero() : nullptr;
        const CHandle Handle = Hero ? Hero->Handle() : CHandle{};

        const auto Connection = NetDelta::EntityWorld::Instance().Connection();
        if (Aura.Particle >= 0 && Aura.Connection != Connection)
            Aura = {};
        if (Aura.Particle >= 0 && Aura.Path == Path && Aura.Hero == Handle)
            return;
        if (Aura.Particle < 0 && !Handle.IsValid())
            return;

        const auto Now = std::chrono::steady_clock::now();
        if (Now < NextAuraAttempt)
            return;
        NextAuraAttempt = Now + std::chrono::seconds(1);

        Panorama::Scope Scope(Panorama::PanelRoot::Hud);
        if (!Scope.IsValid())
        {
            if (!ReportedAuraFailure)
                LogW("Personal emblem aura: no HUD context with Panorama Particles");
            ReportedAuraFailure = true;
            return;
        }
        V8::Local Global = Panorama::Global();
        V8::Local Particles = V8::Get(Panorama::Isolate(), Global, Panorama::Context(), "Particles");
        if (!HasParticleMethods(Particles))
        {
            if (!ReportedAuraFailure)
                LogW("Personal emblem aura: Panorama Particles is unavailable");
            ReportedAuraFailure = true;
            return;
        }

        if (Aura.Particle >= 0)
        {
            V8::Local ImmediateValue = Panorama::Number(1);
            V8::Local DestroyArgs[] = {
                Panorama::Number(Aura.Particle), Panorama::Invoke(Global, "Boolean", 1, &ImmediateValue)};
            if (!DestroyArgs[1] || !Panorama::Invoke(Particles, "DestroyParticleEffect", 2, DestroyArgs))
                return;
            Panorama::Invoke(Particles, "ReleaseParticleIndex", 1, DestroyArgs);
            Aura = {};
        }

        if (!Handle.IsValid())
            return;
        AssetPrecache::Ensure(Path);
        V8::Local CreateArgs[] = {
            Panorama::String(Path), Panorama::Number(static_cast<int>(C_BaseEntity::EParticleAttach::AbsOriginFollow)),
            Panorama::Number(Handle.Index())};
        V8::Local Result = Panorama::Invoke(Particles, "CreateParticle", 3, CreateArgs);
        const double Index = Result && V8::TypeOf(Panorama::Isolate(), Result) == "number"
            ? V8::NumberValue(Result, Panorama::Context()) : -1.0;
        if (!std::isfinite(Index) || Index < 0 || Index > std::numeric_limits<int>::max() || Index != std::floor(Index))
        {
            if (!ReportedAuraFailure)
                LogW("Personal emblem aura: CreateParticle did not return an index");
            ReportedAuraFailure = true;
            return;
        }

        Aura = {Path, Handle, Connection, static_cast<int>(Index)};
        ReportedAuraFailure = false;
        NextAuraAttempt = {};
        Log("Personal emblem aura %s on hero %u", Path, Handle.Index());
    }

    std::string CurrentPath()
    {
        std::lock_guard<std::mutex> Lock(PathMutex);
        return AttackPath;
    }

    template <typename T>
    void Apply(CNetMessage* Message)
    {
        CProtobufMessage* Proto = Message->Proto();
        T Projectile;
        if (!Proto || !Proto->CopyTo(Projectile))
            return;

        bool Changed = false;
        const int Source = static_cast<int>(Projectile.source() & NetworkIndexMask);
        const bool OwnAttack = Projectile.is_attack() && Projectile.has_source() && NetSkins::IsOwnHero(Source);
        std::uint64_t Particle = static_cast<std::uint64_t>(Projectile.particle_system_handle());
        CGameEntitySystem* Entities = CGameEntitySystem::Get();
        C_BaseEntity* SourceEntity = OwnAttack && Entities ? Entities->Entity(Source) : nullptr;
        bool Swapped = SourceEntity && NetSkins::IsSwapped(Source, SourceEntity->ModelId());
        if (Swapped && ParticleReplace::Replace(Particle))
        {
            Projectile.set_particle_system_handle(static_cast<std::int64_t>(Particle));
            Changed = true;
        }
        if constexpr (std::is_same_v<T, CDOTAUserMsg_TE_Projectile>)
        {
            if (Swapped)
                ImpactEffects::OnAttackProjectile(Source, Projectile.handle(), Projectile.target());
        }

        if (Projectile.has_additional_particle_system_handle() && Projectile.additional_particle_system_handle())
        {
            if (ServerAdditionalLogs.fetch_add(1) < ServerAdditionalLogLimit)
            {
                CResourceSystem* Resources = CResourceSystem::Get();
                const char* Name = Resources ? Resources->Name(static_cast<std::uint64_t>(Projectile.additional_particle_system_handle())) : nullptr;
                Log("Emblem server additional %s source %u", Name ? Name : "?", Projectile.source());
            }
        }
        else if (OwnAttack)
        {
            std::string Path = CurrentPath();
            if (!Path.empty())
            {
                AssetPrecache::Ensure(Path);
                Projectile.set_additional_particle_system_handle(static_cast<std::int64_t>(NetDelta::ResourceId(Path.c_str())));
                Changed = true;
            }
        }

        if (!Changed)
            return;
        if (!Proto->CopyFrom(Projectile))
            LogE("Projectile write back failed");
    }
}

bool EmblemEffect::UsesPersonalAura(std::uint32_t Definition, std::uint32_t Class, std::uint32_t Slot)
{
    return Class == PlayerLoadoutClass && Slot == EmblemSlot && AuraPath(Definition);
}

void EmblemEffect::Update()
{
    std::string Path = FakeLoadout::Find(FakeLoadout::EquippedModifiers(), EmblemType, EmblemAsset);
    {
        std::lock_guard<std::mutex> Lock(PathMutex);
        if (Path != AttackPath)
            Log("Emblem attack effect %s", Path.empty() ? "none" : Path.c_str());
        AttackPath = std::move(Path);
    }
    UpdateAura();
}

void EmblemEffect::OnProjectile(CNetMessage* Message, bool Located)
{
    if (!Message)
        return;
    if (Located)
        Apply<CDOTAUserMsg_TE_ProjectileLoc>(Message);
    else
        Apply<CDOTAUserMsg_TE_Projectile>(Message);
}
