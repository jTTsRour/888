#pragma once

#include <cstdint>

class CNetMessage;

namespace EmblemEffect
{
    bool UsesPersonalAura(std::uint32_t Definition, std::uint32_t Class, std::uint32_t Slot);
    void Update();
    void OnProjectile(CNetMessage* Message, bool Located);
}
