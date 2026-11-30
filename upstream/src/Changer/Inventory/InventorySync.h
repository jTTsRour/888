#pragma once

#include <cstdint>
#include <string>

class CSOEconItem;

namespace InventorySync
{
    void Update();
    void Refresh();
    std::string SerializeForClient(const CSOEconItem& Item);
    bool Rewrite(std::uint32_t EMsg, std::string& Body);
}
