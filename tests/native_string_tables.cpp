#include "SDK/NetDelta/BitStream.h"
#include "SDK/NetDelta/StringTables.h"
#include "SDK/Logger/Logger.h"
#include "netmessages.pb.h"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace Logger
{
    void Write(const char*, const char*, ...) {}
}

namespace
{
    void Require(bool Condition, const char* Message)
    {
        if (!Condition)
            throw std::runtime_error(Message);
    }

    std::vector<std::uint8_t> Header(std::uint32_t Length)
    {
        std::vector<std::uint8_t> Result;
        NetDelta::AppendVarUint32(Result, Length);
        return Result;
    }

    void ExpectDecoded(const std::vector<std::uint8_t>& Encoded, const std::string& Expected)
    {
        std::vector<std::uint8_t> Output;
        Require(NetDelta::SnappyDecompress(Encoded.data(), Encoded.size(), Output),
                "A valid Snappy stream was rejected");
        Require(std::string(Output.begin(), Output.end()) == Expected,
                "Snappy decompression produced different bytes");
    }

    void ExpectRejected(const std::vector<std::uint8_t>& Encoded)
    {
        std::vector<std::uint8_t> Output;
        Require(!NetDelta::SnappyDecompress(Encoded.data(), Encoded.size(), Output),
                "A malformed Snappy stream was accepted");
    }

    std::vector<std::uint8_t> Literal(const std::vector<std::uint8_t>& Plain)
    {
        Require(!Plain.empty() && Plain.size() <= 60, "Fixture literal must fit a short Snappy tag");
        auto Result = Header(static_cast<std::uint32_t>(Plain.size()));
        Result.push_back(static_cast<std::uint8_t>((Plain.size() - 1) << 2));
        Result.insert(Result.end(), Plain.begin(), Plain.end());
        return Result;
    }

    void TestValidStreams()
    {
        ExpectDecoded({0}, "");
        ExpectDecoded({5, 16, 'h', 'e', 'l', 'l', 'o'}, "hello");

        // All three copy encodings must support a source range that overlaps
        // the newly appended output, rather than using memcpy semantics.
        ExpectDecoded({10, 4, 'a', 'b', 17, 2}, "ababababab");
        ExpectDecoded({10, 4, 'a', 'b', 30, 2, 0}, "ababababab");
        ExpectDecoded({10, 4, 'a', 'b', 31, 2, 0, 0, 0}, "ababababab");

        auto Extended = Header(70);
        Extended.insert(Extended.end(), {240, 69});
        Extended.insert(Extended.end(), 70, 'x');
        ExpectDecoded(Extended, std::string(70, 'x'));
    }

    void TestRejectedStreams()
    {
        ExpectRejected({});
        ExpectRejected({0x80});
        ExpectRejected({0x80, 0x80, 0x80, 0x80, 0x80});
        ExpectRejected({0x80, 0x80, 0x80, 0x80, 0x10});
        ExpectRejected({0xFF, 0xFF, 0xFF, 0xFF, 0x7F});

        ExpectRejected({2, 4, 'a'});                   // Truncated literal.
        ExpectRejected({1, 240});                      // Missing extended length byte.
        ExpectRejected({4, 1});                        // Truncated one-byte copy.
        ExpectRejected({4, 2, 1});                     // Truncated two-byte copy.
        ExpectRejected({4, 3, 1, 0, 0});               // Truncated four-byte copy.
        ExpectRejected({5, 0, 'a', 1, 0});             // Copy distance zero.
        ExpectRejected({5, 0, 'a', 1, 2});             // Copy before output begins.
        ExpectRejected({3, 4, 'a', 'b'});              // Output shorter than declared.
        ExpectRejected({1, 4, 'a', 'b'});              // Literal exceeds declared length.
        ExpectRejected({4, 0, 'a', 1, 1});             // Copy exceeds declared length.
        ExpectRejected({0, 252, 255, 255, 255, 255});   // Extended length uint32 wrap.

        std::vector<std::uint8_t> Output{0x11};
        const auto Capacity = Output.capacity();
        const auto Oversized = Header(64u * 1024u * 1024u + 1u);
        Require(!NetDelta::SnappyDecompress(Oversized.data(), Oversized.size(), Output),
                "An oversized uncompressed length was accepted");
        Require(Output.empty() && Output.capacity() == Capacity,
                "An oversized header allocated decompression storage");
        Require(!NetDelta::SnappyDecompress(nullptr, 1, Output),
                "A null input pointer with nonzero size was accepted");
    }

    void TestCompressedCreateMessage()
    {
        NetDelta::BitWriter Bits;
        Bits.WriteBool(true);        // Sequential index zero.
        Bits.WriteBool(true);        // Entry has a key.
        Bits.WriteBool(false);       // Full key, without history reuse.
        Bits.WriteString("17");
        Bits.WriteBool(true);        // Entry has user data.
        Bits.WriteBits(3, 17);        // Three bytes, normal length encoding.
        Bits.WriteBits(0xDE, 8);
        Bits.WriteBits(0xAD, 8);
        Bits.WriteBits(0xBE, 8);

        const auto Compressed = Literal(Bits.Buffer());
        CSVCMsg_CreateStringTable Message;
        Message.set_name("instancebaseline");
        Message.set_num_entries(1);
        Message.set_data_compressed(true);
        Message.set_string_data(Compressed.data(), Compressed.size());

        NetDelta::StringTables Tables;
        Tables.OnCreate(Message);
        const auto* Baseline = Tables.Baseline(17);
        Require(Baseline && *Baseline == std::vector<std::uint8_t>{0xDE, 0xAD, 0xBE},
                "Compressed CreateStringTable did not create the expected baseline");
        Tables.Clear();
        Require(!Tables.Baseline(17), "StringTables::Clear left a baseline behind");
    }
}

int main()
{
    try
    {
        TestValidStreams();
        TestRejectedStreams();
        TestCompressedCreateMessage();
        std::cout << "PASS: bounded Snappy decoding and compressed string-table creation\n";
        return 0;
    }
    catch (const std::exception& Error)
    {
        std::cerr << "FAIL: " << Error.what() << '\n';
        return 1;
    }
}
