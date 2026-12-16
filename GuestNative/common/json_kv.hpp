#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>

namespace maddroid {

struct FlatJSONObject {
    std::unordered_map<std::string, std::string> strings;
    std::unordered_map<std::string, uint64_t> uints;

    bool requireString(const std::string& key, std::string& out, std::string& error) const;
    bool requireUInt32(const std::string& key, uint32_t& out, std::string& error) const;
};

bool parseFlatJSONString(const std::string& text, FlatJSONObject& out, std::string& error);
bool parseFlatJSONFile(const std::string& path, FlatJSONObject& out, std::string& error);
std::string escapeJSONString(const std::string& input);

}  // namespace maddroid
