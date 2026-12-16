#include "json_kv.hpp"

#include <cctype>
#include <fstream>
#include <sstream>

namespace maddroid {

namespace {

void skipWhitespace(const std::string& text, size_t& pos) {
    while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos]))) {
        ++pos;
    }
}

bool parseQuotedString(const std::string& text, size_t& pos, std::string& out, std::string& error) {
    if (pos >= text.size() || text[pos] != '"') {
        error = "Expected opening quote for JSON string";
        return false;
    }
    ++pos;
    out.clear();
    while (pos < text.size()) {
        char ch = text[pos++];
        if (ch == '"') {
            return true;
        }
        if (ch == '\\') {
            if (pos >= text.size()) {
                error = "Unterminated escape sequence in JSON string";
                return false;
            }
            char esc = text[pos++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default:
                    out.push_back(esc);
                    break;
            }
        } else {
            out.push_back(ch);
        }
    }
    error = "Unterminated JSON string";
    return false;
}

}  // namespace

bool FlatJSONObject::requireString(const std::string& key, std::string& out, std::string& error) const {
    auto it = strings.find(key);
    if (it == strings.end()) {
        error = "Missing required string key '" + key + "'";
        return false;
    }
    out = it->second;
    return true;
}

bool FlatJSONObject::requireUInt32(const std::string& key, uint32_t& out, std::string& error) const {
    auto it = uints.find(key);
    if (it == uints.end()) {
        error = "Missing required uint32 key '" + key + "'";
        return false;
    }
    out = static_cast<uint32_t>(it->second);
    return true;
}

bool parseFlatJSONFile(const std::string& path, FlatJSONObject& out, std::string& error) {
    std::ifstream file(path);
    if (!file.is_open()) {
        error = "Cannot open JSON file: " + path;
        return false;
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return parseFlatJSONString(buffer.str(), out, error);
}

bool parseFlatJSONString(const std::string& text, FlatJSONObject& out, std::string& error) {
    size_t pos = 0;
    skipWhitespace(text, pos);
    if (pos >= text.size() || text[pos] != '{') {
        error = "Expected '{' at start of JSON object";
        return false;
    }
    ++pos;

    while (pos < text.size()) {
        skipWhitespace(text, pos);
        if (pos < text.size() && text[pos] == '}') {
            return true;
        }
        std::string key;
        if (!parseQuotedString(text, pos, key, error)) {
            return false;
        }
        skipWhitespace(text, pos);
        if (pos >= text.size() || text[pos] != ':') {
            error = "Expected ':' after key '" + key + "'";
            return false;
        }
        ++pos;
        skipWhitespace(text, pos);
        if (pos >= text.size()) {
            error = "Unexpected end of JSON after key '" + key + "'";
            return false;
        }
        if (text[pos] == '"') {
            std::string value;
            if (!parseQuotedString(text, pos, value, error)) {
                return false;
            }
            out.strings[key] = value;
        } else if (std::isdigit(static_cast<unsigned char>(text[pos]))) {
            size_t start = pos;
            while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos]))) {
                ++pos;
            }
            out.uints[key] = std::stoull(text.substr(start, pos - start));
        } else {
            error = "Unsupported JSON value type for key '" + key + "'";
            return false;
        }
        skipWhitespace(text, pos);
        if (pos < text.size() && text[pos] == ',') {
            ++pos;
        } else if (pos < text.size() && text[pos] == '}') {
            return true;
        } else {
            error = "Expected ',' or '}' after value for key '" + key + "'";
            return false;
        }
    }

    error = "Unterminated JSON object";
    return false;
}

std::string escapeJSONString(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char ch : input) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    out.push_back(' ');
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    return out;
}

}  // namespace maddroid
