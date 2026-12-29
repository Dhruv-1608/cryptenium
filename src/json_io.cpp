#include "json_io.hpp"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <map>
#include <memory>
#include <stdexcept>
#include <variant>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace cryptenium::jsonio {

namespace {

// ---------------------------------------------------------------------------
// Minimal JSON value model + recursive-descent parser (no external deps).
// ---------------------------------------------------------------------------

struct JsonValue;
using JsonArray  = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue>;

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string str;
    JsonArray array;
    JsonObject object;

    const JsonValue* get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
};

class Parser {
public:
    explicit Parser(const std::string& s) : s_(s) {}

    JsonValue parse_document() {
        skip_ws();
        JsonValue v = parse_value();
        skip_ws();
        if (pos_ != s_.size()) {
            throw std::runtime_error("json: trailing characters after document");
        }
        return v;
    }

private:
    const std::string& s_;
    std::size_t pos_ = 0;

    [[noreturn]] void fail(const std::string& msg) const {
        throw std::runtime_error("json: " + msg + " at offset " +
                                 std::to_string(pos_));
    }

    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' ||
                s_[pos_] == '\n' || s_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool consume(char c) {
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    void expect(char c) {
        if (!consume(c)) fail(std::string("expected '") + c + "'");
    }

    bool literal(const char* lit, std::size_t len) {
        if (s_.compare(pos_, len, lit) == 0) {
            pos_ += len;
            return true;
        }
        return false;
    }

    JsonValue parse_value() {
        skip_ws();
        if (pos_ >= s_.size()) fail("unexpected end of input");

        char c = s_[pos_];
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') {
            JsonValue v;
            v.type = JsonValue::Type::String;
            v.str = parse_string();
            return v;
        }
        if (literal("true", 4)) {
            JsonValue v;
            v.type = JsonValue::Type::Bool;
            v.boolean = true;
            return v;
        }
        if (literal("false", 5)) {
            JsonValue v;
            v.type = JsonValue::Type::Bool;
            v.boolean = false;
            return v;
        }
        if (literal("null", 4)) return JsonValue{};
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parse_number();
        }
        fail("unexpected character");
    }

    JsonValue parse_object() {
        expect('{');
        JsonValue v;
        v.type = JsonValue::Type::Object;
        skip_ws();
        if (consume('}')) return v;

        while (true) {
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != '"') fail("expected object key");
            std::string key = parse_string();
            skip_ws();
            expect(':');
            v.object[key] = parse_value();
            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) break;
            fail("expected ',' or '}' in object");
        }
        return v;
    }

    JsonValue parse_array() {
        expect('[');
        JsonValue v;
        v.type = JsonValue::Type::Array;
        skip_ws();
        if (consume(']')) return v;

        while (true) {
            v.array.push_back(parse_value());
            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) break;
            fail("expected ',' or ']' in array");
        }
        return v;
    }

    JsonValue parse_number() {
        std::size_t start = pos_;
        if (consume('-')) {}
        while (pos_ < s_.size() &&
               std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            while (pos_ < s_.size() &&
                   std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                ++pos_;
            }
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            while (pos_ < s_.size() &&
                   std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                ++pos_;
            }
        }
        if (pos_ == start) fail("invalid number");
        JsonValue v;
        v.type = JsonValue::Type::Number;
        try {
            v.number = std::stod(s_.substr(start, pos_ - start));
        } catch (...) {
            fail("invalid number");
        }
        return v;
    }

    static void append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    std::uint32_t parse_hex4() {
        if (pos_ + 4 > s_.size()) fail("truncated \\u escape");
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9')      v |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(c - 'A' + 10);
            else fail("invalid \\u escape");
        }
        return v;
    }

    std::string parse_string() {
        expect('"');
        std::string out;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return out;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) fail("truncated escape");
            char e = s_[pos_++];
            switch (e) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    std::uint32_t cp = parse_hex4();
                    // Surrogate pair.
                    if (cp >= 0xD800 && cp <= 0xDBFF &&
                        pos_ + 1 < s_.size() && s_[pos_] == '\\' &&
                        s_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        std::uint32_t lo = parse_hex4();
                        if (lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        }
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: fail("invalid escape character");
            }
        }
        fail("unterminated string");
    }
};

std::string escape_json(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string now_iso8601() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

const std::string* get_string(const JsonValue& obj, const std::string& key) {
    const JsonValue* v = obj.get(key);
    if (v == nullptr || v->type != JsonValue::Type::String) return nullptr;
    return &v->str;
}

} // anonymous namespace

std::string to_json(const std::vector<Entry>& entries, bool include_passwords) {
    std::string out;
    out += "{\n";
    out += "  \"format\": \"cryptenium-export\",\n";
    out += "  \"version\": 1,\n";
    out += "  \"exported_at\": \"" + now_iso8601() + "\",\n";
    out += std::string("  \"include_passwords\": ") +
           (include_passwords ? "true" : "false") + ",\n";
    out += "  \"entries\": [";

    for (std::size_t i = 0; i < entries.size(); ++i) {
        const Entry& e = entries[i];
        out += (i == 0 ? "\n" : ",\n");
        out += "    {\n";
        out += "      \"service\": \"" + escape_json(e.service) + "\",\n";
        out += "      \"username\": \"" + escape_json(e.username) + "\"";
        if (include_passwords) {
            out += ",\n      \"password\": \"" + escape_json(e.password) + "\"\n";
        } else {
            out += "\n";
        }
        out += "    }";
    }
    out += entries.empty() ? "]\n" : "\n  ]\n";
    out += "}\n";
    return out;
}

ParsedExport from_json(const std::string& text) {
    Parser parser(text);
    JsonValue root = parser.parse_document();
    if (root.type != JsonValue::Type::Object) {
        throw std::runtime_error("json: root value must be an object");
    }

    const std::string* format = get_string(root, "format");
    if (format == nullptr || *format != "cryptenium-export") {
        throw std::runtime_error("json: not a cryptenium-export file");
    }

    const JsonValue* version = root.get("version");
    if (version == nullptr || version->type != JsonValue::Type::Number ||
        static_cast<int>(version->number) != 1) {
        throw std::runtime_error("json: unsupported export version");
    }

    const JsonValue* entries = root.get("entries");
    if (entries == nullptr || entries->type != JsonValue::Type::Array) {
        throw std::runtime_error("json: missing 'entries' array");
    }

    ParsedExport result;
    for (std::size_t i = 0; i < entries->array.size(); ++i) {
        const JsonValue& item = entries->array[i];
        if (item.type != JsonValue::Type::Object) {
            result.warnings.push_back("entry #" + std::to_string(i + 1) +
                                      " skipped: not an object");
            continue;
        }
        const std::string* service  = get_string(item, "service");
        const std::string* username = get_string(item, "username");
        const std::string* password = get_string(item, "password");

        if (service == nullptr || service->empty()) {
            result.warnings.push_back("entry #" + std::to_string(i + 1) +
                                      " skipped: missing or empty service");
            continue;
        }
        if (username == nullptr) {
            result.warnings.push_back("entry #" + std::to_string(i + 1) +
                                      " skipped: missing username");
            continue;
        }
        // Exports without passwords (metadata-only) are imported with an
        // empty password so the identity is preserved.
        result.entries.push_back({*service, *username,
                                  password != nullptr ? *password : ""});
    }
    return result;
}

void write_text_atomic(const std::string& path, const std::string& text) {
    std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f.is_open()) {
            throw std::runtime_error("export: cannot write file: " + tmp);
        }
        f.write(text.data(), static_cast<std::streamsize>(text.size()));
        f.flush();
        if (!f.good()) {
            throw std::runtime_error("export: write failed for: " + tmp);
        }
    }
#ifndef _WIN32
    ::chmod(tmp.c_str(), 0600);
#endif
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        throw std::runtime_error("export: atomic rename failed");
    }
}

std::string read_text(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) {
        throw std::runtime_error("import: cannot open file: " + path);
    }
    std::string data((std::istreambuf_iterator<char>(f)),
                     std::istreambuf_iterator<char>());
    if (!f.good() && !f.eof()) {
        throw std::runtime_error("import: read failed for: " + path);
    }
    return data;
}

} // namespace cryptenium::jsonio
