#ifndef CRYPTENIUM_JSON_IO_HPP
#define CRYPTENIUM_JSON_IO_HPP

#include <string>
#include <vector>

#include "vault.hpp"

namespace cryptenium::jsonio {

// Result of parsing an export file.
struct ParsedExport {
    std::vector<Entry> entries;
    // Human-readable notes about skipped/malformed records (never fatal).
    std::vector<std::string> warnings;
};

// Serializes entries to the Cryptenium JSON export format.
// When include_passwords is false, the "password" field is omitted (use for
// safer, metadata-only backups).
std::string to_json(const std::vector<Entry>& entries, bool include_passwords);

// Parses a Cryptenium JSON export. Throws std::runtime_error on malformed
// JSON or a missing/unsupported format marker. Individual bad entries are
// skipped and reported in ParsedExport::warnings.
ParsedExport from_json(const std::string& text);

// Atomically writes text to path (temp file + rename), restricting permissions.
void write_text_atomic(const std::string& path, const std::string& text);

// Reads an entire text file. Throws std::runtime_error on I/O failure.
std::string read_text(const std::string& path);

} // namespace cryptenium::jsonio

#endif // CRYPTENIUM_JSON_IO_HPP
