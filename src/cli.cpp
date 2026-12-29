#include "cli.hpp"
#include "json_io.hpp"
#include "password_generator.hpp"
#include "platform.hpp"
#include "vault.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <thread>

#include <sys/stat.h>

namespace cryptenium {

namespace {

const std::string RESET   = "\033[0m";
const std::string GREEN   = "\033[32m";
const std::string YELLOW  = "\033[33m";
const std::string RED     = "\033[31m";
const std::string CYAN    = "\033[36m";
const std::string BOLD    = "\033[1m";

constexpr const char* VERSION_STRING = "1.1.0";

void print_green(const std::string& msg)  { std::cout << GREEN  << msg << RESET << "\n"; }
void print_yellow(const std::string& msg) { std::cout << YELLOW << msg << RESET << "\n"; }
void print_red(const std::string& msg)    { std::cout << RED    << msg << RESET << "\n"; }
void print_cyan(const std::string& msg)   { std::cout << CYAN   << msg << RESET << "\n"; }

// Prompts for the master password twice and requires a match.
std::string prompt_new_master_password() {
    while (true) {
        std::string p1 = platform::read_password("Enter master password: ");
        std::string p2 = platform::read_password("Confirm master password: ");
        if (p1 == p2) {
            return p1;
        }
        print_red("Passwords do not match. Try again.");
    }
}

// Reads a plain (echoed) line, stripping a trailing carriage return that can
// appear when stdin is piped on Windows.
std::string read_line() {
    std::string line;
    std::getline(std::cin, line);
    while (!line.empty() &&
           (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
        line.pop_back();
    }
    return line;
}

// Parses an unsigned integer flag value; returns false on invalid input.
bool parse_size(const std::string& text, std::size_t& out) {
    if (text.empty()) return false;
    try {
        std::size_t consumed = 0;
        unsigned long long v = std::stoull(text, &consumed, 10);
        if (consumed != text.size()) return false;
        out = static_cast<std::size_t>(v);
        return true;
    } catch (...) {
        return false;
    }
}

// Prints a human-readable size (e.g. 1.2 KiB).
std::string human_bytes(std::uint64_t bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 3) {
        value /= 1024.0;
        ++unit;
    }
    std::ostringstream os;
    if (unit == 0) {
        os << bytes << " " << units[unit];
    } else {
        os << std::fixed << std::setprecision(1) << value << " " << units[unit];
    }
    return os.str();
}

// Checks whether the file containing a password is readable by anyone other
// than the owner (used by `audit`).
bool has_loose_permissions(const std::string& path) {
#ifdef _WIN32
    (void)path;
    return false;  // ACL checks are platform-specific; treated as ok on Windows
#else
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return false;
    return (st.st_mode & 077) != 0;
#endif
}

// ---------------------------------------------------------------------------
// Password strength estimation (used by `audit` and `generate`).
// A lightweight heuristic similar in spirit to zxcvbn's coarse scoring.
// ---------------------------------------------------------------------------

namespace {

const char* const COMMON_PASSWORDS[] = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "monkey", "dragon", "111111", "iloveyou", "admin", "welcome",
    "login", "passw0rd", "master", "hello", "freedom", "whatever",
    "qwerty123", "1q2w3e4r", "sunshine", "princess", "football",
    "charlie", "aa123456", "donald", "password1", "qwertyuiop", "shadow",
};

bool is_common_password(const std::string& password) {
    std::string lower;
    lower.reserve(password.size());
    for (char c : password) {
        lower.push_back(static_cast<char>(
            (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c));
    }
    for (const char* common : COMMON_PASSWORDS) {
        if (lower == common) return true;
    }
    return false;
}

bool is_sequential_or_repeated(const std::string& password) {
    if (password.size() < 3) return false;

    // All identical characters ("aaaaaa").
    bool all_same = true;
    for (std::size_t i = 1; i < password.size(); ++i) {
        if (password[i] != password[0]) { all_same = false; break; }
    }
    if (all_same) return true;

    // Monotonic sequence ("abcdef", "123456", "654321").
    bool ascending = true;
    bool descending = true;
    for (std::size_t i = 1; i < password.size(); ++i) {
        int diff = static_cast<unsigned char>(password[i]) -
                   static_cast<unsigned char>(password[i - 1]);
        if (diff != 1)  ascending = false;
        if (diff != -1) descending = false;
    }
    return ascending || descending;
}

} // anonymous namespace

// Returns 0..4 (0 = very weak, 4 = strong), plus a short label.
int password_score(const std::string& password, std::string& label) {
    int score = 0;

    if (password.size() >= 8)  score += 1;
    if (password.size() >= 12) score += 1;
    if (password.size() >= 16) score += 1;

    bool has_lower = false, has_upper = false, has_digit = false, has_symbol = false;
    for (char c : password) {
        if (c >= 'a' && c <= 'z')      has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
        else if (c >= '0' && c <= '9') has_digit = true;
        else                           has_symbol = true;
    }

    int classes = static_cast<int>(has_lower) + static_cast<int>(has_upper) +
                  static_cast<int>(has_digit) + static_cast<int>(has_symbol);
    if (classes >= 3) score += 1;
    if (classes == 4) score += 1;

    if (is_common_password(password))   score = 0;
    if (is_sequential_or_repeated(password)) score = std::min(score, 1);
    if (password.size() < 6) score = std::min(score, 1);

    score = std::max(0, std::min(4, score));
    static const char* labels[] = {"very weak", "weak", "fair", "good", "strong"};
    label = labels[score];
    return score;
}

std::string score_color(int score) {
    switch (score) {
        case 0: return RED;
        case 1: return RED;
        case 2: return YELLOW;
        case 3: return CYAN;
        default: return GREEN;
    }
}

} // anonymous namespace

std::string CLI::vault_path(const std::vector<std::string>& args) {
    std::string override_path = get_flag(args, "--vault");
    if (!override_path.empty()) return override_path;
    return Vault::default_vault_path();
}

int CLI::run(int argc, char* argv[]) {
    if (!crypto::init()) {
        print_red("Fatal: failed to initialize cryptography (libsodium).");
        return 1;
    }

    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::vector<std::string> args(argv + 1, argv + argc);
    std::string command = args[0];

    if (command == "init")     return cmd_init(args);
    if (command == "add")      return cmd_add(args);
    if (command == "get")      return cmd_get(args);
    if (command == "list")     return cmd_list(args);
    if (command == "delete")   return cmd_delete(args);
    if (command == "update")   return cmd_update(args);
    if (command == "search")   return cmd_search(args);
    if (command == "audit")    return cmd_audit(args);
    if (command == "rekey")    return cmd_rekey(args);
    if (command == "status")   return cmd_status(args);
    if (command == "export")   return cmd_export(args);
    if (command == "import")   return cmd_import(args);
    if (command == "generate") return cmd_generate(args);
    if (command == "--version" || command == "version") {
        print_version();
        return 0;
    }
    if (command == "--help" || command == "help") {
        print_usage();
        return 0;
    }

    print_red("Unknown command: " + command);
    print_usage();
    return 1;
}

void CLI::print_version() {
    std::cout << "cryptenium " << VERSION_STRING
              << " (encrypted vault, Argon2id + XChaCha20-Poly1305)\n";
}

void CLI::print_usage() {
    std::cout << BOLD << "Cryptenium " << RESET << "- CLI Password Manager (encrypted vault)\n"
              << "\n"
              << "Usage:\n"
              << "  cryptenium init                          Initialize a new encrypted vault\n"
              << "  cryptenium add --service <s> --username <u> [--password <p>|--generate]\n"
              << "                     [--length <n>] [--symbols]\n"
              << "                                            Store a credential (prompts master password)\n"
              << "  cryptenium get --service <s> [--username <u>] [--show] [--timeout <s>]\n"
              << "                                            Retrieve a credential (copies password to clipboard)\n"
              << "  cryptenium list                          List all stored entries\n"
              << "  cryptenium search <query>                Find entries by service or username\n"
              << "  cryptenium update --service <s> [--username <u>] [--new-username <u>]\n"
              << "                     [--password <p>|--generate [--length <n>] [--symbols]]\n"
              << "                                            Update a credential's username or password\n"
              << "  cryptenium delete --service <s> [--username <u>]\n"
              << "                                            Delete a credential\n"
              << "  cryptenium rekey                         Change the master password (instant DEK re-wrap)\n"
              << "  cryptenium status                        Show vault metadata (no password required)\n"
              << "  cryptenium audit                         Report weak, reused, or empty passwords\n"
              << "  cryptenium export --out <file> [--redacted]\n"
              << "                                            Export entries to JSON (optionally without passwords)\n"
              << "  cryptenium import --in <file> [--overwrite]\n"
              << "                                            Import entries from a JSON export\n"
              << "  cryptenium generate [--length <n>] [--no-digits] [--no-lower]\n"
              << "                     [--no-upper] [--symbols]\n"
              << "                                            Generate a secure random password\n"
              << "  cryptenium version                       Show version\n"
              << "  cryptenium help                          Show this help\n"
              << "\n"
              << "Options:\n"
              << "  --vault <path>    Use an alternate vault file (overrides CRYPTENIUM_VAULT)\n"
              << "\n"
              << "The vault is stored encrypted at " << Vault::default_vault_path() << "\n";
}

std::string CLI::get_flag(const std::vector<std::string>& args,
                          const std::string& key) {
    for (std::size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == key) {
            return args[i + 1];
        }
    }
    return "";
}

bool CLI::has_flag(const std::vector<std::string>& args,
                   const std::string& key) {
    for (const auto& a : args) {
        if (a == key) return true;
    }
    return false;
}

int CLI::cmd_init(const std::vector<std::string>& args) {
    std::string path = vault_path(args);

    if (Vault::exists(path)) {
        print_yellow("A vault already exists at " + path);
        return 0;
    }

    std::string master = prompt_new_master_password();
    if (master.empty()) {
        print_red("Master password cannot be empty.");
        return 1;
    }

    try {
        if (Vault::create(path, master)) {
            print_green("Vault initialized successfully at " + path);
            print_yellow("Remember your master password — it cannot be recovered.");
            return 0;
        }
        print_red("Failed to create vault at " + path);
        return 1;
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
}

int CLI::cmd_add(const std::vector<std::string>& args) {
    std::string service  = get_flag(args, "--service");
    std::string username = get_flag(args, "--username");
    std::string password = get_flag(args, "--password");

    if (service.empty() || username.empty()) {
        print_red("Usage: cryptenium add --service <s> --username <u> [--password <p>|--generate]");
        return 1;
    }

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        if (has_flag(args, "--generate") || password.empty()) {
            std::size_t length = 16;
            std::string len_str = get_flag(args, "--length");
            if (!len_str.empty() && !parse_size(len_str, length)) {
                print_red("Invalid --length value.");
                return 1;
            }
            PasswordGenerator::Options opts;
            opts.use_symbols = has_flag(args, "--symbols");
            password = PasswordGenerator::generate_with_opts(length, opts);
            print_cyan("Generated password: " + password);
        }

        if (!vault.add({service, username, password})) {
            print_yellow("Entry for " + service + " (" + username + ") already exists.");
            return 1;
        }
        vault.save();
        print_green("Password for " + service + " (" + username + ") stored successfully.");
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_get(const std::vector<std::string>& args) {
    std::string service  = get_flag(args, "--service");
    std::string username = get_flag(args, "--username");

    if (service.empty()) {
        print_red("Usage: cryptenium get --service <s> [--username <u>] [--show] [--timeout <s>]");
        return 1;
    }

    bool show = has_flag(args, "--show");
    std::size_t timeout_s = 15;
    std::string timeout_str = get_flag(args, "--timeout");
    if (!timeout_str.empty()) {
        if (!parse_size(timeout_str, timeout_s) || timeout_s > 3600) {
            print_red("Invalid --timeout value (0-3600 seconds).");
            return 1;
        }
    }

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        auto entry = vault.find(service, username);
        if (!entry) {
            print_red("No entry found for " + service +
                      (username.empty() ? "" : " (" + username + ")"));
            return 1;
        }

        std::cout << "Service:  " << entry->service  << "\n"
                  << "Username: " << entry->username << "\n"
                  << "Password: ";

        if (show) {
            std::cout << entry->password << "\n";
        } else if (timeout_s == 0 && platform::clipboard_copy(entry->password)) {
            print_yellow("************ (copied to clipboard, not cleared)");
        } else if (platform::clipboard_copy(entry->password)) {
            std::cout << YELLOW << "************ (copied to clipboard, clears in "
                      << timeout_s << "s)" << RESET << "\n";
            std::this_thread::sleep_for(std::chrono::seconds(timeout_s));
            platform::clipboard_clear();
        } else {
            std::cout << entry->password << "\n";
        }
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_list(const std::vector<std::string>& args) {
    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_yellow("No vault found. Run 'cryptenium init' first.");
        return 0;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        const auto& entries = vault.entries();
        if (entries.empty()) {
            print_yellow("No entries in vault. Use 'cryptenium add' to add credentials.");
            return 0;
        }
        for (std::size_t i = 0; i < entries.size(); ++i) {
            std::cout << (i + 1) << ". " << entries[i].service
                      << " (" << entries[i].username << ")\n";
        }
        std::cout << "Total entries: " << entries.size() << "\n";
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_search(const std::vector<std::string>& args) {
    if (args.size() < 2 || args[1].empty() || args[1].rfind("--", 0) == 0) {
        print_red("Usage: cryptenium search <query>");
        return 1;
    }
    std::string query = args[1];

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        auto matches = vault.search(query);
        if (matches.empty()) {
            print_yellow("No entries match '" + query + "'.");
            return 0;
        }
        for (std::size_t i = 0; i < matches.size(); ++i) {
            std::cout << (i + 1) << ". " << matches[i].service
                      << " (" << matches[i].username << ")\n";
        }
        std::cout << "Matches: " << matches.size() << "\n";
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_update(const std::vector<std::string>& args) {
    std::string service      = get_flag(args, "--service");
    std::string username     = get_flag(args, "--username");
    std::string new_username = get_flag(args, "--new-username");
    std::string password     = get_flag(args, "--password");

    if (service.empty()) {
        print_red("Usage: cryptenium update --service <s> [--username <u>] [--new-username <u>] "
                  "[--password <p>|--generate]");
        return 1;
    }

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        auto entry = vault.find(service, username);
        if (!entry) {
            print_red("No entry found for " + service +
                      (username.empty() ? "" : " (" + username + ")"));
            return 1;
        }

        std::string target_username = new_username.empty() ? entry->username : new_username;
        std::string target_password = entry->password;

        if (has_flag(args, "--generate")) {
            std::size_t length = 16;
            std::string len_str = get_flag(args, "--length");
            if (!len_str.empty() && !parse_size(len_str, length)) {
                print_red("Invalid --length value.");
                return 1;
            }
            PasswordGenerator::Options opts;
            opts.use_symbols = has_flag(args, "--symbols");
            target_password = PasswordGenerator::generate_with_opts(length, opts);
            print_cyan("Generated password: " + target_password);
        } else if (!password.empty()) {
            target_password = password;
        }

        bool changing_identity = !new_username.empty() && new_username != entry->username;
        if (changing_identity) {
            if (!vault.update_identity(service, entry->username,
                                       target_username, target_password)) {
                print_yellow("An entry for " + service + " (" + target_username + ") already exists.");
                return 1;
            }
        } else {
            vault.update(service, entry->username, target_password);
        }
        vault.save();
        print_green("Credentials for " + service + " (" + target_username +
                    ") updated successfully.");
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_delete(const std::vector<std::string>& args) {
    std::string service  = get_flag(args, "--service");
    std::string username = get_flag(args, "--username");

    if (service.empty()) {
        print_red("Usage: cryptenium delete --service <s> [--username <u>]");
        return 1;
    }

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        auto entry = vault.find(service, username);
        if (!entry) {
            print_red("No entry found for " + service +
                      (username.empty() ? "" : " (" + username + ")"));
            return 1;
        }

        if (!has_flag(args, "--yes")) {
            std::cout << "Are you sure you want to delete credentials for "
                      << entry->service << " (" << entry->username << ")? (y/N): ";
            std::string confirm = read_line();
            if (confirm != "y" && confirm != "Y") {
                print_yellow("Deletion cancelled.");
                return 0;
            }
        }

        vault.remove(service, username);
        vault.save();
        print_green("Credentials for " + entry->service + " (" +
                    entry->username + ") deleted successfully.");
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_rekey(const std::vector<std::string>& args) {
    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string current = platform::read_password("Enter current master password: ");

        Vault vault;
        vault.open(path, current);

        std::string new_password = prompt_new_master_password();
        if (new_password.empty()) {
            print_red("Master password cannot be empty.");
            return 1;
        }

        vault.rekey(new_password);
        print_green("Master password changed. Entries were not re-encrypted "
                    "(only the wrapped DEK was re-keyed).");
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_status(const std::vector<std::string>& args) {
    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_yellow("No vault found at " + path);
        return 0;
    }

    try {
        auto info = Vault::inspect(path);
        std::cout << BOLD << "Vault status" << RESET << "\n"
                  << "  Path:          " << path << "\n"
                  << "  Format:        v" << static_cast<unsigned>(info.version) << "\n"
                  << "  Entries:       " << info.entry_count << "\n"
                  << "  File size:     " << human_bytes(info.file_size) << "\n"
                  << "  KDF:           Argon2id (" << (info.mem_limit / (1024U * 1024U))
                  << " MiB, " << info.ops_limit << " ops)\n";
        if (has_loose_permissions(path)) {
            print_yellow("  Warning:       vault file is readable by other users "
                         "(expected 0600).");
        }
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_audit(const std::vector<std::string>& args) {
    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        const auto& entries = vault.entries();
        if (entries.empty()) {
            print_yellow("Vault is empty — nothing to audit.");
            return 0;
        }

        std::map<std::string, int> password_use;
        for (const auto& e : entries) {
            if (!e.password.empty()) {
                password_use[e.password]++;
            }
        }

        std::size_t weak = 0, reused = 0, empty = 0, ok = 0;
        std::cout << BOLD << "Security audit" << RESET << " (" << entries.size()
                  << " entries)\n";
        for (const auto& e : entries) {
            std::string label = "empty";
            int score = 0;
            std::string issues;

            if (e.password.empty()) {
                ++empty;
                issues = "no password stored";
            } else {
                score = password_score(e.password, label);
                if (password_use[e.password] > 1) {
                    ++reused;
                    issues += "reused; ";
                }
                if (score <= 1) {
                    ++weak;
                    issues += "weak; ";
                }
                if (issues.empty()) {
                    ++ok;
                    issues = "ok";
                }
            }

            std::cout << "  [" << score_color(score) << label << RESET << "] "
                      << e.service << " (" << e.username << ") — "
                      << (issues.empty() ? "ok" : issues);
            if (!issues.empty() && issues.back() == ' ') issues.pop_back();
            std::cout << "\n";
        }

        std::cout << "\nSummary: " << ok << " ok, " << weak << " weak, "
                  << reused << " reused, " << empty << " empty\n";
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_export(const std::vector<std::string>& args) {
    std::string out_path = get_flag(args, "--out");
    if (out_path.empty()) {
        print_red("Usage: cryptenium export --out <file> [--redacted]");
        return 1;
    }

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    bool redacted = has_flag(args, "--redacted");

    try {
        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        std::string json = jsonio::to_json(vault.entries(), !redacted);
        jsonio::write_text_atomic(out_path, json);

        if (redacted) {
            print_yellow("Exported " + std::to_string(vault.entry_count()) +
                         " entries (redacted — passwords omitted) to " + out_path);
            print_yellow("This file contains service/username metadata in plaintext.");
        } else {
            print_yellow("Exported " + std::to_string(vault.entry_count()) +
                         " entries to " + out_path);
            print_red("WARNING: this file contains PLAINTEXT passwords! "
                      "Delete it after use.");
        }
        print_green("Export complete.");
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_import(const std::vector<std::string>& args) {
    std::string in_path = get_flag(args, "--in");
    if (in_path.empty()) {
        print_red("Usage: cryptenium import --in <file> [--overwrite]");
        return 1;
    }

    std::string path = vault_path(args);
    if (!Vault::exists(path)) {
        print_red("No vault found. Run 'cryptenium init' first.");
        return 1;
    }

    bool overwrite = has_flag(args, "--overwrite");

    try {
        jsonio::ParsedExport parsed = jsonio::from_json(jsonio::read_text(in_path));

        for (const auto& w : parsed.warnings) {
            print_yellow("Warning: " + w);
        }

        std::string master = platform::read_password("Enter master password: ");

        Vault vault;
        vault.open(path, master);

        std::size_t added = 0, updated = 0, skipped = 0;
        for (const auto& e : parsed.entries) {
            auto existing = vault.find(e.service, e.username);
            if (existing) {
                if (overwrite && !e.password.empty()) {
                    vault.update(e.service, e.username, e.password);
                    ++updated;
                } else {
                    ++skipped;
                }
            } else {
                vault.add(e);
                ++added;
            }
        }
        vault.save();

        print_green("Import complete: " + std::to_string(added) + " added, " +
                    std::to_string(updated) + " updated, " +
                    std::to_string(skipped) + " skipped.");
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

int CLI::cmd_generate(const std::vector<std::string>& args) {
    std::size_t length = 16;
    std::string len_str = get_flag(args, "--length");
    if (!len_str.empty()) {
        if (!parse_size(len_str, length)) {
            print_red("Invalid --length value.");
            return 1;
        }
    }

    PasswordGenerator::Options opts;
    opts.use_lowercase = !has_flag(args, "--no-lower");
    opts.use_uppercase = !has_flag(args, "--no-upper");
    opts.use_digits    = !has_flag(args, "--no-digits");
    opts.use_symbols   =  has_flag(args, "--symbols");

    try {
        std::string pwd = PasswordGenerator::generate_with_opts(length, opts);
        std::string label;
        int score = password_score(pwd, label);
        std::cout << "Generated password (" << length << " chars): "
                  << CYAN << pwd << RESET << " [strength: "
                  << score_color(score) << label << RESET << "]\n";
        if (has_flag(args, "--copy")) {
            if (platform::clipboard_copy(pwd)) {
                print_yellow("Copied to clipboard (clears in 15s).");
                std::this_thread::sleep_for(std::chrono::seconds(15));
                platform::clipboard_clear();
            } else {
                print_yellow("Could not access the clipboard.");
            }
        }
    } catch (const std::exception& e) {
        print_red(std::string("Error: ") + e.what());
        return 1;
    }
    return 0;
}

} // namespace cryptenium
