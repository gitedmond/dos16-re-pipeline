/*
 * iw_automation.cpp
 *
 * Headless, deterministic, scriptable test harness inside DOSBox-X.
 * Reads emulated VGA text memory (B800:0000, mode 3, 80x25) and injects
 * keystrokes through the emulated keyboard controller only when the guest
 * program is ready for input.
 *
 * Inert unless environment variable DBXA_DIR points to a folder containing
 * script.txt.
 */

#include "dosbox.h"
#include "pic.h"
#include "mem.h"
#include "regs.h"
#include "keyboard.h"
#include "dos_inc.h"
#include "bios.h"
#include "iw_automation.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <vector>

/* Declared in src/hardware/keyboard.cpp */
extern size_t KEYBOARD_BufferUsed(void);

namespace {

static constexpr int SCREEN_COLS = 80;
static constexpr int SCREEN_ROWS = 25;
static constexpr int SCREEN_CELLS = SCREEN_COLS * SCREEN_ROWS;
static constexpr PhysPt VGA_TEXT_PHYS = 0xB8000;
static constexpr double TICK_INTERVAL_MS = 1.0;
static constexpr double PROFILE_INTERVAL_MS = 5000.0;

/* Full CP437 (0x00..0xFF) to Unicode codepoint table. */
static const uint16_t kCp437ToUnicode[256] = {
    0x0020, 0x263A, 0x263B, 0x2665, 0x2666, 0x2663, 0x2660, 0x2022,
    0x25D8, 0x25CB, 0x25D9, 0x2642, 0x2640, 0x266A, 0x266B, 0x263C,
    0x25BA, 0x25C4, 0x2195, 0x203C, 0x00B6, 0x00A7, 0x25AC, 0x21A8,
    0x2191, 0x2193, 0x2192, 0x2190, 0x221F, 0x2194, 0x25B2, 0x25BC,
    0x0020, 0x0021, 0x0022, 0x0023, 0x0024, 0x0025, 0x0026, 0x0027,
    0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037,
    0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F,
    0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F,
    0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057,
    0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x005E, 0x005F,
    0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
    0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F,
    0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x007E, 0x2302,
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
    0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
    0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0
};

static void append_utf8(std::string& out, uint16_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

static std::string to_lower_ascii(const std::string& s) {
    std::string r = s;
    for (char& c : r) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return r;
}

static std::string trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

static std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok) out.push_back(tok);
    return out;
}

struct KeyStroke {
    KBD_KEYS key = KBD_NONE;
    bool shift = false;
    bool ctrl = false;
    bool alt = false;
    std::string label;
};

struct ScriptCmd {
    int line_no = 0;
    std::string raw;
    std::string op;   /* lowercase command name */
    std::string arg;  /* remainder after command */
};

struct ScreenSnapshot {
    uint8_t chars[SCREEN_CELLS];
    uint8_t attrs[SCREEN_CELLS];
    uint8_t cursor_row = 0;
    uint8_t cursor_col = 0;
    uint64_t hash = 0;
    std::string utf8_text;
    std::string lower_text;
};

struct DumpOnRule {
    bool armed = false;
    std::string op;       /* open, read, seek, exec, close, any */
    std::string pattern;  /* lowercase substring */
    std::string name;
    int remaining = 0;
    int fired = 0;
};

struct AutomationState {
    bool active = false;
    bool finished = false;
    std::string dir;

    std::vector<ScriptCmd> cmds;
    size_t pc = 0;
    bool cmd_started = false;
    double cmd_start_emu_ms = 0.0;
    double cmd_start_wall_ms = 0.0;

    /* Pending key queue for `key` and `type` commands */
    std::vector<KeyStroke> key_queue;
    size_t key_idx = 0;
    double key_wait_start_emu_ms = 0.0;
    double key_wait_start_wall_ms = 0.0;
    bool waiting_key_consume = false;

    /* Configuration */
    double timeout_ms = 600000.0; /* 600 emulated seconds */
    double settle_ms = 300.0;     /* 300 emulated ms */
    bool poll_required = true;
    bool fileio_log = false;

    /* Keyboard readiness state */
    bool empty_poll_seen = false;

    /* Screen stability tracking */
    uint64_t last_hash = 0;
    double hash_since_emu_ms = 0.0;
    bool screen_stable = false;
    uint64_t last_logged_hash = 0;
    bool has_logged_screen = false;

    /* Profiling & counters (per 5-emulated-second interval) */
    std::chrono::steady_clock::time_point wall_origin;
    double emu_origin_ms = 0.0;
    double next_profile_emu_ms = PROFILE_INTERVAL_MS;
    double last_profile_wall_ms = 0.0;
    uint64_t interval_empty_polls = 0;
    uint64_t interval_int21 = 0;
    std::vector<std::string> interval_files;

    /* INT 21h handle tracking & dumpon */
    std::map<uint16_t, std::string> handle_names;
    DumpOnRule dumpon;

    /* INT 67h EMS page-frame tracking */
    struct EmsSlot {
        bool mapped = false;
        uint16_t handle = 0;
        uint16_t logical_page = 0;
    };
    uint16_t ems_frame_seg = 0xE000;
    EmsSlot ems_slots[4];

    /* Coverage-guided autodump on new overlay loads */
    bool autodump_enabled = false;
    std::string autodump_prefix = "autodump";
    int autodump_count = 0;
    std::vector<uint64_t> autodump_seen_hashes;
};

static AutomationState g;

static double now_emu_ms() {
    return PIC_FullIndex() - g.emu_origin_ms;
}

static double now_wall_ms() {
    auto now = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::milli>(now - g.wall_origin).count();
}

static std::string join_path(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    char back = a.back();
    if (back == '/' || back == '\\') return a + b;
#ifdef _WIN32
    return a + "\\" + b;
#else
    return a + "/" + b;
#endif
}

static void append_line(const std::string& filename, const std::string& line) {
    std::ofstream ofs(join_path(g.dir, filename), std::ios::binary | std::ios::app);
    if (!ofs) return;
    ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
    ofs.put('\n');
    ofs.flush();
}

static void write_file_atomic(const std::string& filename, const std::string& content) {
    std::string final_path = join_path(g.dir, filename);
    std::string tmp_path = final_path + ".tmp";
    {
        std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
    }
    std::remove(final_path.c_str());
    std::rename(tmp_path.c_str(), final_path.c_str());
}

static void write_status(const std::string& status_line) {
    write_file_atomic("status.txt", status_line + "\n");
}

static void log_run(const std::string& msg) {
    char buf[128];
    std::snprintf(buf, sizeof(buf), "[emu=%9.1fms wall=%9.1fms] ", now_emu_ms(), now_wall_ms());
    append_line("run.log", std::string(buf) + msg);
}

static void read_screen(ScreenSnapshot& snap) {
    uint64_t h = 14695981039346656037ULL; /* FNV-1a 64-bit */
    for (int i = 0; i < SCREEN_CELLS; ++i) {
        uint8_t ch = phys_readb(VGA_TEXT_PHYS + static_cast<PhysPt>(i * 2));
        uint8_t at = phys_readb(VGA_TEXT_PHYS + static_cast<PhysPt>(i * 2 + 1));
        snap.chars[i] = ch;
        snap.attrs[i] = at;
        h ^= ch;
        h *= 1099511628211ULL;
        h ^= at;
        h *= 1099511628211ULL;
    }
    uint8_t page = phys_readb(0x462);
    if (page > 7) page = 0;
    snap.cursor_col = phys_readb(static_cast<PhysPt>(0x450 + page * 2));
    snap.cursor_row = phys_readb(static_cast<PhysPt>(0x451 + page * 2));
    h ^= snap.cursor_row;
    h *= 1099511628211ULL;
    h ^= snap.cursor_col;
    h *= 1099511628211ULL;
    snap.hash = h;

    snap.utf8_text.clear();
    snap.utf8_text.reserve(SCREEN_CELLS * 2 + SCREEN_ROWS);
    for (int r = 0; r < SCREEN_ROWS; ++r) {
        for (int c = 0; c < SCREEN_COLS; ++c) {
            uint8_t ch = snap.chars[r * SCREEN_COLS + c];
            append_utf8(snap.utf8_text, kCp437ToUnicode[ch]);
        }
        snap.utf8_text.push_back('\n');
    }
    snap.lower_text = to_lower_ascii(snap.utf8_text);
}

static std::string format_snapshot_file(const ScreenSnapshot& snap) {
    std::ostringstream oss;
    oss << snap.utf8_text;
    oss << "--- cursor row=" << static_cast<int>(snap.cursor_row)
        << " col=" << static_cast<int>(snap.cursor_col) << "\n";
    static const char kHex[] = "0123456789ABCDEF";
    for (int r = 0; r < SCREEN_ROWS; ++r) {
        std::string line;
        line.reserve(SCREEN_COLS * 2);
        for (int c = 0; c < SCREEN_COLS; ++c) {
            uint8_t at = snap.attrs[r * SCREEN_COLS + c];
            line.push_back(kHex[(at >> 4) & 0xF]);
            line.push_back(kHex[at & 0xF]);
        }
        oss << line << "\n";
    }
    return oss.str();
}

static bool parse_named_key(const std::string& token_in, KeyStroke& out) {
    out = KeyStroke{};
    out.label = token_in;
    std::string tok = to_lower_ascii(token_in);

    while (true) {
        if (tok.rfind("shift+", 0) == 0) {
            out.shift = true;
            tok = tok.substr(6);
        } else if (tok.rfind("ctrl+", 0) == 0) {
            out.ctrl = true;
            tok = tok.substr(5);
        } else if (tok.rfind("alt+", 0) == 0) {
            out.alt = true;
            tok = tok.substr(4);
        } else {
            break;
        }
    }

    if (tok.size() == 1) {
        char c = tok[0];
        if (c >= 'a' && c <= 'z') {
            static const KBD_KEYS kAlpha[26] = {
                KBD_a, KBD_b, KBD_c, KBD_d, KBD_e, KBD_f, KBD_g, KBD_h, KBD_i,
                KBD_j, KBD_k, KBD_l, KBD_m, KBD_n, KBD_o, KBD_p, KBD_q, KBD_r,
                KBD_s, KBD_t, KBD_u, KBD_v, KBD_w, KBD_x, KBD_y, KBD_z
            };
            out.key = kAlpha[c - 'a'];
            return true;
        }
        if (c >= '0' && c <= '9') {
            static const KBD_KEYS kNum[10] = {
                KBD_0, KBD_1, KBD_2, KBD_3, KBD_4, KBD_5, KBD_6, KBD_7, KBD_8, KBD_9
            };
            out.key = kNum[c - '0'];
            return true;
        }
    }

    static const std::map<std::string, KBD_KEYS> kNamed = {
        {"f1", KBD_f1}, {"f2", KBD_f2}, {"f3", KBD_f3}, {"f4", KBD_f4},
        {"f5", KBD_f5}, {"f6", KBD_f6}, {"f7", KBD_f7}, {"f8", KBD_f8},
        {"f9", KBD_f9}, {"f10", KBD_f10}, {"f11", KBD_f11}, {"f12", KBD_f12},
        {"enter", KBD_enter}, {"return", KBD_enter},
        {"esc", KBD_esc}, {"escape", KBD_esc},
        {"tab", KBD_tab},
        {"backspace", KBD_backspace}, {"bs", KBD_backspace},
        {"space", KBD_space},
        {"up", KBD_up}, {"down", KBD_down}, {"left", KBD_left}, {"right", KBD_right},
        {"home", KBD_home}, {"end", KBD_end},
        {"pgup", KBD_pageup}, {"pageup", KBD_pageup},
        {"pgdn", KBD_pagedown}, {"pagedown", KBD_pagedown},
        {"ins", KBD_insert}, {"insert", KBD_insert},
        {"del", KBD_delete}, {"delete", KBD_delete},
        {"minus", KBD_minus}, {"period", KBD_period},
        {"comma", KBD_comma}, {"slash", KBD_slash}
    };
    auto it = kNamed.find(tok);
    if (it != kNamed.end()) {
        out.key = it->second;
        return true;
    }
    return false;
}

static bool char_to_keystroke(char ch, KeyStroke& out) {
    out = KeyStroke{};
    out.label = std::string(1, ch);
    if (ch >= 'a' && ch <= 'z') {
        return parse_named_key(std::string(1, ch), out);
    }
    if (ch >= 'A' && ch <= 'Z') {
        out.shift = true;
        char lc = static_cast<char>(ch - 'A' + 'a');
        KeyStroke tmp;
        if (!parse_named_key(std::string(1, lc), tmp)) return false;
        out.key = tmp.key;
        return true;
    }
    if (ch >= '0' && ch <= '9') {
        return parse_named_key(std::string(1, ch), out);
    }
    switch (ch) {
        case ' ':  out.key = KBD_space; return true;
        case '-':  out.key = KBD_minus; return true;
        case '_':  out.key = KBD_minus; out.shift = true; return true;
        case '=':  out.key = KBD_equals; return true;
        case '+':  out.key = KBD_equals; out.shift = true; return true;
        case '[':  out.key = KBD_leftbracket; return true;
        case '{':  out.key = KBD_leftbracket; out.shift = true; return true;
        case ']':  out.key = KBD_rightbracket; return true;
        case '}':  out.key = KBD_rightbracket; out.shift = true; return true;
        case ';':  out.key = KBD_semicolon; return true;
        case ':':  out.key = KBD_semicolon; out.shift = true; return true;
        case '\'': out.key = KBD_quote; return true;
        case '"':  out.key = KBD_quote; out.shift = true; return true;
        case '`':  out.key = KBD_grave; return true;
        case '~':  out.key = KBD_grave; out.shift = true; return true;
        case '\\': out.key = KBD_backslash; return true;
        case '|':  out.key = KBD_backslash; out.shift = true; return true;
        case ',':  out.key = KBD_comma; return true;
        case '<':  out.key = KBD_comma; out.shift = true; return true;
        case '.':  out.key = KBD_period; return true;
        case '>':  out.key = KBD_period; out.shift = true; return true;
        case '/':  out.key = KBD_slash; return true;
        case '?':  out.key = KBD_slash; out.shift = true; return true;
        case '!':  out.key = KBD_1; out.shift = true; return true;
        case '@':  out.key = KBD_2; out.shift = true; return true;
        case '#':  out.key = KBD_3; out.shift = true; return true;
        case '$':  out.key = KBD_4; out.shift = true; return true;
        case '%':  out.key = KBD_5; out.shift = true; return true;
        case '^':  out.key = KBD_6; out.shift = true; return true;
        case '&':  out.key = KBD_7; out.shift = true; return true;
        case '*':  out.key = KBD_8; out.shift = true; return true;
        case '(':  out.key = KBD_9; out.shift = true; return true;
        case ')':  out.key = KBD_0; out.shift = true; return true;
        default: return false;
    }
}

static bool kbd_ready() {
    if (KEYBOARD_BufferUsed() != 0) return false;
    if (g.poll_required && !g.empty_poll_seen) return false;
    return true;
}

static void inject_keystroke(const KeyStroke& ks) {
    if (ks.ctrl)  KEYBOARD_AddKey(KBD_leftctrl, true);
    if (ks.alt)   KEYBOARD_AddKey(KBD_leftalt, true);
    if (ks.shift) KEYBOARD_AddKey(KBD_leftshift, true);

    KEYBOARD_AddKey(ks.key, true);
    KEYBOARD_AddKey(ks.key, false);

    if (ks.shift) KEYBOARD_AddKey(KBD_leftshift, false);
    if (ks.alt)   KEYBOARD_AddKey(KBD_leftalt, false);
    if (ks.ctrl)  KEYBOARD_AddKey(KBD_leftctrl, false);

    g.empty_poll_seen = false;
    g.waiting_key_consume = true;
}

static std::string read_asciiz_real(uint16_t seg, uint16_t off, size_t max_len = 128) {
    std::string out;
    PhysPt base = (static_cast<PhysPt>(seg) << 4) + off;
    for (size_t i = 0; i < max_len; ++i) {
        uint8_t b = phys_readb(base + static_cast<PhysPt>(i));
        if (b == 0) break;
        out.push_back(static_cast<char>(b));
    }
    return out;
}

static std::string read_program_path_from_psp(uint16_t psp_seg) {
    if (psp_seg == 0) return "";
    uint16_t env_seg = phys_readw((static_cast<PhysPt>(psp_seg) << 4) + 0x2C);
    if (env_seg == 0) return "";
    PhysPt env_base = static_cast<PhysPt>(env_seg) << 4;
    for (uint32_t i = 0; i < 32766; ++i) {
        if (phys_readb(env_base + i) == 0 && phys_readb(env_base + i + 1) == 0) {
            uint16_t count = phys_readw(env_base + i + 2);
            if (count == 1) {
                return read_asciiz_real(env_seg, static_cast<uint16_t>(i + 4), 128);
            }
            break;
        }
    }
    return "";
}

static void perform_memory_dump(const std::string& name, PhysPt start_phys, uint32_t length) {
    std::string bin_path = join_path(g.dir, name + ".bin");
    {
        std::ofstream ofs(bin_path, std::ios::binary | std::ios::trunc);
        if (ofs) {
            std::vector<uint8_t> buf(4096);
            uint32_t rem = length;
            PhysPt cur = start_phys;
            while (rem > 0) {
                uint32_t chunk = rem > buf.size() ? static_cast<uint32_t>(buf.size()) : rem;
                for (uint32_t i = 0; i < chunk; ++i) {
                    buf[i] = phys_readb(cur + i);
                }
                ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(chunk));
                cur += chunk;
                rem -= chunk;
            }
            ofs.flush();
        }
    }

    std::ostringstream map;
    map << std::hex << std::uppercase << std::setfill('0');
    map << "dump_name=" << name << "\n";
    map << "phys_start=0x" << std::setw(6) << start_phys << " length=0x" << std::setw(6) << length << "\n";
    map << "emu_ms=" << std::dec << std::fixed << std::setprecision(1) << now_emu_ms()
        << " wall_ms=" << now_wall_ms() << "\n\n";

    map << "[REGISTERS]\n" << std::hex << std::uppercase << std::setfill('0');
    map << "AX=" << std::setw(4) << reg_ax
        << " BX=" << std::setw(4) << reg_bx
        << " CX=" << std::setw(4) << reg_cx
        << " DX=" << std::setw(4) << reg_dx << "\n";
    map << "SI=" << std::setw(4) << reg_si
        << " DI=" << std::setw(4) << reg_di
        << " BP=" << std::setw(4) << reg_bp
        << " SP=" << std::setw(4) << reg_sp << "\n";
    map << "CS=" << std::setw(4) << SegValue(cs)
        << " DS=" << std::setw(4) << SegValue(ds)
        << " ES=" << std::setw(4) << SegValue(es)
        << " SS=" << std::setw(4) << SegValue(ss) << "\n";
    map << "IP=" << std::setw(4) << reg_ip
        << " FLAGS=" << std::setw(4) << reg_flags << "\n\n";

    map << "[STACK]\n";
    PhysPt stack_base = (static_cast<PhysPt>(SegValue(ss)) << 4) + reg_sp;
    for (int i = 0; i < 16; ++i) {
        uint16_t w = phys_readw(stack_base + static_cast<PhysPt>(i * 2));
        map << "SS:SP+" << std::setw(2) << (i * 2) << "=" << std::setw(4) << w;
        if ((i % 4) == 3) map << "\n"; else map << "  ";
    }
    map << "\n";

    uint16_t psp = dos.psp();
    uint16_t parent_psp = psp ? phys_readw((static_cast<PhysPt>(psp) << 4) + 0x16) : 0;
    uint16_t env_seg = psp ? phys_readw((static_cast<PhysPt>(psp) << 4) + 0x2C) : 0;
    std::string prog_path = read_program_path_from_psp(psp);
    map << "[PSP]\n";
    map << "PSP=" << std::setw(4) << psp
        << " PARENT=" << std::setw(4) << parent_psp
        << " ENV=" << std::setw(4) << env_seg
        << " PATH=" << prog_path << "\n\n";

    map << "[MCB_CHAIN]\n";
    uint16_t mcb_seg = dos_infoblock.GetFirstMCB();
    for (int guard = 0; guard < 256 && mcb_seg != 0 && mcb_seg < 0xA000; ++guard) {
        PhysPt mcb_p = static_cast<PhysPt>(mcb_seg) << 4;
        uint8_t sig = phys_readb(mcb_p);
        uint16_t owner = phys_readw(mcb_p + 1);
        uint16_t size_para = phys_readw(mcb_p + 3);
        char mcb_name[9];
        for (int k = 0; k < 8; ++k) {
            uint8_t c = phys_readb(mcb_p + 8 + k);
            mcb_name[k] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '.';
        }
        mcb_name[8] = '\0';
        map << "MCB=" << std::setw(4) << mcb_seg
            << " TYPE=" << (sig == 'M' || sig == 'Z' ? static_cast<char>(sig) : '?')
            << " OWNER=" << std::setw(4) << owner
            << " SIZE=" << std::setw(4) << size_para
            << " NAME=" << mcb_name << "\n";
        if (sig != 'M') break;
        uint32_t next_seg = static_cast<uint32_t>(mcb_seg) + size_para + 1;
        if (next_seg >= 0xA000) break;
        mcb_seg = static_cast<uint16_t>(next_seg);
    }
    map << "\n";

    map << "[IVT]\n";
    for (int iv = 0; iv < 256; ++iv) {
        uint16_t off = phys_readw(static_cast<PhysPt>(iv * 4));
        uint16_t seg = phys_readw(static_cast<PhysPt>(iv * 4 + 2));
        map << "INT" << std::setw(2) << iv << "=" << std::setw(4) << seg << ":" << std::setw(4) << off;
        if ((iv % 4) == 3) map << "\n"; else map << "  ";
    }

    map << "\n[EMS_MAP]\n";
    map << "FRAME=0x" << std::setw(4) << g.ems_frame_seg << "\n";
    for (int s = 0; s < 4; ++s) {
        if (g.ems_slots[s].mapped) {
            map << "SLOT=" << std::dec << s
                << " HANDLE=" << g.ems_slots[s].handle
                << " LOGICAL=" << g.ems_slots[s].logical_page << "\n";
            std::string ep_name = name + ".ems_h" + std::to_string(g.ems_slots[s].handle)
                                + "_p" + std::to_string(g.ems_slots[s].logical_page) + ".bin";
            std::ofstream eofs(join_path(g.dir, ep_name), std::ios::binary | std::ios::trunc);
            if (eofs) {
                PhysPt ep_phys = (static_cast<PhysPt>(g.ems_frame_seg) << 4) + static_cast<PhysPt>(s * 0x4000);
                std::vector<uint8_t> ebuf(0x4000);
                for (uint32_t k = 0; k < 0x4000; ++k) {
                    ebuf[k] = phys_readb(ep_phys + k);
                }
                eofs.write(reinterpret_cast<const char*>(ebuf.data()), static_cast<std::streamsize>(ebuf.size()));
                eofs.flush();
            }
        }
    }

    std::ofstream mofs(join_path(g.dir, name + ".map.txt"), std::ios::binary | std::ios::trunc);
    if (mofs) {
        std::string s = map.str();
        mofs.write(s.data(), static_cast<std::streamsize>(s.size()));
        mofs.flush();
    }
    log_run("dump " + name + " phys=0x" + ([&]() {
        char b[32]; std::snprintf(b, sizeof(b), "%X len=0x%X", static_cast<unsigned>(start_phys), static_cast<unsigned>(length)); return std::string(b);
    })());
}

static bool parse_u32(const std::string& s, uint32_t& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    unsigned long v = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        v = std::strtoul(s.c_str() + 2, &end, 16);
    } else {
        /* If it contains hex digits a-f/A-F, parse as hex; otherwise decimal */
        bool has_hex = false;
        for (char c : s) {
            if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) has_hex = true;
        }
        v = std::strtoul(s.c_str(), &end, has_hex ? 16 : 10);
    }
    if (!end || *end != '\0') return false;
    out = static_cast<uint32_t>(v);
    return true;
}

static void finish_run(const std::string& final_status);
static void AUTOMATION_Tick(Bitu val);

static void finish_run(const std::string& final_status) {
    if (g.finished) return;
    g.finished = true;
    g.active = false;
    PIC_RemoveEvents(AUTOMATION_Tick);
    log_run("FINISH: " + final_status);
    write_status(final_status);
}

static void emit_profile_if_due(double emu_ms, double wall_ms) {
    if (emu_ms < g.next_profile_emu_ms) return;
    double wall_delta = wall_ms - g.last_profile_wall_ms;
    double ratio = (PROFILE_INTERVAL_MS > 0.0) ? (wall_delta / PROFILE_INTERVAL_MS) : 0.0;

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1)
        << "emu_ms=" << emu_ms
        << " wall_ms=" << wall_ms
        << " ratio=" << std::setprecision(3) << ratio
        << " int16-empty-polls " << g.interval_empty_polls
        << " int21 " << g.interval_int21;
    if (!g.interval_files.empty()) {
        oss << " files=";
        for (size_t i = 0; i < g.interval_files.size(); ++i) {
            if (i > 0) oss << ",";
            oss << g.interval_files[i];
        }
    }
    append_line("profile.log", oss.str());

    g.interval_empty_polls = 0;
    g.interval_int21 = 0;
    g.interval_files.clear();
    g.last_profile_wall_ms = wall_ms;
    while (g.next_profile_emu_ms <= emu_ms) {
        g.next_profile_emu_ms += PROFILE_INTERVAL_MS;
    }
}

static void advance_cmd() {
    double emu_elapsed = now_emu_ms() - g.cmd_start_emu_ms;
    double wall_elapsed = now_wall_ms() - g.cmd_start_wall_ms;
    char buf[160];
    std::snprintf(buf, sizeof(buf), "DONE cmd #%zu (%s) emu=%.1fms wall=%.1fms",
                  g.pc + 1, g.cmds[g.pc].raw.c_str(), emu_elapsed, wall_elapsed);
    log_run(buf);

    g.pc++;
    g.cmd_started = false;
    g.key_queue.clear();
    g.key_idx = 0;
    g.waiting_key_consume = false;

    if (g.pc >= g.cmds.size()) {
        finish_run("DONE");
    } else {
        std::ostringstream st;
        st << "RUNNING " << (g.pc + 1) << "/" << g.cmds.size() << " " << g.cmds[g.pc].raw;
        write_status(st.str());
    }
}

static void step_state_machine(const ScreenSnapshot& snap, double emu_ms, double wall_ms) {
    if (g.pc >= g.cmds.size()) {
        finish_run("DONE");
        return;
    }

    const ScriptCmd& cmd = g.cmds[g.pc];
    if (!g.cmd_started) {
        g.cmd_started = true;
        g.cmd_start_emu_ms = emu_ms;
        g.cmd_start_wall_ms = wall_ms;
        g.key_queue.clear();
        g.key_idx = 0;
        g.waiting_key_consume = false;
        log_run("START cmd #" + std::to_string(g.pc + 1) + ": " + cmd.raw);
    }

    if ((emu_ms - g.cmd_start_emu_ms) > g.timeout_ms) {
        finish_run("FAIL TIMEOUT on line " + std::to_string(cmd.line_no) + ": " + cmd.raw);
        return;
    }

    if (cmd.op == "wait") {
        std::string needle = to_lower_ascii(cmd.arg);
        if (g.screen_stable && snap.lower_text.find(needle) != std::string::npos) {
            advance_cmd();
        }
        return;
    }

    if (cmd.op == "waitgone") {
        std::string needle = to_lower_ascii(cmd.arg);
        if (g.screen_stable && snap.lower_text.find(needle) == std::string::npos) {
            advance_cmd();
        }
        return;
    }

    if (cmd.op == "expect") {
        std::string needle = to_lower_ascii(cmd.arg);
        if (snap.lower_text.find(needle) == std::string::npos) {
            finish_run("FAIL EXPECT line " + std::to_string(cmd.line_no) + ": missing '" + cmd.arg + "'");
            return;
        }
        advance_cmd();
        return;
    }

    if (cmd.op == "idle") {
        if (kbd_ready()) {
            advance_cmd();
        }
        return;
    }

    if (cmd.op == "key" || cmd.op == "type") {
        if (g.key_queue.empty()) {
            if (cmd.op == "key") {
                std::vector<std::string> toks = split_ws(cmd.arg);
                for (const auto& t : toks) {
                    KeyStroke ks;
                    if (!parse_named_key(t, ks)) {
                        finish_run("FAIL UNKNOWN_KEY line " + std::to_string(cmd.line_no) + ": " + t);
                        return;
                    }
                    g.key_queue.push_back(ks);
                }
            } else {
                for (char ch : cmd.arg) {
                    KeyStroke ks;
                    if (!char_to_keystroke(ch, ks)) {
                        finish_run("FAIL UNMAPPABLE_CHAR line " + std::to_string(cmd.line_no) + ": " + std::string(1, ch));
                        return;
                    }
                    g.key_queue.push_back(ks);
                }
            }
            g.key_idx = 0;
            g.key_wait_start_emu_ms = emu_ms;
            g.key_wait_start_wall_ms = wall_ms;
            if (g.key_queue.empty()) {
                advance_cmd();
                return;
            }
        }

        if (g.waiting_key_consume) {
            if (kbd_ready()) {
                g.waiting_key_consume = false;
                if (g.key_idx >= g.key_queue.size()) {
                    advance_cmd();
                    return;
                }
            } else {
                return;
            }
        }

        if (g.key_idx < g.key_queue.size() && kbd_ready()) {
            const KeyStroke& ks = g.key_queue[g.key_idx];
            double wait_emu = emu_ms - g.key_wait_start_emu_ms;
            double wait_wall = wall_ms - g.key_wait_start_wall_ms;
            inject_keystroke(ks);
            char buf[160];
            std::snprintf(buf, sizeof(buf), "  key[%zu] '%s' wait_emu=%.1fms wait_wall=%.1fms",
                          g.key_idx, ks.label.c_str(), wait_emu, wait_wall);
            log_run(buf);
            g.key_idx++;
            g.key_wait_start_emu_ms = emu_ms;
            g.key_wait_start_wall_ms = wall_ms;
        }
        return;
    }

    if (cmd.op == "snap") {
        std::string name = trim(cmd.arg);
        if (name.empty()) {
            finish_run("FAIL SNAP_MISSING_NAME line " + std::to_string(cmd.line_no));
            return;
        }
        write_file_atomic(name + ".txt", format_snapshot_file(snap));
        advance_cmd();
        return;
    }

    if (cmd.op == "sleep") {
        double dur = std::atof(cmd.arg.c_str());
        if ((emu_ms - g.cmd_start_emu_ms) >= dur) {
            advance_cmd();
        }
        return;
    }

    if (cmd.op == "timeout") {
        double sec = std::atof(cmd.arg.c_str());
        if (sec > 0.0) g.timeout_ms = sec * 1000.0;
        advance_cmd();
        return;
    }

    if (cmd.op == "settle") {
        double ms = std::atof(cmd.arg.c_str());
        if (ms >= 0.0) g.settle_ms = ms;
        advance_cmd();
        return;
    }

    if (cmd.op == "poll") {
        std::string v = to_lower_ascii(trim(cmd.arg));
        g.poll_required = (v != "off" && v != "0" && v != "false");
        advance_cmd();
        return;
    }

    if (cmd.op == "fileio") {
        std::string v = to_lower_ascii(trim(cmd.arg));
        g.fileio_log = (v == "on" || v == "1" || v == "true");
        advance_cmd();
        return;
    }

    if (cmd.op == "log") {
        log_run("NOTE: " + cmd.arg);
        advance_cmd();
        return;
    }

    if (cmd.op == "dump") {
        std::vector<std::string> toks = split_ws(cmd.arg);
        if (toks.empty()) {
            finish_run("FAIL DUMP_MISSING_NAME line " + std::to_string(cmd.line_no));
            return;
        }
        PhysPt start_phys = 0;
        uint32_t length = 0xA0000; /* 640 KiB conventional memory */
        if (toks.size() >= 3) {
            size_t colon = toks[1].find(':');
            if (colon != std::string::npos) {
                uint32_t seg = static_cast<uint32_t>(std::strtoul(toks[1].substr(0, colon).c_str(), nullptr, 16));
                uint32_t off = static_cast<uint32_t>(std::strtoul(toks[1].substr(colon + 1).c_str(), nullptr, 16));
                start_phys = static_cast<PhysPt>((seg << 4) + off);
            } else {
                uint32_t p = 0;
                if (parse_u32(toks[1], p)) start_phys = static_cast<PhysPt>(p);
            }
            uint32_t parsed_len = 0;
            if (parse_u32(toks[2], parsed_len) && parsed_len > 0) length = parsed_len;
        }
        perform_memory_dump(toks[0], start_phys, length);
        advance_cmd();
        return;
    }

    if (cmd.op == "dumpon") {
        std::vector<std::string> toks = split_ws(cmd.arg);
        if (!toks.empty() && to_lower_ascii(toks[0]) == "off") {
            g.dumpon = DumpOnRule{};
            advance_cmd();
            return;
        }
        if (toks.size() < 3) {
            finish_run("FAIL DUMPON_ARGS line " + std::to_string(cmd.line_no));
            return;
        }
        g.dumpon.armed = true;
        g.dumpon.op = to_lower_ascii(toks[0]);
        g.dumpon.pattern = to_lower_ascii(toks[1]);
        g.dumpon.name = toks[2];
        g.dumpon.remaining = (toks.size() >= 4) ? std::max(1, std::atoi(toks[3].c_str())) : 1;
        g.dumpon.fired = 0;
        advance_cmd();
        return;
    }

    if (cmd.op == "autodump") {
        std::vector<std::string> toks = split_ws(cmd.arg);
        if (!toks.empty() && to_lower_ascii(toks[0]) == "on") {
            g.autodump_enabled = true;
            g.autodump_prefix = (toks.size() >= 2) ? toks[1] : "autodump";
            log_run("autodump enabled prefix=" + g.autodump_prefix);
        } else {
            g.autodump_enabled = false;
            log_run("autodump disabled");
        }
        advance_cmd();
        return;
    }

    if (cmd.op == "exit") {
        finish_run("DONE");
        return;
    }

    finish_run("FAIL UNKNOWN_CMD line " + std::to_string(cmd.line_no) + ": " + cmd.op);
}

static void AUTOMATION_Tick(Bitu /*val*/) {
    if (!g.active || g.finished) return;

    double emu_ms = now_emu_ms();
    double wall_ms = now_wall_ms();

    ScreenSnapshot snap;
    read_screen(snap);

    if (snap.hash != g.last_hash) {
        g.last_hash = snap.hash;
        g.hash_since_emu_ms = emu_ms;
        g.screen_stable = (g.settle_ms <= 0.0);
    } else if (!g.screen_stable && (emu_ms - g.hash_since_emu_ms) >= g.settle_ms) {
        g.screen_stable = true;
    }

    if (g.screen_stable && (!g.has_logged_screen || snap.hash != g.last_logged_hash)) {
        g.has_logged_screen = true;
        g.last_logged_hash = snap.hash;
        write_file_atomic("screen.txt", snap.utf8_text);

        char hdr[160];
        std::snprintf(hdr, sizeof(hdr),
                      "=== SCREEN emu=%.1fms wall=%.1fms cursor=%u,%u hash=%016llX ===",
                      emu_ms, wall_ms,
                      static_cast<unsigned>(snap.cursor_row),
                      static_cast<unsigned>(snap.cursor_col),
                      static_cast<unsigned long long>(snap.hash));
        append_line("screens.log", std::string(hdr) + "\n" + snap.utf8_text);
    }

    emit_profile_if_due(emu_ms, wall_ms);
    step_state_machine(snap, emu_ms, wall_ms);

    if (g.active && !g.finished) {
        PIC_AddEvent(AUTOMATION_Tick, TICK_INTERVAL_MS, 0);
    }
}

static bool load_script(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) return false;
    g.cmds.clear();
    std::string line;
    int line_no = 0;
    while (std::getline(ifs, line)) {
        ++line_no;
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;

        ScriptCmd cmd;
        cmd.line_no = line_no;
        cmd.raw = t;
        size_t sp = t.find_first_of(" \t");
        if (sp == std::string::npos) {
            cmd.op = to_lower_ascii(t);
            cmd.arg = "";
        } else {
            cmd.op = to_lower_ascii(t.substr(0, sp));
            cmd.arg = trim(t.substr(sp + 1));
        }
        g.cmds.push_back(std::move(cmd));
    }
    return true;
}

} /* anonymous namespace */

void AUTOMATION_OnReset(void) {
    PIC_RemoveEvents(AUTOMATION_Tick);
    g = AutomationState{};

    const char* env_dir = std::getenv("DBXA_DIR");
    if (!env_dir || env_dir[0] == '\0') {
        return; /* Inert */
    }
    g.dir = env_dir;
    std::string script_path = join_path(g.dir, "script.txt");
    if (!load_script(script_path)) {
        return; /* Inert if script.txt is absent */
    }

    g.active = true;
    g.finished = false;
    g.wall_origin = std::chrono::steady_clock::now();
    g.emu_origin_ms = PIC_FullIndex();
    g.next_profile_emu_ms = PROFILE_INTERVAL_MS;
    g.last_profile_wall_ms = 0.0;
    g.hash_since_emu_ms = 0.0;

    if (g.cmds.empty()) {
        finish_run("DONE");
        return;
    }

    write_status("RUNNING 1/" + std::to_string(g.cmds.size()) + " " + g.cmds[0].raw);
    log_run("AUTOMATION_OnReset loaded " + std::to_string(g.cmds.size()) + " commands from " + script_path);
    PIC_AddEvent(AUTOMATION_Tick, TICK_INTERVAL_MS, 0);
}

void AUTOMATION_NoteKbdPollEmpty(void) {
    if (!g.active || g.finished) return;
    g.empty_poll_seen = true;
    g.interval_empty_polls++;
}

static std::string resolve_handle_name(uint16_t handle) {
    uint16_t psp_seg = dos.psp();
    if (psp_seg != 0) {
        DOS_PSP psp(psp_seg);
        uint8_t entry = psp.GetFileHandle(handle);
        if (entry != 0xFF && entry < DOS_FILES && Files[entry] != nullptr) {
            const char* n = Files[entry]->GetName();
            if (n && n[0] != '\0') return std::string(n);
        }
    }
    auto it = g.handle_names.find(handle);
    if (it != g.handle_names.end()) return it->second;
    return "";
}

void AUTOMATION_NoteInt21(void) {
    if (!g.active || g.finished) return;
    g.interval_int21++;

    uint8_t ah = reg_ah;
    std::string op;
    std::string fname;
    uint16_t handle = 0;
    std::string extra;

    switch (ah) {
        case 0x3C: /* Create file */
        case 0x3D: /* Open file */
        case 0x5B: /* Create new file */
            op = "open";
            fname = read_asciiz_real(SegValue(ds), reg_dx);
            if (!fname.empty() && g.interval_files.size() < 16) {
                g.interval_files.push_back(fname);
            }
            break;
        case 0x6C: /* Extended open/create */
            op = "open";
            fname = read_asciiz_real(SegValue(ds), reg_si);
            if (!fname.empty() && g.interval_files.size() < 16) {
                g.interval_files.push_back(fname);
            }
            break;
        case 0x3E: /* Close */
            op = "close";
            handle = reg_bx;
            fname = resolve_handle_name(handle);
            g.handle_names.erase(handle);
            break;
        case 0x3F: /* Read */
            op = "read";
            handle = reg_bx;
            fname = resolve_handle_name(handle);
            extra = "count=" + std::to_string(reg_cx);
            break;
        case 0x40: /* Write */
            op = "write";
            handle = reg_bx;
            fname = resolve_handle_name(handle);
            extra = "count=" + std::to_string(reg_cx);
            break;
        case 0x42: /* Lseek */
            op = "seek";
            handle = reg_bx;
            fname = resolve_handle_name(handle);
            {
                uint32_t pos = (static_cast<uint32_t>(reg_cx) << 16) | reg_dx;
                char b[64];
                std::snprintf(b, sizeof(b), "origin=%u offset=0x%08X", static_cast<unsigned>(reg_al), pos);
                extra = b;
            }
            break;
        case 0x4B: /* Exec */
            op = "exec";
            fname = read_asciiz_real(SegValue(ds), reg_dx);
            if (!fname.empty() && g.interval_files.size() < 16) {
                g.interval_files.push_back(fname);
            }
            break;
        default:
            return;
    }

    if (g.fileio_log) {
        PhysPt sp_phys = (static_cast<PhysPt>(SegValue(ss)) << 4) + reg_sp;
        uint16_t caller_ip = phys_readw(sp_phys);
        uint16_t caller_cs = phys_readw(sp_phys + 2);
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(1)
            << "emu=" << now_emu_ms()
            << " op=" << op
            << " ah=" << std::hex << std::uppercase << std::setw(2) << std::setfill('0') << static_cast<int>(ah)
            << " handle=" << std::dec << handle
            << " name=\"" << fname << "\"";
        if (!extra.empty()) oss << " " << extra;
        oss << " caller=" << std::hex << std::uppercase << std::setw(4) << std::setfill('0') << caller_cs
            << ":" << std::setw(4) << caller_ip << " stack=";
        for (int i = 0; i < 6; ++i) {
            if (i > 0) oss << ",";
            oss << std::setw(4) << phys_readw(sp_phys + static_cast<PhysPt>(6 + i * 2));
        }
        append_line("fileio.log", oss.str());
    }

    if (g.autodump_enabled && op == "read" && reg_cx >= 256 && !fname.empty()) {
        std::string lc_fn = to_lower_ascii(fname);
        if (lc_fn.find(".exe") != std::string::npos ||
            lc_fn.find(".rtl") != std::string::npos ||
            lc_fn.find(".ovl") != std::string::npos) {
            uint64_t sig = 14695981039346656037ULL;
            PhysPt p_cs = (static_cast<PhysPt>(SegValue(cs)) << 4) + reg_ip;
            sig ^= static_cast<uint64_t>(p_cs);
            sig *= 1099511628211ULL;
            sig ^= static_cast<uint64_t>(reg_cx);
            sig *= 1099511628211ULL;
            for (char c : lc_fn) {
                sig ^= static_cast<uint8_t>(c);
                sig *= 1099511628211ULL;
            }
            bool seen = std::find(g.autodump_seen_hashes.begin(), g.autodump_seen_hashes.end(), sig) != g.autodump_seen_hashes.end();
            if (!seen && g.autodump_count < 64) {
                g.autodump_seen_hashes.push_back(sig);
                g.autodump_count++;
                std::string dname = g.autodump_prefix + "_" + std::to_string(g.autodump_count);
                perform_memory_dump(dname, 0, 0xA0000);
                append_line("coverage.log", "autodump=" + dname + " file=" + fname + " bytes=" + std::to_string(reg_cx));
            }
        }
    }

    if (g.dumpon.armed && g.dumpon.remaining > 0) {
        bool op_match = (g.dumpon.op == "any" || g.dumpon.op == op);
        std::string lc_name = to_lower_ascii(fname);
        if (op_match && !lc_name.empty() && lc_name.find(g.dumpon.pattern) != std::string::npos) {
            g.dumpon.fired++;
            g.dumpon.remaining--;
            std::string dname = (g.dumpon.fired == 1 && g.dumpon.remaining == 0)
                                    ? g.dumpon.name
                                    : (g.dumpon.name + "-" + std::to_string(g.dumpon.fired));
            perform_memory_dump(dname, 0, 0xA0000);
            if (g.dumpon.remaining <= 0) {
                g.dumpon.armed = false;
            }
        }
    }
}

void AUTOMATION_NoteInt67(void) {
    if (!g.active || g.finished) return;

    uint8_t ah = reg_ah;
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << "emu=" << now_emu_ms();

    if (ah == 0x41) {
        /* Get Page Frame Segment */
        oss << " op=get_frame frame=0x" << std::hex << std::uppercase << std::setw(4) << std::setfill('0') << g.ems_frame_seg;
        append_line("ems.log", oss.str());
    } else if (ah == 0x43) {
        /* Allocate Pages (BX = count) */
        oss << " op=alloc pages=" << std::dec << reg_bx;
        append_line("ems.log", oss.str());
    } else if (ah == 0x44) {
        /* Map Logical Page BX of Handle DX into Physical Page AL (0..3) */
        uint8_t slot = reg_al;
        uint16_t logical = reg_bx;
        uint16_t handle = reg_dx;
        if (slot < 4) {
            if (logical == 0xFFFF) {
                g.ems_slots[slot].mapped = false;
            } else {
                g.ems_slots[slot].mapped = true;
                g.ems_slots[slot].handle = handle;
                g.ems_slots[slot].logical_page = logical;
            }
        }
        oss << " op=map handle=" << std::dec << handle
            << " logical=" << logical
            << " phys=" << static_cast<unsigned>(slot)
            << " frame=0x" << std::hex << std::uppercase << std::setw(4) << std::setfill('0') << g.ems_frame_seg;
        append_line("ems.log", oss.str());
    } else if (ah == 0x45) {
        /* Deallocate Handle DX */
        uint16_t handle = reg_dx;
        for (int s = 0; s < 4; ++s) {
            if (g.ems_slots[s].mapped && g.ems_slots[s].handle == handle) {
                g.ems_slots[s].mapped = false;
            }
        }
        oss << " op=free handle=" << std::dec << handle;
        append_line("ems.log", oss.str());
    } else if (ah == 0x50) {
        /* Map/Unmap Multiple Handle Pages (AL=0/1, CX=count, DX=handle) */
        oss << " op=map_multi handle=" << std::dec << reg_dx << " count=" << reg_cx;
        append_line("ems.log", oss.str());
    }
}
