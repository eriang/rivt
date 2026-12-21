#include "core/launchers.h"
#include <algorithm>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

namespace rivt {

std::string launchers_dir() {
    if (const char *x = getenv("XDG_DATA_HOME"); x && *x)
        return std::string(x) + "/rivt/launchers";
    const char *home = getenv("HOME");
    return std::string(home ? home : ".") + "/.local/share/rivt/launchers";
}

static std::string trim(const std::string &s) {
    size_t a = s.find_first_not_of(" \t\r");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r");
    return s.substr(a, b - a + 1);
}

bool parse_launcher(const std::string &text, const std::string &fallback_name,
                    Launcher &out) {
    Launcher l;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(t.substr(0, eq)), value = trim(t.substr(eq + 1));
        if (key == "name") l.name = value;
        else if (key == "command") l.command = value;
        else if (key == "list") l.list = value;
    }
    if (l.command.empty()) return false;
    if (l.name.empty()) l.name = fallback_name;
    out = std::move(l);
    return true;
}

std::vector<Launcher> load_launchers(const std::string &dir) {
    std::vector<std::string> files;
    if (DIR *d = opendir(dir.c_str())) {
        while (struct dirent *e = readdir(d)) {
            std::string n = e->d_name;
            if (n.empty() || n[0] == '.' || n.back() == '~') continue;
            files.push_back(n);
        }
        closedir(d);
    }
    std::sort(files.begin(), files.end());
    std::vector<Launcher> out;
    for (const auto &n : files) {
        std::string path = dir + "/" + n;
        struct stat st {};
        if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 65536)
            continue;
        std::ifstream f(path);
        std::stringstream ss;
        ss << f.rdbuf();
        Launcher l;
        if (parse_launcher(ss.str(), n, l)) out.push_back(std::move(l));
    }
    return out;
}

} // namespace rivt
