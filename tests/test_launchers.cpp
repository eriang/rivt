// Picker launcher files: parsing and directory loading.
#include "core/launchers.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

using namespace rivt;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void write(const std::string &path, const std::string &text) {
    std::ofstream(path) << text;
}

int main() {
    Launcher l;
    CHECK(parse_launcher("# comment\n  name = new claude \n"
                         "command = cd ws; claude -n \"$RIVT_SESSION\"\n", "f", l));
    CHECK(l.name == "new claude");
    // Only the first '=' splits: the command keeps its own.
    CHECK(parse_launcher("command = FOO=1 make\n", "build", l));
    CHECK(l.command == "FOO=1 make");
    CHECK(l.name == "build");  // no name: the file name
    CHECK(l.list.empty());
    // list: a command of its own; its `;` and `*` stay as written.
    CHECK(parse_launcher("command = claude\nlist = cd $HOME/ws; find * -maxdepth 0 -type d\n", "w", l));
    CHECK(l.list == "cd $HOME/ws; find * -maxdepth 0 -type d");
    CHECK(!parse_launcher("name = nothing to run\n", "x", l));
    CHECK(!parse_launcher("", "x", l));

    char tmpl[] = "/tmp/rivt-launchers-XXXXXX";
    std::string dir = mkdtemp(tmpl);
    write(dir + "/b-htop", "name = top\ncommand = htop\n");
    write(dir + "/a-claude", "name = new claude\ncommand = claude\n");
    write(dir + "/c-empty", "name = broken\n");
    write(dir + "/.hidden", "command = no\n");
    write(dir + "/a-claude~", "command = backup\n");
    mkdir((dir + "/d-subdir").c_str(), 0700);
    auto all = load_launchers(dir);
    CHECK(all.size() == 2);
    if (all.size() == 2) {
        CHECK(all[0].name == "new claude");  // ordered by file name
        CHECK(all[1].name == "top" && all[1].command == "htop");
    }
    CHECK(load_launchers(dir + "/missing").empty());

    unsetenv("XDG_DATA_HOME");
    setenv("HOME", "/home/u", 1);
    CHECK(launchers_dir() == "/home/u/.local/share/rivt/launchers");
    setenv("XDG_DATA_HOME", "/x", 1);
    CHECK(launchers_dir() == "/x/rivt/launchers");

    for (const char *n : {"b-htop", "a-claude", "c-empty", ".hidden", "a-claude~"})
        unlink((dir + "/" + n).c_str());
    rmdir((dir + "/d-subdir").c_str());
    rmdir(dir.c_str());
    if (failures) return 1;
    printf("launchers: all ok\n");
    return 0;
}
