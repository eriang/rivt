#pragma once
#include <string>
#include <vector>

// Picker launchers: "+ <name>" rows under a device's "+ new session" that
// create a session running a command. One file per launcher in
// launchers_dir(), read on the client:
//
//   # ~/.local/share/rivt/launchers/claude
//   name = new claude
//   command = cd ws; mkdir -p "$RIVT_SESSION"; cd "$RIVT_SESSION"; claude
//   list = cd $HOME/ws; find * -maxdepth 0 -type d      (optional)
//
// The command runs on the remote side like `rivt -c`, with RIVT_SESSION
// set to the session name entered in the picker.
namespace rivt {

struct Launcher {
    std::string name;     // row label, after "+ "
    std::string command;  // run through the login shell, as `rivt -c`
    // Optional: a command run on the device (login shell, in $HOME) when
    // the launcher is picked; each line of its output is offered as a
    // session name to choose, next to typing a new one. E.g.
    //   list = cd $HOME/ws; find * -maxdepth 0 -type d
    std::string list;
};

// $XDG_DATA_HOME/rivt/launchers, else ~/.local/share/rivt/launchers.
std::string launchers_dir();

// Every launcher in dir, ordered by file name. Hidden files, editor
// backups (~ suffix) and files without a command are skipped; a file
// without a name uses its file name.
std::vector<Launcher> load_launchers(const std::string &dir);

// One file's contents: `key = value` lines, `#` comments. False when
// there is no command.
bool parse_launcher(const std::string &text, const std::string &fallback_name,
                    Launcher &out);

} // namespace rivt
