// Pty for platforms where an app can't start programs (iOS): spawn()
// always fails, so only remote sessions work.
#include "pty/pty.h"

namespace rivt {

Pty::Pty() = default;
Pty::~Pty() = default;

bool Pty::spawn(int, int, const std::string &, const std::string &, const std::string &,
                const std::string &, const std::string &, const std::string &) {
    return false;
}

int Pty::read(char *, int) { return -1; }
int Pty::write(const char *, int) { return -1; }
bool Pty::flush_writes() { return false; }
void Pty::resize(int, int) {}
bool Pty::alive() const { return false; }
void Pty::close() {}

} // namespace rivt
