// The built-in SSH agent against OpenSSH's own tools: key files written by
// ssh-keygen, and ssh-add / ssh-keygen as clients of the agent.
#include "test.h"
#include "core/event_loop.h"
#include "net/sock.h"
#include "net/ssh_agent.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace rivt;
using namespace rivt::net;

static const std::string &dir() {
    static std::string d = [] {
        char buf[] = "/tmp/rivt-agent-test-XXXXXX";
        return std::string(mkdtemp(buf));
    }();
    return d;
}
static std::string slurp(const std::string &path) {
    std::ifstream f(path);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}
static bool sh(const std::string &cmd) {
    return system(("cd " + dir() + " && " + cmd + " >>log 2>&1").c_str()) == 0;
}
static bool have_tools() { return sh("command -v ssh-keygen && command -v ssh-add"); }
static std::string first_two(const std::string &line) {
    std::stringstream s(line);
    std::string a, b;
    s >> a >> b;
    return a + " " + b;
}

struct Kind { const char *name, *args; };
static const Kind kKinds[] = {
    {"ed25519", "-t ed25519"},          {"rsa", "-t rsa -b 3072"},
    {"rsa_pem", "-t rsa -b 2048 -m PEM"}, {"rsa_pkcs8", "-t rsa -b 2048 -m PKCS8"},
    {"p256", "-t ecdsa -b 256"},        {"p384", "-t ecdsa -b 384"},
    {"p521", "-t ecdsa -b 521"},        {"p256_pem", "-t ecdsa -b 256 -m PEM"},
    {"cbc", "-t ed25519 -Z aes256-cbc"}, {"rounds", "-t ed25519 -a 40"},
    {"gcm", "-t ed25519 -Z aes256-gcm@openssh.com"},
};

TEST(reads_what_ssh_keygen_writes) {
    if (!have_tools()) { fprintf(stderr, "  skipped: no OpenSSH\n"); return; }
    for (const Kind &k : kKinds) {
        for (const char *pass : {"", "correct horse"}) {
            std::string f = std::string(k.name) + (*pass ? "_enc" : "");
            fprintf(stderr, "  %s\n", f.c_str());
            ASSERT_TRUE(sh("ssh-keygen -q " + std::string(k.args) + " -C 'me@" + k.name + "' -N '" +
                           pass + "' -f " + f));
            std::string text = slurp(dir() + "/" + f), comment;
            SshPrivateKey key;
            if (*pass && std::string(k.name) == "gcm") {
                ASSERT_TRUE(parse_ssh_private_key(text, pass, key, comment) == SshKeyStatus::Unsupported);
                continue;
            }
            if (*pass) {
                ASSERT_TRUE(parse_ssh_private_key(text, "", key, comment) == SshKeyStatus::NeedPassphrase);
                ASSERT_TRUE(parse_ssh_private_key(text, "wrong", key, comment) == SshKeyStatus::WrongPassphrase);
                ASSERT_TRUE(!key);
            }
            ASSERT_TRUE(parse_ssh_private_key(text, pass, key, comment) == SshKeyStatus::Ok);
            std::string pub = slurp(dir() + "/" + f + ".pub");
            std::string blob = ssh_public_blob(key);
            ASSERT_STR_EQ(ssh_public_line(blob, ""), first_two(pub));
            // Through storage and back.
            SshPrivateKey again = ssh_key_from_der(ssh_key_to_der(key));
            ASSERT_TRUE(again && ssh_public_blob(again) == blob);
            ASSERT_TRUE(sh("ssh-keygen -lf " + f + ".pub | grep -qF '" + ssh_fingerprint(blob) + " '"));
            SshPrivateKey none;
            ASSERT_TRUE(parse_ssh_private_key(pub, "", none, comment) == SshKeyStatus::PublicKey);
        }
    }
}

TEST(rejects_broken_files) {
    SshPrivateKey key;
    std::string comment;
    ASSERT_TRUE(parse_ssh_private_key("", "", key, comment) == SshKeyStatus::Invalid);
    ASSERT_TRUE(parse_ssh_private_key("hello", "", key, comment) == SshKeyStatus::Invalid);
    if (!have_tools()) return;
    // Every truncation, and damage in every byte: an error, never a crash.
    std::string text = slurp(dir() + "/ed25519");
    for (size_t i = 0; i < text.size(); i += 3) {
        parse_ssh_private_key(text.substr(0, i), "", key, comment);
        std::string bad = text;
        bad[i] = bad[i] == 'A' ? '/' : 'A';
        parse_ssh_private_key(bad, "", key, comment);
    }
    // Line breaks lost in a paste.
    std::string flat;
    for (char c : text) flat += c == '\n' ? ' ' : c;
    ASSERT_TRUE(parse_ssh_private_key(flat, "", key, comment) == SshKeyStatus::Ok);
    ASSERT_STR_EQ(comment, "me@ed25519");
}

// An agent on a real socket, with ssh tools as clients.
struct Server {
    EventLoop loop;
    SshAgent agent{loop};
    std::string path = dir() + "/agent.sock";
    int lfd;
    std::vector<std::pair<std::string, SshPrivateKey>> keys;
    bool allow = true;
    int asked = 0;
    int delay_ms = 0;

    Server() {
        unlink(path.c_str());
        lfd = socket_cloexec(AF_UNIX, SOCK_STREAM, 0, true);
        struct sockaddr_un a {};
        a.sun_family = AF_UNIX;
        snprintf(a.sun_path, sizeof a.sun_path, "%s", path.c_str());
        if (bind(lfd, (struct sockaddr *)&a, sizeof a) < 0 || listen(lfd, 8) < 0) abort();
        loop.add_fd(lfd, [this](uint32_t) {
            int fd = accept(lfd, nullptr, nullptr);
            if (fd < 0) return;
            fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
            agent.serve(fd);
        });
        agent.on_list = [this] {
            std::vector<SshAgent::Identity> v;
            for (auto &[c, k] : keys) v.push_back({ssh_public_blob(k), c});
            return v;
        };
        agent.on_key = [this](const std::string &blob, SshAgent::KeyReply done) {
            asked++;
            SshPrivateKey key;
            if (allow)
                for (auto &[c, k] : keys)
                    if (ssh_public_blob(k) == blob) key = k;
            if (!delay_ms) { done(key); return; }
            loop.add_timer(delay_ms, [done, key] { done(key); }, false);
        };
    }
    ~Server() { loop.remove_fd(lfd); ::close(lfd); }
    void add(const std::string &file) {
        SshPrivateKey k;
        std::string c;
        if (parse_ssh_private_key(slurp(dir() + "/" + file), "", k, c) != SshKeyStatus::Ok) abort();
        keys.push_back({c, k});
    }
    // Runs a command that uses the agent while serving it.
    bool run(const std::string &cmd) {
        std::atomic<int> rc{-1};
        std::thread t([&] { rc = sh("export SSH_AUTH_SOCK=" + path + "; " + cmd) ? 1 : 0; });
        while (rc < 0) loop.poll(20);
        t.join();
        return rc == 1;
    }
};

TEST(serves_openssh) {
    if (!have_tools()) return;
    Server s;
    ASSERT_TRUE(!s.run("ssh-add -l"));  // empty: ssh-add says so and fails
    const char *files[] = {"ed25519", "rsa", "p256", "p384", "p521"};
    for (const char *f : files) s.add(f);
    ASSERT_TRUE(s.run("ssh-add -L > listed && cat ed25519.pub rsa.pub p256.pub p384.pub p521.pub > want && "
                      "cut -d' ' -f1,2 listed > a && cut -d' ' -f1,2 want > b && cmp a b"));
    for (const char *f : files) {
        std::string n = f;
        fprintf(stderr, "  %s\n", f);
        ASSERT_TRUE(s.run("ssh-add -T " + n + ".pub"));  // signs and verifies
        // Only the public half beside it, so the agent has to sign.
        ASSERT_TRUE(s.run("mkdir -p only && cp " + n + ".pub only/ && echo hello > only/msg && rm -f only/msg.sig && "
                          "ssh-keygen -Y sign -n file -f only/" + n + ".pub only/msg && "
                          "echo \"me $(cat " + n + ".pub)\" > allowed && "
                          "ssh-keygen -Y verify -n file -I me -f allowed -s only/msg.sig < only/msg"));
    }
    // An answer that takes a while, as when someone has to touch a sensor.
    s.delay_ms = 300;
    ASSERT_TRUE(s.run("ssh-add -T ed25519.pub"));
    // A client that gives up before the answer.
    int fd = s.agent.connect();
    std::string blob = ssh_public_blob(s.keys[0].second), m;
    auto u32 = [](uint32_t v) { return std::string{(char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v}; };
    m = "\x0d" + u32((uint32_t)blob.size()) + blob + u32(1) + "x" + u32(0);
    m = u32((uint32_t)m.size()) + m;
    ASSERT_TRUE(send(fd, m.data(), m.size(), 0) == (ssize_t)m.size());
    int before = s.asked;
    for (int i = 0; i < 20 && s.asked == before; i++) s.loop.poll(20);
    ASSERT_TRUE(s.asked == before + 1);
    ::close(fd);
    for (int i = 0; i < 30; i++) s.loop.poll(20);
    s.delay_ms = 0;
    // Refused, or a key the agent doesn't have.
    s.allow = false;
    ASSERT_TRUE(!s.run("ssh-add -T ed25519.pub"));
    s.allow = true;
    before = s.asked;
    ASSERT_TRUE(!s.run("ssh-add -T rounds.pub"));
    ASSERT_TRUE(s.asked == before);
    // Clients can't change the agent, except for -D if the owner agrees.
    ASSERT_TRUE(!s.run("ssh-add -D"));
    int removed = 0;
    s.agent.on_remove_all = [&] { removed++; s.keys.clear(); };
    ASSERT_TRUE(s.run("ssh-add -D"));
    ASSERT_TRUE(removed == 1);
    ASSERT_TRUE(!s.run("ssh-add -l"));
    ASSERT_TRUE(!s.run("ssh-add ed25519"));
}

TEST(rejects_bad_requests) {
    EventLoop loop;
    SshAgent agent(loop);
    for (std::string m : {std::string("\xff\xff\xff\xff\x0b", 5), std::string("\0\0\0\0", 4),
                          std::string("\0\0\0\x05\x0d\xff\xff\xff\xff", 9)}) {
        int fd = agent.connect();
        ASSERT_TRUE(fd >= 0);
        ASSERT_TRUE(send(fd, m.data(), m.size(), 0) == (ssize_t)m.size());
        for (int i = 0; i < 3; i++) loop.poll(10);
        char buf[16];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        ASSERT_TRUE(n == 0 || (n == 5 && buf[4] == 5));  // hung up on, or "failure"
        ::close(fd);
    }
}

int main() {
    int rc = run_tests();
    if (!sh("rm -rf " + dir())) fprintf(stderr, "left behind: %s\n", dir().c_str());
    return rc;
}
