#pragma once
// A small SSH agent for clients without one of their own (iOS): reads
// private key files, and answers the agent protocol on a socket. Where
// keys are kept and who may use them is up to the owner.

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <openssl/evp.h>

namespace rivt {
class EventLoop;
}

namespace rivt::net {

using SshPrivateKey = std::shared_ptr<EVP_PKEY>;

enum class SshKeyStatus {
    Ok,
    NeedPassphrase,
    WrongPassphrase,
    PublicKey,    // the .pub file, not the private key
    Unsupported,  // hardware-backed (sk-*), DSA, unusual cipher
    Invalid,
};

// Reads an OpenSSH or PEM private key: RSA, Ed25519 or ECDSA. `comment`
// stays empty when the file has none (or hides it behind a passphrase).
// Slow (about a second) with a passphrase: that is what protects the file.
SshKeyStatus parse_ssh_private_key(const std::string &text, const std::string &passphrase,
                                   SshPrivateKey &key, std::string &comment);

// The key without encryption, for storage that has its own (a keychain).
std::string ssh_key_to_der(const SshPrivateKey &key);
SshPrivateKey ssh_key_from_der(const std::string &der);

std::string ssh_public_blob(const SshPrivateKey &key);           // SSH wire format
std::string ssh_public_type(const std::string &blob);            // "ssh-ed25519"
std::string ssh_public_line(const std::string &blob, const std::string &comment);
std::string ssh_fingerprint(const std::string &blob);            // "SHA256:..."

class SshAgent {
public:
    struct Identity {
        std::string blob;
        std::string comment;
    };
    using KeyReply = std::function<void(SshPrivateKey)>;

    explicit SshAgent(EventLoop &loop) : m_loop(loop) {}
    ~SshAgent();
    SshAgent(const SshAgent &) = delete;
    SshAgent &operator=(const SshAgent &) = delete;

    std::function<std::vector<Identity>()> on_list;
    // Asked for every signature. Reply with the key, or with nullptr to
    // refuse. The reply may come later (on the loop's thread).
    std::function<void(const std::string &blob, KeyReply)> on_key;
    // `ssh-add -D`. Refused when not set.
    std::function<void()> on_remove_all;

    // A new connection to this agent: returns the client's end, or -1.
    int connect();
    // Serve an already connected, non-blocking socket; takes ownership.
    void serve(int fd);

private:
    struct Conn {
        int fd = -1;
        std::string in;
        bool waiting = false;  // for on_key; requests are answered in order
    };
    void readable(uint32_t id);
    void process(uint32_t id);
    void reply(uint32_t id, const std::string &payload);
    void drop(uint32_t id);

    EventLoop &m_loop;
    std::map<uint32_t, Conn> m_conns;
    uint32_t m_next = 1;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};

} // namespace rivt::net
