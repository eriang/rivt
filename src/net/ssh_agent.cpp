#include "net/ssh_agent.h"
#include "core/debug.h"
#include "core/event_loop.h"
#include "net/sock.h"

#include <cctype>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

namespace rivt::net {

namespace {

template <auto F> struct Free {
    template <class T> void operator()(T *p) const { F(p); }
};
using Bn = std::unique_ptr<BIGNUM, Free<BN_clear_free>>;
using BnCtx = std::unique_ptr<BN_CTX, Free<BN_CTX_free>>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, Free<EVP_PKEY_CTX_free>>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, Free<EVP_MD_CTX_free>>;
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, Free<EVP_CIPHER_CTX_free>>;
using ParamBld = std::unique_ptr<OSSL_PARAM_BLD, Free<OSSL_PARAM_BLD_free>>;
using Params = std::unique_ptr<OSSL_PARAM, Free<OSSL_PARAM_free>>;
using Bio = std::unique_ptr<BIO, Free<BIO_free>>;
using EcdsaSig = std::unique_ptr<ECDSA_SIG, Free<ECDSA_SIG_free>>;

const uint8_t *u8(const std::string &s) { return (const uint8_t *)s.data(); }
void wipe(std::string &s) {
    OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}
// Wipes on every way out of a function.
struct Secret {
    std::string s;
    ~Secret() { wipe(s); }
};

// ---- SSH wire format (big endian, length-prefixed) ----

void put_u32(std::string &o, uint32_t v) {
    for (int sh = 24; sh >= 0; sh -= 8) o.push_back((char)(v >> sh));
}
void put_str(std::string &o, const std::string &s) {
    put_u32(o, (uint32_t)s.size());
    o += s;
}
void put_mpint(std::string &o, const BIGNUM *n) {
    std::string b((size_t)BN_num_bytes(n), '\0');
    BN_bn2bin(n, (uint8_t *)b.data());
    if (!b.empty() && (b[0] & 0x80)) b.insert(b.begin(), '\0');
    put_str(o, b);
    OPENSSL_cleanse(b.data(), b.size());
}

struct Reader {
    const std::string &s;
    size_t at = 0;
    bool ok = true;
    uint32_t u32() {
        if (s.size() - at < 4) { ok = false; at = s.size(); return 0; }
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) v = v << 8 | (uint8_t)s[at++];
        return v;
    }
    std::string str() {
        uint32_t n = u32();
        if (!ok || s.size() - at < n) { ok = false; at = s.size(); return {}; }
        at += n;
        return s.substr(at - n, n);
    }
    Bn mpint() {
        Secret b{str()};
        return Bn(BN_bin2bn(u8(b.s), (int)b.s.size(), nullptr));
    }
};

std::string base64(const std::string &in) {
    std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
    out.resize((size_t)EVP_EncodeBlock((uint8_t *)out.data(), u8(in), (int)in.size()));
    return out;
}

// ---- bcrypt_pbkdf: how OpenSSH turns a passphrase into a key ----
//
// OpenSSL has Blowfish, but not bcrypt's key schedule.

struct Blowfish {
    uint32_t P[18], S[1024];

    // The start value is pi's fraction in binary. Work it out instead of
    // carrying a 4 KB table: pi = 16 atan(1/5) - 4 atan(1/239).
    static const Blowfish &initial() {
        static const Blowfish b = [] {
            Blowfish r;
            constexpr int words = 18 + 1024, guard = 64;
            BnCtx ctx(BN_CTX_new());
            auto atan_inv = [&](BN_ULONG x, BN_ULONG scale) {
                Bn sum(BN_new()), pow(BN_new()), term(BN_new());
                BN_set_word(pow.get(), scale);
                BN_lshift(pow.get(), pow.get(), words * 32 + guard);
                BN_div_word(pow.get(), x);
                BN_zero(sum.get());
                for (BN_ULONG k = 0; !BN_is_zero(pow.get()); k++) {
                    BN_copy(term.get(), pow.get());
                    BN_div_word(term.get(), 2 * k + 1);
                    if (k & 1) BN_sub(sum.get(), sum.get(), term.get());
                    else BN_add(sum.get(), sum.get(), term.get());
                    BN_div_word(pow.get(), x * x);
                }
                return sum;
            };
            Bn pi = atan_inv(5, 16), b2 = atan_inv(239, 4);
            BN_sub(pi.get(), pi.get(), b2.get());
            BN_rshift(pi.get(), pi.get(), guard);
            BN_mask_bits(pi.get(), words * 32);  // drop the 3
            std::vector<uint8_t> raw(words * 4);
            BN_bn2binpad(pi.get(), raw.data(), (int)raw.size());
            for (int i = 0; i < words; i++) {
                const uint8_t *p = &raw[(size_t)i * 4];
                uint32_t v = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
                (i < 18 ? r.P[i] : r.S[i - 18]) = v;
            }
            return r;
        }();
        return b;
    }

    uint32_t f(uint32_t x) const {
        return ((S[x >> 24] + S[256 + (x >> 16 & 255)]) ^ S[512 + (x >> 8 & 255)]) +
               S[768 + (x & 255)];
    }
    void encipher(uint32_t &l, uint32_t &r) const {
        l ^= P[0];
        for (int i = 1; i <= 16; i += 2) {
            r ^= f(l) ^ P[i];
            l ^= f(r) ^ P[i + 1];
        }
        uint32_t t = r ^ P[17];
        r = l;
        l = t;
    }
    // data and key are SHA-512 hashes; data may be null.
    void expand(const uint8_t *data, const uint8_t *key) {
        auto word = [](const uint8_t *p, int &at) {
            uint32_t v = 0;
            for (int i = 0; i < 4; i++) { v = v << 8 | p[at]; at = (at + 1) % 64; }
            return v;
        };
        int k = 0, d = 0;
        for (uint32_t &p : P) p ^= word(key, k);
        uint32_t l = 0, r = 0;
        auto fill = [&](uint32_t *w, int n) {
            for (int i = 0; i < n; i += 2) {
                if (data) { l ^= word(data, d); r ^= word(data, d); }
                encipher(l, r);
                w[i] = l;
                w[i + 1] = r;
            }
        };
        fill(P, 18);
        fill(S, 1024);
    }
};

void bcrypt_hash(const uint8_t pass[64], const uint8_t salt[64], uint8_t out[32]) {
    Blowfish b = Blowfish::initial();
    b.expand(salt, pass);
    for (int i = 0; i < 64; i++) {
        b.expand(nullptr, salt);
        b.expand(nullptr, pass);
    }
    static const char text[] = "OxychromaticBlowfishSwatDynamite";
    uint32_t c[8];
    for (int i = 0; i < 8; i++)
        c[i] = (uint32_t)text[i * 4] << 24 | (uint32_t)text[i * 4 + 1] << 16 |
               (uint32_t)text[i * 4 + 2] << 8 | (uint32_t)text[i * 4 + 3];
    for (int i = 0; i < 64; i++)
        for (int j = 0; j < 8; j += 2) b.encipher(c[j], c[j + 1]);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = (uint8_t)(c[i] >> (8 * j));
    OPENSSL_cleanse(&b, sizeof b);
}

std::string bcrypt_pbkdf(const std::string &pass, const std::string &salt, uint32_t rounds,
                         size_t len) {
    std::string key(len, '\0');
    uint8_t hpass[64], hsalt[64], tmp[32], out[32];
    SHA512(u8(pass), pass.size(), hpass);
    size_t stride = (len + 31) / 32;
    for (uint32_t block = 1; block <= stride; block++) {
        std::string s = salt;
        put_u32(s, block);
        SHA512(u8(s), s.size(), hsalt);
        bcrypt_hash(hpass, hsalt, tmp);
        memcpy(out, tmp, sizeof out);
        for (uint32_t i = 1; i < rounds; i++) {
            SHA512(tmp, sizeof tmp, hsalt);
            bcrypt_hash(hpass, hsalt, tmp);
            for (size_t j = 0; j < sizeof out; j++) out[j] ^= tmp[j];
        }
        // Blocks are interleaved, not concatenated.
        for (size_t i = 0; i < sizeof out && i * stride + block - 1 < len; i++)
            key[i * stride + block - 1] = (char)out[i];
    }
    OPENSSL_cleanse(hpass, sizeof hpass);
    OPENSSL_cleanse(tmp, sizeof tmp);
    OPENSSL_cleanse(out, sizeof out);
    return key;
}

// ---- Keys ----

struct Curve { const char *ssh, *ossl; };
constexpr Curve kCurves[] = {
    {"nistp256", "prime256v1"}, {"nistp384", "secp384r1"}, {"nistp521", "secp521r1"}};

SshPrivateKey own(EVP_PKEY *p) { return SshPrivateKey(p, EVP_PKEY_free); }

SshPrivateKey from_params(const char *type, OSSL_PARAM_BLD *bld) {
    Params params(OSSL_PARAM_BLD_to_param(bld));
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    EVP_PKEY *p = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(ctx.get(), &p, EVP_PKEY_KEYPAIR, params.get()) <= 0)
        return nullptr;
    return own(p);
}

SshPrivateKey read_rsa(Reader &r) {
    Bn n = r.mpint(), e = r.mpint(), d = r.mpint(), iqmp = r.mpint(), p = r.mpint(), q = r.mpint();
    if (!r.ok || BN_is_zero(p.get()) || BN_is_zero(q.get())) return nullptr;
    BnCtx ctx(BN_CTX_new());
    Bn dp(BN_new()), dq(BN_new()), t(BN_new());
    BN_sub(t.get(), p.get(), BN_value_one());
    if (!BN_mod(dp.get(), d.get(), t.get(), ctx.get())) return nullptr;
    BN_sub(t.get(), q.get(), BN_value_one());
    if (!BN_mod(dq.get(), d.get(), t.get(), ctx.get())) return nullptr;
    ParamBld b(OSSL_PARAM_BLD_new());
    const std::pair<const char *, const BIGNUM *> v[] = {
        {OSSL_PKEY_PARAM_RSA_N, n.get()},          {OSSL_PKEY_PARAM_RSA_E, e.get()},
        {OSSL_PKEY_PARAM_RSA_D, d.get()},          {OSSL_PKEY_PARAM_RSA_FACTOR1, p.get()},
        {OSSL_PKEY_PARAM_RSA_FACTOR2, q.get()},    {OSSL_PKEY_PARAM_RSA_EXPONENT1, dp.get()},
        {OSSL_PKEY_PARAM_RSA_EXPONENT2, dq.get()}, {OSSL_PKEY_PARAM_RSA_COEFFICIENT1, iqmp.get()}};
    for (auto &[name, bn] : v)
        if (!OSSL_PARAM_BLD_push_BN(b.get(), name, bn)) return nullptr;
    return from_params("RSA", b.get());
}

SshPrivateKey read_ec(Reader &r) {
    std::string curve = r.str(), pub = r.str();
    Bn d = r.mpint();
    if (!r.ok) return nullptr;
    for (const Curve &c : kCurves) {
        if (curve != c.ssh) continue;
        ParamBld b(OSSL_PARAM_BLD_new());
        if (!OSSL_PARAM_BLD_push_utf8_string(b.get(), OSSL_PKEY_PARAM_GROUP_NAME, c.ossl, 0) ||
            !OSSL_PARAM_BLD_push_octet_string(b.get(), OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size()) ||
            !OSSL_PARAM_BLD_push_BN(b.get(), OSSL_PKEY_PARAM_PRIV_KEY, d.get()))
            return nullptr;
        return from_params("EC", b.get());
    }
    return nullptr;
}

bool decrypt(const std::string &cipher, const std::string &kdfopts, const std::string &pass,
             std::string &data) {
    Reader o{kdfopts};
    std::string salt = o.str();
    uint32_t rounds = o.u32();
    const EVP_CIPHER *c = EVP_get_cipherbyname(
        cipher == "aes256-ctr" ? "aes-256-ctr" : cipher == "aes192-ctr" ? "aes-192-ctr"
        : cipher == "aes128-ctr" ? "aes-128-ctr" : "aes-256-cbc");
    // A file asking for this many rounds would hang the caller.
    if (!o.ok || !c || rounds == 0 || rounds > 2000 || data.empty() || data.size() % 16) return false;
    size_t klen = (size_t)EVP_CIPHER_get_key_length(c);
    Secret kiv{bcrypt_pbkdf(pass, salt, rounds, klen + 16)};
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    Secret out{std::string(data.size() + 16, '\0')};
    int n = 0;
    if (!EVP_DecryptInit_ex(ctx.get(), c, nullptr, u8(kiv.s), u8(kiv.s) + klen) ||
        !EVP_CIPHER_CTX_set_padding(ctx.get(), 0) ||
        !EVP_DecryptUpdate(ctx.get(), (uint8_t *)out.s.data(), &n, u8(data), (int)data.size()) ||
        (size_t)n != data.size())
        return false;
    data.assign(out.s, 0, (size_t)n);
    return true;
}

SshKeyStatus parse_openssh(const std::string &raw, const std::string &pass, SshPrivateKey &key,
                           std::string &comment) {
    static const std::string magic("openssh-key-v1\0", 15);
    if (raw.compare(0, magic.size(), magic) != 0) return SshKeyStatus::Invalid;
    Reader r{raw, magic.size()};
    std::string cipher = r.str(), kdf = r.str(), kdfopts = r.str();
    uint32_t nkeys = r.u32();
    r.str();  // public key
    Secret priv{r.str()};
    if (!r.ok || nkeys != 1) return SshKeyStatus::Invalid;
    bool encrypted = cipher != "none";
    if (encrypted) {
        if (kdf != "bcrypt" || (cipher != "aes256-ctr" && cipher != "aes192-ctr" &&
                                cipher != "aes128-ctr" && cipher != "aes256-cbc"))
            return SshKeyStatus::Unsupported;
        if (pass.empty()) return SshKeyStatus::NeedPassphrase;
        if (!decrypt(cipher, kdfopts, pass, priv.s)) return SshKeyStatus::Invalid;
    }
    Reader p{priv.s};
    uint32_t a = p.u32(), b = p.u32();
    if (!p.ok || a != b) return encrypted ? SshKeyStatus::WrongPassphrase : SshKeyStatus::Invalid;
    std::string type = p.str();
    if (type == "ssh-rsa") {
        key = read_rsa(p);
    } else if (type == "ssh-ed25519") {
        p.str();
        Secret sk{p.str()};
        if (sk.s.size() == 64)
            key = own(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, u8(sk.s), 32));
    } else if (type.rfind("ecdsa-sha2-", 0) == 0) {
        key = read_ec(p);
    } else {
        return SshKeyStatus::Unsupported;
    }
    comment = p.str();
    if (!p.ok || !key) { key = nullptr; comment.clear(); return SshKeyStatus::Invalid; }
    return SshKeyStatus::Ok;
}

SshKeyStatus parse_pem(const std::string &text, const std::string &pass, SshPrivateKey &key) {
    struct Ask { const std::string &pass; bool asked = false; } ask{pass};
    Bio in(BIO_new_mem_buf(text.data(), (int)text.size()));
    key = own(PEM_read_bio_PrivateKey(in.get(), nullptr,
        [](char *buf, int size, int, void *u) -> int {
            Ask *a = (Ask *)u;
            a->asked = true;
            if (a->pass.empty() || (int)a->pass.size() > size) return -1;
            memcpy(buf, a->pass.data(), a->pass.size());
            return (int)a->pass.size();
        }, &ask));
    ERR_clear_error();
    if (key) return ssh_public_blob(key).empty() ? SshKeyStatus::Unsupported : SshKeyStatus::Ok;
    if (!ask.asked) return SshKeyStatus::Invalid;
    return pass.empty() ? SshKeyStatus::NeedPassphrase : SshKeyStatus::WrongPassphrase;
}

// ---- Signatures ----

enum : uint8_t {
    AGENT_FAILURE = 5,
    AGENT_SUCCESS = 6,
    AGENTC_REQUEST_IDENTITIES = 11,
    AGENT_IDENTITIES_ANSWER = 12,
    AGENTC_SIGN_REQUEST = 13,
    AGENT_SIGN_RESPONSE = 14,
    AGENTC_REMOVE_ALL_IDENTITIES = 19,
};
constexpr uint32_t RSA_SHA2_256 = 2, RSA_SHA2_512 = 4;
constexpr size_t kMaxMessage = 256 << 10;

std::string sign(const SshPrivateKey &key, const std::string &data, uint32_t flags) {
    std::string type = ssh_public_type(ssh_public_blob(key));
    const EVP_MD *md = nullptr;
    if (type == "ssh-rsa") {
        md = EVP_sha1();  // what a request without flags means
        if (flags & RSA_SHA2_512) { md = EVP_sha512(); type = "rsa-sha2-512"; }
        else if (flags & RSA_SHA2_256) { md = EVP_sha256(); type = "rsa-sha2-256"; }
    } else if (type == "ecdsa-sha2-nistp256") {
        md = EVP_sha256();
    } else if (type == "ecdsa-sha2-nistp384") {
        md = EVP_sha384();
    } else if (type == "ecdsa-sha2-nistp521") {
        md = EVP_sha512();
    }
    MdCtx ctx(EVP_MD_CTX_new());
    size_t n = 0;
    if (EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, key.get()) <= 0 ||
        EVP_DigestSign(ctx.get(), nullptr, &n, u8(data), data.size()) <= 0)
        return {};
    std::string sig(n, '\0');
    if (EVP_DigestSign(ctx.get(), (uint8_t *)sig.data(), &n, u8(data), data.size()) <= 0) return {};
    sig.resize(n);
    if (type.rfind("ecdsa-", 0) == 0) {  // DER to two mpints
        const uint8_t *p = u8(sig);
        EcdsaSig s(d2i_ECDSA_SIG(nullptr, &p, (long)sig.size()));
        if (!s) return {};
        std::string rs;
        put_mpint(rs, ECDSA_SIG_get0_r(s.get()));
        put_mpint(rs, ECDSA_SIG_get0_s(s.get()));
        sig = rs;
    }
    std::string out;
    put_str(out, type);
    put_str(out, sig);
    return out;
}

} // namespace

SshKeyStatus parse_ssh_private_key(const std::string &text, const std::string &passphrase,
                                   SshPrivateKey &key, std::string &comment) {
    key = nullptr;
    comment.clear();
    static const std::string begin = "-----BEGIN OPENSSH PRIVATE KEY-----",
                             end = "-----END OPENSSH PRIVATE KEY-----";
    size_t a = text.find(begin);
    if (a != std::string::npos) {
        size_t b = text.find(end, a);
        if (b == std::string::npos) return SshKeyStatus::Invalid;
        // Pasted text may have lost its line breaks.
        Secret b64;
        for (char c : text.substr(a + begin.size(), b - a - begin.size()))
            if (!isspace((unsigned char)c)) b64.s.push_back(c);
        if (b64.s.empty() || b64.s.size() % 4) return SshKeyStatus::Invalid;
        Secret raw{std::string(b64.s.size() / 4 * 3, '\0')};
        int n = EVP_DecodeBlock((uint8_t *)raw.s.data(), u8(b64.s), (int)b64.s.size());
        if (n < 0) return SshKeyStatus::Invalid;
        return parse_openssh(raw.s, passphrase, key, comment);
    }
    if (text.find("PRIVATE KEY-----") != std::string::npos) return parse_pem(text, passphrase, key);
    size_t s = text.find_first_not_of(" \t\r\n");
    if (s != std::string::npos &&
        (text.compare(s, 4, "ssh-") == 0 || text.compare(s, 6, "ecdsa-") == 0 ||
         text.compare(s, 3, "sk-") == 0))
        return SshKeyStatus::PublicKey;
    return SshKeyStatus::Invalid;
}

std::string ssh_key_to_der(const SshPrivateKey &key) {
    uint8_t *p = nullptr;
    int n = i2d_PrivateKey(key.get(), &p);
    if (n <= 0) return {};
    std::string out((char *)p, (size_t)n);
    OPENSSL_clear_free(p, (size_t)n);
    return out;
}

SshPrivateKey ssh_key_from_der(const std::string &der) {
    const uint8_t *p = u8(der);
    return own(d2i_AutoPrivateKey(nullptr, &p, (long)der.size()));
}

std::string ssh_public_blob(const SshPrivateKey &key) {
    std::string out;
    int id = EVP_PKEY_get_base_id(key.get());
    if (id == EVP_PKEY_ED25519) {
        std::string pub(32, '\0');
        size_t n = pub.size();
        if (EVP_PKEY_get_raw_public_key(key.get(), (uint8_t *)pub.data(), &n) != 1) return {};
        put_str(out, "ssh-ed25519");
        put_str(out, pub);
    } else if (id == EVP_PKEY_RSA) {
        BIGNUM *n = nullptr, *e = nullptr;
        EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_RSA_N, &n);
        EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_RSA_E, &e);
        Bn nn(n), ee(e);
        if (!n || !e) return {};
        put_str(out, "ssh-rsa");
        put_mpint(out, e);
        put_mpint(out, n);
    } else if (id == EVP_PKEY_EC) {
        char group[64] = "";
        EVP_PKEY_get_utf8_string_param(key.get(), OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof group, nullptr);
        for (const Curve &c : kCurves) {
            if (strcmp(group, c.ossl) != 0) continue;
            uint8_t *p = nullptr;
            size_t n = EVP_PKEY_get1_encoded_public_key(key.get(), &p);
            if (!n) return {};
            put_str(out, std::string("ecdsa-sha2-") + c.ssh);
            put_str(out, c.ssh);
            put_str(out, std::string((char *)p, n));
            OPENSSL_free(p);
        }
    }
    return out;
}

std::string ssh_public_type(const std::string &blob) { return Reader{blob}.str(); }

std::string ssh_public_line(const std::string &blob, const std::string &comment) {
    return ssh_public_type(blob) + " " + base64(blob) + (comment.empty() ? "" : " " + comment);
}

std::string ssh_fingerprint(const std::string &blob) {
    std::string h(32, '\0');
    SHA256(u8(blob), blob.size(), (uint8_t *)h.data());
    h = base64(h);
    while (!h.empty() && h.back() == '=') h.pop_back();
    return "SHA256:" + h;
}

// ---- Agent ----

SshAgent::~SshAgent() {
    *m_alive = false;
    while (!m_conns.empty()) drop(m_conns.begin()->first);
}

int SshAgent::connect() {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0) return -1;
    for (int f : fd) {
        fcntl(f, F_SETFD, FD_CLOEXEC);
        fcntl(f, F_SETFL, fcntl(f, F_GETFL) | O_NONBLOCK);
    }
    serve(fd[0]);
    return fd[1];
}

void SshAgent::serve(int fd) {
    // Answers are small; with this much room a send never has to wait.
    int room = kMaxMessage;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &room, sizeof room);
    uint32_t id = m_next++;
    m_conns[id].fd = fd;
    m_loop.add_fd(fd, [this, id](uint32_t) { readable(id); });
}

void SshAgent::drop(uint32_t id) {
    auto it = m_conns.find(id);
    if (it == m_conns.end()) return;
    m_loop.remove_fd(it->second.fd);
    ::close(it->second.fd);
    m_conns.erase(it);
}

void SshAgent::readable(uint32_t id) {
    auto it = m_conns.find(id);
    if (it == m_conns.end()) return;
    char buf[4096];
    for (;;) {
        ssize_t n = recv(it->second.fd, buf, sizeof buf, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n <= 0 || it->second.in.size() > 2 * kMaxMessage) { drop(id); return; }
        it->second.in.append(buf, (size_t)n);
    }
    process(id);
}

void SshAgent::process(uint32_t id) {
    for (;;) {
        auto it = m_conns.find(id);  // reply() may have dropped it
        if (it == m_conns.end() || it->second.waiting) return;
        std::string &in = it->second.in;
        Reader head{in};
        uint32_t len = head.u32();
        if (!head.ok) return;
        if (len == 0 || len > kMaxMessage) { drop(id); return; }
        if (in.size() - 4 < len) return;
        std::string msg = in.substr(4, len);
        in.erase(0, 4 + (size_t)len);

        Reader r{msg, 1};
        uint8_t type = (uint8_t)msg[0];
        if (type == AGENTC_REQUEST_IDENTITIES) {
            auto ids = on_list ? on_list() : std::vector<Identity>();
            std::string out(1, (char)AGENT_IDENTITIES_ANSWER);
            put_u32(out, (uint32_t)ids.size());
            for (const Identity &k : ids) { put_str(out, k.blob); put_str(out, k.comment); }
            reply(id, out);
        } else if (type == AGENTC_SIGN_REQUEST && on_key) {
            std::string blob = r.str(), data = r.str();
            uint32_t flags = r.u32();
            bool known = false;
            if (r.ok && on_list)
                for (const Identity &k : on_list()) known |= k.blob == blob;
            if (!known) { reply(id, std::string(1, (char)AGENT_FAILURE)); continue; }
            it->second.waiting = true;
            on_key(blob, [this, id, data, flags, alive = m_alive](SshPrivateKey key) {
                if (!*alive) return;
                auto c = m_conns.find(id);
                if (c == m_conns.end() || !c->second.waiting) return;
                c->second.waiting = false;
                std::string sig = key ? sign(key, data, flags) : "", out;
                dbg("agent: signature %s", !key ? "refused" : sig.empty() ? "failed" : "made");
                out.push_back((char)(sig.empty() ? AGENT_FAILURE : AGENT_SIGN_RESPONSE));
                if (!sig.empty()) put_str(out, sig);
                reply(id, out);
                process(id);
            });
        } else if (type == AGENTC_REMOVE_ALL_IDENTITIES && on_remove_all) {
            dbg("agent: remove all");
            on_remove_all();
            reply(id, std::string(1, (char)AGENT_SUCCESS));
        } else {
            reply(id, std::string(1, (char)AGENT_FAILURE));
        }
    }
}

void SshAgent::reply(uint32_t id, const std::string &payload) {
    auto it = m_conns.find(id);
    if (it == m_conns.end()) return;
    std::string out;
    put_str(out, payload);
    if (::send(it->second.fd, out.data(), out.size(), 0) != (ssize_t)out.size()) drop(id);
}

} // namespace rivt::net
