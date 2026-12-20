// Windowless, synthetic FC03 check against the existing peer sodium build.
#include "staff_direct_contract.hpp"
#include <sodium.h>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>

using namespace frontera::direct;
static void check(bool ok, const std::string& name) { if (!ok) throw std::runtime_error(name); }
static Bytes unhex(const std::string& text) {
    Bytes b(text.size() / 2);
    std::size_t n = 0;
    check(sodium_hex2bin(b.data(), b.size(), text.data(), text.size(), nullptr, &n, nullptr) == 0 &&
        n == b.size() && n * 2 == text.size(), "invalid hex");
    return b;
}
static bool same(View a, View b) { return std::equal(a.begin(), a.end(), b.begin(), b.end()); }
static bool hmac(View key, View data, std::span<std::uint8_t, 32> out) {
    return key.size() == 32 && crypto_auth_hmacsha256(out.data(), data.data(), data.size(), key.data()) == 0;
}

int main(int argc, char** argv) try {
    check(argc == 2 && sodium_init() >= 0, "expected vector path and sodium");
    std::ifstream input(argv[1]);
    check(input.good(), "cannot open vectors");
    std::map<Role, Bytes> keys;
    std::map<std::string, Bytes> wires;
    std::set<Op> covered;
    const Bytes digest(32, 0x31), kx(32, 0x42);
    std::array<std::uint8_t, 32> prk{}, picture_key{}, result{};
    const auto verify = [&](Role role, View text, View sig) {
        const auto& key = keys.at(role);
        return sig.size() == 64 && key.size() == 32 &&
            crypto_sign_verify_detached(sig.data(), text.data(), text.size(), key.data()) == 0;
    };
    int rejected = 0, verdicts = 0, nonces = 0;
    for (std::string line; std::getline(input, line); ) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream row(line);
        std::string kind, name;
        unsigned int selector = 0;
        check(bool(row >> kind >> name >> selector), "invalid row");
        if (kind == "verdict") {
            StopCheck clock{};
            std::string stop, end;
            check(bool(row >> clock.elapsed_ms >> clock.now_ms >> clock.clean >> stop >> end), name);
            check(confirmed(digest, wires.at(stop), wires.at(end), clock, verify) == (selector == 1), name);
            ++verdicts;
            continue;
        }
        const auto from = static_cast<Role>(selector);
        std::string text;
        check(bool(row >> text), name);
        const Bytes b = unhex(text);
        if (kind == "pub") keys.emplace(from, b);
        else if (kind == "kdf1" || kind == "kdf2") {
            const auto use = kind == "kdf1" ? Purpose::stream : Purpose::picture;
            check(derive(kx, digest, from, use, hmac, prk, result) && same(result, b), name);
            if (use == Purpose::picture) picture_key = result;
        } else if (kind == "nonce") {
            const auto& wire = wires.at(name);
            auto r = decode(wire, from).value();
            const auto c = piece_context(r);
            check(c && same(c->aad, View(wire).first(182)) && c->nonce == b, name);
            Bytes plain(r.sealed.size() - 16);
            const auto open = [&]() {
                unsigned long long n = 0;
                return crypto_aead_xchacha20poly1305_ietf_decrypt(plain.data(), &n, nullptr, r.sealed.data(),
                    r.sealed.size(), c->aad.data(), c->aad.size(), b.data(), picture_key.data()) == 0 && n == plain.size();
            };
            check(open(), name);
            if (r.count == 1) {
                Bytes hash(32);
                crypto_hash_sha256(hash.data(), plain.data(), plain.size());
                check(hash == r.whole_hash, name);
            }
            r.sealed.back() ^= 1;
            check(!open(), name);
            ++nonces;
        } else if (kind == "bad") {
            check(!decode(b, from), name);
            ++rejected;
        } else {
            check(kind == "ok" || kind == "signed", name);
            auto r = decode(b, from);
            check(r && encode(*r) == b, name);
            if (kind == "signed") {
                const auto message = signing_bytes(*r);
                check(message && same(*message, View(b).first(b.size() - 64)) && verify(from, *message, r->signature), name);
            }
            if (r->op == Op::ack) {
                constexpr std::string_view domain = "frontera-console-viewer-v2";
                Bytes body(domain.begin(), domain.end());
                body.insert(body.end(), digest.begin(), digest.end());
                body.insert(body.end(), r->proof.begin(), r->proof.begin() + 45);
                check(verify(Role::viewer, body, View(r->proof).last(64)), name);
            }
            covered.insert(r->op);
            wires.emplace(name, b);
            r->digest.clear();
            check(!encode(*r), name);
        }
    }
    check(input.eof() && covered.size() == 28 && rejected >= 108 && verdicts >= 16 && nonces >= 4, "incomplete cases");
    const auto& barrier = wires.at("barrier");
    const auto& clear = wires.at("clear");
    check(cleared(barrier, clear, verify) && !cleared(wires.at("empty_barrier"), clear, verify), "clear debt");
    for (auto i : {6, 38, 42, 46, 53, 78}) {
        auto other = barrier;
        other[i] ^= 1;
        check(!cleared(other, clear, verify), "different barrier");
    }
    check(!scoped(clear, Role::viewer, Lane::control, digest, 5, 7, 9), "wrong lane");
    check(!derive(kx, digest, Role::viewer, Purpose::picture, hmac, prk, result), "reverse picture key");
    std::cout << wires.size() << " round trips, " << rejected << " rejections, " << verdicts << " verdicts, " << nonces << " nonces\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << "FC03: " << e.what() << '\n';
    return 1;
}
