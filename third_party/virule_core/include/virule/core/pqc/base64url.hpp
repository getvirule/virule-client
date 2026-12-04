#pragma once
// Strict unpadded base64url (RFC 4648 section 5), the encoding of every
// ML-DSA key and signature VIRULE carries (docs/specs/post-quantum-cryptography.md
// section 1). Decoding is canonical: no padding, no whitespace, no other
// alphabet, and the unused low bits of the last character must be zero, so
// one byte string has exactly one accepted encoding. Pure; no OS calls.

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace virule::core::pqc::b64url {

inline std::string encode(const unsigned char* data, size_t n) {
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((n * 4 + 2) / 3);
    size_t i = 0;
    for (; i + 3 <= n; i += 3) {
        const unsigned v = (unsigned(data[i]) << 16) | (unsigned(data[i + 1]) << 8) | data[i + 2];
        out.push_back(a[(v >> 18) & 63]);
        out.push_back(a[(v >> 12) & 63]);
        out.push_back(a[(v >> 6) & 63]);
        out.push_back(a[v & 63]);
    }
    if (n - i == 1) {
        const unsigned v = unsigned(data[i]) << 16;
        out.push_back(a[(v >> 18) & 63]);
        out.push_back(a[(v >> 12) & 63]);
    } else if (n - i == 2) {
        const unsigned v = (unsigned(data[i]) << 16) | (unsigned(data[i + 1]) << 8);
        out.push_back(a[(v >> 18) & 63]);
        out.push_back(a[(v >> 12) & 63]);
        out.push_back(a[(v >> 6) & 63]);
    }
    return out;
}

inline std::string encode(const std::vector<unsigned char>& v) {
    return encode(v.data(), v.size());
}

namespace detail {
inline int value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}
} // namespace detail

// Decodes `s` into exactly `expected_bytes` bytes, or fails. expected_bytes
// == 0 accepts any canonical length.
inline bool decode(std::string_view s, std::vector<unsigned char>& out, size_t expected_bytes = 0) {
    out.clear();
    if (s.size() % 4 == 1) return false;
    const size_t full = s.size() / 4;
    const size_t rem = s.size() % 4;
    const size_t n = full * 3 + (rem == 2 ? 1 : rem == 3 ? 2 : 0);
    if (expected_bytes != 0 && n != expected_bytes) return false;
    out.reserve(n);
    size_t i = 0;
    for (size_t q = 0; q < full; ++q, i += 4) {
        int v[4];
        for (int k = 0; k < 4; ++k) {
            v[k] = detail::value(s[i + k]);
            if (v[k] < 0) { out.clear(); return false; }
        }
        const unsigned w = (unsigned(v[0]) << 18) | (unsigned(v[1]) << 12) | (unsigned(v[2]) << 6) | unsigned(v[3]);
        out.push_back(static_cast<unsigned char>(w >> 16));
        out.push_back(static_cast<unsigned char>(w >> 8));
        out.push_back(static_cast<unsigned char>(w));
    }
    if (rem == 2) {
        const int v0 = detail::value(s[i]), v1 = detail::value(s[i + 1]);
        if (v0 < 0 || v1 < 0 || (v1 & 0x0f) != 0) { out.clear(); return false; }
        out.push_back(static_cast<unsigned char>((v0 << 2) | (v1 >> 4)));
    } else if (rem == 3) {
        const int v0 = detail::value(s[i]), v1 = detail::value(s[i + 1]), v2 = detail::value(s[i + 2]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) { out.clear(); return false; }
        out.push_back(static_cast<unsigned char>((v0 << 2) | (v1 >> 4)));
        out.push_back(static_cast<unsigned char>(((v1 & 0x0f) << 4) | (v2 >> 2)));
    }
    return true;
}

} // namespace virule::core::pqc::b64url
