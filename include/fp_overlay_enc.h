#ifndef FP_OVERLAY_ENC_H
#define FP_OVERLAY_ENC_H

/* Shared guest-component encoder for --overlay markers (.wh/.cu) and
 * --diff output.  Encodes every non-alphanumeric ASCII byte (including
 * '.') as %XX; UTF-8 bytes >= 0x80 stay raw so a normal long name still
 * fits NAME_MAX.  Components whose encoded form exceeds 240 bytes are
 * replaced by H.<FNV-1a64 of the raw component> (16 lowercase hex).
 * This is an on-disk format: changing the mapping orphans existing
 * markers/diffs, so treat any change as a format break. */

#include <stddef.h>
#include <stdint.h>

static inline int fp_ov_enc_plain(unsigned char c) {
    return c >= 0x80 || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '_' || c == '-';
}

static inline int fp_ov_enc_component(char *out, size_t cap, size_t *len,
                                       const char *s, size_t n) {
    static const char hex[] = "0123456789ABCDEF";
    static const char hexlo[] = "0123456789abcdef";
    size_t l = *len;
    size_t elen = 0;
    uint64_t h = 14695981039346656037ULL; /* FNV-1a 64 offset basis */
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        h ^= c;
        h *= 1099511628211ULL;
        elen += fp_ov_enc_plain(c) ? 1 : 3;
    }
    if (elen > 240) {
        if (l + 18 >= cap) return 0;
        out[l++] = 'H';
        out[l++] = '.';
        for (int shift = 60; shift >= 0; shift -= 4)
            out[l++] = hexlo[(h >> shift) & 15];
    } else {
        if (l + elen >= cap) return 0;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)s[i];
            if (fp_ov_enc_plain(c)) {
                out[l++] = (char)c;
            } else {
                out[l++] = '%';
                out[l++] = hex[c >> 4];
                out[l++] = hex[c & 15];
            }
        }
    }
    *len = l;
    return 1;
}

#endif /* FP_OVERLAY_ENC_H */
