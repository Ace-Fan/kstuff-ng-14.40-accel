#include "shellcore_scan.h"
#include <string.h>

static size_t window_start_for(size_t tail, size_t sig_len)
{
    return tail >= sig_len - 1 ? tail - (sig_len - 1) : 0;
}

static void scan_sbl_deact(const unsigned char* buf, size_t tail, size_t total,
                           uint64_t base_off, struct shellcore_scan_state* st)
{
    static const unsigned char sig[SHELLCORE_SCAN_SBL_SIG_LEN] = {
        0x41, 0xB8, 0x0B, 0x00, 0x94, 0x80
    };
    if(total < SHELLCORE_SCAN_SBL_SIG_LEN)
        return;
    const size_t limit = total - (SHELLCORE_SCAN_SBL_SIG_LEN - 1);
    size_t pos = window_start_for(tail, SHELLCORE_SCAN_SBL_SIG_LEN);
    while(pos < limit && !st->sbl_deact_found)
    {
        const unsigned char* hit = memchr(buf + pos, sig[0], limit - pos);
        if(!hit)
            break;
        size_t i = (size_t)(hit - buf);
        pos = i + 1;
        if(memcmp(hit + 1, sig + 1, SHELLCORE_SCAN_SBL_SIG_LEN - 1) != 0)
            continue;
        size_t j_start = i > SHELLCORE_SCAN_SBL_LOOKBACK
                       ? i - SHELLCORE_SCAN_SBL_LOOKBACK : 0;
        for(size_t j = j_start; j < i && !st->sbl_deact_found; j++)
        {
            if(buf[j] != 0xE8)
                continue;
            for(size_t k = 5; k < 24 && j + k + 2 < i; k++)
            {
                size_t at = j + k;
                if(buf[at] == 0x85 && buf[at + 1] == 0xC0 &&
                   ((at + 4 <= i && buf[at + 2] == 0x74) ||
                    (at + 8 <= i && buf[at + 2] == 0x0F &&
                     buf[at + 3] == 0x84)))
                {
                    st->sbl_deact_found = 1;
                    st->sbl_deact_off = base_off + at;
                    break;
                }
            }
        }
    }
}

static void scan_rif_expiry(const unsigned char* buf, size_t tail, size_t total,
                            uint64_t base_off, struct shellcore_scan_state* st)
{
    static const unsigned char hdr[7] = {
        0xB8, 0x0F, 0x00, 0xE9, 0x80, 0x0F, 0x82
    };
    if(!st->on_rif_expiry || total < SHELLCORE_SCAN_RIF_EXPIRY_HDR_LEN)
        return;
    const size_t limit = total - (SHELLCORE_SCAN_RIF_EXPIRY_HDR_LEN - 1);
    size_t pos = window_start_for(tail, SHELLCORE_SCAN_RIF_EXPIRY_HDR_LEN);
    while(pos < limit && !st->rif_expiry_found)
    {
        const unsigned char* hit = memchr(buf + pos, hdr[0], limit - pos);
        if(!hit)
            break;
        size_t i = (size_t)(hit - buf);
        pos = i + 1;
        if(memcmp(hit + 1, hdr + 1, sizeof(hdr) - 1) != 0)
            continue;
        if(st->on_rif_expiry(base_off + i, st->rif_expiry_ctx) > 0)
        {
            st->rif_expiry_found = 1;
            break;
        }
    }
}

static void scan_rif_ioctl_sig(const unsigned char* buf, size_t tail,
                               size_t total, uint64_t base_off,
                               const unsigned char* sig, size_t sig_len,
                               int* found, uint64_t* site, int* matches)
{
    if(total < sig_len)
        return;
    const size_t limit = total - (sig_len - 1);
    size_t pos = window_start_for(tail, sig_len);
    while(pos < limit)
    {
        const unsigned char* hit = memchr(buf + pos, sig[0], limit - pos);
        if(!hit)
            break;
        size_t i = (size_t)(hit - buf);
        pos = i + 1;
        if(memcmp(hit + 1, sig + 1, sig_len - 1) != 0)
            continue;
        (*matches)++;
        if(!*found)
        {
            *found = 1;
            *site = base_off + i;
        }
    }
}

static void scan_rif_ioctl(const unsigned char* buf, size_t tail, size_t total,
                           uint64_t base_off, struct shellcore_scan_state* st)
{
    /* 14.20+ mapping tail: mov eax,edi; test edi,edi; js+1; ret; lea ecx,[rax-...] */
    static const unsigned char sig_default[SHELLCORE_SCAN_RIF_IOCTL_SIG_LEN] = {
        0x89, 0xF8, 0x85, 0xFF, 0x78, 0x01, 0xC3, 0x8D, 0x88
    };
    /* 14.00 mapping tail: mov eax,edi; test edi,edi; js+1; ret; cmp eax,0x817b1220 */
    static const unsigned char sig_1400[SHELLCORE_SCAN_RIF_IOCTL_SIG_1400_LEN] = {
        0x89, 0xF8, 0x85, 0xFF, 0x78, 0x01, 0xC3, 0x3D, 0x20, 0x12, 0x7B, 0x81
    };
    /* Keep match counts separate: 14.42 (and 14.20+ generally) can contain both
     * sig_default (the RifMgr ioctl mapper) and sig_1400 elsewhere in text. */
    scan_rif_ioctl_sig(buf, tail, total, base_off, sig_default,
                       sizeof(sig_default), &st->rif_ioctl_found,
                       &st->rif_ioctl_site, &st->rif_ioctl_matches);
    scan_rif_ioctl_sig(buf, tail, total, base_off, sig_1400,
                       sizeof(sig_1400), &st->rif_ioctl_1400_found,
                       &st->rif_ioctl_1400_site, &st->rif_ioctl_1400_matches);
}

void shellcore_scan_window(const unsigned char* buf, size_t tail, size_t total,
                           uint64_t base_off, struct shellcore_scan_state* st)
{
    if(!buf || !st)
        return;
    if(st->want_sbl_deact && !st->sbl_deact_found)
        scan_sbl_deact(buf, tail, total, base_off, st);
    if(!st->rif_expiry_found)
        scan_rif_expiry(buf, tail, total, base_off, st);
    scan_rif_ioctl(buf, tail, total, base_off, st);
}

int shellcore_dlc_diag_layout_for(uint32_t fwver,
                                  struct dlc_diag_fw_layout* out)
{
    if(!out)
        return 0;
    memset(out, 0, sizeof(*out));

    switch(fwver)
    {
    case 0x1420:
    case 0x1422:
    case 0x1423:
        /* 14.20 / 14.22 / 14.23 retail share identical SceShellCore text layout. */
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidates[0] = 0x17a0ull;
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_MOUNT].candidates[0] = 0x8040f0ull;
        out->sites[DLC_DIAG_HOOK_MOUNT].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_PKG].candidates[0] = 0x822d60ull;
        out->sites[DLC_DIAG_HOOK_PKG].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_NPENT].candidates[0] = 0x6da20ull;
        out->sites[DLC_DIAG_HOOK_NPENT].candidate_count = 1;
        return 1;

    case 0x1440:
    case 0x1442:
        /* 14.40 / 14.42 shift the 0x366xxx..0xD55xxx region by +0x90 from 14.23.
         * Probe both +0x0 and +0x90 for the early IPMI adapters (< 0x366xxx)
         * and require a unique 16-byte prologue match before installing. */
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidates[0] = 0x17a0ull;
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidates[1] = 0x1830ull;
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidate_count = 2;
        out->sites[DLC_DIAG_HOOK_MOUNT].candidates[0] = 0x804180ull;
        out->sites[DLC_DIAG_HOOK_MOUNT].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_PKG].candidates[0] = 0x822df0ull;
        out->sites[DLC_DIAG_HOOK_PKG].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_NPENT].candidates[0] = 0x6da20ull;
        out->sites[DLC_DIAG_HOOK_NPENT].candidates[1] = 0x6dab0ull;
        out->sites[DLC_DIAG_HOOK_NPENT].candidate_count = 2;
        return 1;

    case 0x1400:
    case 0x1410:
        /* 14.00 / 14.10 shift the 0x7Dxxxx..0x82xxxx region by +0x10 from 14.23. */
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidates[0] = 0x17a0ull;
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidates[1] = 0x17b0ull;
        out->sites[DLC_DIAG_HOOK_DISPATCH].candidate_count = 2;
        out->sites[DLC_DIAG_HOOK_MOUNT].candidates[0] = 0x804100ull;
        out->sites[DLC_DIAG_HOOK_MOUNT].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_PKG].candidates[0] = 0x822d70ull;
        out->sites[DLC_DIAG_HOOK_PKG].candidate_count = 1;
        out->sites[DLC_DIAG_HOOK_NPENT].candidates[0] = 0x6da20ull;
        out->sites[DLC_DIAG_HOOK_NPENT].candidates[1] = 0x6da30ull;
        out->sites[DLC_DIAG_HOOK_NPENT].candidate_count = 2;
        return 1;

    default:
        return 0;
    }
}
