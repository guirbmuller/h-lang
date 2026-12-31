#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <security.h>
#include <schannel.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include "hl_runtime.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hl_tls_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    (void)snprintf(buf, cap, "%s", msg ? msg : "TLS error");
}

#ifdef _WIN32

#ifndef SCH_USE_STRONG_CRYPTO
#define SCH_USE_STRONG_CRYPTO 0x00400000
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif

#define HL_TLS_MAX_ENC_BUF (1024U * 1024U)

typedef struct HlTlsConn {
    int64_t sock;
    CredHandle cred;
    CtxtHandle ctx;
    int has_cred;
    int has_ctx;
    int eof;
    SecPkgContext_StreamSizes sizes;
    uint8_t *enc_buf;
    size_t enc_len;
    size_t enc_cap;
    uint8_t *dec_buf;
    size_t dec_pos;
    size_t dec_len;
    size_t dec_cap;
    uint8_t *send_buf;
    size_t send_cap;
    char *server_name;
    ULONG ctx_req_flags;
} HlTlsConn;

static int hl_tls_send_all_raw(int64_t sock, const uint8_t *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int64_t n = hl_net_tcp_send(sock, data + sent, len - sent);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int hl_tls_ensure_enc_cap(HlTlsConn *c, size_t add) {
    if (add > SIZE_MAX - c->enc_len) return -1;
    if (c->enc_len >= HL_TLS_MAX_ENC_BUF) return -1;
    size_t need = c->enc_len + add;
    if (need > HL_TLS_MAX_ENC_BUF) {
        need = HL_TLS_MAX_ENC_BUF;
    }
    if (need <= c->enc_cap) return 0;
    size_t ncap = c->enc_cap == 0 ? 32768 : c->enc_cap;
    while (ncap < need) {
        if (ncap >= HL_TLS_MAX_ENC_BUF / 2) {
            ncap = HL_TLS_MAX_ENC_BUF;
            break;
        }
        ncap *= 2;
    }
    if (ncap > HL_TLS_MAX_ENC_BUF) ncap = HL_TLS_MAX_ENC_BUF;
    uint8_t *nb = (uint8_t *)realloc(c->enc_buf, ncap);
    if (!nb) return -1;
    c->enc_buf = nb;
    c->enc_cap = ncap;
    return 0;
}

static int hl_schannel_query_sizes(HlTlsConn *c) {
    SECURITY_STATUS sc = QueryContextAttributesA(&c->ctx, SECPKG_ATTR_STREAM_SIZES, &c->sizes);
    if (sc != SEC_E_OK || c->sizes.cbMaximumMessage == 0) return -1;
    size_t need_dec = (size_t)c->sizes.cbMaximumMessage + 4096;
    if (need_dec > c->dec_cap) {
        uint8_t *nd = (uint8_t *)realloc(c->dec_buf, need_dec);
        if (!nd) return -1;
        c->dec_buf = nd;
        c->dec_cap = need_dec;
    }
    size_t need_send = (size_t)c->sizes.cbHeader + (size_t)c->sizes.cbMaximumMessage + (size_t)c->sizes.cbTrailer;
    if (need_send > c->send_cap) {
        uint8_t *ns = (uint8_t *)realloc(c->send_buf, need_send);
        if (!ns) return -1;
        c->send_buf = ns;
        c->send_cap = need_send;
    }
    return 0;
}

static int hl_schannel_handshake_loop(HlTlsConn *c, int initial, char *err_buf, size_t err_cap) {
    (void)initial;
    int need_read = 0;
    for (;;) {
        if (need_read) {
            if (hl_tls_ensure_enc_cap(c, 16384) != 0 || c->enc_cap <= c->enc_len) {
                hl_tls_set_err(err_buf, err_cap, "TLS handshake buffer limit exceeded");
                return -1;
            }
            int64_t n = hl_net_tcp_recv(c->sock, c->enc_buf + c->enc_len, c->enc_cap - c->enc_len);
            if (n < 0) {
                int werr = WSAGetLastError();
                if (werr == WSAETIMEDOUT || werr == WSAEWOULDBLOCK) {
                    hl_tls_set_err(err_buf, err_cap, "TLS handshake timed out");
                } else if (err_buf && err_cap > 0) {
                    (void)snprintf(err_buf, err_cap, "TLS handshake recv failed (WSA %d)", werr);
                } else {
                    hl_tls_set_err(err_buf, err_cap, "TLS handshake recv failed");
                }
                return -1;
            }
            if (n == 0) {
                hl_tls_set_err(err_buf, err_cap, "connection closed during TLS handshake");
                return -1;
            }
            c->enc_len += (size_t)n;
            need_read = 0;
        }

        SecBuffer in_bufs[2];
        in_bufs[0].pvBuffer = c->enc_len > 0 ? c->enc_buf : NULL;
        in_bufs[0].cbBuffer = (unsigned long)c->enc_len;
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[1].pvBuffer = NULL;
        in_bufs[1].cbBuffer = 0;
        in_bufs[1].BufferType = SECBUFFER_EMPTY;

        SecBufferDesc in_desc;
        in_desc.ulVersion = SECBUFFER_VERSION;
        in_desc.cBuffers = 2;
        in_desc.pBuffers = in_bufs;

        SecBuffer out_buf;
        out_buf.pvBuffer = NULL;
        out_buf.cbBuffer = 0;
        out_buf.BufferType = SECBUFFER_TOKEN;

        SecBufferDesc out_desc;
        out_desc.ulVersion = SECBUFFER_VERSION;
        out_desc.cBuffers = 1;
        out_desc.pBuffers = &out_buf;

        ULONG out_attrs = 0;
        TimeStamp expiry;
        SECURITY_STATUS sc = InitializeSecurityContextA(
            &c->cred,
            c->has_ctx ? &c->ctx : NULL,
            (SEC_CHAR *)((c->server_name && c->server_name[0] != '\0') ? c->server_name : NULL),
            c->ctx_req_flags,
            0,
            0,
            (c->has_ctx || c->enc_len > 0) ? &in_desc : NULL,
            0,
            c->has_ctx ? NULL : &c->ctx,
            &out_desc,
            &out_attrs,
            &expiry
        );
        if (!c->has_ctx && (sc == SEC_E_OK || sc == SEC_I_CONTINUE_NEEDED)) {
            c->has_ctx = 1;
        }

        if (sc == SEC_E_INCOMPLETE_MESSAGE) {
            if (out_buf.pvBuffer) FreeContextBuffer(out_buf.pvBuffer);
            need_read = 1;
            continue;
        }

        if (out_buf.pvBuffer && out_buf.cbBuffer > 0) {
            int s_rc = hl_tls_send_all_raw(c->sock, (const uint8_t *)out_buf.pvBuffer, (size_t)out_buf.cbBuffer);
            FreeContextBuffer(out_buf.pvBuffer);
            if (s_rc != 0) {
                hl_tls_set_err(err_buf, err_cap, "failed sending TLS handshake token");
                return -1;
            }
        } else if (out_buf.pvBuffer) {
            FreeContextBuffer(out_buf.pvBuffer);
        }

        if (in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0 && in_bufs[1].cbBuffer <= c->enc_len) {
            size_t extra = (size_t)in_bufs[1].cbBuffer;
            memmove(c->enc_buf, c->enc_buf + (c->enc_len - extra), extra);
            c->enc_len = extra;
        } else if (c->has_ctx || c->enc_len > 0) {
            c->enc_len = 0;
        }

        if (sc == SEC_E_OK) {
            return 0;
        }
        if (sc == SEC_I_CONTINUE_NEEDED) {
            if (c->enc_len == 0) need_read = 1;
            continue;
        }

        if (err_buf && err_cap > 0) {
            (void)snprintf(err_buf, err_cap, "TLS handshake failed (Schannel 0x%08lX)", (unsigned long)sc);
        }
        return -1;
    }
}

/* TLS profile constants (shared with std/tls.hln and HV Broker):
 *   0 = default (TLS 1.2+, prefers PQC/CNSA 2.0 groups when runtime supports them)
 *   1 = CNSA 2.0 transitional (TLS 1.3 only, TLS_AES_256_GCM_SHA384, MLKEM1024/SecP384r1MLKEM1024/secp384r1, no DSA/P-256/Ed25519 sigalgs)
 *   2 = CNSA 2.0 strict PQC (TLS 1.3 only, TLS_AES_256_GCM_SHA384, MLKEM1024/SecP384r1MLKEM1024 only, ML-DSA-87/P-384/P-521 sigalgs) */
#define HL_TLS_PROFILE_DEFAULT      0
#define HL_TLS_PROFILE_CNSA2        1
#define HL_TLS_PROFILE_CNSA2_STRICT 2

static int32_t hl_tls_resolve_profile(int32_t requested) {
    if (requested > 0) return requested;
    const char *env = getenv("HL_TLS_PROFILE");
    if (!env || env[0] == '\0') return HL_TLS_PROFILE_DEFAULT;
    if (strcmp(env, "cnsa2-strict") == 0 || strcmp(env, "cnsa2_strict") == 0) {
        return HL_TLS_PROFILE_CNSA2_STRICT;
    }
    if (strcmp(env, "cnsa2") == 0 || strcmp(env, "pqc") == 0) {
        return HL_TLS_PROFILE_CNSA2;
    }
    return HL_TLS_PROFILE_DEFAULT;
}

void *hl_tls_connect_profile(
    int64_t tcp_handle,
    const char *server_name,
    int32_t insecure_skip_verify,
    int32_t profile,
    char *err_buf,
    size_t err_cap
) {
    int32_t eff_profile = hl_tls_resolve_profile(profile);
    if (tcp_handle < 0) {
        hl_tls_set_err(err_buf, err_cap, "invalid TCP handle for TLS");
        return NULL;
    }
    if (!insecure_skip_verify && (!server_name || server_name[0] == '\0')) {
        hl_tls_set_err(err_buf, err_cap, "TLS hostname verification requires non-empty server_name");
        return NULL;
    }

    HlTlsConn *c = (HlTlsConn *)calloc(1, sizeof(HlTlsConn));
    if (!c) {
        hl_tls_set_err(err_buf, err_cap, "out of memory allocating TLS context");
        return NULL;
    }
    c->sock = tcp_handle;
    if (server_name && server_name[0] != '\0') {
        const char *sn_start = server_name;
        size_t sn_len = strlen(server_name);
        if (sn_len >= 3 && sn_start[0] == '[' && sn_start[sn_len - 1] == ']') {
            sn_start += 1;
            sn_len -= 2;
        }
        c->server_name = (char *)malloc(sn_len + 1);
        if (!c->server_name) {
            hl_tls_set_err(err_buf, err_cap, "out of memory allocating TLS server name");
            free(c);
            return NULL;
        }
        memcpy(c->server_name, sn_start, sn_len);
        c->server_name[sn_len] = '\0';
    }

    SCHANNEL_CRED scred;
    memset(&scred, 0, sizeof(scred));
    scred.dwVersion = SCHANNEL_CRED_VERSION;
    if (eff_profile >= HL_TLS_PROFILE_CNSA2) {
        scred.grbitEnabledProtocols = SP_PROT_TLS1_3_CLIENT;
    } else {
        scred.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    }
    scred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
    if (insecure_skip_verify) {
        scred.dwFlags |= SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_IGNORE_NO_REVOCATION_CHECK;
    } else {
        scred.dwFlags |= SCH_CRED_AUTO_CRED_VALIDATION;
    }

    TimeStamp expiry;
    SECURITY_STATUS sc = AcquireCredentialsHandleA(
        NULL,
        (SEC_CHAR *)UNISP_NAME_A,
        SECPKG_CRED_OUTBOUND,
        NULL,
        &scred,
        NULL,
        NULL,
        &c->cred,
        &expiry
    );
    if (sc != SEC_E_OK && eff_profile == HL_TLS_PROFILE_DEFAULT) {
        /* Older Windows builds without Schannel TLS 1.3 support reject SP_PROT_TLS1_3_CLIENT. */
        scred.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        sc = AcquireCredentialsHandleA(
            NULL,
            (SEC_CHAR *)UNISP_NAME_A,
            SECPKG_CRED_OUTBOUND,
            NULL,
            &scred,
            NULL,
            NULL,
            &c->cred,
            &expiry
        );
    }
    if (sc != SEC_E_OK) {
        if (err_buf && err_cap > 0) {
            (void)snprintf(err_buf, err_cap, "AcquireCredentialsHandle failed (0x%08lX)", (unsigned long)sc);
        }
        free(c->server_name);
        free(c);
        return NULL;
    }
    c->has_cred = 1;

    c->ctx_req_flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                       ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    if (insecure_skip_verify) {
        c->ctx_req_flags |= ISC_REQ_MANUAL_CRED_VALIDATION;
    }

    if (hl_schannel_handshake_loop(c, 1, err_buf, err_cap) != 0) {
        c->sock = -1;
        hl_tls_close(c);
        return NULL;
    }

    if (hl_schannel_query_sizes(c) != 0) {
        hl_tls_set_err(err_buf, err_cap, "QueryContextAttributes(STREAM_SIZES) failed");
        c->sock = -1;
        hl_tls_close(c);
        return NULL;
    }
    return c;
}

void *hl_tls_connect(
    int64_t tcp_handle,
    const char *server_name,
    int32_t insecure_skip_verify,
    char *err_buf,
    size_t err_cap
) {
    return hl_tls_connect_profile(tcp_handle, server_name, insecure_skip_verify, HL_TLS_PROFILE_DEFAULT, err_buf, err_cap);
}

int64_t hl_tls_info(void *tls_conn, char *out_buf, size_t out_cap) {
    if (!tls_conn || !out_buf || out_cap == 0) return -1;
    int n = snprintf(out_buf, out_cap, "TLSv1.3/Schannel");
    if (n < 0) return -1;
    return (size_t)n >= out_cap ? (int64_t)(out_cap - 1) : (int64_t)n;
}

int64_t hl_tls_write(void *tls_conn, const uint8_t *buf, size_t len) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c || c->sock < 0 || (!buf && len > 0)) return -1;
    size_t total = 0;
    while (total < len) {
        size_t chunk = len - total;
        if (chunk > (size_t)c->sizes.cbMaximumMessage) {
            chunk = (size_t)c->sizes.cbMaximumMessage;
        }
        uint8_t *hdr_p = c->send_buf;
        uint8_t *msg_p = hdr_p + c->sizes.cbHeader;
        uint8_t *trl_p = msg_p + chunk;
        memcpy(msg_p, buf + total, chunk);

        SecBuffer bufs[4];
        bufs[0].pvBuffer = hdr_p;
        bufs[0].cbBuffer = c->sizes.cbHeader;
        bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
        bufs[1].pvBuffer = msg_p;
        bufs[1].cbBuffer = (unsigned long)chunk;
        bufs[1].BufferType = SECBUFFER_DATA;
        bufs[2].pvBuffer = trl_p;
        bufs[2].cbBuffer = c->sizes.cbTrailer;
        bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
        bufs[3].pvBuffer = NULL;
        bufs[3].cbBuffer = 0;
        bufs[3].BufferType = SECBUFFER_EMPTY;

        SecBufferDesc desc;
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers = 4;
        desc.pBuffers = bufs;

        SECURITY_STATUS sc = EncryptMessage(&c->ctx, 0, &desc, 0);
        if (sc != SEC_E_OK) return -1;

        size_t pkt_len = (size_t)bufs[0].cbBuffer + (size_t)bufs[1].cbBuffer + (size_t)bufs[2].cbBuffer;
        if (hl_tls_send_all_raw(c->sock, c->send_buf, pkt_len) != 0) return -1;
        total += chunk;
    }
    return (int64_t)total;
}

int64_t hl_tls_read(void *tls_conn, uint8_t *buf, size_t len) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c || c->sock < 0 || (!buf && len > 0)) return -1;
    if (len == 0) return 0;

    if (c->dec_pos < c->dec_len) {
        size_t avail = c->dec_len - c->dec_pos;
        size_t take = avail < len ? avail : len;
        memcpy(buf, c->dec_buf + c->dec_pos, take);
        c->dec_pos += take;
        if (c->dec_pos == c->dec_len) {
            c->dec_pos = 0;
            c->dec_len = 0;
        }
        return (int64_t)take;
    }
    if (c->eof) return 0;

    int need_more = (c->enc_len == 0) ? 1 : 0;
    for (;;) {
        if (!need_more && c->enc_len > 0) {
            SecBuffer bufs[4];
            bufs[0].pvBuffer = c->enc_buf;
            bufs[0].cbBuffer = (unsigned long)c->enc_len;
            bufs[0].BufferType = SECBUFFER_DATA;
            for (int i = 1; i < 4; i++) {
                bufs[i].pvBuffer = NULL;
                bufs[i].cbBuffer = 0;
                bufs[i].BufferType = SECBUFFER_EMPTY;
            }
            SecBufferDesc desc;
            desc.ulVersion = SECBUFFER_VERSION;
            desc.cBuffers = 4;
            desc.pBuffers = bufs;

            SECURITY_STATUS sc = DecryptMessage(&c->ctx, &desc, 0, NULL);
            if (sc == SEC_E_INCOMPLETE_MESSAGE) {
                need_more = 1;
            } else if (sc == SEC_I_CONTEXT_EXPIRED) {
                c->enc_len = 0;
                c->eof = 1;
                return 0;
            } else if (sc == SEC_E_OK || sc == SEC_I_RENEGOTIATE) {
                SecBuffer *data_b = NULL;
                SecBuffer *extra_b = NULL;
                for (int i = 0; i < 4; i++) {
                    if (!data_b && bufs[i].BufferType == SECBUFFER_DATA) data_b = &bufs[i];
                    if (!extra_b && bufs[i].BufferType == SECBUFFER_EXTRA) extra_b = &bufs[i];
                }
                if (data_b && data_b->cbBuffer > 0) {
                    size_t plain_n = (size_t)data_b->cbBuffer;
                    if (plain_n > c->dec_cap) {
                        uint8_t *nd = (uint8_t *)realloc(c->dec_buf, plain_n);
                        if (!nd) return -1;
                        c->dec_buf = nd;
                        c->dec_cap = plain_n;
                    }
                    memcpy(c->dec_buf, data_b->pvBuffer, plain_n);
                    c->dec_pos = 0;
                    c->dec_len = plain_n;
                }
                if (extra_b && extra_b->cbBuffer > 0 && extra_b->cbBuffer <= c->enc_len) {
                    size_t extra_n = (size_t)extra_b->cbBuffer;
                    memmove(c->enc_buf, c->enc_buf + (c->enc_len - extra_n), extra_n);
                    c->enc_len = extra_n;
                } else {
                    c->enc_len = 0;
                }

                if (sc == SEC_I_RENEGOTIATE) {
                    char dummy_err[128];
                    if (hl_schannel_handshake_loop(c, 0, dummy_err, sizeof(dummy_err)) != 0 ||
                        hl_schannel_query_sizes(c) != 0) {
                        return -1;
                    }
                }

                if (c->dec_pos < c->dec_len) {
                    size_t avail = c->dec_len - c->dec_pos;
                    size_t take = avail < len ? avail : len;
                    memcpy(buf, c->dec_buf + c->dec_pos, take);
                    c->dec_pos += take;
                    if (c->dec_pos == c->dec_len) {
                        c->dec_pos = 0;
                        c->dec_len = 0;
                    }
                    return (int64_t)take;
                }
                need_more = (c->enc_len == 0) ? 1 : 0;
                continue;
            } else {
                return -1;
            }
        }

        if (hl_tls_ensure_enc_cap(c, 16384) != 0 || c->enc_cap <= c->enc_len) return -1;
        int64_t n = hl_net_tcp_recv(c->sock, c->enc_buf + c->enc_len, c->enc_cap - c->enc_len);
        if (n == 0) {
            /* Unauthenticated TCP EOF before TLS close_notify (SEC_I_CONTEXT_EXPIRED) is a truncation error. */
            return c->eof ? 0 : -1;
        }
        if (n < 0) return -1;
        c->enc_len += (size_t)n;
        need_more = 0;
    }
}

void hl_tls_close(void *tls_conn) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c) return;
    if (c->has_ctx && c->sock >= 0) {
        DWORD shutdown_type = SCHANNEL_SHUTDOWN;
        SecBuffer shut_buf;
        shut_buf.cbBuffer = sizeof(shutdown_type);
        shut_buf.BufferType = SECBUFFER_TOKEN;
        shut_buf.pvBuffer = &shutdown_type;
        SecBufferDesc shut_desc;
        shut_desc.ulVersion = SECBUFFER_VERSION;
        shut_desc.cBuffers = 1;
        shut_desc.pBuffers = &shut_buf;
        if (ApplyControlToken(&c->ctx, &shut_desc) == SEC_E_OK) {
            SecBuffer out_buf;
            out_buf.pvBuffer = NULL;
            out_buf.cbBuffer = 0;
            out_buf.BufferType = SECBUFFER_TOKEN;
            SecBufferDesc out_desc;
            out_desc.ulVersion = SECBUFFER_VERSION;
            out_desc.cBuffers = 1;
            out_desc.pBuffers = &out_buf;
            ULONG out_attrs = 0;
            TimeStamp expiry;
            SECURITY_STATUS ssc = InitializeSecurityContextA(
                &c->cred,
                &c->ctx,
                NULL,
                c->ctx_req_flags,
                0,
                0,
                NULL,
                0,
                &c->ctx,
                &out_desc,
                &out_attrs,
                &expiry
            );
            if ((ssc == SEC_E_OK || ssc == SEC_I_CONTEXT_EXPIRED) &&
                out_buf.pvBuffer && out_buf.cbBuffer > 0) {
                (void)hl_tls_send_all_raw(c->sock, (const uint8_t *)out_buf.pvBuffer, (size_t)out_buf.cbBuffer);
            }
            if (out_buf.pvBuffer) FreeContextBuffer(out_buf.pvBuffer);
        }
    }
    if (c->has_ctx) {
        DeleteSecurityContext(&c->ctx);
        c->has_ctx = 0;
    }
    if (c->has_cred) {
        FreeCredentialsHandle(&c->cred);
        c->has_cred = 0;
    }
    if (c->sock >= 0) {
        hl_net_close(c->sock);
        c->sock = -1;
    }
    free(c->server_name);
    free(c->enc_buf);
    free(c->dec_buf);
    free(c->send_buf);
    free(c);
}

#else /* POSIX: dynamic dlopen of OpenSSL libssl.so.3 / libssl.so.1.1 */

#define HL_SSL_VERIFY_NONE 0x00
#define HL_SSL_VERIFY_PEER 0x01
#define HL_TLS1_2_VERSION  0x0303
#define HL_TLS1_3_VERSION  0x0304
#define HL_SSL_CTRL_SET_TLSEXT_HOSTNAME   55
#define HL_SSL_CTRL_SET_GROUPS_LIST       92
#define HL_SSL_CTRL_SET_SIGALGS_LIST      98
#define HL_SSL_CTRL_SET_MIN_PROTO_VERSION 123
#define HL_TLSEXT_NAMETYPE_host_name      0

#define HL_TLS_PROFILE_DEFAULT      0
#define HL_TLS_PROFILE_CNSA2        1
#define HL_TLS_PROFILE_CNSA2_STRICT 2

#define HL_SSL_ERROR_NONE        0
#define HL_SSL_ERROR_WANT_READ   2
#define HL_SSL_ERROR_WANT_WRITE  3
#define HL_SSL_ERROR_SYSCALL     5
#define HL_SSL_ERROR_ZERO_RETURN 6

typedef const void *(*fn_TLS_client_method_t)(void);
typedef void *(*fn_SSL_CTX_new_t)(const void *);
typedef void (*fn_SSL_CTX_free_t)(void *);
typedef int (*fn_SSL_CTX_set_default_verify_paths_t)(void *);
typedef void (*fn_SSL_CTX_set_verify_t)(void *, int, void *);
typedef long (*fn_SSL_CTX_ctrl_t)(void *, int, long, void *);
typedef int (*fn_SSL_CTX_set_ciphersuites_t)(void *, const char *);
typedef void *(*fn_SSL_new_t)(void *);
typedef void (*fn_SSL_free_t)(void *);
typedef int (*fn_SSL_set_fd_t)(void *, int);
typedef long (*fn_SSL_ctrl_t)(void *, int, long, void *);
typedef int (*fn_SSL_set1_host_t)(void *, const char *);
typedef void *(*fn_SSL_get0_param_t)(void *);
typedef int (*fn_X509_VERIFY_PARAM_set1_ip_asc_t)(void *, const char *);
typedef int (*fn_SSL_connect_t)(void *);
typedef int (*fn_SSL_read_t)(void *, void *, int);
typedef int (*fn_SSL_write_t)(void *, const void *, int);
typedef int (*fn_SSL_shutdown_t)(void *);
typedef int (*fn_SSL_get_error_t)(const void *, int);
typedef long (*fn_SSL_get_verify_result_t)(const void *);
typedef const char *(*fn_SSL_get_version_t)(const void *);
typedef const void *(*fn_SSL_get_current_cipher_t)(const void *);
typedef const char *(*fn_SSL_CIPHER_get_name_t)(const void *);
typedef const char *(*fn_SSL_get0_group_name_t)(void *);
typedef unsigned long (*fn_ERR_get_error_t)(void);
typedef void (*fn_ERR_clear_error_t)(void);
typedef void (*fn_ERR_error_string_n_t)(unsigned long, char *, size_t);

typedef struct HlOpenSslApi {
    int loaded;
    fn_TLS_client_method_t p_TLS_client_method;
    fn_SSL_CTX_new_t p_SSL_CTX_new;
    fn_SSL_CTX_free_t p_SSL_CTX_free;
    fn_SSL_CTX_set_default_verify_paths_t p_SSL_CTX_set_default_verify_paths;
    fn_SSL_CTX_set_verify_t p_SSL_CTX_set_verify;
    fn_SSL_CTX_ctrl_t p_SSL_CTX_ctrl;
    fn_SSL_CTX_set_ciphersuites_t p_SSL_CTX_set_ciphersuites;
    fn_SSL_new_t p_SSL_new;
    fn_SSL_free_t p_SSL_free;
    fn_SSL_set_fd_t p_SSL_set_fd;
    fn_SSL_ctrl_t p_SSL_ctrl;
    fn_SSL_set1_host_t p_SSL_set1_host;
    fn_SSL_get0_param_t p_SSL_get0_param;
    fn_X509_VERIFY_PARAM_set1_ip_asc_t p_X509_VERIFY_PARAM_set1_ip_asc;
    fn_SSL_connect_t p_SSL_connect;
    fn_SSL_read_t p_SSL_read;
    fn_SSL_write_t p_SSL_write;
    fn_SSL_shutdown_t p_SSL_shutdown;
    fn_SSL_get_error_t p_SSL_get_error;
    fn_SSL_get_verify_result_t p_SSL_get_verify_result;
    fn_SSL_get_version_t p_SSL_get_version;
    fn_SSL_get_current_cipher_t p_SSL_get_current_cipher;
    fn_SSL_CIPHER_get_name_t p_SSL_CIPHER_get_name;
    fn_SSL_get0_group_name_t p_SSL_get0_group_name;
    fn_ERR_get_error_t p_ERR_get_error;
    fn_ERR_clear_error_t p_ERR_clear_error;
    fn_ERR_error_string_n_t p_ERR_error_string_n;
} HlOpenSslApi;

static pthread_once_t g_ssl_once = PTHREAD_ONCE_INIT;
static HlOpenSslApi g_ssl;

static int hl_load_sym(void *h, const char *name, void *out_fn) {
    void *p = dlsym(h, name);
    if (!p) return -1;
    memcpy(out_fn, &p, sizeof(p));
    return 0;
}

static void hl_init_openssl_once(void) {
    memset(&g_ssl, 0, sizeof(g_ssl));
    /* Ignore SIGPIPE so OpenSSL write/shutdown on peer-closed sockets returns an error instead of killing the process. */
    hl_os_ignore_sigpipe_for_tls();
#if defined(__APPLE__)
    const char *crypto_names[] = {
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "libcrypto.3.dylib",
        "libcrypto.dylib",
        NULL
    };
    const char *ssl_names[] = {
        "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
        "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
        "libssl.3.dylib",
        "libssl.dylib",
        NULL
    };
#else
    const char *crypto_names[] = {"libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", NULL};
    const char *ssl_names[] = {"libssl.so.3", "libssl.so.1.1", "libssl.so", NULL};
#endif
    void *h_crypto = NULL;
    void *h_ssl = NULL;
    for (int i = 0; crypto_names[i] && ssl_names[i]; i++) {
        void *hc = dlopen(crypto_names[i], RTLD_NOW | RTLD_LOCAL);
        if (!hc) continue;
        void *hs = dlopen(ssl_names[i], RTLD_NOW | RTLD_LOCAL);
        if (hs) {
            h_crypto = hc;
            h_ssl = hs;
            break;
        }
        dlclose(hc);
    }
    if (!h_ssl || !h_crypto) return;

    if (hl_load_sym(h_ssl, "TLS_client_method", &g_ssl.p_TLS_client_method) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_CTX_new", &g_ssl.p_SSL_CTX_new) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_CTX_free", &g_ssl.p_SSL_CTX_free) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_CTX_set_default_verify_paths", &g_ssl.p_SSL_CTX_set_default_verify_paths) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_CTX_set_verify", &g_ssl.p_SSL_CTX_set_verify) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_CTX_ctrl", &g_ssl.p_SSL_CTX_ctrl) != 0) goto load_fail;
    (void)hl_load_sym(h_ssl, "SSL_CTX_set_ciphersuites", &g_ssl.p_SSL_CTX_set_ciphersuites);
    if (hl_load_sym(h_ssl, "SSL_new", &g_ssl.p_SSL_new) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_free", &g_ssl.p_SSL_free) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_set_fd", &g_ssl.p_SSL_set_fd) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_ctrl", &g_ssl.p_SSL_ctrl) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_set1_host", &g_ssl.p_SSL_set1_host) != 0) goto load_fail;
    (void)hl_load_sym(h_ssl, "SSL_get0_param", &g_ssl.p_SSL_get0_param);
    (void)hl_load_sym(h_crypto, "X509_VERIFY_PARAM_set1_ip_asc", &g_ssl.p_X509_VERIFY_PARAM_set1_ip_asc);
    if (hl_load_sym(h_ssl, "SSL_connect", &g_ssl.p_SSL_connect) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_read", &g_ssl.p_SSL_read) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_write", &g_ssl.p_SSL_write) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_shutdown", &g_ssl.p_SSL_shutdown) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_get_error", &g_ssl.p_SSL_get_error) != 0) goto load_fail;
    if (hl_load_sym(h_ssl, "SSL_get_verify_result", &g_ssl.p_SSL_get_verify_result) != 0) goto load_fail;
    (void)hl_load_sym(h_ssl, "SSL_get_version", &g_ssl.p_SSL_get_version);
    (void)hl_load_sym(h_ssl, "SSL_get_current_cipher", &g_ssl.p_SSL_get_current_cipher);
    (void)hl_load_sym(h_ssl, "SSL_CIPHER_get_name", &g_ssl.p_SSL_CIPHER_get_name);
    (void)hl_load_sym(h_ssl, "SSL_get0_group_name", &g_ssl.p_SSL_get0_group_name);
    if (hl_load_sym(h_crypto, "ERR_get_error", &g_ssl.p_ERR_get_error) != 0) goto load_fail;
    (void)hl_load_sym(h_crypto, "ERR_clear_error", &g_ssl.p_ERR_clear_error);
    if (hl_load_sym(h_crypto, "ERR_error_string_n", &g_ssl.p_ERR_error_string_n) != 0) goto load_fail;

    g_ssl.loaded = 1;
    return;

load_fail:
    (void)dlclose(h_ssl);
    (void)dlclose(h_crypto);
    memset(&g_ssl, 0, sizeof(g_ssl));
}

static void hl_ssl_clear_errors(void) {
    if (g_ssl.p_ERR_clear_error) {
        g_ssl.p_ERR_clear_error();
    }
}

static int hl_ssl_wait_io(int64_t sock, int serr, int err_no) {
    if (serr == HL_SSL_ERROR_SYSCALL) {
        return err_no == EINTR;
    }
    if (serr == HL_SSL_ERROR_WANT_READ || serr == HL_SSL_ERROR_WANT_WRITE) {
        if (err_no == EAGAIN || err_no == EWOULDBLOCK || err_no == ETIMEDOUT) {
            return 0;
        }
        if (err_no != 0 && err_no != EINTR) {
            return 0;
        }
        if (sock < 0 || sock > (int64_t)INT_MAX) {
            return 0;
        }
        struct pollfd pfd;
        pfd.fd = (int)sock;
        pfd.events = (serr == HL_SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
        pfd.revents = 0;
        int timeout_ms = 1000;
        struct timeval tv;
        socklen_t tvlen = sizeof(tv);
        int opt = (serr == HL_SSL_ERROR_WANT_READ) ? SO_RCVTIMEO : SO_SNDTIMEO;
        if (getsockopt((int)sock, SOL_SOCKET, opt, &tv, &tvlen) == 0 &&
            tv.tv_sec >= 0 && (tv.tv_sec > 0 || tv.tv_usec > 0)) {
            int64_t ms = 0;
            if ((int64_t)tv.tv_sec >= (int64_t)INT_MAX / 1000LL) {
                ms = (int64_t)INT_MAX;
            } else {
                ms = (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000);
            }
            if (ms <= 0) ms = 1;
            timeout_ms = (ms > INT_MAX) ? INT_MAX : (int)ms;
        }
        for (;;) {
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (pr == 0) {
                errno = ETIMEDOUT;
                return 0;
            }
            return pr > 0 ? 1 : 0;
        }
    }
    return 0;
}

typedef struct HlTlsConn {
    int64_t sock;
    void *ctx;
    void *ssl;
} HlTlsConn;

static int32_t hl_tls_resolve_profile(int32_t requested) {
    if (requested > 0) return requested;
    const char *env = getenv("HL_TLS_PROFILE");
    if (!env || env[0] == '\0') return HL_TLS_PROFILE_DEFAULT;
    if (strcmp(env, "cnsa2-strict") == 0 || strcmp(env, "cnsa2_strict") == 0) {
        return HL_TLS_PROFILE_CNSA2_STRICT;
    }
    if (strcmp(env, "cnsa2") == 0 || strcmp(env, "pqc") == 0) {
        return HL_TLS_PROFILE_CNSA2;
    }
    return HL_TLS_PROFILE_DEFAULT;
}

static int hl_ssl_configure_profile(void *ctx, int32_t profile, char *err_buf, size_t err_cap) {
    long min_ver = (profile >= HL_TLS_PROFILE_CNSA2) ? HL_TLS1_3_VERSION : HL_TLS1_2_VERSION;
    if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_MIN_PROTO_VERSION, min_ver, NULL) != 1) {
        hl_tls_set_err(err_buf, err_cap,
            profile >= HL_TLS_PROFILE_CNSA2
                ? "SSL_CTX_set_min_proto_version(TLS 1.3) failed"
                : "SSL_CTX_set_min_proto_version(TLS 1.2) failed");
        return -1;
    }
    if (profile == HL_TLS_PROFILE_DEFAULT) {
        /* Prefer PQC hybrid/pure ML-KEM groups when OpenSSL 3.5+ supports them, keeping standard fallback. */
        (void)g_ssl.p_SSL_CTX_ctrl(
            ctx,
            HL_SSL_CTRL_SET_GROUPS_LIST,
            0,
            (void *)"SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024:secp384r1:x25519:prime256v1"
        );
        return 0;
    }

    /* CNSA 2.0: AES-256-GCM + SHA-384 only for TLS 1.3. */
    if (!g_ssl.p_SSL_CTX_set_ciphersuites ||
        g_ssl.p_SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") != 1) {
        hl_tls_set_err(err_buf, err_cap, "CNSA 2.0 TLS_AES_256_GCM_SHA384 configuration failed");
        return -1;
    }

    if (profile == HL_TLS_PROFILE_CNSA2_STRICT) {
        /* Strict CNSA 2.0 PQC key exchange: ML-KEM-1024 or SecP384r1+ML-KEM-1024 only. */
        if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_GROUPS_LIST, 0, (void *)"MLKEM1024:SecP384r1MLKEM1024") != 1) {
            hl_tls_set_err(err_buf, err_cap, "OpenSSL runtime lacks CNSA 2.0 ML-KEM-1024 TLS groups");
            return -1;
        }
        /* Restrict signatures to ML-DSA-87 + P-384/P-521 (excluding DSA, P-256, and Ed25519). */
        if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_SIGALGS_LIST, 0,
                (void *)"mldsa87:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512") != 1) {
            if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_SIGALGS_LIST, 0,
                    (void *)"ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512") != 1) {
                hl_tls_set_err(err_buf, err_cap, "CNSA 2.0 strict signature algorithm configuration failed");
                return -1;
            }
        }
        return 0;
    }

    /* Transitional CNSA 2.0: prefer ML-KEM-1024 / hybrid P-384+ML-KEM-1024, allow P-384/P-521 stopgap; exclude P-256/Ed25519/DSA. */
    if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_GROUPS_LIST, 0,
            (void *)"MLKEM1024:SecP384r1MLKEM1024:secp384r1:secp521r1") != 1) {
        if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_GROUPS_LIST, 0,
                (void *)"secp384r1:secp521r1") != 1) {
            hl_tls_set_err(err_buf, err_cap, "CNSA 2.0 TLS group configuration failed");
            return -1;
        }
    }
    if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_SIGALGS_LIST, 0,
            (void *)"mldsa87:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512") != 1) {
        if (g_ssl.p_SSL_CTX_ctrl(ctx, HL_SSL_CTRL_SET_SIGALGS_LIST, 0,
                (void *)"ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512") != 1) {
            hl_tls_set_err(err_buf, err_cap, "CNSA 2.0 TLS signature algorithm configuration failed");
            return -1;
        }
    }
    return 0;
}

void *hl_tls_connect_profile(
    int64_t tcp_handle,
    const char *server_name,
    int32_t insecure_skip_verify,
    int32_t profile,
    char *err_buf,
    size_t err_cap
) {
    int32_t eff_profile = hl_tls_resolve_profile(profile);
    if (tcp_handle < 0 || tcp_handle > (int64_t)INT_MAX) {
        hl_tls_set_err(err_buf, err_cap, "invalid TCP handle for TLS");
        return NULL;
    }
    if (!insecure_skip_verify && (!server_name || server_name[0] == '\0')) {
        hl_tls_set_err(err_buf, err_cap, "TLS hostname verification requires non-empty server_name");
        return NULL;
    }
    pthread_once(&g_ssl_once, hl_init_openssl_once);
    if (!g_ssl.loaded) {
        hl_tls_set_err(err_buf, err_cap, "OpenSSL runtime library (libssl.so.3) not found");
        return NULL;
    }

    const void *meth = g_ssl.p_TLS_client_method();
    if (!meth) {
        hl_tls_set_err(err_buf, err_cap, "TLS_client_method() failed");
        return NULL;
    }
    void *ctx = g_ssl.p_SSL_CTX_new(meth);
    if (!ctx) {
        hl_tls_set_err(err_buf, err_cap, "SSL_CTX_new() failed");
        return NULL;
    }

    if (hl_ssl_configure_profile(ctx, eff_profile, err_buf, err_cap) != 0) {
        g_ssl.p_SSL_CTX_free(ctx);
        return NULL;
    }

    if (insecure_skip_verify) {
        g_ssl.p_SSL_CTX_set_verify(ctx, HL_SSL_VERIFY_NONE, NULL);
    } else {
        if (g_ssl.p_SSL_CTX_set_default_verify_paths(ctx) != 1) {
            g_ssl.p_SSL_CTX_free(ctx);
            hl_tls_set_err(err_buf, err_cap, "SSL_CTX_set_default_verify_paths() failed");
            return NULL;
        }
        g_ssl.p_SSL_CTX_set_verify(ctx, HL_SSL_VERIFY_PEER, NULL);
    }

    void *ssl = g_ssl.p_SSL_new(ctx);
    if (!ssl) {
        g_ssl.p_SSL_CTX_free(ctx);
        hl_tls_set_err(err_buf, err_cap, "SSL_new() failed");
        return NULL;
    }

    if (g_ssl.p_SSL_set_fd(ssl, (int)tcp_handle) != 1) {
        g_ssl.p_SSL_free(ssl);
        g_ssl.p_SSL_CTX_free(ctx);
        hl_tls_set_err(err_buf, err_cap, "SSL_set_fd() failed");
        return NULL;
    }

    if (server_name && server_name[0] != '\0') {
        const char *host_clean = server_name;
        char ip_buf[128];
        size_t sn_len = strlen(server_name);
        if (sn_len >= 3 && server_name[0] == '[' && server_name[sn_len - 1] == ']' && sn_len - 2 < sizeof(ip_buf)) {
            memcpy(ip_buf, server_name + 1, sn_len - 2);
            ip_buf[sn_len - 2] = '\0';
            host_clean = ip_buf;
        }
        unsigned char ip_tmp[16];
        int is_ip = (inet_pton(AF_INET, host_clean, ip_tmp) == 1) || (inet_pton(AF_INET6, host_clean, ip_tmp) == 1);
        if (!is_ip) {
            (void)g_ssl.p_SSL_ctrl(
                ssl,
                HL_SSL_CTRL_SET_TLSEXT_HOSTNAME,
                HL_TLSEXT_NAMETYPE_host_name,
                (void *)(uintptr_t)server_name
            );
        }
        if (!insecure_skip_verify) {
            if (is_ip) {
                void *vparam = g_ssl.p_SSL_get0_param ? g_ssl.p_SSL_get0_param(ssl) : NULL;
                if (!vparam || !g_ssl.p_X509_VERIFY_PARAM_set1_ip_asc ||
                    g_ssl.p_X509_VERIFY_PARAM_set1_ip_asc(vparam, host_clean) != 1) {
                    g_ssl.p_SSL_free(ssl);
                    g_ssl.p_SSL_CTX_free(ctx);
                    hl_tls_set_err(err_buf, err_cap, "X509_VERIFY_PARAM_set1_ip_asc() failed");
                    return NULL;
                }
            } else if (g_ssl.p_SSL_set1_host(ssl, server_name) != 1) {
                g_ssl.p_SSL_free(ssl);
                g_ssl.p_SSL_CTX_free(ctx);
                hl_tls_set_err(err_buf, err_cap, "SSL_set1_host() failed");
                return NULL;
            }
        }
    }

    int crc = 0;
    int last_errno = 0;
    for (;;) {
        errno = 0;
        hl_ssl_clear_errors();
        crc = g_ssl.p_SSL_connect(ssl);
        if (crc == 1) break;
        last_errno = errno;
        int serr = g_ssl.p_SSL_get_error(ssl, crc);
        if (hl_ssl_wait_io(tcp_handle, serr, last_errno)) {
            continue;
        }
        if (errno == ETIMEDOUT) {
            last_errno = ETIMEDOUT;
        }
        break;
    }
    if (crc != 1) {
        unsigned long ecode = g_ssl.p_ERR_get_error();
        while (g_ssl.p_ERR_get_error() != 0) {
        }
        long vres = g_ssl.p_SSL_get_verify_result(ssl);
        if (!insecure_skip_verify && vres != 0) {
            if (err_buf && err_cap > 0) {
                (void)snprintf(err_buf, err_cap, "TLS certificate verification failed (code %ld)", vres);
            }
        } else if (last_errno == EAGAIN || last_errno == EWOULDBLOCK || last_errno == ETIMEDOUT) {
            hl_tls_set_err(err_buf, err_cap, "TLS handshake timed out");
        } else if (ecode != 0 && err_buf && err_cap > 0) {
            char estr[256];
            g_ssl.p_ERR_error_string_n(ecode, estr, sizeof(estr));
            (void)snprintf(err_buf, err_cap, "TLS handshake failed: %s", estr);
        } else {
            hl_tls_set_err(err_buf, err_cap, "TLS handshake failed");
        }
        g_ssl.p_SSL_free(ssl);
        g_ssl.p_SSL_CTX_free(ctx);
        return NULL;
    }

    HlTlsConn *c = (HlTlsConn *)calloc(1, sizeof(HlTlsConn));
    if (!c) {
        g_ssl.p_SSL_shutdown(ssl);
        g_ssl.p_SSL_free(ssl);
        g_ssl.p_SSL_CTX_free(ctx);
        hl_tls_set_err(err_buf, err_cap, "out of memory allocating TLS handle");
        return NULL;
    }
    c->sock = tcp_handle;
    c->ctx = ctx;
    c->ssl = ssl;
    return c;
}

int64_t hl_tls_write(void *tls_conn, const uint8_t *buf, size_t len) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c || !c->ssl || (!buf && len > 0)) return -1;
    size_t sent = 0;
    while (sent < len) {
        size_t rem = len - sent;
        int chunk = rem > 1073741824U ? 1073741824 : (int)rem;
        errno = 0;
        hl_ssl_clear_errors();
        int n = g_ssl.p_SSL_write(c->ssl, buf + sent, chunk);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        int err_no = errno;
        int serr = g_ssl.p_SSL_get_error(c->ssl, n);
        if (hl_ssl_wait_io(c->sock, serr, err_no)) {
            continue;
        }
        return -1;
    }
    return (int64_t)sent;
}

int64_t hl_tls_read(void *tls_conn, uint8_t *buf, size_t len) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c || !c->ssl || (!buf && len > 0)) return -1;
    if (len == 0) return 0;
    int chunk = len > 1073741824U ? 1073741824 : (int)len;
    for (;;) {
        errno = 0;
        hl_ssl_clear_errors();
        int n = g_ssl.p_SSL_read(c->ssl, buf, chunk);
        if (n > 0) return (int64_t)n;
        int err_no = errno;
        int serr = g_ssl.p_SSL_get_error(c->ssl, n);
        if (serr == HL_SSL_ERROR_ZERO_RETURN) return 0;
        if (hl_ssl_wait_io(c->sock, serr, err_no)) {
            continue;
        }
        return -1;
    }
}

void *hl_tls_connect(
    int64_t tcp_handle,
    const char *server_name,
    int32_t insecure_skip_verify,
    char *err_buf,
    size_t err_cap
) {
    return hl_tls_connect_profile(tcp_handle, server_name, insecure_skip_verify, HL_TLS_PROFILE_DEFAULT, err_buf, err_cap);
}

int64_t hl_tls_info(void *tls_conn, char *out_buf, size_t out_cap) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c || !c->ssl || !out_buf || out_cap == 0) return -1;
    const char *ver = g_ssl.p_SSL_get_version ? g_ssl.p_SSL_get_version(c->ssl) : "unknown";
    const void *ciph = g_ssl.p_SSL_get_current_cipher ? g_ssl.p_SSL_get_current_cipher(c->ssl) : NULL;
    const char *cname = (ciph && g_ssl.p_SSL_CIPHER_get_name) ? g_ssl.p_SSL_CIPHER_get_name(ciph) : "unknown";
    const char *grp = g_ssl.p_SSL_get0_group_name ? g_ssl.p_SSL_get0_group_name(c->ssl) : NULL;
    int n = 0;
    if (grp && grp[0] != '\0') {
        n = snprintf(out_buf, out_cap, "%s/%s/%s", ver ? ver : "unknown", cname ? cname : "unknown", grp);
    } else {
        n = snprintf(out_buf, out_cap, "%s/%s", ver ? ver : "unknown", cname ? cname : "unknown");
    }
    if (n < 0) return -1;
    return (size_t)n >= out_cap ? (int64_t)(out_cap - 1) : (int64_t)n;
}

void hl_tls_close(void *tls_conn) {
    HlTlsConn *c = (HlTlsConn *)tls_conn;
    if (!c) return;
    if (c->ssl) {
        (void)g_ssl.p_SSL_shutdown(c->ssl);
        g_ssl.p_SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx) {
        g_ssl.p_SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->sock >= 0) {
        hl_net_close(c->sock);
        c->sock = -1;
    }
    free(c);
}

#endif

/* ============================================================================
 * Dynamic OpenSSL 3+ libcrypto (EVP_*) helpers for hlc proof certificates
 * and signing tools. Loaded on demand via LoadLibraryA / dlopen with zero
 * mandatory -lcrypto link flag and zero hand-rolled cryptographic primitives.
 * ============================================================================ */

#define HL_OSSL_PARAM_OCTET_STRING 5U
#define HL_EVP_PKEY_PRIVATE_KEY    0x85
#define HL_EVP_PKEY_PUBLIC_KEY     0x86
#define HL_MLDSA87_PUB_LEN         2592U
#define HL_MLDSA87_PRIV_LEN        4896U
#define HL_MLDSA87_SIG_LEN         4627U

typedef struct HlOsslParam {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
} HlOsslParam;

typedef int (*hl_fn_rand_bytes_t)(unsigned char *, int);
typedef int (*hl_fn_crypto_memcmp_t)(const void *, const void *, size_t);
typedef void (*hl_fn_err_clear_t)(void);
typedef void *(*hl_fn_evp_pkey_raw_new_ex_t)(void *, const char *, const char *, const unsigned char *, size_t);
typedef int (*hl_fn_evp_pkey_get_raw_pub_t)(const void *, unsigned char *, size_t *);
typedef void (*hl_fn_evp_pkey_free_t)(void *);
typedef void *(*hl_fn_evp_md_ctx_new_t)(void);
typedef void (*hl_fn_evp_md_ctx_free_t)(void *);
typedef int (*hl_fn_evp_digest_sign_init_t)(void *, void **, const void *, void *, void *);
typedef int (*hl_fn_evp_digest_sign_t)(void *, unsigned char *, size_t *, const unsigned char *, size_t);
typedef int (*hl_fn_evp_digest_verify_init_t)(void *, void **, const void *, void *, void *);
typedef int (*hl_fn_evp_digest_verify_t)(void *, const unsigned char *, size_t, const unsigned char *, size_t);
typedef void *(*hl_fn_evp_pkey_ctx_new_from_name_t)(void *, const char *, const char *);
typedef void *(*hl_fn_evp_pkey_ctx_new_from_pkey_t)(void *, void *, const char *);
typedef void (*hl_fn_evp_pkey_ctx_free_t)(void *);
typedef int (*hl_fn_evp_pkey_keygen_init_t)(void *);
typedef int (*hl_fn_evp_pkey_keygen_t)(void *, void **);
typedef int (*hl_fn_evp_pkey_fromdata_init_t)(void *);
typedef int (*hl_fn_evp_pkey_fromdata_t)(void *, void **, int, HlOsslParam *);
typedef int (*hl_fn_evp_pkey_get_octet_param_t)(const void *, const char *, unsigned char *, size_t, size_t *);
typedef void *(*hl_fn_evp_sig_fetch_t)(void *, const char *, const char *);
typedef void (*hl_fn_evp_sig_free_t)(void *);
typedef int (*hl_fn_evp_pkey_sign_msg_init_t)(void *, void *, const HlOsslParam *);
typedef int (*hl_fn_evp_pkey_sign_t)(void *, unsigned char *, size_t *, const unsigned char *, size_t);
typedef int (*hl_fn_evp_pkey_verify_msg_init_t)(void *, void *, const HlOsslParam *);
typedef int (*hl_fn_evp_pkey_verify_t)(void *, const unsigned char *, size_t, const unsigned char *, size_t);

typedef struct HlLibCryptoApi {
    int loaded;
    int has_mldsa87;
    hl_fn_rand_bytes_t p_RAND_bytes;
    hl_fn_crypto_memcmp_t p_CRYPTO_memcmp;
    hl_fn_err_clear_t p_ERR_clear_error;
    hl_fn_evp_pkey_raw_new_ex_t p_EVP_PKEY_new_raw_private_key_ex;
    hl_fn_evp_pkey_raw_new_ex_t p_EVP_PKEY_new_raw_public_key_ex;
    hl_fn_evp_pkey_get_raw_pub_t p_EVP_PKEY_get_raw_public_key;
    hl_fn_evp_pkey_free_t p_EVP_PKEY_free;
    hl_fn_evp_md_ctx_new_t p_EVP_MD_CTX_new;
    hl_fn_evp_md_ctx_free_t p_EVP_MD_CTX_free;
    hl_fn_evp_digest_sign_init_t p_EVP_DigestSignInit;
    hl_fn_evp_digest_sign_t p_EVP_DigestSign;
    hl_fn_evp_digest_verify_init_t p_EVP_DigestVerifyInit;
    hl_fn_evp_digest_verify_t p_EVP_DigestVerify;
    hl_fn_evp_pkey_ctx_new_from_name_t p_EVP_PKEY_CTX_new_from_name;
    hl_fn_evp_pkey_ctx_new_from_pkey_t p_EVP_PKEY_CTX_new_from_pkey;
    hl_fn_evp_pkey_ctx_free_t p_EVP_PKEY_CTX_free;
    hl_fn_evp_pkey_keygen_init_t p_EVP_PKEY_keygen_init;
    hl_fn_evp_pkey_keygen_t p_EVP_PKEY_keygen;
    hl_fn_evp_pkey_fromdata_init_t p_EVP_PKEY_fromdata_init;
    hl_fn_evp_pkey_fromdata_t p_EVP_PKEY_fromdata;
    hl_fn_evp_pkey_get_octet_param_t p_EVP_PKEY_get_octet_string_param;
    hl_fn_evp_sig_fetch_t p_EVP_SIGNATURE_fetch;
    hl_fn_evp_sig_free_t p_EVP_SIGNATURE_free;
    hl_fn_evp_pkey_sign_msg_init_t p_EVP_PKEY_sign_message_init;
    hl_fn_evp_pkey_sign_t p_EVP_PKEY_sign;
    hl_fn_evp_pkey_verify_msg_init_t p_EVP_PKEY_verify_message_init;
    hl_fn_evp_pkey_verify_t p_EVP_PKEY_verify;
} HlLibCryptoApi;

static HlLibCryptoApi g_ossl_crypto;

static void hl_ossl_zero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    size_t i = 0;
    while (i < len) {
        p[i] = 0;
        i++;
    }
}

#ifdef _WIN32
static INIT_ONCE g_crypto_once = INIT_ONCE_STATIC_INIT;

static int hl_crypto_sym(HMODULE h, const char *name, void *out_fn) {
    FARPROC p = GetProcAddress(h, name);
    if (!p) return -1;
    memcpy(out_fn, &p, sizeof(p));
    return 0;
}

static BOOL CALLBACK hl_init_libcrypto_win(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    memset(&g_ossl_crypto, 0, sizeof(g_ossl_crypto));
    const char *names[] = {"libcrypto-3-x64.dll", "libcrypto-3.dll", NULL};
    HMODULE h = NULL;
    for (int i = 0; names[i]; i++) {
        h = LoadLibraryA(names[i]);
        if (h) break;
    }
    if (!h) return TRUE;
    if (hl_crypto_sym(h, "RAND_bytes", &g_ossl_crypto.p_RAND_bytes) != 0) goto fail;
    if (hl_crypto_sym(h, "CRYPTO_memcmp", &g_ossl_crypto.p_CRYPTO_memcmp) != 0) goto fail;
    (void)hl_crypto_sym(h, "ERR_clear_error", &g_ossl_crypto.p_ERR_clear_error);
    if (hl_crypto_sym(h, "EVP_PKEY_new_raw_private_key_ex", &g_ossl_crypto.p_EVP_PKEY_new_raw_private_key_ex) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_PKEY_new_raw_public_key_ex", &g_ossl_crypto.p_EVP_PKEY_new_raw_public_key_ex) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_PKEY_get_raw_public_key", &g_ossl_crypto.p_EVP_PKEY_get_raw_public_key) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_PKEY_free", &g_ossl_crypto.p_EVP_PKEY_free) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_MD_CTX_new", &g_ossl_crypto.p_EVP_MD_CTX_new) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_MD_CTX_free", &g_ossl_crypto.p_EVP_MD_CTX_free) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestSignInit", &g_ossl_crypto.p_EVP_DigestSignInit) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestSign", &g_ossl_crypto.p_EVP_DigestSign) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestVerifyInit", &g_ossl_crypto.p_EVP_DigestVerifyInit) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestVerify", &g_ossl_crypto.p_EVP_DigestVerify) != 0) goto fail;
    (void)hl_crypto_sym(h, "EVP_PKEY_CTX_new_from_name", &g_ossl_crypto.p_EVP_PKEY_CTX_new_from_name);
    (void)hl_crypto_sym(h, "EVP_PKEY_CTX_new_from_pkey", &g_ossl_crypto.p_EVP_PKEY_CTX_new_from_pkey);
    (void)hl_crypto_sym(h, "EVP_PKEY_CTX_free", &g_ossl_crypto.p_EVP_PKEY_CTX_free);
    (void)hl_crypto_sym(h, "EVP_PKEY_keygen_init", &g_ossl_crypto.p_EVP_PKEY_keygen_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_keygen", &g_ossl_crypto.p_EVP_PKEY_keygen);
    (void)hl_crypto_sym(h, "EVP_PKEY_fromdata_init", &g_ossl_crypto.p_EVP_PKEY_fromdata_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_fromdata", &g_ossl_crypto.p_EVP_PKEY_fromdata);
    (void)hl_crypto_sym(h, "EVP_PKEY_get_octet_string_param", &g_ossl_crypto.p_EVP_PKEY_get_octet_string_param);
    (void)hl_crypto_sym(h, "EVP_SIGNATURE_fetch", &g_ossl_crypto.p_EVP_SIGNATURE_fetch);
    (void)hl_crypto_sym(h, "EVP_SIGNATURE_free", &g_ossl_crypto.p_EVP_SIGNATURE_free);
    (void)hl_crypto_sym(h, "EVP_PKEY_sign_message_init", &g_ossl_crypto.p_EVP_PKEY_sign_message_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_sign", &g_ossl_crypto.p_EVP_PKEY_sign);
    (void)hl_crypto_sym(h, "EVP_PKEY_verify_message_init", &g_ossl_crypto.p_EVP_PKEY_verify_message_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_verify", &g_ossl_crypto.p_EVP_PKEY_verify);
    g_ossl_crypto.loaded = 1;
    if (g_ossl_crypto.p_EVP_SIGNATURE_fetch && g_ossl_crypto.p_EVP_SIGNATURE_free &&
        g_ossl_crypto.p_EVP_PKEY_CTX_new_from_name && g_ossl_crypto.p_EVP_PKEY_CTX_new_from_pkey &&
        g_ossl_crypto.p_EVP_PKEY_CTX_free && g_ossl_crypto.p_EVP_PKEY_keygen_init &&
        g_ossl_crypto.p_EVP_PKEY_keygen && g_ossl_crypto.p_EVP_PKEY_fromdata_init &&
        g_ossl_crypto.p_EVP_PKEY_fromdata && g_ossl_crypto.p_EVP_PKEY_get_octet_string_param &&
        g_ossl_crypto.p_EVP_PKEY_sign_message_init && g_ossl_crypto.p_EVP_PKEY_sign &&
        g_ossl_crypto.p_EVP_PKEY_verify_message_init && g_ossl_crypto.p_EVP_PKEY_verify) {
        void *sig = g_ossl_crypto.p_EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
        if (sig) {
            g_ossl_crypto.p_EVP_SIGNATURE_free(sig);
            g_ossl_crypto.has_mldsa87 = 1;
        }
    }
    return TRUE;
fail:
    (void)FreeLibrary(h);
    memset(&g_ossl_crypto, 0, sizeof(g_ossl_crypto));
    return TRUE;
}

static void hl_ensure_libcrypto(void) {
    (void)InitOnceExecuteOnce(&g_crypto_once, hl_init_libcrypto_win, NULL, NULL);
}
#else
static pthread_once_t g_crypto_once = PTHREAD_ONCE_INIT;

static int hl_crypto_sym(void *h, const char *name, void *out_fn) {
    void *p = dlsym(h, name);
    if (!p) return -1;
    memcpy(out_fn, &p, sizeof(p));
    return 0;
}

static void hl_init_libcrypto_posix(void) {
    memset(&g_ossl_crypto, 0, sizeof(g_ossl_crypto));
#if defined(__APPLE__)
    const char *names[] = {
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "libcrypto.3.dylib",
        "libcrypto.dylib",
        NULL
    };
#else
    const char *names[] = {"libcrypto.so.3", "libcrypto.so", NULL};
#endif
    void *h = NULL;
    for (int i = 0; names[i]; i++) {
        h = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
        if (h) break;
    }
    if (!h) return;
    if (hl_crypto_sym(h, "RAND_bytes", &g_ossl_crypto.p_RAND_bytes) != 0) goto fail;
    if (hl_crypto_sym(h, "CRYPTO_memcmp", &g_ossl_crypto.p_CRYPTO_memcmp) != 0) goto fail;
    (void)hl_crypto_sym(h, "ERR_clear_error", &g_ossl_crypto.p_ERR_clear_error);
    if (hl_crypto_sym(h, "EVP_PKEY_new_raw_private_key_ex", &g_ossl_crypto.p_EVP_PKEY_new_raw_private_key_ex) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_PKEY_new_raw_public_key_ex", &g_ossl_crypto.p_EVP_PKEY_new_raw_public_key_ex) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_PKEY_get_raw_public_key", &g_ossl_crypto.p_EVP_PKEY_get_raw_public_key) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_PKEY_free", &g_ossl_crypto.p_EVP_PKEY_free) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_MD_CTX_new", &g_ossl_crypto.p_EVP_MD_CTX_new) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_MD_CTX_free", &g_ossl_crypto.p_EVP_MD_CTX_free) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestSignInit", &g_ossl_crypto.p_EVP_DigestSignInit) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestSign", &g_ossl_crypto.p_EVP_DigestSign) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestVerifyInit", &g_ossl_crypto.p_EVP_DigestVerifyInit) != 0) goto fail;
    if (hl_crypto_sym(h, "EVP_DigestVerify", &g_ossl_crypto.p_EVP_DigestVerify) != 0) goto fail;
    (void)hl_crypto_sym(h, "EVP_PKEY_CTX_new_from_name", &g_ossl_crypto.p_EVP_PKEY_CTX_new_from_name);
    (void)hl_crypto_sym(h, "EVP_PKEY_CTX_new_from_pkey", &g_ossl_crypto.p_EVP_PKEY_CTX_new_from_pkey);
    (void)hl_crypto_sym(h, "EVP_PKEY_CTX_free", &g_ossl_crypto.p_EVP_PKEY_CTX_free);
    (void)hl_crypto_sym(h, "EVP_PKEY_keygen_init", &g_ossl_crypto.p_EVP_PKEY_keygen_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_keygen", &g_ossl_crypto.p_EVP_PKEY_keygen);
    (void)hl_crypto_sym(h, "EVP_PKEY_fromdata_init", &g_ossl_crypto.p_EVP_PKEY_fromdata_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_fromdata", &g_ossl_crypto.p_EVP_PKEY_fromdata);
    (void)hl_crypto_sym(h, "EVP_PKEY_get_octet_string_param", &g_ossl_crypto.p_EVP_PKEY_get_octet_string_param);
    (void)hl_crypto_sym(h, "EVP_SIGNATURE_fetch", &g_ossl_crypto.p_EVP_SIGNATURE_fetch);
    (void)hl_crypto_sym(h, "EVP_SIGNATURE_free", &g_ossl_crypto.p_EVP_SIGNATURE_free);
    (void)hl_crypto_sym(h, "EVP_PKEY_sign_message_init", &g_ossl_crypto.p_EVP_PKEY_sign_message_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_sign", &g_ossl_crypto.p_EVP_PKEY_sign);
    (void)hl_crypto_sym(h, "EVP_PKEY_verify_message_init", &g_ossl_crypto.p_EVP_PKEY_verify_message_init);
    (void)hl_crypto_sym(h, "EVP_PKEY_verify", &g_ossl_crypto.p_EVP_PKEY_verify);
    g_ossl_crypto.loaded = 1;
    if (g_ossl_crypto.p_EVP_SIGNATURE_fetch && g_ossl_crypto.p_EVP_SIGNATURE_free &&
        g_ossl_crypto.p_EVP_PKEY_CTX_new_from_name && g_ossl_crypto.p_EVP_PKEY_CTX_new_from_pkey &&
        g_ossl_crypto.p_EVP_PKEY_CTX_free && g_ossl_crypto.p_EVP_PKEY_keygen_init &&
        g_ossl_crypto.p_EVP_PKEY_keygen && g_ossl_crypto.p_EVP_PKEY_fromdata_init &&
        g_ossl_crypto.p_EVP_PKEY_fromdata && g_ossl_crypto.p_EVP_PKEY_get_octet_string_param &&
        g_ossl_crypto.p_EVP_PKEY_sign_message_init && g_ossl_crypto.p_EVP_PKEY_sign &&
        g_ossl_crypto.p_EVP_PKEY_verify_message_init && g_ossl_crypto.p_EVP_PKEY_verify) {
        void *sig = g_ossl_crypto.p_EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
        if (sig) {
            g_ossl_crypto.p_EVP_SIGNATURE_free(sig);
            g_ossl_crypto.has_mldsa87 = 1;
        }
    }
    return;
fail:
    (void)dlclose(h);
    memset(&g_ossl_crypto, 0, sizeof(g_ossl_crypto));
}

static void hl_ensure_libcrypto(void) {
    (void)pthread_once(&g_crypto_once, hl_init_libcrypto_posix);
}
#endif

static void hl_ossl_clear_err(void) {
    if (g_ossl_crypto.p_ERR_clear_error) {
        g_ossl_crypto.p_ERR_clear_error();
    }
}

int32_t hl_ossl_available(void) {
    hl_ensure_libcrypto();
    return g_ossl_crypto.loaded ? 1 : 0;
}

int32_t hl_ossl_has_mldsa87(void) {
    hl_ensure_libcrypto();
    return g_ossl_crypto.has_mldsa87 ? 1 : 0;
}

int32_t hl_ossl_rand_bytes(uint8_t *out, size_t len) {
    if (!out && len > 0) return 0;
    if (len == 0) return 1;
    if (len > (size_t)INT_MAX) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.loaded) return 0;
    hl_ossl_clear_err();
    return g_ossl_crypto.p_RAND_bytes(out, (int)len) == 1 ? 1 : 0;
}

int32_t hl_ossl_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (len == 0) return 1;
    if (!a || !b) return 0;
    hl_ensure_libcrypto();
    if (g_ossl_crypto.loaded) {
        return g_ossl_crypto.p_CRYPTO_memcmp(a, b, len) == 0 ? 1 : 0;
    }
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0 ? 1 : 0;
}

int32_t hl_ossl_ed25519_pub_from_seed(const uint8_t *seed32, uint8_t *pub32_out) {
    if (!seed32 || !pub32_out) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.loaded) return 0;
    hl_ossl_clear_err();
    void *pkey = g_ossl_crypto.p_EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed32, 32);
    if (!pkey) return 0;
    size_t pub_len = 32;
    int ok = g_ossl_crypto.p_EVP_PKEY_get_raw_public_key(pkey, pub32_out, &pub_len) == 1 && pub_len == 32;
    g_ossl_crypto.p_EVP_PKEY_free(pkey);
    if (!ok) hl_ossl_zero(pub32_out, 32);
    return ok ? 1 : 0;
}

int32_t hl_ossl_ed25519_sign(const uint8_t *seed32, const uint8_t *msg, size_t msg_len, uint8_t *sig64_out) {
    if (!seed32 || !sig64_out || (!msg && msg_len > 0)) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.loaded) return 0;
    hl_ossl_clear_err();
    static const unsigned char empty_b = 0;
    const unsigned char *mp = msg_len > 0 ? msg : &empty_b;
    void *pkey = g_ossl_crypto.p_EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed32, 32);
    if (!pkey) return 0;
    void *ctx = g_ossl_crypto.p_EVP_MD_CTX_new();
    if (!ctx) {
        g_ossl_crypto.p_EVP_PKEY_free(pkey);
        return 0;
    }
    int ok = 0;
    if (g_ossl_crypto.p_EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1) {
        size_t sig_len = 64;
        if (g_ossl_crypto.p_EVP_DigestSign(ctx, sig64_out, &sig_len, mp, msg_len) == 1 && sig_len == 64) {
            ok = 1;
        }
    }
    g_ossl_crypto.p_EVP_MD_CTX_free(ctx);
    g_ossl_crypto.p_EVP_PKEY_free(pkey);
    if (!ok) hl_ossl_zero(sig64_out, 64);
    return ok ? 1 : 0;
}

int32_t hl_ossl_ed25519_verify(const uint8_t *pub32, const uint8_t *msg, size_t msg_len, const uint8_t *sig64) {
    if (!pub32 || !sig64 || (!msg && msg_len > 0)) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.loaded) return 0;
    hl_ossl_clear_err();
    static const unsigned char empty_b = 0;
    const unsigned char *mp = msg_len > 0 ? msg : &empty_b;
    void *pkey = g_ossl_crypto.p_EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, pub32, 32);
    if (!pkey) return 0;
    void *ctx = g_ossl_crypto.p_EVP_MD_CTX_new();
    if (!ctx) {
        g_ossl_crypto.p_EVP_PKEY_free(pkey);
        return 0;
    }
    int ok = 0;
    if (g_ossl_crypto.p_EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1) {
        ok = g_ossl_crypto.p_EVP_DigestVerify(ctx, sig64, 64, mp, msg_len) == 1;
    }
    g_ossl_crypto.p_EVP_MD_CTX_free(ctx);
    g_ossl_crypto.p_EVP_PKEY_free(pkey);
    return ok ? 1 : 0;
}

int32_t hl_ossl_mldsa87_keygen(uint8_t *pk_out, size_t pk_cap, uint8_t *sk_out, size_t sk_cap) {
    if (!pk_out || !sk_out || pk_cap < HL_MLDSA87_PUB_LEN || sk_cap < HL_MLDSA87_PRIV_LEN) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.has_mldsa87) return 0;
    hl_ossl_clear_err();
    void *ctx = g_ossl_crypto.p_EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);
    if (!ctx) return 0;
    void *pkey = NULL;
    int ok = 0;
    if (g_ossl_crypto.p_EVP_PKEY_keygen_init(ctx) == 1 &&
        g_ossl_crypto.p_EVP_PKEY_keygen(ctx, &pkey) == 1 && pkey) {
        size_t pk_len = 0, sk_len = 0;
        if (g_ossl_crypto.p_EVP_PKEY_get_octet_string_param(pkey, "pub", pk_out, HL_MLDSA87_PUB_LEN, &pk_len) == 1 &&
            pk_len == HL_MLDSA87_PUB_LEN &&
            g_ossl_crypto.p_EVP_PKEY_get_octet_string_param(pkey, "priv", sk_out, HL_MLDSA87_PRIV_LEN, &sk_len) == 1 &&
            sk_len == HL_MLDSA87_PRIV_LEN) {
            ok = 1;
        }
    }
    if (pkey) g_ossl_crypto.p_EVP_PKEY_free(pkey);
    g_ossl_crypto.p_EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        hl_ossl_zero(pk_out, HL_MLDSA87_PUB_LEN);
        hl_ossl_zero(sk_out, HL_MLDSA87_PRIV_LEN);
    }
    return ok ? 1 : 0;
}

static void *hl_ossl_mldsa87_import(const char *param_name, const uint8_t *bytes, size_t len, int selection) {
    void *ctx = g_ossl_crypto.p_EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);
    if (!ctx) return NULL;
    void *pkey = NULL;
    if (g_ossl_crypto.p_EVP_PKEY_fromdata_init(ctx) == 1) {
        HlOsslParam params[2];
        params[0].key = param_name;
        params[0].data_type = HL_OSSL_PARAM_OCTET_STRING;
        params[0].data = (void *)(uintptr_t)bytes;
        params[0].data_size = len;
        params[0].return_size = 0;
        params[1].key = NULL;
        params[1].data_type = 0;
        params[1].data = NULL;
        params[1].data_size = 0;
        params[1].return_size = 0;
        if (g_ossl_crypto.p_EVP_PKEY_fromdata(ctx, &pkey, selection, params) != 1) {
            if (pkey) g_ossl_crypto.p_EVP_PKEY_free(pkey);
            pkey = NULL;
        }
    }
    g_ossl_crypto.p_EVP_PKEY_CTX_free(ctx);
    return pkey;
}

int32_t hl_ossl_mldsa87_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, uint8_t *sig_out, size_t sig_cap) {
    if (!sk || sk_len != HL_MLDSA87_PRIV_LEN || !sig_out || sig_cap < HL_MLDSA87_SIG_LEN || (!msg && msg_len > 0)) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.has_mldsa87) return 0;
    hl_ossl_clear_err();
    static const unsigned char empty_b = 0;
    const unsigned char *mp = msg_len > 0 ? msg : &empty_b;
    void *sig_alg = g_ossl_crypto.p_EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    if (!sig_alg) return 0;
    void *pkey = hl_ossl_mldsa87_import("priv", sk, sk_len, HL_EVP_PKEY_PRIVATE_KEY);
    if (!pkey) {
        g_ossl_crypto.p_EVP_SIGNATURE_free(sig_alg);
        return 0;
    }
    void *ctx = g_ossl_crypto.p_EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    int ok = 0;
    if (ctx && g_ossl_crypto.p_EVP_PKEY_sign_message_init(ctx, sig_alg, NULL) == 1) {
        size_t slen = HL_MLDSA87_SIG_LEN;
        if (g_ossl_crypto.p_EVP_PKEY_sign(ctx, sig_out, &slen, mp, msg_len) == 1 && slen == HL_MLDSA87_SIG_LEN) {
            ok = 1;
        }
    }
    if (ctx) g_ossl_crypto.p_EVP_PKEY_CTX_free(ctx);
    g_ossl_crypto.p_EVP_PKEY_free(pkey);
    g_ossl_crypto.p_EVP_SIGNATURE_free(sig_alg);
    if (!ok) hl_ossl_zero(sig_out, HL_MLDSA87_SIG_LEN);
    return ok ? 1 : 0;
}

int32_t hl_ossl_mldsa87_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len) {
    if (!pk || pk_len != HL_MLDSA87_PUB_LEN || !sig || sig_len != HL_MLDSA87_SIG_LEN || (!msg && msg_len > 0)) return 0;
    hl_ensure_libcrypto();
    if (!g_ossl_crypto.has_mldsa87) return 0;
    hl_ossl_clear_err();
    static const unsigned char empty_b = 0;
    const unsigned char *mp = msg_len > 0 ? msg : &empty_b;
    void *sig_alg = g_ossl_crypto.p_EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    if (!sig_alg) return 0;
    void *pkey = hl_ossl_mldsa87_import("pub", pk, pk_len, HL_EVP_PKEY_PUBLIC_KEY);
    if (!pkey) {
        g_ossl_crypto.p_EVP_SIGNATURE_free(sig_alg);
        return 0;
    }
    void *ctx = g_ossl_crypto.p_EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    int ok = 0;
    if (ctx && g_ossl_crypto.p_EVP_PKEY_verify_message_init(ctx, sig_alg, NULL) == 1) {
        ok = g_ossl_crypto.p_EVP_PKEY_verify(ctx, sig, sig_len, mp, msg_len) == 1;
    }
    if (ctx) g_ossl_crypto.p_EVP_PKEY_CTX_free(ctx);
    g_ossl_crypto.p_EVP_PKEY_free(pkey);
    g_ossl_crypto.p_EVP_SIGNATURE_free(sig_alg);
    return ok ? 1 : 0;
}
