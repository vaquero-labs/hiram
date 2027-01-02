/* SPDX-License-Identifier: AGPL-3.0-only
 * Hiram Native Client C99 ABI (version 1.3)
 *
 * Process-isolated client library (`libhiram_client.a` / `libhiram_client.dylib` / `libhiram_client.so`).
 * No CAD, B-Rep, slicer, or SQLite engine is linked into the calling process.
 *
 * Ownership & Safety Rules:
 * - Opaque `hiram_client_t *` handles are created by `hiram_client_new_http` or
 *   `hiram_client_new_uds` and MUST be released via `hiram_client_release`.
 *   Passing NULL, a bogus pointer, or an already-released handle returns
 *   `HIRAM_ERR_INVALID_HANDLE` without undefined behavior.
 * - All strings and byte payloads take explicit byte lengths (never assuming NUL termination
 *   for binary data or caller slices).
 * - Output buffers populated in `hiram_buffer_t` are owned by the caller and MUST be released
 *   using `hiram_free_buffer` (never `free()`).
 * - Error strings populated in `hiram_error_t` MUST be released using `hiram_free_error`.
 * - Panics are caught at the FFI boundary and translated to `HIRAM_ERR_PANIC`; no unwinding
 *   ever crosses this ABI.
 * - Releasing a client handle or closing a read NEVER cancels or acknowledges a durable job.
 */
#ifndef HIRAM_CLIENT_ABI_H
#define HIRAM_CLIENT_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HIRAM_ABI_VERSION_MAJOR 1u
#define HIRAM_ABI_VERSION_MINOR 3u

typedef int32_t hiram_status_t;

enum {
    HIRAM_OK                 = 0,
    HIRAM_ERR_INVALID_ARG    = 1,
    HIRAM_ERR_INVALID_HANDLE = 2,
    HIRAM_ERR_UNAUTHORIZED   = 3,
    HIRAM_ERR_FORBIDDEN      = 4,
    HIRAM_ERR_NOT_FOUND      = 5,
    HIRAM_ERR_CONFLICT       = 6,
    HIRAM_ERR_UNSUPPORTED    = 7,
    HIRAM_ERR_TIMEOUT        = 8,
    HIRAM_ERR_TRANSPORT      = 9,
    HIRAM_ERR_DIGEST_MISMATCH = 10,
    HIRAM_ERR_INTEGRITY_HOLD = 11,
    HIRAM_ERR_SERVER         = 12,
    HIRAM_ERR_PANIC          = 13
};

typedef struct hiram_client_t hiram_client_t;

typedef struct hiram_buffer_t {
    uint8_t *data;
    size_t len;
} hiram_buffer_t;

typedef struct hiram_error_t {
    hiram_status_t status;
    uint16_t http_status;
    uint8_t retryable;
    uint8_t _reserved;
    char *code;
    char *message;
} hiram_error_t;

/* ABI version introspection (static string; do not free). */
uint32_t hiram_abi_version_major(void);
uint32_t hiram_abi_version_minor(void);
const char *hiram_abi_version_string(void);

/* Explicit ownership release helpers (idempotent on NULL/zeroed structs). */
void hiram_free_buffer(hiram_buffer_t *buf);
void hiram_free_error(hiram_error_t *err);

/* Client handle construction and release. */
hiram_status_t hiram_client_new_http(
    const char *base_url,
    size_t base_url_len,
    const char *bearer_token,
    size_t bearer_token_len,
    uint64_t timeout_ms,
    hiram_client_t **out_client,
    hiram_error_t *out_err
);

hiram_status_t hiram_client_new_uds(
    const char *socket_path,
    size_t socket_path_len,
    const char *authority,
    size_t authority_len,
    uint64_t timeout_ms,
    hiram_client_t **out_client,
    hiram_error_t *out_err
);

hiram_status_t hiram_client_release(hiram_client_t *client);

/* Caller-scoped capability discovery (`GET /v1/capabilities` or UDS `capabilities`). */
hiram_status_t hiram_capabilities(
    hiram_client_t *client,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* ABI 1.2. Read a UTF-8 path locally and submit its bytes to the HTTP gateway.
 * Use a regular, nonempty STEP file up to 64 MiB including any generated policy.
 * Results and errors have the same ownership as the byte-oriented functions. */
hiram_status_t hiram_submit_file_analyze_path(
    hiram_client_t *client, const char *key, size_t key_len,
    const char *path, size_t path_len,
    hiram_buffer_t *out_json, hiram_error_t *out_err);
hiram_status_t hiram_submit_file_volume_path(
    hiram_client_t *client, const char *key, size_t key_len,
    const char *path, size_t path_len,
    hiram_buffer_t *out_json, hiram_error_t *out_err);
hiram_status_t hiram_submit_file_surface_area_path(
    hiram_client_t *client, const char *key, size_t key_len,
    const char *path, size_t path_len,
    hiram_buffer_t *out_json, hiram_error_t *out_err);
hiram_status_t hiram_submit_file_mass_path(
    hiram_client_t *client, const char *key, size_t key_len,
    const char *path, size_t path_len,
    const char *density_json, size_t density_json_len,
    hiram_buffer_t *out_json, hiram_error_t *out_err);
hiram_status_t hiram_submit_file_center_of_mass_path(
    hiram_client_t *client, const char *key, size_t key_len,
    const char *path, size_t path_len,
    const char *density_json, size_t density_json_len,
    hiram_buffer_t *out_json, hiram_error_t *out_err);
hiram_status_t hiram_submit_file_convert_path(
    hiram_client_t *client, const char *key, size_t key_len,
    const char *path, size_t path_len,
    const char *target_format, size_t target_format_len,
    hiram_buffer_t *out_json, hiram_error_t *out_err);

/* Submit durable manufacturing operations (idempotent per principal + key). */
hiram_status_t hiram_submit_file_analyze(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *step_data,
    size_t step_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_submit_file_volume(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *step_data,
    size_t step_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_submit_file_surface_area(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *step_data,
    size_t step_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* ABI v1.1: density-qualified STEP mass (`POST /v1/file/mass`). */
hiram_status_t hiram_submit_file_mass(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *step_data,
    size_t step_len,
    const char *density_json,
    size_t density_json_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* ABI v1.1: density-qualified STEP center of mass (`POST /v1/file/center-of-mass`). */
hiram_status_t hiram_submit_file_center_of_mass(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *step_data,
    size_t step_len,
    const char *density_json,
    size_t density_json_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_submit_file_convert(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const char *target_format,
    size_t target_format_len,
    const uint8_t *step_data,
    size_t step_len,
    const char *source_analysis_key,
    size_t source_analysis_key_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_submit_cam_verify(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *program_data,
    size_t program_len,
    const uint8_t *context_data,
    size_t context_len,
    const uint8_t *reference_data,
    size_t reference_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_submit_fdm_slice(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *project_data,
    size_t project_len,
    uint8_t plate,
    const char *plan_sha256,
    size_t plan_sha256_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* ABI v1.1: independent FDM verification (`POST /v1/fdm/verify`).
 * `input_kind` must be `"gcode"` or `"package"`; `policy_json` may be NULL/0. */
hiram_status_t hiram_submit_fdm_verify(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const char *input_kind,
    size_t input_kind_len,
    const uint8_t *input_data,
    size_t input_len,
    const char *policy_json,
    size_t policy_json_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* ABI v1.3: independent FDM verify-fdm.v2 (`POST /v2/fdm/verify`).
 * `input_kind` must be `"gcode"`, `"package"`, or `"bgcode"`; `options_json` may be NULL/0. */
hiram_status_t hiram_submit_fdm_verify_v2(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const char *input_kind,
    size_t input_kind_len,
    const uint8_t *input_data,
    size_t input_len,
    const char *options_json,
    size_t options_json_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* ABI v1.1: CAM verify.v2 (`POST /v2/cam/verify`). `options_json` may be NULL/0. */
hiram_status_t hiram_submit_cam_verify_v2(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const uint8_t *program_data,
    size_t program_len,
    const uint8_t *context_data,
    size_t context_len,
    const char *options_json,
    size_t options_json_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

/* Authoritative lookup, cancel, verified receipt/role reads, and explicit ACK. */
hiram_status_t hiram_lookup(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_cancel(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

hiram_status_t hiram_read_receipt(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const char *expected_sha256,
    size_t expected_sha256_len,
    hiram_buffer_t *out_bytes,
    hiram_error_t *out_err
);

hiram_status_t hiram_read_role(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const char *role,
    size_t role_len,
    hiram_buffer_t *out_bytes,
    hiram_error_t *out_err
);

hiram_status_t hiram_ack(
    hiram_client_t *client,
    const char *key,
    size_t key_len,
    const char *receipt_sha256,
    size_t receipt_sha256_len,
    hiram_buffer_t *out_json,
    hiram_error_t *out_err
);

#ifdef __cplusplus
}
#endif

#endif /* HIRAM_CLIENT_ABI_H */
