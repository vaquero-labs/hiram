/* Real C99 consumer testing `libhiram_client` (static & shared):
 * - ABI version & opaque handle validation (NULL, bogus, double-release, use-after-release)
 * - Live HTTP submit, conflict, lookup, verified receipt/role reads, convert reuse, explicit ACK
 * - Real child SIGSEGV fault isolation: host survives truncated reply + SIGSEGV, gets typed
 *   HIRAM_ERR_TRANSPORT, reaps SIGSEGV child, recovers original key, and completes a 2nd call.
 */
#define _POSIX_C_SOURCE 200809L
#include "hiram.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg, int detail) {
    fprintf(stderr, "FAIL: %s (detail=%d)\n", msg, detail);
    exit(1);
}

static uint8_t *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) die("fopen input failed", errno);
    if (fseek(f, 0, SEEK_END) != 0) die("fseek failed", errno);
    long sz = ftell(f);
    if (sz <= 0) die("empty input file", (int)sz);
    if (fseek(f, 0, SEEK_SET) != 0) die("fseek rewind failed", errno);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) die("malloc failed", 0);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) die("fread failed", errno);
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static int extract_json_string(const uint8_t *json, size_t json_len, const char *field, char *out, size_t out_cap) {
    char *copy = (char *)malloc(json_len + 1);
    if (!copy) return 0;
    memcpy(copy, json, json_len);
    copy[json_len] = '\0';

    char needle[128];
    int n = snprintf(needle, sizeof needle, "\"%s\":\"", field);
    if (n <= 0 || (size_t)n >= sizeof needle) {
        free(copy);
        return 0;
    }
    char *p = strstr(copy, needle);
    if (!p) {
        free(copy);
        return 0;
    }
    p += strlen(needle);
    char *end = strchr(p, '"');
    if (!end) {
        free(copy);
        return 0;
    }
    size_t len = (size_t)(end - p);
    if (len == 0 || len >= out_cap) {
        free(copy);
        return 0;
    }
    memcpy(out, p, len);
    out[len] = '\0';
    free(copy);
    return 1;
}

static int contains_substr(const uint8_t *buf, size_t len, const char *needle) {
    char *copy = (char *)malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, buf, len);
    copy[len] = '\0';
    int found = strstr(copy, needle) != NULL;
    free(copy);
    return found;
}

/* Spawn a disposable local TCP child that writes a partial HTTP reply and raises SIGSEGV. */
static void test_child_sigsegv_host_survival(void) {
    int port_pipe[2];
    if (pipe(port_pipe) != 0) die("pipe failed", errno);

    pid_t child = fork();
    if (child < 0) die("fork failed", errno);
    if (child == 0) {
        const struct rlimit zero = {0, 0};
        close(port_pipe[0]);
        if (setrlimit(RLIMIT_CORE, &zero) != 0) _exit(10);
        if (signal(SIGSEGV, SIG_DFL) == SIG_ERR) _exit(11);

        int srv = socket(AF_INET, SOCK_STREAM, 0);
        if (srv < 0) _exit(12);
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof addr);
        addr.sin_family = AF_INET;
        if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) _exit(12);
        addr.sin_port = 0;
        if (bind(srv, (struct sockaddr *)&addr, sizeof addr) != 0) _exit(13);
        if (listen(srv, 1) != 0) _exit(14);

        socklen_t alen = sizeof addr;
        if (getsockname(srv, (struct sockaddr *)&addr, &alen) != 0) _exit(15);
        uint16_t port = ntohs(addr.sin_port);
        if (write(port_pipe[1], &port, sizeof port) != (ssize_t)sizeof port) _exit(16);
        close(port_pipe[1]);

        int conn = accept(srv, NULL, NULL);
        if (conn < 0) _exit(17);
        char reqbuf[512];
        (void)read(conn, reqbuf, sizeof reqbuf);

        const char partial[] = "HTTP/1.1 200 OK\r\nContent-Length: 512\r\n\r\n{\"partial\":";
        (void)write(conn, partial, sizeof(partial) - 1);
        /* Trigger real SIGSEGV mid-reply while parent is reading via libhiram_client! */
        raise(SIGSEGV);
        _exit(18);
    }

    close(port_pipe[1]);
    uint16_t crash_port = 0;
    ssize_t got = read(port_pipe[0], &crash_port, sizeof crash_port);
    close(port_pipe[0]);
    if (got != (ssize_t)sizeof crash_port || crash_port == 0) die("read child port failed", (int)got);

    char crash_url[64];
    snprintf(crash_url, sizeof crash_url, "http://127.0.0.1:%u", (unsigned)crash_port);

    hiram_client_t *crash_client = NULL;
    hiram_error_t err = {0};
    hiram_status_t st = hiram_client_new_http(
        crash_url, strlen(crash_url), "tok", 3, 5000, &crash_client, &err
    );
    if (st != HIRAM_OK || !crash_client) die("crash_client create failed", st);

    hiram_buffer_t out = {0};
    st = hiram_lookup(crash_client, "c99-vol-01", 10, &out, &err);
    if (st != HIRAM_ERR_TRANSPORT) {
        die("expected HIRAM_ERR_TRANSPORT on child SIGSEGV", st);
    }
    if (err.retryable != 1 || err.code == NULL) {
        die("expected retryable typed error after child SIGSEGV", err.retryable);
    }
    hiram_free_buffer(&out);
    hiram_free_error(&err);
    if (hiram_client_release(crash_client) != HIRAM_OK) die("release crash_client failed", 0);

    int wstatus = 0;
    pid_t wp;
    do {
        wp = waitpid(child, &wstatus, 0);
    } while (wp < 0 && errno == EINTR);
    if (wp != child || !WIFSIGNALED(wstatus) || WTERMSIG(wstatus) != SIGSEGV) {
        die("child did not terminate with SIGSEGV", wstatus);
    }
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <base_url> <bearer_token> <step_file>\n", argv[0]);
        return 2;
    }
    const char *base_url = argv[1];
    const char *token = argv[2];
    const char *step_path = argv[3];

    /* 1. Version checks & invalid-handle safety */
    if (hiram_abi_version_major() != HIRAM_ABI_VERSION_MAJOR) die("major version mismatch", 0);
    if (hiram_abi_version_minor() != HIRAM_ABI_VERSION_MINOR) die("minor version mismatch", 0);
    if (strcmp(hiram_abi_version_string(), "1.3.0") != 0) die("version string mismatch", 0);

    hiram_error_t err = {0};
    hiram_buffer_t buf = {0};
    if (hiram_client_release(NULL) != HIRAM_ERR_INVALID_HANDLE) die("NULL release must fail", 0);
    hiram_client_t *bogus = (hiram_client_t *)(uintptr_t)0xdeadbeefULL;
    if (hiram_client_release(bogus) != HIRAM_ERR_INVALID_HANDLE) die("bogus release must fail", 0);
    if (hiram_capabilities(bogus, &buf, &err) != HIRAM_ERR_INVALID_HANDLE) die("bogus caps must fail", 0);
    hiram_free_error(&err);
    hiram_free_buffer(&buf);

    /* 2. Construct live HTTP client */
    hiram_client_t *client = NULL;
    hiram_status_t st = hiram_client_new_http(
        base_url, strlen(base_url), token, strlen(token), 15000, &client, &err
    );
    if (st != HIRAM_OK || !client) die("hiram_client_new_http failed", st);

    /* 3. Capabilities discovery */
    st = hiram_capabilities(client, &buf, &err);
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"file.volume\"")) {
        die("hiram_capabilities failed", st);
    }
    hiram_free_buffer(&buf);

    /* 4. Submit STEP volume */
    size_t step_len = 0;
    uint8_t *step_bytes = read_file_all(step_path, &step_len);
    const char *key1 = "c99-vol-01";
    st = hiram_submit_file_volume(client, key1, strlen(key1), step_bytes, step_len, &buf, &err);
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"volumeMm3\"")) {
        die("hiram_submit_file_volume failed", st);
    }
    char receipt_sha[80] = {0};
    if (!extract_json_string(buf.data, buf.len, "receiptSha256", receipt_sha, sizeof receipt_sha)) {
        die("missing receiptSha256 in volume response", 0);
    }
    hiram_free_buffer(&buf);

    /* The caller resolves the path locally. Reusing the bytes must replay the same job. */
    st = hiram_submit_file_volume_path(client, key1, strlen(key1), step_path, strlen(step_path), &buf, &err);
    if (st != HIRAM_OK) die("volume_path replay", st);
    hiram_free_buffer(&buf);
    st = hiram_submit_file_volume_path(client, key1, strlen(key1), ".", 1, &buf, &err);
    if (st != HIRAM_ERR_INVALID_ARG || !err.code || strcmp(err.code, "bad_step_file")) die("directory as STEP", st);
    hiram_free_error(&err);

    /* 5. Competing operation on same key returns HIRAM_ERR_CONFLICT (409) */
    st = hiram_submit_file_surface_area(client, key1, strlen(key1), step_bytes, step_len, &buf, &err);
    if (st != HIRAM_ERR_CONFLICT || err.http_status != 409) {
        die("expected 409 conflict on surface-area vs volume", st);
    }
    hiram_free_error(&err);
    hiram_free_buffer(&buf);

    /* 6. Read verified receipt (matching hash OK; wrong hash fails HIRAM_ERR_DIGEST_MISMATCH) */
    const char *wrong_sha = "0000000000000000000000000000000000000000000000000000000000000000";
    st = hiram_read_receipt(client, key1, strlen(key1), wrong_sha, 64, &buf, &err);
    if (st != HIRAM_ERR_DIGEST_MISMATCH) die("expected HIRAM_ERR_DIGEST_MISMATCH", st);
    hiram_free_error(&err);

    st = hiram_read_receipt(client, key1, strlen(key1), receipt_sha, strlen(receipt_sha), &buf, &err);
    if (st != HIRAM_OK || buf.len == 0) die("hiram_read_receipt failed", st);
    hiram_free_buffer(&buf);

    /* 7. Read verified GLB role (check glTF binary magic) */
    st = hiram_read_role(client, key1, strlen(key1), "glb", 3, &buf, &err);
    if (st != HIRAM_OK || buf.len < 8 || memcmp(buf.data, "glTF\x02\x00\x00\x00", 8) != 0) {
        die("hiram_read_role glb failed", st);
    }
    hiram_free_buffer(&buf);

    /* 8. Trigger real child SIGSEGV, prove C host survives & gets typed HIRAM_ERR_TRANSPORT */
    test_child_sigsegv_host_survival();

    /* 9. Recover original key after fault AND complete a second fresh call! */
    st = hiram_lookup(client, key1, strlen(key1), &buf, &err);
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"availability\":\"retained\"")) {
        die("post-fault lookup failed or unexpectedly ACKed", st);
    }
    hiram_free_buffer(&buf);

    const char *key2 = "c99-after-crash-02";
    st = hiram_submit_file_surface_area(client, key2, strlen(key2), step_bytes, step_len, &buf, &err);
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"areaMm2\"")) {
        die("post-fault second call failed", st);
    }
    hiram_free_buffer(&buf);

    /* 10. Reuse existing key via convert (zero extra worker execution) */
    const char *conv_key = "c99-convert-reuse-03";
    st = hiram_submit_file_convert(
        client, conv_key, strlen(conv_key), "glb", 3, NULL, 0, key1, strlen(key1), &buf, &err
    );
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"reusedFromKey\":\"c99-vol-01\"")) {
        die("hiram_submit_file_convert reuse failed", st);
    }
    hiram_free_buffer(&buf);

    /* 11. Explicit ACK */
    st = hiram_ack(client, key1, strlen(key1), receipt_sha, strlen(receipt_sha), &buf, &err);
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"availability\":\"acknowledged\"")) {
        die("hiram_ack failed", st);
    }
    hiram_free_buffer(&buf);

    /* 11b. ABI v1.1 calls: file_mass, file_center_of_mass, bad_density negative, and fdm_verify */
    const char *bad_rho = "{\"mode\":\"uniform\",\"densityGPerMm3\":-1.0,\"source\":\"al6061\"}";
    st = hiram_submit_file_mass(
        client, "c99-mass-bad", 12, step_bytes, step_len, bad_rho, strlen(bad_rho), &buf, &err
    );
    if (st != HIRAM_ERR_INVALID_ARG || err.http_status != 400 || !err.code || strcmp(err.code, "bad_density") != 0) {
        die("expected 400 bad_density on negative density", st);
    }
    hiram_free_error(&err);
    hiram_free_buffer(&buf);

    const char *good_rho = "{\"mode\":\"uniform\",\"densityGPerMm3\":0.0027,\"source\":\"al6061\"}";
    st = hiram_submit_file_mass(
        client, "c99-mass-01", 11, step_bytes, step_len, good_rho, strlen(good_rho), &buf, &err
    );
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"totalMassG\"")) {
        die("hiram_submit_file_mass failed", st);
    }
    hiram_free_buffer(&buf);

    st = hiram_submit_file_center_of_mass(
        client, "c99-com-01", 10, step_bytes, step_len, good_rho, strlen(good_rho), &buf, &err
    );
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"centerOfMassMm\"")) {
        die("hiram_submit_file_center_of_mass failed", st);
    }
    hiram_free_buffer(&buf);

    const char *gcode = "G21\nG90\nM82\nM109 S210\nG1 X10 Y10 Z0.2 E1.0 F1200\n";
    st = hiram_submit_fdm_verify(
        client, "c99-fdm-01", 10, "gcode", 5, (const uint8_t *)gcode, strlen(gcode), NULL, 0, &buf, &err
    );
    if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"authorizesProduction\":false")) {
        die("hiram_submit_fdm_verify failed", st);
    }
    hiram_free_buffer(&buf);

    /* 12. Release handle & confirm double-release + use-after-release fail safely */
    if (hiram_client_release(client) != HIRAM_OK) die("release failed", 0);
    if (hiram_client_release(client) != HIRAM_ERR_INVALID_HANDLE) die("double release must fail", 0);
    if (hiram_lookup(client, key1, strlen(key1), &buf, &err) != HIRAM_ERR_INVALID_HANDLE) {
        die("use-after-release must fail", 0);
    }
    hiram_free_error(&err);
    free(step_bytes);

    /* 13. Optional live UDS worker capabilities check (`hiram_client_new_uds`) */
    if (argc >= 5 && argv[4][0] != '\0') {
        const char *sock = argv[4];
        hiram_client_t *uds = NULL;
        st = hiram_client_new_uds(sock, strlen(sock), "", 0, 10000, &uds, &err);
        if (st != HIRAM_OK || !uds) die("hiram_client_new_uds failed", st);
        st = hiram_capabilities(uds, &buf, &err);
        if (st != HIRAM_OK || !contains_substr(buf.data, buf.len, "\"analyze.v1\"")) {
            die("UDS hiram_capabilities failed", st);
        }
        hiram_free_buffer(&buf);
        if (hiram_client_release(uds) != HIRAM_OK) die("UDS release failed", 0);
    }

    puts("C99 ABI consumer passed: lifecycle, conflict, verified reads, child SIGSEGV survival, recovery, 2nd call, ACK, UDS, release.");
    return 0;
}
