// SPDX-License-Identifier: AGPL-3.0-only
// Usage: HIRAM_API_URL=... HIRAM_API_TOKEN=... ./step KEY FILE.step
// Prints the submission JSON. Poll the returned key until terminal.
#include "hiram.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *url = getenv("HIRAM_API_URL"), *token = getenv("HIRAM_API_TOKEN");
    if (argc != 3 || !url || !token) {
        fputs("Set HIRAM_API_URL and HIRAM_API_TOKEN, then run step KEY FILE.step\n", stderr);
        return 2;
    }
    hiram_client_t *client = NULL;
    hiram_buffer_t output = {0};
    hiram_error_t err = {0};
    hiram_status_t status = hiram_client_new_http(
        url, strlen(url), token, strlen(token), 30000, &client, &err);
    if (status == HIRAM_OK) {
        status = hiram_submit_file_analyze_path(
            client, argv[1], strlen(argv[1]), argv[2], strlen(argv[2]), &output, &err);
    }
    int result = 0;
    if (status != HIRAM_OK) {
        fprintf(stderr, "STEP submission failed (%d, HTTP %u) %s\n",
                (int)status, (unsigned)err.http_status, err.code ? err.code : "");
        result = 1;
    } else if (fwrite(output.data, 1, output.len, stdout) != output.len || fflush(stdout) != 0) {
        result = 1;
    }
    hiram_free_buffer(&output);
    hiram_free_error(&err);
    if (client && hiram_client_release(client) != HIRAM_OK) result = 1;
    return result;
}
