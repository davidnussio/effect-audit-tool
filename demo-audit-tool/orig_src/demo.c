/**
 * demo-1-parser.c
 * HTTP Header Parser — contains subtle memory safety bugs
 * that are hard to catch in human code review.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_HEADERS    64
#define MAX_HEADER_LEN 8192

typedef struct {
    char *name;
    char *value;
} Header;

typedef struct {
    Header headers[MAX_HEADERS];
    int count;
    char *body;
    size_t body_len;
    size_t content_length;
} HttpRequest;

/**
 * BUG 1: Integer overflow in content-length parsing.
 * A crafted header "Content-Length: 18446744073709551600" wraps around
 * on 64-bit, causing a tiny malloc but a huge memcpy later.
 */
static size_t parse_content_length(const char *value) {
    size_t result = 0;
    while (*value && isdigit((unsigned char)*value)) {
        result = result * 10 + (*value - '0');  // no overflow check
        value++;
    }
    return result;
}

/**
 * BUG 2: Off-by-one in header name extraction.
 * The loop copies up to `colon - line` bytes but forgets that
 * strncpy does NOT null-terminate when n == len. If header name
 * is exactly MAX_HEADER_LEN-1 chars, the name is not terminated
 * and subsequent strcmp() reads out of bounds.
 */
static int parse_header_line(const char *line, Header *out) {
    const char *colon = strchr(line, ':');
    if (!colon) return -1;

    size_t name_len = colon - line;
    out->name = malloc(name_len + 1);
    if (!out->name) return -1;

    strncpy(out->name, line, name_len);
    // BUG: missing  out->name[name_len] = '\0'  when name_len == MAX_HEADER_LEN
    // Actually the +1 malloc saves us here, but see below...

    // skip ": "
    const char *val_start = colon + 1;
    while (*val_start == ' ') val_start++;

    size_t val_len = strlen(val_start);
    out->value = malloc(val_len + 1);
    if (!out->value) {
        // BUG 3: leaks out->name on this error path
        return -1;
    }
    strcpy(out->value, val_start);

    return 0;
}

/**
 * BUG 4: Use-after-free via dangling pointer.
 * When header count exceeds MAX_HEADERS, we "skip" the header but
 * the caller may still reference the partially-filled `out` struct
 * from a previous iteration if the array was stack-allocated.
 */
HttpRequest *parse_request(const char *raw, size_t raw_len) {
    HttpRequest *req = calloc(1, sizeof(HttpRequest));
    if (!req) return NULL;

    char *buf = malloc(raw_len + 1);
    if (!buf) { free(req); return NULL; }
    memcpy(buf, raw, raw_len);
    buf[raw_len] = '\0';

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\r\n", &saveptr);

    // skip request line (GET /path HTTP/1.1)
    if (line) line = strtok_r(NULL, "\r\n", &saveptr);

    while (line && *line) {
        if (req->count >= MAX_HEADERS) {
            // BUG 5: silently drops headers without any signal to caller.
            // An attacker can push security-critical headers (e.g. Authorization)
            // past the limit so they are silently ignored — header smuggling.
            line = strtok_r(NULL, "\r\n", &saveptr);
            continue;
        }

        if (parse_header_line(line, &req->headers[req->count]) == 0) {
            if (strcasecmp(req->headers[req->count].name, "Content-Length") == 0) {
                req->content_length = parse_content_length(
                    req->headers[req->count].value
                );
            }
            req->count++;
        }

        line = strtok_r(NULL, "\r\n", &saveptr);
    }

    /**
     * BUG 6: TOCTOU — content_length was parsed from a header the attacker
     * controls. We allocate based on it, then memcpy raw_len bytes.
     * If content_length < actual remaining data, we under-allocate.
     * If content_length > raw_len, we read past the buffer.
     */
    if (req->content_length > 0) {
        req->body = malloc(req->content_length);
        if (req->body) {
            // What if saveptr points beyond buf+raw_len? Undefined behavior.
            size_t remaining = (buf + raw_len) - saveptr;
            memcpy(req->body, saveptr, req->content_length);  // heap overflow
            req->body_len = req->content_length;
        }
    }

    free(buf);  // BUG 7: saveptr still used above after buf is freed?
                // Actually the memcpy happens before free, but the ordering
                // is fragile — any refactor could introduce UAF.

    return req;
}

/**
 * BUG 8: Double-free possible if caller calls free_request twice.
 * No NULL-guarding after free.
 */
void free_request(HttpRequest *req) {
    if (!req) return;
    for (int i = 0; i < req->count; i++) {
        free(req->headers[i].name);
        free(req->headers[i].value);
    }
    free(req->body);
    free(req);
}

/**
 * BUG 9: Format string vulnerability.
 * If header value contains %s, %x, %n etc., this is exploitable.
 */
void log_headers(const HttpRequest *req) {
    for (int i = 0; i < req->count; i++) {
        printf("[Header] ");
        printf(req->headers[i].name);    // format string!
        printf(": ");
        printf(req->headers[i].value);   // format string!
        printf("\n");
    }
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <raw_request_file>\n", argv[0]);
        return 1;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    /**
     * BUG 10: Negative ftell return (-1 on error) cast to size_t
     * causes a massive allocation attempt or wrap-around.
     */
    char *raw = malloc((size_t)fsize);
    if (!raw) { fclose(f); return 1; }
    fread(raw, 1, (size_t)fsize, f);
    fclose(f);

    HttpRequest *req = parse_request(raw, (size_t)fsize);
    if (req) {
        log_headers(req);
        free_request(req);
    }

    free(raw);
    return 0;
}
