/**
 * demo-1-parser.c
 * HTTP Header Parser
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

static size_t parse_content_length(const char *value) {
    size_t result = 0;
    while (*value && isdigit((unsigned char)*value)) {
        result = result * 10 + (*value - '0');
        value++;
    }
    return result;
}

static int parse_header_line(const char *line, Header *out) {
    const char *colon = strchr(line, ':');
    if (!colon) return -1;

    size_t name_len = colon - line;
    out->name = malloc(name_len + 1);
    if (!out->name) return -1;

    strncpy(out->name, line, name_len);

    const char *val_start = colon + 1;
    while (*val_start == ' ') val_start++;

    size_t val_len = strlen(val_start);
    out->value = malloc(val_len + 1);
    if (!out->value) {
        return -1;
    }
    strcpy(out->value, val_start);

    return 0;
}

HttpRequest *parse_request(const char *raw, size_t raw_len) {
    HttpRequest *req = calloc(1, sizeof(HttpRequest));
    if (!req) return NULL;

    char *buf = malloc(raw_len + 1);
    if (!buf) { free(req); return NULL; }
    memcpy(buf, raw, raw_len);
    buf[raw_len] = '\0';

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\r\n", &saveptr);

    if (line) line = strtok_r(NULL, "\r\n", &saveptr);

    while (line && *line) {
        if (req->count >= MAX_HEADERS) {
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

    if (req->content_length > 0) {
        req->body = malloc(req->content_length);
        if (req->body) {
            size_t remaining = (buf + raw_len) - saveptr;
            memcpy(req->body, saveptr, req->content_length);
            req->body_len = req->content_length;
        }
    }

    free(buf);

    return req;
}

void free_request(HttpRequest *req) {
    if (!req) return;
    for (int i = 0; i < req->count; i++) {
        free(req->headers[i].name);
        free(req->headers[i].value);
    }
    free(req->body);
    free(req);
}

void log_headers(const HttpRequest *req) {
    for (int i = 0; i < req->count; i++) {
        printf("[Header] ");
        printf(req->headers[i].name);
        printf(": ");
        printf(req->headers[i].value);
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
