/* Controlled stdio executor for the Linux A2 acceptance. No shell or service. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    puts("ready");
    fflush(stdout);
    for (int job = 1; job <= 2; job++) {
        int p[2], status;
        char req[2][512], ids[2][33];
        if (pipe2(p, O_DIRECT | O_CLOEXEC)) return 3;
        pid_t child = fork();
        if (child < 0) return 4;
        if (child == 0) {
            close(p[1]);
            for (int i = 0; i < job; i++)
                if (read(p[0], req[i], sizeof req[i]) != 64) _exit(5);
            int fd = open(argv[job], O_CREAT | O_EXCL | O_WRONLY, 0600);
            const char *mark = job == 1 ? req[0] : "a2-marker\n";
            size_t size = job == 1 ? 64 : 10;
            if (fd < 0 || write(fd, mark, size) != (ssize_t)size || close(fd)) _exit(6);
            _exit(0);
        }
        close(p[0]);
        for (int i = 0; i < job; i++) {
            if (!fgets(req[i], sizeof req[i], stdin)) return 7;
            if (sscanf(req[i], "{\"id\":\"%32[0-9a-f]", ids[i]) != 1 || strlen(ids[i]) != 32) return 8;
            size_t n = strlen(req[i]);
            unsigned char digest[SHA256_DIGEST_LENGTH];
            char packet[65];
            if (n == 0 || req[i][n-1] != '\n' || !SHA256((unsigned char *)req[i], n-1, digest)) return 9;
            for (int k = 0; k < SHA256_DIGEST_LENGTH; k++) snprintf(packet+2*k, 3, "%02x", digest[k]);
            if (write(p[1], packet, 64) != 64) return 9;
        }
        close(p[1]);
        if (waitpid(child, &status, 0) != child || status != 0) return 10;
        for (int i = 0; i < job; i++)
            printf("{\"id\":\"%s\",\"jsonrpc\":\"2.0\",\"result\":true}\n", ids[i]);
        fflush(stdout);
    }
    return 0;
}
