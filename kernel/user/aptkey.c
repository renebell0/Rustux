// apt-key shim for RustuxOS: implements only the `verify` subcommand used by
// apt's gpgv method. Invocation shape:
//   apt-key --quiet --readonly --keyring K [--keyring K2]... verify \
//           --status-fd N SIG [DATA]
// Real apt-key is a big shell script; here we translate straight to gpgv.
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *keyrings[64]; int nk = 0;
    const char *statusfd = NULL;
    const char *pos[8]; int np = 0;
    int verify = 0;

    for (int i = 1; i < argc; i++) {
        if (!verify) {
            if (!strcmp(argv[i], "--keyring") && i + 1 < argc) {
                if (nk < 64) keyrings[nk++] = argv[++i];
            } else if (!strcmp(argv[i], "verify")) {
                verify = 1;
            }
            /* ignore --quiet --readonly and other pre-command flags */
        } else {
            if (!strcmp(argv[i], "--status-fd") && i + 1 < argc)
                statusfd = argv[++i];
            else if (np < 8)
                pos[np++] = argv[i];
        }
    }
    if (!verify || np < 1)
        return 111;

    char *args[160]; int na = 0;
    args[na++] = "gpgv";
    args[na++] = "--ignore-time-conflict";
    args[na++] = "--homedir"; args[na++] = "/tmp";
    for (int i = 0; i < nk; i++) { args[na++] = "--keyring"; args[na++] = (char*)keyrings[i]; }
    if (statusfd) { args[na++] = "--status-fd"; args[na++] = (char*)statusfd; }
    for (int i = 0; i < np; i++) args[na++] = (char*)pos[i];
    args[na] = NULL;

    execv("/usr/bin/gpgv", args);
    execvp("gpgv", args);
    return 111;
}
