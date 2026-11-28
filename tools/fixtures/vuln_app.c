/* INTENTIONALLY UNSAFE TEST FIXTURE. Dummy credential; never deploy or run. */
#include <stdio.h>
#include <string.h>

const char *admin_password = "SuperSecret123";

int main(int argc, char **argv)
{
    char name[16];

    if (argc != 3) {
        fprintf(stderr, "usage: vuln_app NAME PASSWORD\n");
        return 2;
    }
    strcpy(name, argv[1]);
    puts(name);
    if (strcmp(argv[2], admin_password) != 0) {
        fputs("access denied\n", stderr);
        return 1;
    }
    puts("dummy admin access granted");
    return 0;
}
