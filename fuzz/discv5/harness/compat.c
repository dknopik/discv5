/*
 * Compatibility shims for building on the service's Ubuntu 24.04 base-builder
 * (glibc 2.39) while producing binaries that run on Debian 12 (glibc 2.36).
 *
 * The clang runtime's prebuilt libFuzzer archive was compiled against glibc
 * 2.38 headers, which redirect strtol/sscanf/wcstol to the C23 entry points
 * __isoc23_*. Rust's prebuilt std carries weak references to the glibc 2.39
 * pidfd_* functions. Both would otherwise record GLIBC_2.38/2.39 version
 * requirements in the linked target. These wrappers forward the C23 calls to
 * the ordinary glibc entry points (the behaviour libFuzzer uses) and stub the
 * unused pidfd hooks, so the target only needs glibc <= 2.36.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

long __isoc23_strtol(const char *nptr, char **endptr, int base) {
    return strtol(nptr, endptr, base);
}
unsigned long __isoc23_strtoul(const char *nptr, char **endptr, int base) {
    return strtoul(nptr, endptr, base);
}
long long __isoc23_strtoll(const char *nptr, char **endptr, int base) {
    return strtoll(nptr, endptr, base);
}
unsigned long long __isoc23_strtoull(const char *nptr, char **endptr, int base) {
    return strtoull(nptr, endptr, base);
}
long __isoc23_strtol_l(const char *nptr, char **endptr, int base, void *locale) {
    (void)locale;
    return strtol(nptr, endptr, base);
}
unsigned long __isoc23_strtoul_l(const char *nptr, char **endptr, int base, void *locale) {
    (void)locale;
    return strtoul(nptr, endptr, base);
}
long long __isoc23_strtoll_l(const char *nptr, char **endptr, int base, void *locale) {
    (void)locale;
    return strtoll(nptr, endptr, base);
}
unsigned long long __isoc23_strtoull_l(const char *nptr, char **endptr, int base, void *locale) {
    (void)locale;
    return strtoull(nptr, endptr, base);
}
long __isoc23_wcstol(const wchar_t *nptr, wchar_t **endptr, int base) {
    return wcstol(nptr, endptr, base);
}
unsigned long __isoc23_wcstoul(const wchar_t *nptr, wchar_t **endptr, int base) {
    return wcstoul(nptr, endptr, base);
}
long long __isoc23_wcstoll(const wchar_t *nptr, wchar_t **endptr, int base) {
    return wcstoll(nptr, endptr, base);
}
unsigned long long __isoc23_wcstoull(const wchar_t *nptr, wchar_t **endptr, int base) {
    return wcstoull(nptr, endptr, base);
}
int __isoc23_vsscanf(const char *str, const char *fmt, va_list ap) {
    return vsscanf(str, fmt, ap);
}
int __isoc23_sscanf(const char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsscanf(str, fmt, ap);
    va_end(ap);
    return r;
}

/* Rust std's weak process hooks (glibc 2.39). Our targets never spawn
 * processes; return an error so std falls back if it ever calls them. */
int pidfd_getpid(int pidfd) {
    (void)pidfd;
    return -1;
}
int pidfd_spawnp(void *pidfd, const char *path, const void *file_actions,
                 const void *attrp, char *const argv[], char *const envp[]) {
    (void)pidfd;
    (void)path;
    (void)file_actions;
    (void)attrp;
    (void)argv;
    (void)envp;
    return -1;
}
