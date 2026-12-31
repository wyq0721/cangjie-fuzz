// LD_PRELOAD crash reporter for cjc, which is stripped and hides crashes behind its own signal handlers.
// Writes to CR_OUT: "S <signal> <fault address>" or "X <exception type>" (the last C++ throw), then one line per frame,
// "<module> <offset>". Offsets of the main program are printed relative to its load address.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static char out[1024];
static __thread int busy;
static int (*real_sigaction)(int, const struct sigaction*, struct sigaction*);
static int fatal(int s) { return s == SIGSEGV || s == SIGBUS || s == SIGILL || s == SIGFPE || s == SIGABRT; }

static void report(const char* head)
{
    void* f[96]; char b[8192]; int n = backtrace(f, 96), o = snprintf(b, sizeof b, "%s\n", head);
    for (int i = 0; i < n && o < (int)sizeof b - 200; i++) {
        Dl_info d;
        if (!dladdr(f[i], &d) || !d.dli_fname) { o += snprintf(b + o, sizeof b - o, "? 0\n"); continue; }
        const char* m = strrchr(d.dli_fname, '/');
        o += snprintf(b + o, sizeof b - o, "%.60s %lx\n", m ? m + 1 : d.dli_fname, (unsigned long)((char*)f[i] - (char*)d.dli_fbase));
    }
    int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { if (write(fd, b, o)) {} close(fd); }
}
static void on_crash(int s, siginfo_t* i, void* c)
{
    (void)c;
    if (!busy) { busy = 1; char h[80]; snprintf(h, sizeof h, "S %d %lx", s, s == SIGABRT ? 0UL : (unsigned long)i->si_addr); report(h); }
    _exit(128 + s);
}
__attribute__((constructor)) static void init(void)
{
    const char* p = getenv("CR_OUT");
    real_sigaction = (int (*)(int, const struct sigaction*, struct sigaction*))dlsym(RTLD_NEXT, "sigaction");
    if (!p) return;
    snprintf(out, sizeof out, "%s", p);
    const char* lim = getenv("CR_LIMITS"); // "<address space MiB> <CPU seconds>"
    unsigned long mb, cpu;
    if (lim && sscanf(lim, "%lu %lu", &mb, &cpu) == 2) {
        struct rlimit m = {mb << 20, mb << 20}, t = {cpu, cpu + 2};
        setrlimit(RLIMIT_AS, &m); setrlimit(RLIMIT_CPU, &t);
    }
    void* w[2]; backtrace(w, 2); // load the unwinder now, not inside the handler
    static char stack[1 << 17]; stack_t ss = {.ss_sp = stack, .ss_size = sizeof stack}; sigaltstack(&ss, NULL);
    struct sigaction a; memset(&a, 0, sizeof a); a.sa_sigaction = on_crash; a.sa_flags = SA_SIGINFO | SA_ONSTACK;
    int s[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT};
    for (int i = 0; i < 5; i++) real_sigaction(s[i], &a, NULL);
}
int sigaction(int s, const struct sigaction* a, struct sigaction* o)
{
    if (!real_sigaction) init();
    if (out[0] && a && fatal(s)) { if (o) memset(o, 0, sizeof *o); return 0; }
    return real_sigaction(s, a, o);
}
sighandler_t signal(int s, sighandler_t h)
{
    if (out[0] && fatal(s)) return SIG_DFL;
    static sighandler_t (*real)(int, sighandler_t);
    if (!real) real = (sighandler_t (*)(int, sighandler_t))dlsym(RTLD_NEXT, "signal");
    return real(s, h);
}
// An uncaught exception ends in cjc's own handler, too late to see where it came from.
void __cxa_throw(void* e, void* type, void (*dtor)(void*))
{
    static void (*real)(void*, void*, void (*)(void*));
    if (!real) real = (void (*)(void*, void*, void (*)(void*)))dlsym(RTLD_NEXT, "__cxa_throw");
    if (out[0] && !busy) { busy = 1; char h[200]; snprintf(h, sizeof h, "X %.180s", ((const char**)type)[1]); report(h); busy = 0; }
    real(e, type, dtor);
    __builtin_unreachable();
}
