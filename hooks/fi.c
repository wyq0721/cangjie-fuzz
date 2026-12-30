// LD_PRELOAD fault injector for cjc. cjc strips LD_PRELOAD for its children, so only cjc itself is affected.
//   FI_ROOT  only paths below this directory are considered
//   FI_LOG   record every interposed call as "op<TAB>key<TAB>k"
//   FI_FAULTS  one fault per line, "op<TAB>key<TAB>k<TAB>act": hit the k-th occurrence (from 0) of op on key
//   FI_HIT   file created once a selected call was hit
//   act: E<errno> fail the call | S<signo> raise a signal after it | W<dir> after rmdir, plant a symlink to dir
//        P write only half of the data once (allowed by POSIX, so the caller must continue)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define REAL(name) ({ static __typeof__(&name) f; if (!f) f = (__typeof__(&name))dlsym(RTLD_NEXT, #name); f; })
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static struct { char id[256]; int n; } tab[2048];
static __thread int busy;

// Key = path relative to FI_ROOT, with random/hash parts removed so it is stable across runs.
static int make_key(const char* path, char* out, size_t cap)
{
    const char* root = getenv("FI_ROOT");
    if (!path || !root) return 0;
    char abs[4200];
    if (path[0] != '/') {
        if (syscall(SYS_getcwd, abs, 2048) < 0) return 0;
        strcat(abs, "/"); strncat(abs, path, 2000); path = abs;
    }
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0 || path[rl] != '/') return 0;
    path += rl + 1;
    size_t o = 0;
    while (*path && o + 2 < cap) {
        if (!strncmp(path, "cangjie-tmp-", 12)) {
            memcpy(out + o, "cangjie-tmp", 11 < cap - o ? 11 : 0); o += 11;
            while (*path && *path != '/') path++;
            continue;
        }
        size_t d = strspn(path, "0123456789");
        if (d >= 10) { out[o++] = 'H'; path += d; continue; }
        out[o++] = (*path == '\n' || *path == '\t') ? '?' : *path; path++;
    }
    out[o] = 0;
    return 1;
}

// Returns the action if this call is the selected one.
static const char* hit(const char* op, const char* path)
{
    char key[200], id[256];
    if (busy || !make_key(path, key, sizeof key)) return NULL;
    snprintf(id, sizeof id, "%s\t%s", op, key);
    pthread_mutex_lock(&mu);
    int i = 0, k = 0;
    while (i < 2048 && tab[i].id[0] && strcmp(tab[i].id, id)) i++;
    if (i < 2048) { strcpy(tab[i].id, id); k = tab[i].n++; }
    pthread_mutex_unlock(&mu);
    const char* log = getenv("FI_LOG");
    if (log) {
        char line[300]; int n = snprintf(line, sizeof line, "%s\t%d\n", id, k);
        int fd = (int)syscall(SYS_openat, AT_FDCWD, log, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (fd >= 0) { syscall(SYS_write, fd, line, n); syscall(SYS_close, fd); }
    }
    static __thread char act[4200];
    const char* f = getenv("FI_FAULTS");
    size_t il = strlen(id);
    for (; f && *f; f = strchr(f, '\n') ? strchr(f, '\n') + 1 : NULL) {
        if (strncmp(f, id, il) || f[il] != '\t') continue;
        int want = atoi(f + il + 1);
        const char* t = strchr(f + il + 1, '\t');
        if (!t) continue;
        size_t n = strcspn(t + 1, "\n");
        // A full disk stays full: write errors persist on that file from the k-th write on.
        if (n >= sizeof act || (k != want && !(k > want && t[1] == 'E' && !strcmp(op, "write")))) continue;
        memcpy(act, t + 1, n); act[n] = 0;
        goto found;
    }
    return NULL;
found:;
    const char* mark = getenv("FI_HIT"); // proof for the runner that the fault really happened
    if (mark) { int fd = (int)syscall(SYS_openat, AT_FDCWD, mark, O_WRONLY | O_CREAT, 0644); if (fd >= 0) syscall(SYS_close, fd); }
    return act;
}
#define FAIL_IF(a, ret) do { if ((a) && (a)[0] == 'E') { errno = atoi((a) + 1); return ret; } } while (0)
static void after(const char* a) { if (a && a[0] == 'S') { int e = errno; raise(atoi(a + 1)); errno = e; } }

static const char* fdpath(int fd, char* b, size_t n)
{
    char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    ssize_t r = syscall(SYS_readlinkat, AT_FDCWD, p, b, n - 1);
    if (r <= 0) return NULL;
    b[r] = 0; return b;
}
ssize_t write(int fd, const void* b, size_t n)
{
    char p[2048]; const char* a = fd > 2 ? hit("write", fdpath(fd, p, sizeof p)) : NULL;
    FAIL_IF(a, -1); if (a && a[0] == 'P' && n > 1) n /= 2;
    ssize_t r = REAL(write)(fd, b, n); after(a); return r;
}
ssize_t writev(int fd, const struct iovec* v, int c)
{
    char p[2048]; const char* a = fd > 2 ? hit("write", fdpath(fd, p, sizeof p)) : NULL;
    FAIL_IF(a, -1); if (a && a[0] == 'P' && c > 1 && v[0].iov_len) c = 1;
    ssize_t r = REAL(writev)(fd, v, c); after(a); return r;
}
#define OPEN_BODY(real) \
    mode_t m = 0; if (fl & (O_CREAT | O_TMPFILE)) { va_list v; va_start(v, fl); m = va_arg(v, mode_t); va_end(v); } \
    const char* a = hit((fl & O_ACCMODE) == O_RDONLY ? "open_r" : "open_w", p); \
    FAIL_IF(a, -1); int r = REAL(real)(p, fl, m); after(a); return r;
int open(const char* p, int fl, ...) { OPEN_BODY(open) }
int open64(const char* p, int fl, ...) { OPEN_BODY(open64) }
#define FOPEN_BODY(real) \
    const char* a = hit(m[0] == 'r' && !strchr(m, '+') ? "open_r" : "open_w", p); \
    FAIL_IF(a, NULL); FILE* r = REAL(real)(p, m); after(a); return r;
FILE* fopen(const char* p, const char* m) { FOPEN_BODY(fopen) }
FILE* fopen64(const char* p, const char* m) { FOPEN_BODY(fopen64) }
int mkdir(const char* p, mode_t m) { const char* a = hit("mkdir", p); FAIL_IF(a, -1); int r = REAL(mkdir)(p, m); after(a); return r; }
int unlink(const char* p) { const char* a = hit("unlink", p); FAIL_IF(a, -1); int r = REAL(unlink)(p); after(a); return r; }
int rename(const char* p, const char* q) { const char* a = hit("rename", q); FAIL_IF(a, -1); int r = REAL(rename)(p, q); after(a); return r; }
int rmdir(const char* p)
{
    const char* a = hit("rmdir", p); FAIL_IF(a, -1);
    int r = REAL(rmdir)(p);
    if (r == 0 && a && a[0] == 'W') { if (symlink(a + 1, p)) {} }
    after(a); return r;
}
// The key of a spawn is the tool name; the root check is bypassed by faking a path below FI_ROOT.
static const char* hit_spawn(const char* p)
{
    char q[4200]; const char* b = strrchr(p, '/');
    snprintf(q, sizeof q, "%s/tool:%s", getenv("FI_ROOT") ? getenv("FI_ROOT") : "", b ? b + 1 : p);
    return hit("spawn", q);
}
int posix_spawn(pid_t* pid, const char* p, const posix_spawn_file_actions_t* f, const posix_spawnattr_t* t, char* const v[], char* const e[])
{
    const char* a = hit_spawn(p); if (a && a[0] == 'E') return atoi(a + 1);
    int r = REAL(posix_spawn)(pid, p, f, t, v, e); after(a); return r;
}
int posix_spawnp(pid_t* pid, const char* p, const posix_spawn_file_actions_t* f, const posix_spawnattr_t* t, char* const v[], char* const e[])
{
    const char* a = hit_spawn(p); if (a && a[0] == 'E') return atoi(a + 1);
    int r = REAL(posix_spawnp)(pid, p, f, t, v, e); after(a); return r;
}
