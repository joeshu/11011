// SysMock.h —— sysctl / proc / dlfcn / unistd / cache 接口（仅 -fsyntax-only）
#pragma once
#include "MachMock.h"
#include <stddef.h>
#include <sys/types.h>
#include <sys/time.h>

// ---- sysctl ----
#define CTL_KERN 1
#define CTL_HW   6
#define KERN_PROC      14
#define KERN_PROC_PID   1
#define KERN_OSVERSION 65
#define KERN_BOOTTIME  21
#define P_TRACED 0x00000800

struct extern_proc {
    int p_flag;
};

struct kinfo_proc {
    struct extern_proc kp_proc;
};

int sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);

// ---- dlfcn ----
#define RTLD_LAZY   0x1
#define RTLD_NOW    0x2
#define RTLD_NOLOAD 0x10
#define RTLD_GLOBAL 0x100

typedef struct {
    const char *dli_fname;
    const void *dli_fbase;
    const char *dli_sname;
    const void *dli_saddr;
} Dl_info;

void *dlopen(const char *path, int mode);
void *dlsym(void *handle, const char *symbol);
int   dlclose(void *handle);
int   dladdr(const void *addr, Dl_info *info);
char *dlerror(void);

// ---- unistd（pid_t 由 sys/types.h 提供，不重复 typedef）----
pid_t getpid(void);
unsigned int sleep(unsigned int seconds);
int unlink(const char *path);

// ---- Apple libc 扩展（Linux/Windows 上没有，Apple stdlib.h 里有）----
uint32_t arc4random(void);
uint32_t arc4random_uniform(uint32_t upper_bound);

// ---- libkern/OSCacheControl ----
void sys_icache_invalidate(void *start, size_t len);
void sys_dcache_flush(void *start, size_t len);

