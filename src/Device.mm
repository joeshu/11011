// Device.mm —— 设备指纹 native 层（重建）
//
// 样本证据（解密串 + 导入）：
//   apple_device_info 0xf20ce0，字段：hw.machine / model / os_name / os_version /
//   os_build（读 kern.osversion）/ memory_bytes / cpu_count / active_cpu_count /
//   is_simulator / uptime_seconds / boot_time_unix
//   apple_device_uptime 0xf20d40 / apple_device_boot_time 0xf20d80
//   time_now 0xf20cfb / time_now_ms 0xf20d10 / process 0xf172b6 / processName / uptime
//   导入：sysctlbyname（hw.machine / kern.osversion / kern.boottime）、NSProcessInfo

#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <unistd.h>
#import <time.h>
#import "include/BBInternal.h"

static NSString *BBSysctlString(const char *name)
{
    char buf[256] = {0};
    size_t size = sizeof(buf) - 1;
    if (sysctlbyname(name, buf, &size, NULL, 0) != 0 || size == 0) return nil;
    buf[sizeof(buf) - 1] = 0;
    return @(buf);
}

static BOOL BBSysctlInt64(const char *name, int64_t *out)
{
    int64_t v = 0;
    size_t size = sizeof(v);
    if (sysctlbyname(name, &v, &size, NULL, 0) != 0) return NO;
    if (out) *out = v;
    return YES;
}

// xnu: kern.boottime 是 struct timeval，boot_time_unix 就是它的 tv_sec
static long BBSysctlBootTime(void)
{
    struct timeval tv = {0, 0};
    size_t size = sizeof(tv);
    if (sysctlbyname("kern.boottime", &tv, &size, NULL, 0) != 0) return 0;
    return (long)tv.tv_sec;
}

static BOOL BBIsSimulator(void)
{
#if TARGET_OS_SIMULATOR
    return YES;
#else
    return NO;
#endif
}

double bb_device_uptime(void)                                   // 0xf20d40
{
    return [NSProcessInfo processInfo].systemUptime;
}

long bb_device_boot_time(void)                                  // 0xf20d80
{
    long bt = BBSysctlBootTime();
    if (bt > 0) return bt;
    // kern.boottime 在正常 iOS 设备上一定可用；如果不可用，返回 0 而不是用
    // systemUptime 近似（systemUptime 是 Mach 绝对时间，休眠不递增，与 wall-clock 不同步）。
    return 0;
}

double bb_time_now(void) { return [[NSDate date] timeIntervalSince1970]; }        // 0xf20cfb
long long bb_time_now_ms(void)                                                    // 0xf20d10
{
    return (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
}
double bb_uptime(void) { return bb_device_uptime(); }

id bb_process_info(void)                                                         // 0xf172b6
{
    NSProcessInfo *pi = [NSProcessInfo processInfo];
    NSString *path = [[NSBundle mainBundle] executablePath] ?: @"";
    return @{
        @"pid"  : @(pi.processIdentifier),
        @"name" : pi.processName ?: @"",
        @"path" : path,
    };
}

id bb_process_name(void)
{
    return [NSProcessInfo processInfo].processName ?: @"";
}

id bb_device_info(void)                                                          // 0xf20ce0
{
    NSOperatingSystemVersion v = [[NSProcessInfo processInfo] operatingSystemVersion];
    NSMutableDictionary *info = [NSMutableDictionary dictionary];

    int64_t ncpu = 0, memsize = 0, activecpu = 0;
    BBSysctlInt64("hw.ncpu", &ncpu);
    BBSysctlInt64("hw.memsize", &memsize);
    BBSysctlInt64("hw.activecpu", &activecpu);

    info[@"hw.machine"]       = BBSysctlString("hw.machine") ?: @"";
    // iOS 上没有 hw.model（那是 macOS 的）；样本的 model 字段在 iPhone 上取不到的
    // 情况下会退回到 hw.machine，这里保持同样行为。
    info[@"model"]            = BBSysctlString("hw.model") ?: info[@"hw.machine"];
    info[@"os_name"]          = @"iOS";
    info[@"os_version"]       = [NSString stringWithFormat:@"%ld.%ld.%ld",
                                 (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion];
    info[@"os_build"]         = BBSysctlString("kern.osversion") ?: @"";
    info[@"memory_bytes"]     = @(memsize);
    info[@"cpu_count"]        = @(ncpu);
    info[@"active_cpu_count"] = @(activecpu ? activecpu : ncpu);
    info[@"is_simulator"]     = @(BBIsSimulator());
    info[@"uptime_seconds"]   = @(bb_device_uptime());
    info[@"boot_time_unix"]   = @(bb_device_boot_time());

    // Apple 私有字段（原样本也用 hw.* 之外的信息做指纹，这里留占位以保持字段顺序稳定）
    info[@"phys_footprint"]   = @(0);
    return info;
}
