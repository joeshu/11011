// FS.mm —— 文件系统 native 层（重建）
//
// 样本证据（解密串 0xf1729f..0xf28a60）：
//   apple_fs_list / mkdir / create_file / read / write / append / copy / move /
//   remove / home / exists / temp / is_file / is_directory / stat / group
//   错误串："filesystem failure"、"filesystem Objective-C exception"
//   原子写临时名：".as-fs-%08x%08x.tmp"
//   stat 字段："type" / "size"，类型值 "directory" / "symlink"
//   group 走 containerURLForSecurityApplicationGroupIdentifier:

#import <Foundation/Foundation.h>
#include <stdlib.h>
#import "include/BBInternal.h"

static NSError *BBFSError(NSString *what, NSString *path)
{
    return [NSError errorWithDomain:@"AIShield"
                               code:-1
                           userInfo:@{ NSLocalizedDescriptionKey : what,
                                       @"path" : path ?: @"" }];
}

static NSString *BBTmpName(void)
{
    uint32_t a = arc4random(), b = arc4random();
    return [NSString stringWithFormat:@".as-fs-%08x%08x.tmp", a, b];
}

id bb_fs_home(void) { return NSHomeDirectory(); }
id bb_fs_temp(void) { return NSTemporaryDirectory(); }

id bb_fs_list(NSString *path)
{
    NSError *e = nil;
    NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:&e];
    return items ?: @[];
}

BOOL bb_fs_exists(NSString *path)
{
    return [[NSFileManager defaultManager] fileExistsAtPath:path];
}

BOOL bb_fs_is_file(NSString *path)
{
    BOOL dir = NO;
    BOOL ok = [[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&dir];
    return ok && !dir;
}

BOOL bb_fs_is_directory(NSString *path)
{
    BOOL dir = NO;
    BOOL ok = [[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&dir];
    return ok && dir;
}

id bb_fs_stat(NSString *path)
{
    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:NULL];
    if (attrs == nil) return nil;
    NSString *type = attrs[NSFileType];
    NSString *kind = @"file";
    if ([type isEqualToString:NSFileTypeDirectory]) kind = @"directory";
    else if ([type isEqualToString:NSFileTypeSymbolicLink]) kind = @"symlink";
    return @{ @"type" : kind, @"size" : @([attrs[NSFileSize] longLongValue]) };
}

BOOL bb_fs_mkdir(NSString *path, BOOL recursive)
{
    return [[NSFileManager defaultManager] createDirectoryAtPath:path
                                     withIntermediateDirectories:recursive
                                                      attributes:nil
                                                           error:NULL];
}

BOOL bb_fs_create_file(NSString *path, BOOL overwrite)
{
    if (!overwrite && bb_fs_exists(path)) return NO;
    return [[NSFileManager defaultManager] createFileAtPath:path contents:[NSData data] attributes:nil];
}

id bb_fs_read(NSString *path, long offset, long length)
{
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (fh == nil) return nil;
    @try {
        if (offset > 0) [fh seekToFileOffset:(unsigned long long)offset];
        NSData *d = (length < 0) ? [fh readDataToEndOfFile] : [fh readDataOfLength:(NSUInteger)length];
        [fh closeFile];
        return d;
    } @catch (NSException *ex) {
        // 样本串："filesystem Objective-C exception"
        NSLog(@"[BBTweak] filesystem Objective-C exception: %@", ex);
        return nil;
    }
}

// 原子写：先写 .as-fs-XXXXXXXXXXXXXXXX.tmp，再 rename
static BOOL BBFSAtomicWrite(NSString *path, NSData *data, BOOL append)
{
    NSString *dir = [path stringByDeletingLastPathComponent];
    NSString *tmp = [dir stringByAppendingPathComponent:BBTmpName()];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableData *buf = [NSMutableData data];
    if (append) {
        NSData *old = [NSData dataWithContentsOfFile:path];
        if (old) [buf appendData:old];
    }
    if (data) [buf appendData:data];
    if (![buf writeToFile:tmp atomically:NO]) {
        NSLog(@"[BBTweak] filesystem failure: %@", BBFSError(@"write failed", path));
        return NO;
    }
    [fm removeItemAtPath:path error:NULL];
    return [fm moveItemAtPath:tmp toPath:path error:NULL];
}

BOOL bb_fs_write(NSString *path, NSData *data, long offset)
{
    if (offset > 0) {
        NSFileHandle *fh = [NSFileHandle fileHandleForUpdatingAtPath:path];
        if (fh == nil) return NO;
        @try {
            [fh seekToFileOffset:(unsigned long long)offset];
            [fh writeData:data];
            [fh closeFile];
            return YES;
        } @catch (NSException *ex) {
            NSLog(@"[BBTweak] filesystem Objective-C exception: %@", ex);
            return NO;
        }
    }
    return BBFSAtomicWrite(path, data, NO);
}

BOOL bb_fs_append(NSString *path, NSData *data)
{
    return BBFSAtomicWrite(path, data, YES);
}

BOOL bb_fs_copy(NSString *src, NSString *dst, BOOL overwrite)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    if (bb_fs_exists(dst)) {
        if (!overwrite) return NO;
        [fm removeItemAtPath:dst error:NULL];
    }
    return [fm copyItemAtPath:src toPath:dst error:NULL];
}

BOOL bb_fs_move(NSString *src, NSString *dst)
{
    return [[NSFileManager defaultManager] moveItemAtPath:src toPath:dst error:NULL];
}

BOOL bb_fs_remove(NSString *path)
{
    return [[NSFileManager defaultManager] removeItemAtPath:path error:NULL];
}

id bb_fs_group(NSString *groupContainerId)
{
    NSURL *u = [[NSFileManager defaultManager]
                containerURLForSecurityApplicationGroupIdentifier:groupContainerId];
    return u.path;
}
