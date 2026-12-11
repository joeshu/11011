// Plist.mm —— Preferences plist native 层（重建）
//
// 样本证据（解密串 0xf17310..0xf1768b）：
//   apple_plist_open / apple_plist_contains / apple_plist_remove
//   apple_plist_get_ / apple_plist_set_
//   路径片段："Library/Preferences"、".plist"
//   类型串："string" / "bool" / "bytes"
//   导入：NSPropertyListSerialization、NSFileManager、NSHomeDirectory

#import <Foundation/Foundation.h>
#import "include/BBInternal.h"

static NSMutableDictionary<NSString *, NSMutableDictionary *> *gPlistCache;

static NSString *BBPreferencesPath(NSString *name)
{
    NSString *file = [name hasSuffix:@".plist"] ? name : [name stringByAppendingString:@".plist"];
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Preferences"];
    return [dir stringByAppendingPathComponent:file];
}

id bb_plist_open(NSString *name, BOOL writable)
{
    if (name.length == 0) return nil;
    if (gPlistCache == nil) gPlistCache = [NSMutableDictionary dictionary];

    NSString *path = BBPreferencesPath(name);
    NSMutableDictionary *plist = gPlistCache[path];
    if (plist == nil) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        plist = [NSMutableDictionary dictionary];
        if (data.length) {
            id obj = [NSPropertyListSerialization propertyListWithData:data
                                                              options:NSPropertyListMutableContainers
                                                               format:NULL
                                                                error:NULL];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                plist = [obj mutableCopy];
            }
        }
        gPlistCache[path] = plist;
    }
    return @{ @"path" : path, @"plist" : plist, @"writable" : @(writable) };
}

static NSMutableDictionary *BBPlistDict(id handle)
{
    if (![handle isKindOfClass:[NSDictionary class]]) return nil;
    id d = ((NSDictionary *)handle)[@"plist"];
    return [d isKindOfClass:[NSMutableDictionary class]] ? d : nil;
}

BOOL bb_plist_flush(id handle)
{
    if (![handle isKindOfClass:[NSDictionary class]]) return NO;
    if (![((NSDictionary *)handle)[@"writable"] boolValue]) return NO;

    NSMutableDictionary *d = BBPlistDict(handle);
    if (d == nil) return NO;

    NSString *path = ((NSDictionary *)handle)[@"path"];
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:d
                                                             format:NSPropertyListXMLFormat_v1_0
                                                            options:0
                                                              error:NULL];
    if (data == nil) return NO;

    NSString *dir = [path stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                             withIntermediateDirectories:YES
                                              attributes:nil
                                                   error:NULL];
    return [data writeToFile:path atomically:YES];
}

BOOL bb_plist_contains(id handle, NSString *key)
{
    return key != nil && BBPlistDict(handle)[key] != nil;
}

BOOL bb_plist_remove(id handle, NSString *key)
{
    NSMutableDictionary *d = BBPlistDict(handle);
    if (d == nil || key == nil || d[key] == nil) return NO;
    [d removeObjectForKey:key];
    return bb_plist_flush(handle);
}

// type: 0=string 1=bool 2=bytes（对应解密串 string / bool / bytes）
id bb_plist_get(id handle, NSString *key, int type)
{
    id v = BBPlistDict(handle)[key];
    if (v == nil) return nil;
    switch (type) {
        case 0: return [v description];
        case 1: return @([v boolValue]);
        case 2:
            if ([v isKindOfClass:[NSData class]]) return v;
            if ([v isKindOfClass:[NSString class]]) return [v dataUsingEncoding:NSUTF8StringEncoding];
            return nil;
        default: return v;
    }
}

BOOL bb_plist_set(id handle, NSString *key, id value)
{
    NSMutableDictionary *d = BBPlistDict(handle);
    if (d == nil || key == nil) return NO;
    if (value == nil || value == [NSNull null]) [d removeObjectForKey:key];
    else d[key] = value;
    return bb_plist_flush(handle);
}
