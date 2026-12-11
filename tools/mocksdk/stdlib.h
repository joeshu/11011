// stdlib.h —— 覆写系统头，补上 Apple libc 独有的 arc4random 族
// 用 include_next 继续找系统真正的 stdlib.h（clang 支持 #include_next）。
#pragma once
#include_next <stdlib.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
uint32_t arc4random(void);
uint32_t arc4random_uniform(uint32_t upper_bound);
void     arc4random_buf(void *buf, size_t nbytes);
#ifdef __cplusplus
}
#endif
