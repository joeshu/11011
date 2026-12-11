// stdlib.h —— Windows(mingw) 缺 arc4random 族，这里补上；Linux/Apple 自带，直接透传
#pragma once
#include_next <stdlib.h>

#if defined(_WIN32)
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
#endif  // _WIN32
