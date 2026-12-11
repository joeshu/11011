// ZlibMock.h —— libz 接口（仅 -fsyntax-only）
#pragma once
#include "MockIOS.h"

typedef unsigned char Bytef;
typedef unsigned int  uInt;
typedef unsigned long uLong;
typedef void *voidpf;

typedef struct z_stream_s {
    Bytef *next_in;
    uInt   avail_in;
    uLong  total_in;
    Bytef *next_out;
    uInt   avail_out;
    uLong  total_out;
    char  *msg;
    void  *state;
    void *(*zalloc)(voidpf, uInt, uInt);
    void  (*zfree)(voidpf, voidpf);
    voidpf opaque;
    int    data_type;
    uLong  adler;
    uLong  reserved;
} z_stream;

#define Z_NO_FLUSH      0
#define Z_SYNC_FLUSH    2
#define Z_FINISH        4
#define Z_OK            0
#define Z_STREAM_END    1
#define Z_NEED_DICT     2
#define Z_ERRNO        (-1)
#define Z_STREAM_ERROR (-2)
#define Z_DATA_ERROR   (-3)
#define Z_MEM_ERROR    (-4)
#define Z_BUF_ERROR    (-5)
#define Z_VERSION_ERROR (-6)

int inflateInit2_(z_stream *strm, int windowBits, const char *version, int stream_size);
int inflate(z_stream *strm, int flush);
int inflateEnd(z_stream *strm);
int inflateReset2(z_stream *strm, int windowBits);
const char *zlibVersion(void);

#define inflateInit2(strm, windowBits) \
    inflateInit2_((strm), (windowBits), zlibVersion(), (int)sizeof(z_stream))
