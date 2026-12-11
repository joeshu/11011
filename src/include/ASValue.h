// ASValue.h —— shield 值模型 / as_vm 脚本 VM 的对外声明（重建）
//
// 样本证据（__TEXT,__const 里的明文 C++ 类型名 + 解密串）：
//   as_vm::execute(unsigned long, std::vector<as_value> const&)
//   as_vm::startAsync(unsigned long, std::vector<as_value> const&)
//   N12_GLOBAL__N_18AsyncRun4stepEv       异步执行状态机
//   N12_GLOBAL__N_112AwaitFailureE        await 失败包装
//   shield::Module / Type / Object / Record / Bytes / Array / Map / Intrinsic
//   shield::validate(Module const&) / shield::runTextIntrinsic(Intrinsic, ...)
//   报错串：record schema mismatch / optional is absent / array<> / optional<>
//           /string/ / map::at:  key not found / overflow / invalid
//
// as_value 的 ABI：ObjC 层方法编码是 `r^{as_value=}`，ivar `_shieldValue` 是**指针**
// （ASShieldObject instanceSize=16 = isa(8) + ptr(8)），所以 as_value 必须是 16 字节
// 平凡可拷贝的 POD，定义如下。
#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <stdexcept>
#include <unordered_map>

// ---------------------------------------------------------------- POD 值（16 字节）

enum as_kind : uint32_t {
    AS_KIND_INVALID  = 0,
    AS_KIND_BOOL     = 1,
    AS_KIND_INT      = 2,
    AS_KIND_REAL     = 3,
    AS_KIND_BYTES    = 4,
    AS_KIND_STRING   = 5,
    AS_KIND_OBJECT   = 6,
    AS_KIND_RECORD   = 7,
    AS_KIND_ARRAY    = 8,     // 0xbf0d30: ldr w8,[x21,#0x18]; cmp w8,#8
    AS_KIND_MAP      = 9,
    AS_KIND_OPTIONAL = 10,    // optional is absent
};

struct as_value {
    uint32_t kind;            // as_kind
    uint32_t flags;           // 0 = 拥有堆内存，1 = 借用
    union {
        int64_t  i;
        double   d;
        void    *p;           // string/bytes/array/map 的句柄
    } u;
};

static_assert(sizeof(as_value) == 16,
              "as_value 必须是 16 字节 POD（与 objc 编码 r^{as_value=} 对齐）");

// ---------------------------------------------------------------- shield 值模型

namespace shield {

using Kind = as_kind;

struct Type {
    Kind kind = AS_KIND_INVALID;
    std::string name;
};

struct RecordField {
    std::string name;
    Type type;
};

struct Object;

struct Module {
    std::string name;
    std::string version;
    std::string signature;                 // 校验用，失败抛 CompatibilityError
    std::vector<RecordField> schema;
    std::unordered_map<std::string, std::shared_ptr<Object>> members;

    bool validate() const;                 // shield::validate(Module const&)
    std::shared_ptr<Object> member(const std::string &key) const;
};

struct Object {
    Kind kind = AS_KIND_INVALID;
    int64_t i = 0;
    double  d = 0;
    bool    present = false;               // Optional
    std::string s;
    std::vector<uint8_t> bytes;
    std::vector<std::shared_ptr<Object>> array;
    std::unordered_map<std::string, std::shared_ptr<Object>> map;

    static std::shared_ptr<Object> makeInt(int64_t v);
    static std::shared_ptr<Object> makeReal(double v);
    static std::shared_ptr<Object> makeString(const std::string &v);
    static std::shared_ptr<Object> makeBytes(const std::vector<uint8_t> &v);
    static std::shared_ptr<Object> makeArray();
    static std::shared_ptr<Object> makeMap();

    const std::string &asString() const;   // 类型不符 → LanguageFailure
    int64_t asInt() const;
    bool    asBool() const;
};

struct LanguageFailure : std::runtime_error {
    explicit LanguageFailure(const std::string &w) : std::runtime_error(w) {}
};
struct CompatibilityError : std::runtime_error {
    explicit CompatibilityError(const std::string &w) : std::runtime_error(w) {}
};

// as_value ↔ Object
std::shared_ptr<Object> object_from_value(const as_value &v);
as_value                value_from_object(const std::shared_ptr<Object> &o);

}  // namespace shield

// ---------------------------------------------------------------- 脚本 VM

namespace as_vm {

using Args = std::vector<as_value>;

// 对应 as_vm::execute(unsigned long, vector<as_value> const&)
shield::Object execute(unsigned long entry, const Args &args);

// 对应 as_vm::startAsync(...)：返回 async 句柄（shield::Object，kind=OBJECT）
shield::Object startAsync(unsigned long entry, const Args &args);

}  // namespace as_vm

namespace shield {
// native 函数表调用（NativeAPI.mm 实现）
std::shared_ptr<Object> invoke(const std::string &name, const std::vector<std::shared_ptr<Object>> &args);
// 文本内建：shield::runTextIntrinsic
std::shared_ptr<Object> runTextIntrinsic(int intrinsic, const std::vector<std::shared_ptr<Object>> &args,
                                         const std::function<void(unsigned long)> &tick);
}
