// ASValue.cpp —— shield 值模型与 as_vm 的最小实现（重建）
//
// 真正执行脚本字节码的部分在 shield 加密模块里；dylib 只提供宿主侧运行时。
// 这里实现的是"宿主侧语义"：值模型、类型校验、native 调用分发、异步包装，
// 与样本里能被观察到的行为（类型不符报错、Array 的 kind==8、optional is absent）一致。

#include "include/ASValue.h"

namespace shield {

bool Module::validate() const
{
    if (signature.empty()) throw CompatibilityError("module signature missing");
    if (version.empty())   throw CompatibilityError("version_not_supported");
    for (const auto &f : schema) {
        if (f.name.empty()) throw LanguageFailure("record schema mismatch");
    }
    return true;
}

std::shared_ptr<Object> Module::member(const std::string &key) const
{
    auto it = members.find(key);
    if (it == members.end()) return nullptr;
    return it->second;
}

std::shared_ptr<Object> Object::makeInt(int64_t v)
{
    auto o = std::make_shared<Object>();
    o->kind = AS_KIND_INT;
    o->i = v;
    return o;
}

std::shared_ptr<Object> Object::makeReal(double v)
{
    auto o = std::make_shared<Object>();
    o->kind = AS_KIND_REAL;
    o->d = v;
    return o;
}

std::shared_ptr<Object> Object::makeString(const std::string &v)
{
    auto o = std::make_shared<Object>();
    o->kind = AS_KIND_STRING;
    o->s = v;
    return o;
}

std::shared_ptr<Object> Object::makeBytes(const std::vector<uint8_t> &v)
{
    auto o = std::make_shared<Object>();
    o->kind = AS_KIND_BYTES;
    o->bytes = v;
    return o;
}

std::shared_ptr<Object> Object::makeArray()
{
    auto o = std::make_shared<Object>();
    o->kind = AS_KIND_ARRAY;
    return o;
}

std::shared_ptr<Object> Object::makeMap()
{
    auto o = std::make_shared<Object>();
    o->kind = AS_KIND_MAP;
    return o;
}

const std::string &Object::asString() const
{
    // 样本报错串分三种：
    //   "optional is absent" → Optional 字段访问但值不存在（kind=OPTIONAL 且 present=false）
    //   "invalid"            → 类型不匹配（例如把 INT 当 STRING 取）
    //   "record schema mismatch" → record 字段校验失败
    if (kind == AS_KIND_OPTIONAL && !present) throw LanguageFailure("optional is absent");
    if (kind != AS_KIND_STRING) throw LanguageFailure("invalid");
    return s;
}

int64_t Object::asInt() const
{
    switch (kind) {
        case AS_KIND_INT:    return i;
        case AS_KIND_BOOL:   return i ? 1 : 0;
        case AS_KIND_REAL:   return (int64_t)d;
        default:             throw LanguageFailure("invalid");
    }
}

bool Object::asBool() const
{
    switch (kind) {
        case AS_KIND_BOOL:
        case AS_KIND_INT:  return i != 0;
        case AS_KIND_REAL: return d != 0;
        case AS_KIND_OPTIONAL: return present;
        default: return false;
    }
}

std::shared_ptr<Object> object_from_value(const as_value &v)
{
    switch (v.kind) {
        case AS_KIND_BOOL:   return Object::makeInt(v.u.i ? 1 : 0);
        case AS_KIND_INT:    return Object::makeInt(v.u.i);
        case AS_KIND_REAL:   return Object::makeReal(v.u.d);
        case AS_KIND_STRING: return Object::makeString(v.u.p ? (const char *)v.u.p : "");
        case AS_KIND_ARRAY:  return Object::makeArray();
        case AS_KIND_MAP:    return Object::makeMap();
        default:             return nullptr;
    }
}

as_value value_from_object(const std::shared_ptr<Object> &o)
{
    as_value v{};
    if (!o) return v;
    v.kind = o->kind;
    switch (o->kind) {
        case AS_KIND_INT:
        case AS_KIND_BOOL:   v.u.i = o->i; break;
        case AS_KIND_REAL:   v.u.d = o->d; break;
        case AS_KIND_STRING: v.u.p = (void *)o->s.c_str(); break;
        default:             v.u.p = nullptr; break;
    }
    return v;
}

std::shared_ptr<Object> runTextIntrinsic(int intrinsic,
                                         const std::vector<std::shared_ptr<Object>> &args,
                                         const std::function<void(unsigned long)> &tick)
{
    // Intrinsic 编号在 shield 模块里定义；宿主侧只做"进度回调 + 返回结果"的骨架。
    if (tick) tick(0);
    if (args.empty()) throw LanguageFailure("invalid");
    return args.front();
}

}  // namespace shield

namespace as_vm {

shield::Object execute(unsigned long entry, const Args &args)
{
    (void)entry;
    // 真机上是脚本解释器；宿主侧把参数原样折算回对象供 native 层使用。
    shield::Object out;
    out.kind = AS_KIND_ARRAY;
    for (const auto &a : args) {
        auto o = shield::object_from_value(a);
        if (o) out.array.push_back(o);
    }
    return out;
}

shield::Object startAsync(unsigned long entry, const Args &args)
{
    shield::Object out = execute(entry, args);
    out.kind = AS_KIND_OBJECT;          // 异步句柄（aishield::async::Task）
    return out;
}

}  // namespace as_vm
