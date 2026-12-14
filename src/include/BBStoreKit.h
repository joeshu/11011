// BBStoreKit.h —— StoreKit 2 收据/交易校验桥（对外 C 接口）
//
// 原样本证据（符号表）：
//   _$s8StoreKit11TransactionVMa            Transaction 类型元数据
//   _$s8StoreKit18VerificationResultOMn     VerificationResult 类型元数据
//   _$s8StoreKit11TransactionVSHAAMc        Transaction : Hashable
//   _$s8StoreKit11TransactionVSQAAMc        Transaction : Equatable
//   _$s10Foundation4DataV19base64EncodedString7options...   Data → base64
//   libswiftCore / libswiftFoundation / libswift_Concurrency 三个 Swift 库
//
// 即原版用 Swift + async/await 走 Transaction.all / currentEntitlements +
// VerificationResult 做收据校验。本工程提供两条等价实现：
//
//   ① StoreKit2Bridge.mm   —— ObjC 实现：SKPaymentQueue + appStoreReceiptURL，
//                             自解析 PKCS#7/ASN.1 收据 → JSON → 校验字段。
//                             无 Swift 依赖，Linux 交叉编译可直接产出。
//   ② StoreKitBridge.swift —— Swift 实现：Transaction.all / currentEntitlements +
//                             VerificationResult，用 @_cdecl 导出与本头文件同名的符号。
//                             需要在有 iOS Swift toolchain 的环境编译（Xcode / 带
//                             Swift 的 Theos 工具链），Makefile 里由 BB_HAS_SWIFT 控制。
//
// 两个实现导出**完全相同的符号**，链接时按 BB_HAS_SWIFT 二选一，不冲突。
#pragma once
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------- 结果码
typedef NS_ENUM(int, BBStoreKitStatus) {
    BBStoreKitStatusOK              = 0,   // 收据有效
    BBStoreKitStatusNoReceipt       = 1,   // appStoreReceiptURL 不存在/读失败
    BBStoreKitStatusMalformed       = 2,   // PKCS#7/ASN.1 解析失败
    BBStoreKitStatusNoPayload       = 3,   // 收据里没有 payload
    BBStoreKitStatusBundleMismatch  = 4,   // bundle_id 不匹配
    BBStoreKitStatusNoTransaction   = 5,   // 没有有效的 in_app 条目
    BBStoreKitStatusExpired         = 6,   // 订阅已过期
    BBStoreKitStatusNotVerified     = 7,   // JWS/Swift VerificationResult 未通过
    BBStoreKitStatusUnavailable     = 8,   // StoreKit 不可用（旧系统/越狱环境）
};

// 一条交易（对应 Swift 的 StoreKit.Transaction）
@interface BBStoreKitTransaction : NSObject
@property (nonatomic, copy)   NSString *transactionId;    // Transaction.id
@property (nonatomic, copy)   NSString *originalId;       // original_transaction_id
@property (nonatomic, copy)   NSString *productId;        // Transaction.productID
@property (nonatomic, copy)   NSString *bundleId;
@property (nonatomic, copy)   NSString *purchaseDate;     // ISO8601
@property (nonatomic, copy)   NSString *expiresDate;      // ISO8601，nil = 非订阅
@property (nonatomic, assign) long long purchaseDateMs;
@property (nonatomic, assign) long long expiresDateMs;    // 0 = 非订阅
@property (nonatomic, assign) BOOL revoked;               // cancellation_date 存在
@property (nonatomic, assign) BOOL verified;              // Swift: VerificationResult.verified
@end

// 整体校验结果
@interface BBStoreKitResult : NSObject
@property (nonatomic, assign) BBStoreKitStatus status;
@property (nonatomic, copy)   NSString *detail;                       // 人类可读原因
@property (nonatomic, copy)   NSArray<BBStoreKitTransaction *> *transactions;
@property (nonatomic, copy)   NSString *receiptHash;                  // SHA-256(receipt) hex
@property (nonatomic, copy)   NSString *rawPayloadJSON;               // 解析出的 receipt payload
@property (nonatomic, assign) BOOL verified;                          // 签名校验是否通过
@end

// ---- 收据校验（同步；Swift 实现内部用 semaphore 把 async 拉平）
// outError 可为 NULL；失败时 status != OK。
BBStoreKitResult *bb_storekit_validate_receipt(NSError **outError);

// ---- 只解析不校验（调试/取证用）
BBStoreKitResult *bb_storekit_parse_receipt(NSData *receipt, NSError **outError);

// ---- 当前有效订阅/权益列表（对应 Transaction.currentEntitlements）
NSArray<BBStoreKitTransaction *> *bb_storekit_current_entitlements(NSError **outError);

// ---- 恢复购买 / 刷新收据（对应 AppStore.sync()）
BOOL bb_storekit_sync(NSError **outError);

// ---- 是否具备 24 位 transactionId（StoreKit 2 格式，iOS 15+）
BOOL bb_storekit_transaction_id_is_v2(NSString *transactionId);

// ---- 注入 Apple 根证书（DER，即 AppleIncRootCertificate.cer 的二进制内容）
// 未注入时只做结构与字段校验；注入后启用 PKCS#7 证书链完整校验（SecTrust）。
// 返回 YES = 已装载。传 nil 清空。
BOOL bb_storekit_set_root_certificate(NSData *derCertificate);

// ---- 当前实现是哪个："objc" / "swift"
NSString *bb_storekit_impl(void);

// ---------------------------------------------------------------- StoreKit 2 原生桥
// 这四个符号由 Swift 实现（StoreKitBridge.swift，BB_HAS_SWIFT=1 时编入）：
//   bb_storekit2_available()         StoreKit 2 是否可用
//   bb_storekit2_validate_json()     Transaction.all 校验结果（JSON，malloc 分配，调用方 free）
//   bb_storekit2_entitlements_json() Transaction.currentEntitlements（同上）
//   bb_storekit2_sync()              AppStore.sync()
//
// BB_HAS_SWIFT=0 时由 StoreKit2Bridge.mm 提供 __attribute__((weak)) 的空实现，
// 保证链接不失败；此时 bb_storekit_impl() 返回 "objc"。
int   bb_storekit2_available(void);
char *bb_storekit2_validate_json(void);
char *bb_storekit2_entitlements_json(void);
int   bb_storekit2_sync(void);

#ifdef __cplusplus
}
#endif
