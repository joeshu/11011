// StoreKitBridge.swift —— StoreKit 2 精确实现（Swift / async-await）
//
// 编译条件：BB_HAS_SWIFT=1 且工具链能 import StoreKit（需要带 Swift module 的 iOS SDK）。
// 打开后 Makefile 会把本文件加进 target，并通过 -D 让 StoreKit2Bridge.mm 走 Swift 分支。
//
// 设计：跨语言边界**只传 JSON 字符串**（malloc 分配，调用方 free），
// 避免 ObjC 类与 Swift 结构体互相桥接带来的 ABI 麻烦。
//
// 对应原版符号：
//   _$s8StoreKit11TransactionVMa / _$s8StoreKit18VerificationResultOMn
//   _$s8StoreKit11TransactionVSHAAMc (Hashable) / VSQAAMc (Equatable)
//   libswift_Concurrency（async/await）

import Foundation
import StoreKit

// MARK: - 跨语言辅助

/// 把 Swift 字典编码成 JSON 并 malloc 成 C 字符串（调用方负责 free）
private func jsonCString(_ obj: [String: Any]) -> UnsafeMutablePointer<CChar>? {
    guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []) else {
        return nil
    }
    let n = data.count
    guard let buf = malloc(n + 1)?.assumingMemoryBound(to: CChar.self) else { return nil }
    data.withUnsafeBytes { raw in
        if let base = raw.baseAddress {
            memcpy(buf, base, n)
        }
    }
    buf[n] = 0
    return buf
}

/// 交易 → 与 BBStoreKitTransaction 字段一一对应的字典
@available(iOS 15.0, *)
private func encode(_ t: StoreKit.Transaction, verified: Bool, revoked: Bool) -> [String: Any] {
    var d: [String: Any] = [
        "transaction_id": String(t.id),
        "original_id": String(t.originalID),
        "product_id": t.productID,
        "bundle_id": t.bundleID,
        "purchase_date": ISO8601DateFormatter().string(from: t.purchaseDate),
        "purchase_ms": Int(t.purchaseDate.timeIntervalSince1970 * 1000),
        "revoked": (t.revocationDate != nil) || revoked,
        "verified": verified,
    ]
    if let exp = t.expirationDate {
        d["expires_date"] = ISO8601DateFormatter().string(from: exp)
        d["expires_ms"] = Int(exp.timeIntervalSince1970 * 1000)
    } else {
        d["expires_ms"] = 0
    }
    return d
}

// MARK: - 导出符号

/// StoreKit 2 是否可用（iOS 15+ 且 StoreKit 能加载）
@_cdecl("bb_storekit2_available")
public func bb_storekit2_available() -> Int32 {
    if #available(iOS 15.0, *) { return 1 }
    return 0
}

/// 校验当前 bundle 的收据；返回 JSON：
///   {"ok":1,"verified":1,"tx":[{...}],"detail":"..."} 或 {"ok":0,"detail":"..."}
@_cdecl("bb_storekit2_validate_json")
public func bb_storekit2_validate_json() -> UnsafeMutablePointer<CChar>? {
    guard #available(iOS 15.0, *) else {
        return jsonCString(["ok": 0, "detail": "StoreKit 2 需要 iOS 15 以上"])
    }

    // VerificationResult<Transaction> 的 all / currentEntitlements
    var collected: [[String: Any]] = []
    var allVerified = true
    var verifyFailures = 0
    var revocations = 0

    let sem = DispatchSemaphore(value: 0)

    Task {
        defer { sem.signal() }
        do {
            for await result in StoreKit.Transaction.all {
                switch result {
                case .verified(let t):
                    revocations += (t.revocationDate != nil) ? 1 : 0
                    collected.append(encode(t, verified: true, revoked: false))
                case .unverified(let t, let err):
                    allVerified = false
                    verifyFailures += 1
                    collected.append(encode(t, verified: false, revoked: false)
                                     .merging(["error": String(describing: err)]) { a, _ in a })
                }
            }
        }
    }
    // Transaction.all 是有限序列，等它跑完
    _ = sem.wait(timeout: .now() + 12.0)

    let nowMs = Int(Date().timeIntervalSince1970 * 1000)
    var validCount = 0
    for d in collected {
        if (d["revoked"] as? Bool) == true { continue }
        let exp = (d["expires_ms"] as? Int) ?? 0
        let ver = (d["verified"] as? Bool) ?? false
        if !ver { continue }
        if exp > 0 && exp <= nowMs { continue }
        validCount += 1
    }

    let detail: String
    if collected.isEmpty {
        detail = "StoreKit 2 没有返回任何交易"
    } else if verifyFailures > 0 {
        detail = "有 \(verifyFailures) 条交易未通过 VerificationResult.verified"
    } else if validCount == 0 {
        detail = "\(collected.count) 条交易均不可用（已过期或已退款）"
    } else {
        detail = "有效交易 \(validCount) 条"
    }

    return jsonCString([
        "ok": validCount > 0 ? 1 : 0,
        "verified": allVerified ? 1 : 0,
        "tx": collected,
        "detail": detail,
        "impl": "swift",
    ])
}

/// 当前权益（Transaction.currentEntitlements）
@_cdecl("bb_storekit2_entitlements_json")
public func bb_storekit2_entitlements_json() -> UnsafeMutablePointer<CChar>? {
    guard #available(iOS 15.0, *) else {
        return jsonCString(["ok": 0, "detail": "StoreKit 2 需要 iOS 15 以上"])
    }

    var list: [[String: Any]] = []
    let sem = DispatchSemaphore(value: 0)

    Task {
        defer { sem.signal() }
        for await result in StoreKit.Transaction.currentEntitlements {
            if case .verified(let t) = result {
                if t.revocationDate != nil { continue }
                if let exp = t.expirationDate, exp <= Date() { continue }
                list.append(encode(t, verified: true, revoked: false))
            }
        }
    }
    _ = sem.wait(timeout: .now() + 12.0)

    return jsonCString([
        "ok": list.isEmpty ? 0 : 1,
        "tx": list,
        "detail": "currentEntitlements \(list.count) 条",
        "impl": "swift",
    ])
}

/// AppStore.sync()（恢复购买）；返回 1 成功 / 0 失败
@_cdecl("bb_storekit2_sync")
public func bb_storekit2_sync() -> Int32 {
    guard #available(iOS 15.0, *) else { return 0 }
    var ok: Int32 = 0
    let sem = DispatchSemaphore(value: 0)
    Task {
        defer { sem.signal() }
        do {
            try await AppStore.sync()
            ok = 1
        } catch {
            ok = 0
        }
    }
    _ = sem.wait(timeout: .now() + 30.0)
    return ok
}
