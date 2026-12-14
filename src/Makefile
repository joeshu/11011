# BBTweak 2.2.1 重建源码 —— Theos 工程
#
# 文件类型规则（踩过的坑）：
#   只要文件里出现 ObjC 语法（@interface/@implementation/@autoreleasepool/@"..."）
#   就**必须**是 .mm；写成 .cpp 会让 clang 直接报错。
#   纯 C++（值模型 / 宏）才是 .cpp/.h。
#
# 编译选项分层（重要）：
#   _CFLAGS     → 所有文件（不能放 -std=c++17，否则 .m/.xm 会报 invalid std）
#   _CCFLAGS    → .c/.cc/.cpp
#   _OBJCFLAGS  → .m/.mm（Logos 生成的 .mm 也算这里）

ARCHS = arm64
TARGET = iphone:15.6
INSTALL_TARGET_PROCESSES = SpringBoard

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = BBTweak

BBTweak_FILES = Tweak.xm \
                ShieldRuntime.mm \
                ASShield.mm \
                AppRules.mm \
                Activation.mm \
                TokenReset.mm \
                Http.mm \
                ShieldCrypto.mm \
                Keychain.mm \
                Plist.mm \
                FS.mm \
                Device.mm \
                HookEngine.mm \
                NativeAPI.mm \
                Async.mm \
                StoreKit2Bridge.mm \
                ConfigUI.mm \
                XPCBridge.mm \
                ASValue.cpp

# ------------------------------------------------------------------ Swift 桥（可选）
# 原版有 Swift 层（libswiftCore / libswiftFoundation / libswift_Concurrency，
# StoreKit.Transaction / VerificationResult），用 StoreKit 2 的 async API 校验收据。
#
# 默认关闭：Theos 在 Linux 上用的 theos/sdks iPhoneOS SDK 不含 Swift module，
# 也没有 swiftc，交叉编译 Swift 到 iOS 会失败。
# 打开条件：工具链里有 swiftc 且 SDK 带 StoreKit.swiftmodule，然后
#     make package BB_HAS_SWIFT=1
# 打开后 StoreKitBridge.swift 导出 bb_storekit2_* 符号，
# StoreKit2Bridge.mm 里 #if BB_HAS_SWIFT 的分支生效，ObjC 实现自动降为兜底。
#
BB_HAS_SWIFT ?= 0

BBTweak_CFLAGS     = -Iinclude -O2 -fvisibility=hidden -Wno-deprecated-declarations \
                     -Wno-unused-function -Wno-unused-parameter -DBB_HAS_SWIFT=$(BB_HAS_SWIFT)
BBTweak_CCFLAGS    = -std=c++17 -Iinclude -O2 -Wno-deprecated-declarations -Wno-unused-function
BBTweak_OBJCFLAGS  = -fobjc-arc -std=c++17 -Iinclude -Wno-deprecated-declarations \
                     -Wno-unused-function -Wno-unused-parameter -DBB_HAS_SWIFT=$(BB_HAS_SWIFT)
BBTweak_LDFLAGS    = -fuse-ld=lld -Wno-deprecated-declarations
BBTweak_FRAMEWORKS = Foundation UIKit Security CoreFoundation SystemConfiguration StoreKit
BBTweak_LIBRARIES  = z

ifeq ($(BB_HAS_SWIFT),1)
BBTweak_SWIFT_FILES = StoreKitBridge.swift
BBTweak_SWIFTFLAGS  = -import-objc-header $(THEOS_PROJECT_DIR)/src/include/BBStoreKit.h
endif

include $(THEOS_MAKE_PATH)/tweak.mk

after-BBTweak-stage::
	@echo "BBTweak staged → $(THEOS_STAGING_DIR)"
