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
                ASValue.cpp

BBTweak_CFLAGS     = -Iinclude -O2 -fvisibility=hidden -Wno-deprecated-declarations
BBTweak_CCFLAGS    = -std=c++17 -Iinclude -O2 -Wno-deprecated-declarations
BBTweak_OBJCFLAGS  = -fobjc-arc -std=c++17 -Iinclude -Wno-deprecated-declarations
BBTweak_LDFLAGS    = -fuse-ld=ld64.lld -Wno-deprecated-declarations
BBTweak_FRAMEWORKS = Foundation UIKit Security CoreFoundation SystemConfiguration StoreKit
BBTweak_LIBRARIES  = z

include $(THEOS_MAKE_PATH)/tweak.mk

after-BBTweak-stage::
	@echo "BBTweak staged → $(THEOS_STAGING_DIR)"
