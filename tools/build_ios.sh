#!/usr/bin/env bash
# build_ios.sh —— 用 clang 直接交叉编译出 arm64 iOS dylib 并打成 deb
#
# 为什么不用 Theos：新版 Theos 的 makefiles 在 Linux 上直接拒绝 iphoneos 目标
# （"The iphoneos target is not supported on the linux platform"），而 macOS runner
# 在没开通 macOS 分钟时会秒被取消。所以这里走「clang + iOS SDK + ld64.lld」：
#   1) Logos 指令用 tools/logos_shim.py 展开成普通 ObjC++
#   2) 每个源文件编译成 .o（-target arm64-apple-ios15.0 -isysroot <SDK>）
#   3) 链接成 BBTweak.dylib（-dynamiclib，链 Foundation/UIKit/Security/StoreKit/libz）
#   4) 按 rootless / rootful 两种布局各自 dpkg-deb 打包
#
# 用法：
#   SDK=/path/iPhoneOS15.6.sdk OUT=build SCHEME=rootless bash tools/build_ios.sh
#   SCHEME=both 同时产出两种布局
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK="${SDK:?请设置 SDK=/path/to/iPhoneOSXX.sdk}"
OUT="${OUT:-$ROOT/build}"
SCHEME="${SCHEME:-both}"
MIN_IOS="${MIN_IOS:-15.0}"
VERSION="$(awk -F': ' '/^Version:/{print $2}' "$ROOT/src/control" | tr -d ' \r')"
ARCH="${ARCH:-arm64}"
CC="${CC:-clang}"
CXX="${CXX:-clang++}"

mkdir -p "$OUT/obj"

echo "== SDK=$SDK"
echo "== 目标 arm64-apple-ios$MIN_IOS  ARCH=$ARCH  版本=$VERSION"

# ---------------------------------------------------------------- 1. Logos 展开
python3 "$ROOT/tools/logos_shim.py" "$ROOT/src/Tweak.xm" "$OUT/Tweak.mm"

# ---------------------------------------------------------------- 2. 编译
COMMON=(
  -target "${ARCH}-apple-ios${MIN_IOS}"
  -isysroot "$SDK"
  -miphoneos-version-min="$MIN_IOS"
  -I "$ROOT/src"
  -I "$ROOT/src/include"
  -O2 -DNDEBUG -fvisibility=hidden
  -Wno-unused-parameter -Wno-unused-function
)
OBJ_FLAGS=( -fobjc-arc -fblocks -std=c++17 )

SRCS=()
while IFS= read -r f; do SRCS+=("$f"); done < <(
  find "$ROOT/src" -maxdepth 1 -type f \( -name '*.mm' -o -name '*.cpp' \) | sort
)
SRCS+=("$OUT/Tweak.mm")

echo "== 编译 ${#SRCS[@]} 个编译单元"
for f in "${SRCS[@]}"; do
  base="$(basename "$f" .mm)"; base="$(basename "$base" .cpp)"
  echo "   CC $base"
  if [[ "$f" == *.cpp ]]; then
    "$CXX" "${COMMON[@]}" -std=c++17 -c "$f" -o "$OUT/obj/$base.o"
  else
    "$CXX" "${COMMON[@]}" "${OBJ_FLAGS[@]}" -c "$f" -o "$OUT/obj/$base.o"
  fi
done

# ---------------------------------------------------------------- 3. 链接
# Linux 上 clang 交叉链 Darwin 目标时必须显式指定 Mach-O 链接器（ld64.lld）
LINKER_FLAG="${LINKER_FLAG:--fuse-ld=lld}"
if ! command -v ld64.lld >/dev/null 2>&1 && [ "$LINKER_FLAG" = "-fuse-ld=lld" ]; then
  echo "!! 找不到 ld64.lld，尝试 apt 安装 lld"
  (sudo apt-get install -y -qq lld >/dev/null 2>&1) || true
fi
echo "== 链接 BBTweak.dylib（$LINKER_FLAG）"
"$CXX" "${COMMON[@]}" -fobjc-arc -fblocks "$LINKER_FLAG" -dynamiclib \
  -o "$OUT/BBTweak.dylib" "$OUT/obj"/*.o \
  -framework Foundation -framework UIKit -framework Security \
  -framework StoreKit -framework CoreFoundation \
  -lz \
  -install_name /usr/lib/BBTweak.dylib

file "$OUT/BBTweak.dylib" || true
ls -l "$OUT/BBTweak.dylib"

# ---------------------------------------------------------------- 4. 打 deb
build_deb() {
  local scheme="$1" prefix arch pkgdir deb
  case "$scheme" in
    rootless) prefix="/var/jb"; arch="iphoneos-arm64" ;;
    rootful)  prefix="";        arch="iphoneos-arm"   ;;
    *) echo "未知 scheme: $scheme"; return 1 ;;
  esac
  pkgdir="$OUT/pkg-$scheme"
  rm -rf "$pkgdir"
  local libdir="$pkgdir${prefix}/Library/MobileSubstrate/DynamicLibraries"
  mkdir -p "$libdir" "$pkgdir/DEBIAN"
  cp "$OUT/BBTweak.dylib" "$libdir/BBTweak.dylib"
  cp "$ROOT/src/BBTweak.plist" "$libdir/BBTweak.plist"

  {
    echo "Package: com.bbtweak.runtime"
    echo "Name: BBTweak"
    echo "Version: $VERSION"
    echo "Architecture: $arch"
    echo "Section: Tweaks"
    echo "Maintainer: local"
    echo "Author: local"
    echo "Depends: mobilesubstrate (>= 0.9.5000), firmware (>= 15.0)"
    echo "Installed-Size: $(( $(stat -c %s "$OUT/BBTweak.dylib") / 1024 ))"
    echo "Description: 注入式 tweak 运行时（AIShield 加固宿主）逆向重建版"
    echo " 目标 App 匹配 / 授权校验 / hook 引擎 / 脚本 VM / HTTP / Keychain / 文件 /"
    echo " 设备信息 native 层 / 长按弹窗 UI。源码由 BBTweak-2.2.1.dylib 逆向重建。"
  } > "$pkgdir/DEBIAN/control"

  deb="$OUT/BBTweak_${VERSION}_${scheme}_${ARCH}.deb"
  dpkg-deb -b "$pkgdir" "$deb" >/dev/null
  echo "== $deb"
  dpkg-deb -c "$deb"
}

if [[ "$SCHEME" == "both" || "$SCHEME" == "rootless" ]]; then build_deb rootless; fi
if [[ "$SCHEME" == "both" || "$SCHEME" == "rootful"  ]]; then build_deb rootful;  fi

echo "== 产物"
ls -l "$OUT"/*.deb "$OUT"/BBTweak.dylib
