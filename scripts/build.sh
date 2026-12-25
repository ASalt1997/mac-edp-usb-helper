#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
APP="$DIST/打标U盘助手.app"
VERSION="1.0.2"
DMG="$DIST/EdpUsbAssistant-v${VERSION}-arm64.dmg"

echo "1. Compiling native libedpcrypto.dylib..."
clang -O3 -arch arm64 -shared -fPIC "$ROOT/native/edpcrypto.c" -o "$ROOT/native/libedpcrypto.dylib"

echo "2. Running unit tests..."
/usr/bin/python3 -m unittest discover -s "$ROOT/tests" -v

echo "3. Generating AppIcon.icns..."
ICONSET="$ROOT/build/AppIcon.iconset"
rm -rf "$ROOT/build"
mkdir -p "$ICONSET"
swift "$ROOT/assets/make_icon.swift" "$ROOT/build/icon_1024.png"
for sz in 16 32 128 256 512; do
  sips -z $sz $sz "$ROOT/build/icon_1024.png" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  dbl=$((sz * 2))
  sips -z $dbl $dbl "$ROOT/build/icon_1024.png" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$ROOT/build/AppIcon.icns"

echo "4. Compiling SwiftUI app binary (EdpUsbApp)..."
mkdir -p "$ROOT/build"
swiftc -O -target arm64-apple-macosx14.0 \
  "$ROOT/app/EdpUsbApp.swift" \
  -framework AppKit -framework SwiftUI -framework Foundation \
  -o "$ROOT/build/EdpUsbApp"

echo "5. Assembling app bundle..."
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" \
         "$APP/Contents/Resources/backend" \
         "$APP/Contents/Resources/native" \
         "$APP/Contents/Resources/ntfs-bin"

cp "$ROOT/build/EdpUsbApp" "$APP/Contents/MacOS/EdpUsbApp"
chmod 755 "$APP/Contents/MacOS/EdpUsbApp"
cp "$ROOT/build/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
cp "$ROOT/native/libedpcrypto.dylib" "$APP/Contents/Resources/native/libedpcrypto.dylib"
cp "$ROOT/backend/"*.py "$APP/Contents/Resources/backend/"

NTFS_SRC="$ROOT/vendor/ntfs-3g_ntfsprogs-2022.10.3"
if [ ! -x "$NTFS_SRC/src/ntfs-3g" ]; then
  echo "Building ntfs-3g binaries first..."
  "$ROOT/scripts/build_ntfs3g.sh"
fi
cp "$NTFS_SRC/src/ntfs-3g" "$APP/Contents/Resources/ntfs-bin/"
cp "$NTFS_SRC/ntfsprogs/ntfsresize" "$APP/Contents/Resources/ntfs-bin/"
cp "$NTFS_SRC/ntfsprogs/ntfscat" "$APP/Contents/Resources/ntfs-bin/"
cp "$NTFS_SRC/ntfsprogs/ntfsfix" "$APP/Contents/Resources/ntfs-bin/"
chmod 755 "$APP/Contents/Resources/ntfs-bin/"*

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>打标U盘助手</string>
    <key>CFBundleExecutable</key>
    <string>EdpUsbApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.edpusb.assistant</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>打标U盘助手</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSRemovableVolumesUsageDescription</key>
    <string>用于安全读取和保存您插入的外置打标 U 盘交换区。</string>
</dict>
</plist>
PLIST

echo "6. Ad-hoc signing bundle..."
codesign --force --deep --sign - --identifier com.edpusb.assistant "$APP"

echo "7. Packaging DMG installer..."
STAGING="$ROOT/build/dmg-staging"
rm -rf "$STAGING" "$DMG"
mkdir -p "$STAGING"
/usr/bin/ditto "$APP" "$STAGING/打标U盘助手.app"
ln -s /Applications "$STAGING/Applications"
cp "$ROOT/scripts/uninstall.command" "$STAGING/卸载打标U盘助手.command"
chmod 755 "$STAGING/卸载打标U盘助手.command"
cp "$ROOT/THIRD_PARTY_NOTICES.txt" "$STAGING/第三方组件许可说明.txt"
cat > "$STAGING/安装使用说明.txt" <<'TXT'
打标U盘助手（macOS Apple Silicon / arm64）
by 黑芝麻的爹爹

【安装步骤】
1. 将「打标U盘助手.app」拖入右侧的「Applications（应用程序）」文件夹。
2. 打开「应用程序」，首次右键点击「打标U盘助手.app」→ 选择「打开」（因应用为本地签名，未经过 Apple 商业公证，若系统提示无法验证开发者，请前往「系统设置 → 隐私与安全性」底部点击「仍要打开」）。
3. 在应用窗口中点击「一键安装并启动后台服务」，输入 Mac 开机密码完成一次性配置（以后重启电脑自动运行，不再弹窗）。
4. 按界面提示，前往「系统设置 → 隐私与安全性 → 完全磁盘访问权限」，点击「+」添加「应用程序 → 打标U盘助手」并开启开关。
5. 插入打标 U 盘，输入 U 盘交换区密码即可打开、读写，完成后点击「保存并安全退出」再拔盘。

【NTFS 交换区说明】
- 无需额外软件即可直接读写 exFAT / FAT32 交换区，或只读打开 NTFS 交换区。
- 如需直接“读写” NTFS 格式的交换区，请先安装 macFUSE（https://macfuse.github.io），并在「系统设置 → 通用 → 登录项与扩展 → macFUSE」中启用文件系统扩展。

【卸载方法】
双击「卸载打标U盘助手.command」，按提示输入 Mac 开机密码即可彻底清理后台服务与程序文件。
TXT

hdiutil create -volname "打标U盘助手" -srcfolder "$STAGING" -ov -format UDZO "$DMG" >/dev/null

echo "Build complete:"
echo "  App: $APP"
echo "  DMG: $DMG"
