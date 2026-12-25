#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC_APP="$ROOT/dist/打标U盘助手.app"
DST_APP="/Applications/打标U盘助手.app"
STATE_DIR="/Library/Application Support/EdpUsbApp"
PLIST="/Library/LaunchDaemons/com.edpusb.helper.plist"

TARGET_USER="${SUDO_USER:-$(stat -f '%Su' /dev/console)}"
TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_GID="$(id -g "$TARGET_USER")"
TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | awk '{print $2}')"

/bin/launchctl bootout system/com.edpusb.helper 2>/dev/null || true
for _ in {1..20}; do
  /bin/launchctl print system/com.edpusb.helper >/dev/null 2>&1 || break
  sleep 0.2
done

rm -rf "$DST_APP"
/usr/bin/ditto "$SRC_APP" "$DST_APP"
/usr/sbin/chown -R root:wheel "$DST_APP"
/bin/chmod -R go-w "$DST_APP"
/bin/chmod 755 "$DST_APP/Contents/MacOS/EdpUsbApp" "$DST_APP/Contents/Resources/ntfs-bin/"*

mkdir -p "$STATE_DIR/journals"
/bin/chmod 755 "$STATE_DIR"
/bin/chmod 700 "$STATE_DIR/journals"
cat > "$STATE_DIR/config.json" <<JSON
{"uid": ${TARGET_UID}, "gid": ${TARGET_GID}, "shadows_dir": "${TARGET_HOME}/Library/Application Support/EdpUsbApp/sessions"}
JSON
/bin/chmod 644 "$STATE_DIR/config.json"
/usr/sbin/chown -R root:wheel "$STATE_DIR"

cat > "$PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.edpusb.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/打标U盘助手.app/Contents/MacOS/EdpUsbApp</string>
        <string>--helper</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/Library/Application Support/EdpUsbApp/helper.out.log</string>
    <key>StandardErrorPath</key>
    <string>/Library/Application Support/EdpUsbApp/helper.err.log</string>
</dict>
</plist>
PLIST
/usr/sbin/chown root:wheel "$PLIST"
/bin/chmod 644 "$PLIST"

/bin/launchctl enable system/com.edpusb.helper 2>/dev/null || true
/bin/launchctl bootstrap system "$PLIST" || {
  sleep 1
  /bin/launchctl bootstrap system "$PLIST"
}
/bin/launchctl kickstart -k system/com.edpusb.helper 2>/dev/null || true
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$DST_APP" >/dev/null 2>&1 || true

echo "Installed EdpUsbApp for user ${TARGET_USER} (uid=${TARGET_UID}) and started LaunchDaemon."
