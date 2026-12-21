#!/bin/zsh
set -euo pipefail

echo "即将彻底卸载「打标U盘助手」及其后台服务（不会影响任何 U 盘或电脑个人文件）..."
/usr/bin/osascript -e 'do shell script "/bin/launchctl bootout system/com.edpusb.helper 2>/dev/null || true; rm -f /Library/LaunchDaemons/com.edpusb.helper.plist; rm -rf \"/Library/Application Support/EdpUsbApp\" \"/Applications/打标U盘助手.app\"" with administrator privileges with prompt "请输入您的 Mac 开机密码以卸载「打标U盘助手」及其后台服务："'
rm -rf "$HOME/Library/Application Support/EdpUsbApp" "$HOME/Desktop/打标U盘助手"
echo "卸载完成！您可以关闭此窗口。"
