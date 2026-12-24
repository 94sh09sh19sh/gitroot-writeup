#!/usr/bin/env python3
"""用字典（rockyou）破解 GitRoot 的 raw-SHA1 密碼雜湊。

三組裡只有 pablo 的雜湊落在 rockyou 內；beth、jen 的密碼在攻擊鏈的其他環節取得
（分別來自 /opt/auth 的 git 歷史與 jen 的 .viminfo）。

用法：python3 crack_sha1.py <wordlist>
"""
import hashlib
import sys

TARGETS = {
    "9ebc63a534f8a854941bbbabdf92325fcd2d2e29": "pablo",
    "c6ded2c7fc7281cefb3a2373005d91eb1f32830e": "beth",
    "6930002a9efc93e8bce7bfc48fb09320eb154e4b": "jen",
}


def main():
    wordlist = sys.argv[1] if len(sys.argv) > 1 else "rockyou.txt"
    found = {}
    with open(wordlist, "rb") as fh:
        for line in fh:
            word = line.rstrip(b"\r\n")
            # 對每個字典字做 SHA1，比對目標雜湊
            digest = hashlib.sha1(word).hexdigest()
            if digest in TARGETS:
                user = TARGETS[digest]
                found[user] = word.decode(errors="replace")
                print(f"{user} = {found[user]}")
                if len(found) == len(TARGETS):
                    break


if __name__ == "__main__":
    main()
