# GitRoot:1 — VulnHub Walkthrough

靶機 `192.168.56.103` · 攻擊端 `192.168.56.1`（VirtualBox Host-Only）兩個 flag：`user.txt`（pablo）與 `root.txt`（root）攻擊路徑：Web `/.git` → memcached → SSH → beth → jen → root

## 環境設定

- `GitRoot.ova` 已驗 MD5（`0d7910629ab3b59fbd5c267d7152fd0a`）
- 實跑：VirtualBox 7.2.6 + Host-Only 隔離網路（攻擊端 Windows 本機）
- 隊友原環境備註：Linux 主機因 Secure Boot 擋 `vboxdrv`，改用 QEMU/KVM，並用 systemd `.link` 修網卡名

## 偵察

- `nmap -sn 192.168.56.0/24` → 靶機 `192.168.56.103`
- `nmap -A -p 22,80,11211`：
  - 22 OpenSSH 7.9p1
  - 80 Apache 2.4.38 — 標題 "Hey Jen"
  - 11211 memcached

## Web 與 vhost 列舉

- 首頁洩漏 `wp.gitroot.vuln` → 推出基底網域 `gitroot.vuln`
- `ffuf`（Host 標頭模糊測試）+ `big.txt` → **`repo.gitroot.vuln`**、`wp.gitroot.vuln`
- `repo.gitroot.vuln`：以 `get.php`／`set.php` 操作 memcached 的「程式碼倉儲」站，且暴露 `/.git`

## 還原 /.git → 歷史中的憑證

- `GitTools/gitdumper.sh` dump 整個 repo
- 還原出 `get.php`／`set.php`／`stats.php` 與列出 memcached key 名稱的檔案
- git 歷史仍留有真正的 SASL 憑證：`setSaslAuthData("pablo@gitroot", "ihjedpvqfe")`

## memcached → SHA1 → 破解 pablo

- SASL（二進位 PLAIN）登入；`cachedump` 停用，但 key 名稱來自 git
- key `pablo_S3cret_P@ss`／`beth_S3cret_P@ss`／`jen_S3cret_P@ss` → SHA1 雜湊
- rockyou 破出 `pablo` → **`mastergitar`**

## 立足點 — user.txt

- `ssh pablo@target`，密碼 `mastergitar`
- `user.txt = 8a81007ea736a2b8a72a624672c375f9ac707b5e`

## pablo → beth（git 歷史）

- `/opt/auth/.git`（beth）— `main.c` 密碼檢查已被消毒成 `"PASSWORD"`
- 某個歷史 blob 仍留有真值：`strcmp(pass, "r3vpdmspqdb")`
- `ssh beth@target` → **beth：`r3vpdmspqdb`**

## beth → jen（7z → post-commit hook）

- jen 每分鐘 cron：把 `~jen/public/repos/*.7z` 解壓進 repo、`git add`、`git commit`
- 丟一個含 `.git/hooks/post-commit` 的 7z；commit 以 **jen** 身分執行它（"Thanks beth!"）
- hook 偷出 jen 的 `.viminfo`；vim 搜尋歷史洩漏 **jen：`binzpbeocnexoe`**
- `PubkeyAuthentication no` → 改用密碼登入

## jen → root（sudo git）— root.txt

- `sudo -l` → `(ALL) /usr/bin/git`
- GTFOBins：`sudo git -p help config` → `!/bin/sh`（此處經 `core.editor`）以 root 執行
- `root.txt = 734ae32be131cd0681f86c03858f4f587a3c69ce`

## 重點整理（Takeaways）

- 絕不要對外暴露 `.git`；歷史裡的機密仍是機密（要重寫歷史，不是只改最新 commit）
- memcached 要同時「啟用 SASL」與「限制存取」；消毒原始碼不等於輪替憑證
- 全域可寫投放目錄 + 解壓不受信任壓縮檔的特權 cron = 任意程式碼執行
- `.viminfo`／shell 歷史會洩密；絕不要對 `git` 授予 sudo（可經 hooks／pager／editor 執行任意程式）
