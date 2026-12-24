# GitRoot:1 — VulnHub Walkthrough（完整攻略）

對 VulnHub 靶機 [**GitRoot:1**](https://www.vulnhub.com/entry/gitroot-1,488/) 從偵察到 root 的完整滲透測試紀錄，取得 user 與 root 兩個 flag。

- [`writeup.md`](writeup.md) — 完整的指令／輸出紀錄，逐步可重現，含教學說明與修補建議
- [`slides.md`](slides.md) — 簡報草稿（一個 H2 一張投影片）
- [`scripts/`](scripts/) — 攻擊鏈用到的腳本
- [`images/`](images/) — 攻擊鏈、7z hook、vhost 關係等示意圖（流程圖，非實機截圖）

## 攻擊路徑

| 步驟 | 手法 |
|---|---|
| 偵察 | `nmap` → SSH (22)、Apache (80)、memcached (11211) |
| Web | vhost 列舉 → `repo.gitroot.vuln` 暴露 `/.git` |
| 憑證 | GitTools dump `/.git` → git 歷史藏有 memcached SASL 憑證 |
| memcached | SASL 二進位 dump → SHA1 雜湊 → rockyou → **pablo** |
| pablo → beth | 從 `/opt/auth` git 歷史的某個 blob 還原密碼 |
| beth → jen | 7z 夾帶 `post-commit` hook 進 jen 的 cron repo；`.viminfo` 洩漏 jen 密碼 |
| jen → root | `sudo git`（GTFOBins） |

## 腳本

| 檔案 | 用途 |
|---|---|
| `scripts/memcached_dump.py` | 以 SASL 二進位協定 dump 三個密碼雜湊 key |
| `scripts/crack_sha1.py` | 用 rockyou 破解 raw-SHA1 雜湊 |
| `scripts/beth_to_jen_7z.sh` | 建立並投放夾帶 `post-commit` hook 的惡意 7z（以 beth 執行） |
| `scripts/jen_to_root.sh` | `sudo git` 經 `core.editor` 提權到 root（以 jen 執行） |

## 免責聲明

本內容僅供在獲得授權、隔離的環境中，對「刻意設計成有漏洞的教學靶機」進行教育用途；請勿用於未經授權、非自己擁有的系統。
