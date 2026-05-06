## [English ver. here](README.md)

# ssbu-call-sniffer

スマブラSPの関数呼び出しを動的に解析するMod．

関連プロジェクト:
- [ssbu-atamol-research](https://github.com/Atamol/ssbu-atamol-research): 静的解析DB．hook一覧はここから生成
- [ssbu-socket-sniffer](https://github.com/Atamol/ssbu-socket-sniffer): ソケット監視・チート対策Mod

## 操作

`~/.switch/{ip_addr,ftp_auth}.txt` から接続情報を読む．

```powershell
.\deploy.ps1                # build + 上書き + 古いログとsentinel削除
.\deploy.ps1 -KeepLogs      # ログを残す (catalog変わるとfunc_idずれる)

.\fetch.ps1                 # call_sniffer_*.log取得 + Switch側削除
.\fetch.ps1 -Keep           # Switch側を残す

.\clean.ps1                 # ログ削除 (sentinel残す)
.\clean.ps1 -WithSentinel   # sentinelも削除

.\enable.ps1                # sentinel置く → hook installトリガ
.\disable.ps1               # sentinel削除
```

deferred install: NROロード時はhookを入れず, sentinel `call_sniffer.enable` を待機．早期スレッド (NetSystem等) と書き換えタイミングが衝突するとundefined instructionで死ぬので, タイトル画面到達後に `enable` する．

サイクル:

```powershell
.\deploy.ps1     # build + デプロイ
                 # ゲーム再起動 (listenで text base 確認)
.\enable.ps1     # listenで flag detected + 14 hook install
                 # 試合
.\fetch.ps1      # 試合間に回収
.\enable.ps1     # 再装填
                 # 繰り返し
.\disable.ps1    # 終わり
```

## ログ形式

`sd:/atmosphere/contents/01006A800016E000/call_sniffer_NNN.log` (32MBごとローテート).

CSV: `ts_us, tid, func_id, lr, kind (E/X), x0..x7 or ret`

`lr` = X30 (関数entry時の戻り先) = **呼び出し元アドレス**．Ghidraが追えない間接呼び出し (vtable, function pointer, hash40 dispatch) はこれで取る．exitは `lr=0`．

decode:

```bash
python scripts/decode_log.py call_sniffer_*.log > decoded.csv
```

`../ssbu-atamol-research/`があればfuncs_all.csv (449関数) とhash40_loads.csv (10K+ラベル) を自動で参照．以下を出力:

- `name`: 関数名
- `called_from`: LRから解決した「呼び出し元関数+offset」(動的xrefの本体)
- `arg_hints`: 引数値がhash40なら識別子. 例 `x0=color_correction;x1=wait_shield_data`
- `callers_static`/`callees_static`/`strings`: atamol-researchから

## 動的xrefをatamol-researchに書き戻す

```bash
cd ../ssbu-atamol-research
python scripts/ingest_call_log.py
```

→ `tables/runtime_xrefs.csv`:

```csv
callee_offset, callee_name, caller_offset, caller_name, runtime_count, kind
0x1d0b10, Connect, 0x22a8f0, SendRMCMessage, 142, indirect_likely
0x1d0b10, Connect, 0x1d8830, FUN_001d8830, 87, direct
```

`kind`:
- `direct`: 静的Callersに既にある
- `indirect_likely`: Ghidraで発見できないxref，動的解析の主成果
- `out_of_module`: cross2外 (大体system code)

## hookの追加・更新

```bash
cd ../ssbu-atamol-research
python scripts/generate_hooks.py all --top=14 --max-size=2000
# 複数カテゴリ: connect，session，nex などを並べる (offsetでglobal dedup)
```

デフォルトは inline hook (4byte atomic, race-safe). 関数entry時のX0..X7とLRをInlineCtxから取る．戻り値は取れない．

オプション:
- `--max-size=N` バイト数上限
- `--min-refs=N` incoming refs下限 (default 0)
- `--replace` prologue全書換 (20byte, enter+exit+ret取れるがhot pathで死ぬ. LRも取れない). 既知関数の深掘り用

`src/hooks/<category>.rs`が生成される．`src/hooks/mod.rs`のinstall()に`<category>::install();`を手動追加．関数名はatamol-researchの`Suggested Name`/`External Names`から解決されて`hook_sendrmcmessage`のようになる．

## hash40

```bash
python scripts/generate_hooks.py hash40 --top=20
```

`hash40_loads.csv` (1,915関数 × 10,765 load) からLua bindのdispatcherやstate machineなどの関数を選ぶ仮想カテゴリ．発火頻度が高いのでオンライン中はdisableにした方が良い．

## 注意

- skyline hookの実用上限は200〜500
- 1 hook ~16μsのオーバヘッド．hot pathで踏むとフレームドロップが起きることがある
- ring満杯で古いエントリがドロップされることがある (CAP=65536)
- prologue replaceはhot path関数，SIMD・float引数の関数でクラッシュすることがある
- hook 30個超で認証がTOする場合がある (エラー`2306-0502`など)
