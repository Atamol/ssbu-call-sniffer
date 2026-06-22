## [English ver. here](README.md)

# ssbu-call-sniffer

スマブラSPの関数呼び出しを動的に解析するMod．

関連プロジェクト:
- [ssbu-atamol-research](https://github.com/Atamol/ssbu-atamol-research): 静的解析DB．フック一覧はここから生成
- [ssbu-socket-sniffer](https://github.com/Atamol/ssbu-socket-sniffer): ソケット監視・チート対策Mod

## 操作

`~/.switch/{ip_addr,ftp_auth}.txt` から接続情報を読む．

```powershell
.\deploy.ps1                # ビルド + 上書き + 古いログとトリガー削除
.\deploy.ps1 -Keep          # ログを残す (catalogが変わるとfunc_idがずれる)

.\fetch.ps1                 # call_sniffer_*.log取得 + Switch側削除
.\fetch.ps1 -Keep           # Switch側を残す

.\clean.ps1                 # ログ削除 (トリガーは残す)

.\enable.ps1                # トリガーを置く → フックを入れる
.\disable.ps1               # トリガー削除
```

ネットワーク系の関数を広くフックしているので，call-snifferを重ねるとゲームがクラッシュすることがある．競合するModは事前にオフにしておく．

遅延インストール: NROロード時はフックを入れず，トリガー `call_sniffer.enable` を待つ．早期スレッド (NetSystem等) と書き換えタイミングが衝突するとundefined instructionで落ちるので，タイトル画面まで進んでから `enable` する．

サイクル:

```powershell
.\deploy.ps1     # ビルド + デプロイ
                 # ゲーム再起動 (listenで text base 確認)
.\enable.ps1     # listenに trigger detected が出てフックが入る
                 # 試合
.\fetch.ps1      # 試合間に回収
.\enable.ps1     # 再装填
                 # 繰り返し
.\disable.ps1    # 終わり
```

## ログ形式

`sd:/atmosphere/contents/01006A800016E000/call_sniffer_NNN.log` (32MBごとローテート).

CSV: `ts_us, tid, func_id, lr, kind (E/X), x0..x7 or ret`

`lr` = X30 (関数の入口での戻り先) = **呼び出し元アドレス**．Ghidraが追えない間接呼び出し (vtable，関数ポインタ，hash40 dispatch) はこれで取る．exitは `lr=0`．

デコード:

```bash
python scripts/decode_log.py call_sniffer_*.log > decoded.csv
```

`../ssbu-atamol-research/`があればfuncs_all.csv (449関数) とhash40_loads.csv (10K+ラベル) を自動で参照．以下を出力:

- `name`: 関数名
- `called_from`: LRから割り出した「呼び出し元関数+offset」(= 動的xref)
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
- `indirect_likely`: Ghidraが見つけられないxref，動的解析の狙いはこれ
- `out_of_module`: cross2外 (大体system code)

## フックの追加・更新

```bash
cd ../ssbu-atamol-research
python scripts/generate_hooks.py all --top=13 --max-size=2000
# 複数カテゴリ: connect，session，nex などを並べる (offsetで重複除去)
```

デフォルトはinline hook (4byte atomic, race-safe). 関数の入口でX0..X7とLRをInlineCtxから取る．戻り値は取れない．

オプション:
- `--max-size=N` バイト数上限
- `--min-refs=N` incoming refsの下限 (default 0)
- `--replace` prologue全書換 (20byte, enter+exit+ret取れるがhot pathで落ちる. LRも取れない). 既知関数の深掘り用

`src/hooks/<category>.rs`が生成される．`src/hooks/mod.rs`のinstall()に`<category>::install();`を手動追加．関数名はatamol-researchの`Suggested Name`/`External Names`から解決されて`hook_sendrmcmessage`のようになる．

## hash40

```bash
python scripts/generate_hooks.py hash40 --top=20
# 高頻度発火対策でsamplingも併用
python scripts/generate_hooks.py hash40 --top=20 --sample-after=32 --sample-every=64
```

`hash40_loads.csv` (1,915関数 × 10,765 load) からLua bindのdispatcherやstate machineなどの関数を選ぶ仮想カテゴリ．試合中のLuaで頻繁に発火する．

NEX認証中は走らないのでオンラインでも使える．2パターン:
- 認証後に入れる: トリガー無しでログイン・マッチメイキングを抜けて，試合に入ってから `.\enable.ps1`
- 起動時に入れてsampling: `--sample-every=N` でフック毎のログ・CPU負荷を1/Nに減らす

## 注意

- skyline フックの実用上限は200〜500
- フック1個あたり ~16μs のオーバーヘッド．hot pathで踏むとフレームドロップが起きることがある
- リングが満杯になると古いエントリがドロップされる (CAP=65536)
- prologue全書換はhot path関数やSIMD・float引数の関数でクラッシュすることがある
- フック30個超で認証がタイムアウトする場合がある (エラー`2306-0502`など)
