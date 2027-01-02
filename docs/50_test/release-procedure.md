# GitHub Actionsを使ったリリース手順

このリポジトリでは、日常の変更確認と配布物の検証を分ける。
PRと`main` pushでは高速CIを実行し、手動CIと`v*`タグではフルビルドを実行する。

## イベントごとの実行範囲

| イベント | Workflow | 実行内容 | 目的 |
| --- | --- | --- | --- |
| PR | CI | Rust、Go、macOS Go、Web、Go loader（bigpkg / fanout）、compiler-precise hostile E2E（Rust は常に全ステップ。Go / macOS Go / Web / Go loader は各ジョブの影響 path 変更時のみ、hostile は関連 path 変更時のみ重いステップを実行。main push / workflow_dispatch は常時） | マージ前の回帰検出 |
| `main` push | CI | Rust、Go、macOS Go、Web、Go loader（bigpkg / fanout）、compiler-precise hostile E2E（7ジョブを常時） | マージ結果の確認 |
| `workflow_dispatch` | CI | 上記7ジョブ（hostile 常時）、benchmark、Linux / macOS integration、Windows smoke | タグ作成前のフルCI |
| `v*`タグのpush | Release | quality、hostile E2E、benchmark、全4 targetのarchiveとcompiler pack、aggregate verification | 配布物の構築と公開 |
| `workflow_dispatch` | Release post-publish recovery（歴史的v0.5.0専用） | 固定済みv0.5.0 Release、元run、evidence、公開Linux archiveのread-only canary | 公開後orchestration失敗の復旧証明 |

GreptileはGitHub Actionsのジョブではないが、PRをマージする前に未解決の指摘を残さない。
PRまたは`main` pushでbenchmark、integration、windows-smokeが`skipped`になるのは正常である。
PRで compiler-precise hostile が関連 path 変更なしにより重いステップを実行しない場合も、ジョブ自体は success を返す（required check を壊さない）。
PRの go、go-macos、web は`scripts/ci-affected-scope.sh`でbase..headをrename検出なしで比較し、変更pathがすべてそのジョブの無関係pathリストに含まれる場合だけ重いステップを省略する。
この場合もジョブは起動してsuccessを返すため、docsのみのPRでもrequired checkは揃う。
workflow、Cargoのmanifestとlockfile、toolchain、xtask、scriptsなどの共有入力やリスト外のpathを変更した場合、diffが空または失敗した場合、PR以外のイベントでは常に全ステップを実行する。
無関係pathリストは`cargo xtask test`が固定しているため、省略範囲を広げるにはxtaskの変更も必要になる。

## リリース準備

1. バージョン変更とrelease noteを一つのPRにまとめる。
   今回のminor releaseではbase versionを`0.8.0`とする。
2. release noteを`docs/releases/<タグ名>.md`として追加する。
3. タグ名をworkspace versionと一致する`vX.Y.Z`または`vX.Y.Z-rc.N`にする。
4. `N`には先頭ゼロのない正整数を使う。
5. PRのCIをgreenにし、Greptileの未解決指摘をゼロにしてから`main`へマージする。

製品のバージョンか、Rustの意味解析の基準の版を更新したときは、`xtask/src/main.rs`の`TARGET_NATIVE_SMOKE_EXPECTATIONS`も4 targetのnative package検証結果から更新する。
queryとprofileのdigestには製品・adapterのバージョンとnative targetが、profileの出力にはRustの基準の版も含まれる。
意味的な検証とcheckout間の決定性検証を通過した実測値だけを採用し、出典のrun・job・source SHAを記録する。
全targetの更新後に`TARGET_NATIVE_SMOKE_EXPECTATION_VERSION`を更新する。通常のmetadata検証はこのversionと製品versionの不一致を拒否する。
固定値の収集で失敗したrunは公開承認の証跡に流用せず、更新後のexact sourceでFull CIを再実行する。

Release workflowは、タグ名と同名のrelease noteが存在し、タグ名とworkspace versionが一致する場合だけ公開へ進む。
`v0.4.0`と`v0.4.0-rc.N`はcurrent packageでは拒否される。
公開済み`v0.5.4`はStore schema `17`のimmutable baselineである。
`v0.8.0`は`v0.7.8`のStore schema `20`、v0.7.0のcode-health契約／API、依存一覧の既定動作を維持し、Pythonの静的解析と影響分析のコマンドを追加するminor releaseであり、baseline statusを`maintenance-ref-pinned`とする。
tag source、remote `main`、`refs/heads/release/0.8`、source tree、exact Full CI、固定Agent dogfood reportのいずれかが一致しなければ、default-branch source guardまたは`stable-release-gate-v2`がfail closedで拒否する。
公開済み`v0.5.4`のtag、source SHA、asset、evidenceは履歴検証用に固定し、現行candidateのSHAとして再利用しない。

## タグ作成前のフルCI

`main`へのマージを一時停止し、リリース対象commitを固定する。
GitHubのActions画面で`CI`を選び、`Run workflow`から`main`を指定し、`extra_native_packages`を有効にして実行する。
リリース用のFull CIは、GoのmacOS（Apple Silicon）検証、Go loaderのbigpkg / fanout、Linux ARM64の追加package検証を含む12ジョブすべての成功を要求する。Intel macOS（`macos-15-intel`）のジョブは廃止した。

CLIを使う場合は次のように実行する。

```bash
git fetch origin main
candidate="$(git rev-parse origin/main)"

gh workflow run CI --ref main -f extra_native_packages=true
gh run list \
  --workflow CI \
  --event workflow_dispatch \
  --branch main \
  --limit 5
run_id=123456789 # 表示されたdatabase IDへ置き換える
gh run watch "$run_id" --exit-status
test "$(gh run view "$run_id" --json headSha --jq .headSha)" = "$candidate"
gh run view "$run_id" --json headSha,conclusion,url

candidate_record="$(git rev-parse --git-path depgraph-release-candidate)"
test ! -L "$candidate_record"
(umask 077; printf '%s\n' "$candidate" > "$candidate_record")
```

全ジョブの成功と`headSha`の一致を確認した`candidate`だけを、Git管理領域内のrelease candidate記録へ保存する。
後続のshellはこの記録を読み、`origin/main`から候補SHAを再計算しない。
確認が終わるまで`main`へ別の変更をマージしない。

post-publish evidenceはGitHub Actions APIが返すjob表示名を完全一致で検証する。
matrix jobの暗黙の表示名は、空文字を除くnon-empty matrix値をすべて含むため、
workflowのmatrix axisを追加・変更した場合は実際の`gh run view --json jobs`出力と
validatorのjob identityを同時に更新する。期待値の定数からtest inputを生成するだけでは
API driftを検出できない。既知の実API応答
`xtask/fixtures/v0.5.0-rc.6-full-ci-run-31867648482.json`を独立fixtureとして固定し、
この8ジョブの履歴fixtureはbyteを固定したまま保持し、v0.6の公開証跡としては受理しない。
現行12ジョブは`xtask/fixtures/full-ci-run-40989224808.json`に実API応答を固定する。
これは追加native packageがskippedのブランチ検証記録であり、リリース用mainのFull CIを代替しない。
unit testの成功例だけは、旧`xtask/fixtures/full-ci-run-34682206659.json`のnative jobとmain branchを合成する。元のskipped jobはmainでも拒否する。
unit testは元のbranchを拒否し、mainを模した入力でジョブ名の一致と欠損・skip・改変の拒否を検証する。

## リリースタグの作成

フルCIを通過したcommitへ署名付きannotated tagを作成する。GitHub APIでtag
objectの署名が`valid`、`unknown_key`、または`unverified_email`として構文・署名付き
payloadを保持していることをRelease workflowが再確認する。`unsigned`、不正署名、
lightweight tagは公開前に拒否する。
publish jobはlocal checkoutのtag refを信頼せず、GitHub Git Data APIからremote
`refs/tags/<tag>`を取得してobject typeが`tag`であることを要求する。
`actions/checkout`の既定shallow tag checkoutはpeeled commitを同名のlocal tag refへ
配置するため、local `git rev-parse <tag>^{tag}`では正しいremote annotated tagを検証
できない。署名payloadとpeeled commitの検証にはremote tag object SHAだけを使う。
v0.8.0の候補は`v0.8.0-rc.N`とし、修正後はRC番号を増やす。
push済みtagを移動・再利用しない。
初回stable `v0.5.0`では、GA PRをmergeした後に`main`を一時freezeし、exact Full CIを通過した同一SHAで`refs/heads/release/0.5`を作成した。
`v0.5.1`以降のpatch releaseでは、同じexact-source条件を維持したまま、既存の`release/0.5`をcandidateへfast-forwardする。
v0.8.0では、`refs/heads/release/0.8`をcandidateに作成する。既存refならfast-forwardし、signed tagと同じsource SHAへ固定する。
次の例では、`release_tag`を実際のタグ名へ置き換える。

```bash
release_tag="v0.8.0-rc.N" # stable tagは v0.8.0
candidate_record="$(git rev-parse --git-path depgraph-release-candidate)"
test -f "$candidate_record"
test ! -L "$candidate_record"
test "$(wc -l < "$candidate_record" | tr -d ' ')" = "1"
IFS= read -r candidate < "$candidate_record"
test -n "$candidate"
test "$(git rev-parse --verify "$candidate^{commit}")" = "$candidate"

git fetch origin main
test "$candidate" = "$(git ls-remote origin refs/heads/main | awk '{print $1}')"
test -f "docs/releases/${release_tag}.md"

if [[ "$release_tag" == "v0.8.0" ]]; then
  maintenance="$(git ls-remote origin refs/heads/release/0.8 | awk '{print $1}')"
  if [[ -n "$maintenance" ]]; then
    git fetch origin refs/heads/release/0.8
    git merge-base --is-ancestor "$maintenance" "$candidate"
  fi
  git push origin "$candidate:refs/heads/release/0.8"
  test "$candidate" = "$(git ls-remote origin refs/heads/release/0.8 | awk '{print $1}')"
  git rev-parse "$candidate^{tree}"
  printf '%s\n' \
    release-baseline-v1 \
    repository=TamaT-LLC/depgraph-cli \
    version=0.8.0 \
    commit="$candidate" |
    shasum -a 256
fi

git tag -s "$release_tag" "$candidate" -m "depgraph $release_tag"
git verify-tag "$release_tag"
git push origin "refs/tags/$release_tag"
```

このfast-forwardは、review済みでFull CIを通過した`main`のexact commitだけを対象にする。
maintenance ref側で新しいmerge commitやcherry-pickを作らず、force-pushや履歴書き換えも行わない。
stableではfast-forwardと一致確認の後だけsigned annotated tagを同じSHAへpushする。
default-branch source guardはRelease run要求時に三つのrefを照合し、不一致またはmaintenance refの404ならrunをcancelしてtagを削除する。
API通信・認証・5xxや`main`取得不能は検証不能としてrunをfail closedでcancelする一方、signed tagは再試行用に保持し、ref不一致と混同しない。
tag側のstable gateはGitHub APIから`main` headのexact twelve-job Full CIを再取得する。
製品価値の`agent-dogfood-report-v1`（SHA-256 `3e80eef4481e990984577b8269c5c2eee4c9f17df7a5b4a8ffd3648f6342f12b`）と、Issue #436のcode-health `agent-dogfood-report-v2`（SHA-256 `7cb90ae38161e375ac080f475de6c8ab36dc18afc3ce243f6cdf7306d759547f`）をそれぞれ14 gateで再計算する。
exact commit、tree、baseline digest、Full CI、Release run、tag object、asset closureの最終記録は`stable-release-gate.json`と`release-post-publish-evidence-v0.8.0.json`であり、commitが自分自身のSHAをsourceへ埋め込む自己参照は使わない。

タグのpushによってRelease workflowが起動する。
Release workflowはタグ付きcommitから配布物を再構築するため、手動CIのartifactを公開には流用しない。

## Release workflowの確認

Actions画面でタグに対応するRelease runを開き、すべてのgateが成功するまで監視する。
CLIを使う場合は次のように確認する。

```bash
gh run list \
  --workflow Release \
  --branch "$release_tag" \
  --limit 5
release_run_id=123456789 # 表示されたdatabase IDへ置き換える
gh run watch "$release_run_id" --exit-status
gh release view "$release_tag"
```

Releaseはquality、benchmark、hostile E2E、通常archive、compiler pack、aggregate reportを検証する。
通常archiveの各4 targetには`bin/depgraph-mcp`（Windowsは`.exe`）、
`libexec/depgraph-operation-runner`（Windowsは`.exe`）、
`schemas/depgraph-mcp-tools-v1.schema.json`が含まれる。`release-manifest.json`は
両binaryとschemaのSHA-256、tool/operation contract、`rmcp 3.1.0`、MCP revision
`2026-07-28`をattestし、SBOMとthird-party inventoryはrmcp dependency closureと
Apache-2.0 noticeを含む。`verify-release-assets`とstable gateの`mcp-five-target` checkは、
欠損、改変、version drift、target間schema driftを拒否する。

公開済み`v0.5.4`のMCP sidecarは`mcp-package-smoke-v2`である。
`v0.8.0`の各native jobは`mcp-package-smoke-v3`を使う。従来のprotocol/catalog、
durable recovery、stdio purityに加え、`depgraph-agent-host-config-v1`からCodex、
Claude Desktop、VS Codeのread-only設定をclean temporary homeで生成する。公開前smokeは
closed synthetic `release-post-publish-evidence-v1`と別計算したtrusted digestを用い、
archive/checksum/manifest/sibling executable/schema/worker、target固有compiler-pack requirement、
root seal、private Store/current snapshotをpreflightしたうえで、生成されたlaunch tupleから
`initialize`、`tools/list`、`get_context`へ接続する。sidecarはevidence contract versionと
`agent_host_release_trust_verified=true`を記録する。source、Store、home、operation journalの
不変が一つでも崩れたpackageは公開対象にしない。archive preflightのruntime dependencyである`flate2`、
`tar`、`zip`とそのtransitive closureもSBOMとthird-party license inventoryの対象であり、
build/test-only dependencyとして除外してはならない。
Store不変性はmain databaseとWALのbyte完全一致で判定する。read connection自身がlock/index
として更新するSQLite `-shm`は存在とsizeを固定し、内容digestには含めない。operation
journal、そのWAL/SHM/rollback journal、runner purge lockはすべて不存在でなければならない。
すべてのpre-publish gateが成功した後だけ、最終`publish`ジョブがGitHub Releaseと検証済みassetを公開する。
同じjobの公開後再取得・Agent host canaryまで成功しなければRelease workflow全体はsuccessにならない。
公開後のnative onboarding jobは、Codex／Claude Code／Cursor／Grok／Antigravityをproject scopeと
user scopeの両方で設定する。各entryのstatus、共有stateの保持、最後のuninstallによる
state削除までをclean home上で4 targetすべて検証する。Intel macOS では実行しない。
`-rc.N`を含むタグはprereleaseとして公開される。

公開済み`v0.5.4`のstable gateは、公式`v0.4.0-rc.6` schema-13 fixtureの固定checksumを入力に、schema 17へtransactional migrationする履歴を固定する。
`v0.8.0`のgateは同じfixtureをschema 20まで移行し、legacy seal v1を検証してseal v3を再構築する。
どちらもcompleted graph identityとrollback copyのbyte不変を検証する。
実運用ではwriterを停止し、Storeと操作ジャーナルのそれぞれでdatabaseとWAL/SHMを一組としてbackupし、checksumを記録する。
操作ジャーナルもschema 5から6へ移行するため、rollbackではStoreと一緒に旧版の一式へ戻す。
schema 20へ移行したdatabaseを公開済み`v0.5.4` artifactやschema 19以前を使用する`v0.6.x`〜`v0.7.6` binaryで開くdowngrade-in-placeは禁止する。
rollback時はmigrated databaseを退避し、backup一式をrestoreしてから旧binaryを起動する。

## 公開後の再取得検証

最終`publish`ジョブはGitHub Releaseを作成した後、公開assetを新しいdirectoryへ
再取得する。v0.6 release closureでは、通常archive、checksum、query / cross-language /
MCP smokeが4 targetで20点、compiler pack、checksum、requirement、smokeが4 targetで
16点、benchmark / cache-hit / hostile / 二つのaggregate / stable gateが6点の計42点である。

再取得した通常archiveには`cargo xtask verify-release-assets`、compiler packには
`cargo xtask verify-compiler-pack-assets`を再実行する。これによりchecksum、manifest、
SBOM、project / third-party license、protocol / Agent schema、native binary handshake、
safe scan reconnect、stdout purity、root seal、compiler semantic / rollbackを公開byteだけで
再検証する。benchmark二種も公開reportを入力に再検証し、再生成aggregate reportが
公開reportおよび元のworkflow artifactとbyte一致することを要求する。

さらに42点すべてについてpublic downloadとworkflow artifactのfilename、size、SHA-256
が一致しなければ失敗する。`release-post-publish-evidence-v1` JSONは、candidate commit /
tree、署名tag object、exact manual full-CI runと12 job、Release run、42 asset digest、
aggregate digest、asset-set digestを記録する。最終jobはこのJSONを同じGitHub Releaseへ
追加し、もう一度downloadしてbyte一致を確認してからsuccessになる。最終jobの
job-scoped tokenは、Full CIのrun/jobを読むための`actions: read`と、Releaseへ成果物を
公開するための`contents: write`だけを持つ。
公開後検証は「その時点の最新run」を再選択せず、`stable-release-gate.json`が記録した
同一`full_ci_run_id`を再取得し、SHA、branch、12 job、job-set digestまで一致させる。

最後にLinux x86-64の公開archiveを新しいdirectoryへ展開し、固定polyglot fixtureを
公開`depgraph`でsafe scanする。GitHub release-asset APIからpost-publish evidenceの
SHA-256を独立取得し、公開archive/checksum、展開manifest、compiler-pack requirement、
repository、Storeを入力に、公開binaryの`agent-config --host claude-desktop`をread-only
defaultで実行する。このcanaryはarchive真正性、root seal、Store/current snapshot、全sibling、
compiler requirement、`initialize`、`tools/list`、`get_context`、source/Store不変を同時に
再検証する。共通`scripts/release-post-publish-canary.sh`はこれらすべてのfile/directory入力を
`realpath`で絶対パスへ固定してから公開binaryへ渡す。checkout-built product binaryを
実行経路へ混ぜない。

公開後は、対象commit、release note、4 targetのarchive、compiler pack、checksum、
検証report、`release-post-publish-evidence-<tag>.json`が同じタグに結び付いていることを
確認する。checkout内のproduct binaryや未公開package artifactを公開後verificationの
代用品にしてはならない。

### v0.5.0のimmutable post-publish recovery

最初のstable Release run `31928961757`は、51点の公開assetを再取得・検証し、52点目の
`release-post-publish-evidence-v0.5.0.json`をupload、再取得、digest照合した後、最後の
Agent host canaryへ相対file pathを渡したため失敗した。公開binaryが
`preflight input file paths must be absolute`として拒否したのは意図したsecurity policyであり、
失敗はworkflow orchestration側にある。元runはfailureのまま保持し、再実行、削除、checkの
上書き、tag移動、asset置換を行わない。

`Release post-publish recovery` workflowは入力なし、`main`限定、`actions: read`と
`contents: read`だけで実行する。v0.5.0のcommit、tree、signed annotated tag object、
exact Full CI run `31923533506`、元Release run、元17 jobの結論集合、evidenceのSHA-256
`13e253b3759a9729f43ff8dbe6f6a48191770681b02a57cb5197bc908ab77524`を固定する。
公開archive内のWeb workerはNode.js 24以上を要求するため、workflowは元Release jobと同じ
Node.js 24.18.0をcanary前に固定する。このruntime setupを省略したrunner既定Nodeでの
scan failureを、公開packageの不良やimmutable release closureの失敗として扱ってはならない。
GitHub Release APIの52 assetをevidence内の51 asset inventoryと照合し、evidence、Linux
archiveとchecksum、同targetのcompiler-pack archiveとchecksum、compiler-pack requirementを
公開面から再取得する。digest検証後にcompiler packをcanary専用outputへ展開し、requirementを
同じ親へbyte-identicalに配置する。その後、共通canaryへ絶対パスを渡してsafe scan、
`agent-config`、`initialize`、`tools/list`、`get_context`を完走する。GitHub Releaseへのmutation
APIは呼ばず、green recovery runを元runとpost-publish evidenceに連結した復旧証明とする。

## Agent dogfood v2（code health）Phase 2 pinning

Issue #436 の Phase 2 は、公開済み `v0.5.4-rc.2` を candidate、
`v0.5.4-rc.1` を baseline に固定する。オーナー実機
`aarch64-apple-darwin` で baseline / MCP 各 3 サンプルを実行し、その evidence と
v2 report を stable-release-gate で必須検証する。

リポジトリは shallow でない full-history clone を使う。working tree は
`fixtures/agent-dogfood-v2/spec.json` に定義した順序付き non-cone sparse-checkout に
固定する。これにより hotspot の churn 履歴を保ちつつ、配布物の固定
クエリ上限内で code-health 解析を完遂させる。runner は shallow clone、通常の
full working tree、sparse path の不一致を実行前に拒否する。
加えて `.git/config` と worktree 固有 config を別々に閉じて検査し、
`extensions.worktreeConfig=true`、`core.sparseCheckout=true`、
`core.sparseCheckoutCone=false` 以外の worktree 設定を拒否する。

1. RC candidate commit のクリーンチェックアウトで
   `depgraph health list --kind unused-file`（または同等の MCP 呼び出し）が
   **1 件以上**であることを実測する。0 件なら Phase 2 を hard fail し、kind
   差し替えや claim 降格は行わない。
2. `v0.5.4-rc.1` と `v0.5.4-rc.2` の順に safe-scan snapshot を再生成し、
   baseline を `agent-tools-baseline`、candidate を `rc-candidate` として digest を採取する。
3. 実走 host identity を exact に確定する: Codex CLI の実測
   `cli_version`（`codex --version` の実測文字列。例: `codex-cli 0.146.0`）、
   model、`reasoning_effort`。sandbox は `read-only`、approval_policy は
   `never` のまま。以後の全 6 サンプルはこの tuple で固定する。runner は
   裸の `X.Y.Z` と `codex-cli X.Y.Z` を同一ホストとして照合する。
4. `gh release download` で RC 配布物を取得し sha256 を spec に pin する。
   タグは canonical な `vX.Y.Z-rc.N` とし、archive / compiler-pack / MCP smoke
   のファイル名をその product version（`X.Y.Z`）から導出した版付き名へ置換する。
   `release_status` を `"pinned"` にし、全 `PENDING-RELEASE` を実値へ置換する。
   `prompt.md` の `{{repository.baseline_commit}}` はそのまま残し、runner が
   実走時に pinned baseline OID を注入する。
   runner は公開 archive を一時展開して package 全体を比較し、compiler-pack は
   requirement、archive 内 manifest、全ファイルの path / size / mode / sha256 を照合する。
5. `node scripts/agent-dogfood.mjs lint-spec --pinned fixtures/agent-dogfood-v2/spec.json`
   が、kinds=`unused-file` 固定・claim 13 の `count>=1`・claim 14 の
   `supported` を含めて通ることを確認する。`run` / `verify` / `aggregate` も
   同じ unused-file 不変条件と RC タグ / 資産名 / manifest 版の一致を強制する。
6. `agent-dogfood.mjs run` で baseline / mcp 各 3 サンプルを実走し、
   `verify` が全 6 サンプルの host identity 完全一致と environment 整合を強制する
   ことを確認する。MCP trace は固定順の call plan、引数、candidate snapshot、
   動的 ID の受け渡しまで一致させる。gate 閾値（accuracy 90% / major recall 100%）を満たすこと。
7. `fixtures/agent-dogfood-v2/evidence/<rc-tag>/` に 32 ファイルをチェックインする。
8. `xtask/src/main.rs` へ v2 report path / sha256 pin と
   `release_status == "pinned"` assert を追加し、
   `.github/workflows/release.yml` の stable-release-gate へ v2 report を配線する。
   Rust テストの v2 evidence 検証を有効化する。
9. Phase 2 完了後に Issue #436 を close する。

## 失敗時の扱い

runner障害や一時的なdownload失敗でsourceを変更しない場合は、同じRelease runの失敗jobを再実行できる。

コード、設定、release noteの修正が必要な場合は、push済みタグをforce updateしない。
修正PRを`main`へマージし、手動フルCIを再実行して、次のRC番号または次のversionのタグを作成する。

公開assetとpost-publish evidenceがすでにbyte一致で閉じた後のread-only canary orchestration
だけに不具合があった場合は、対象tag、source、元run、evidence digestを固定した専用recovery
workflowで残りの検証を完走できる。recoveryは元runをsuccessに見せかけず、公開面を変更せず、
元runの成功済みstepと失敗原因をGitHub Actions APIおよびlogから再確認しなければならない。

公開済みreleaseのassetやタグは置き換えない。
配布後に不具合が見つかった場合は、影響範囲をrelease noteへ記録し、修正版を新しいpatch versionとして公開する。

## 通常運用

通常のPRでは高速CIとGreptileだけを完了条件にする。
OS固有処理、toolchain、依存関係、package、release workflow、性能契約を変更するPRでは、マージ前にも`workflow_dispatch`で対象branchのフルCIを実行する。
リリース時は`main`のフルCIを一度通し、そのexact commitへタグを作成する。

## v0.8.0 minor release

v0.8.0 は main の `ad8aade5`（`v0.7.8` 以降にマージした `#680`〜`#867` と `#874` の変更を収録）を基点に、Python の静的解析、影響分析とレポートのコマンド、MCP の影響分析の拡張、製品と adapter の版、native smoke の実測値、リリースノートを更新する。
公開済み v0.7.8 の署名 tag と source `5ee7b4b01ebc0f4c42779db518c69b02ee8617e6` は履歴として固定する。
v0.7.1 限定の性能 waiver は v0.8.0 に適用しない。
`release/0.8` は、exact Full CI が成功した main の candidate に新しく作る。その後、同じ source に署名 tag `v0.8.0` を作る。
`release/0.7` は v0.7 系の履歴として残し、v0.8.0 の candidate へは進めない。
