# t122 交付说明：ACME `Link` 备用链解析按 RFC 8288 重写

环境：Windows 11 原生，`go version go1.27.4 windows/amd64`。所有探针均为
`httptest` 本地回环夹具，离线运行，未访问任何真实 ACME CA。

## 1. 根因定位

缺陷点只有一处：`acme/acme.go` 中的 `linkHeader`（修复前位于第 721 行附近，
修复后入口仍在 `acme/acme.go:740`）。它是 `Client.ListCertAlternates`
（`acme/rfc8555.go:530`）解析备用证书链的唯一入口。

修复前的实现：

```go
func linkHeader(h http.Header, rel string) []string {
	var links []string
	for _, v := range h["Link"] {
		parts := strings.Split(v, ";")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if !strings.HasPrefix(p, "rel=") {
				continue
			}
			if v := strings.Trim(p[4:], `"`); v == rel {
				links = append(links, strings.Trim(parts[0], "<>"))
			}
		}
	}
	return links
}
```

它把一个完整的 Link 字段值当成“一个链接 + 若干分号段”，并且目标 URI 永远取
**整个字段值按 `;` 切出的第一段 `parts[0]`**，而不是命中的那条 link-value
自己的尖括号内容。三类静默失败都由这个形状产生：

1. **合并多链接后只剩第一条（甚至全丢）。**
   代码从不按逗号拆分，因此根本不识别“同一字段值内的多条链接”。代理把
   `<u1>;rel="alternate", <u2>;rel="alternate"` 合并成一行后，按 `;` 切出的
   中段是 `rel="alternate", <u2>`，去引号后不等于 `alternate`；等到后面独立的
   `rel="alternate"` 命中时，追加的却是 `parts[0]`（即 `u1`）。在目标本身含
   分号等更复杂的组合下，连 `u1` 的 rel 段都会被污染，结果直接为 `nil`
   （合并代理端到端探针实测即返回 `nil`）。

2. **目标含分号被截断，后续下载 404。**
   `strings.Split(v, ";")` 会把尖括号 URI-Reference 内部合法的 `;` 一并切断。
   `<https://host/crt/2;matrix=a;b>` 的 `parts[0]` 只剩
   `<https://host/crt/2`，再 `Trim(..., "<>")` 得到
   `https://host/crt/2`。客户端随后 GET 这个截断地址，CA/源站没有对应资源，
   返回 404。回归矩阵在旧代码上实测得到 `/crt/2`、`/dl?x=1` 等截断值；
   专门的下载探针证明：原文 URL 返回 200，而旧解析器产出的截断形式返回 404。

3. **参数名大小写 / 等号两侧空白变体被丢弃。**
   `strings.HasPrefix(p, "rel=")` 既大小写敏感，也不容忍空白：`REL=`、
   `Rel=`、`rel =`、`rel= "..."` 全部不匹配。
   `strings.Trim(p[4:], "\"")` 只是掐头去尾的引号字符，既不跳过 OWS，
   也不是 quoted-string 解码。代理对头部做名称规范化或空白规整后，原本可用的
   条目就被静默跳过。

此外，旧实现完全没有引号感知：引号串内的 `;` 会被当成分隔符，可能把
`title="x; rel=alternate"` 切出一个假的 `rel=alternate"` 段并误判命中；
引号内的逗号同样不受保护。rel 的匹配是整串全等比较，
`rel="alternate canonical"` 这类多关系值不可能命中 `alternate`。

**为什么全程没有错误值：** `linkHeader` 的签名只返回 `[]string`，没有
`error`；`ListCertAlternates` 即便只解析出部分候选也返回 `nil` 错误。
故障因此延后并转移到其他位置暴露——备用链缺失（静默回退到默认链），或下载
截断 URL 时的 404——表象与解析根因相隔很远。

## 2. 旧解析违反了 RFC 8288 的哪些语法

RFC 8288 第 3 节给出的字段 ABNF：

```
Link       = #link-value
link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )
link-param = token BWS [ "=" BWS ( token / quoted-string ) ]
```

- **违反 `Link = #link-value`（RFC 8288 §3；`#rule` 见 RFC 7230 §7）。**
  一个字段值是逗号分隔的 0..n 条 link-value，且 RFC 7230/9110 允许中间设备把
  多个同名字段行合并成这种逗号列表形态。旧代码完全不按逗号解析多条 link-value。

- **违反 `link-value = "<" URI-Reference ">" ...` 的边界。**
  URI-Reference 由尖括号界定，`;`、`,` 在尖括号内是 URI 原文
  （RFC 3986 中 `;` 属于 sub-delims，逗号也可出现在路径/查询中）。旧代码
  裸按 `;` 切分，等于否认尖括号边界；并且把目标锚定到整个字段的 `parts[0]`，
  而不是当前 link-value 的 `<...>` 内容。RFC 8288 §3.3 也明确提到 `;`、`,`
  只有在引号等结构之外才充当分隔符。

- **违反 `link-param = token BWS [ "=" BWS ... ]`。**
  参数名是 token，HTTP 参数名按大小写不敏感处理；`=` 两侧的 BWS/OWS
  （SP/HTAB）不影响语义。旧代码用大小写敏感且不容忍空白的字面前缀
  `"rel="` 识别参数。

- **违反 quoted-string / quoted-pair 规则（RFC 7230 §3.2.6，经 RFC 8288 §3
  “value after any necessary unquoting (as per [RFC7230], Section 3.2.6)”
  纳入）。** 旧代码不识别引号区域，引号内的 `,`、`;` 被当作语法分隔符，
  引号内出现的 `rel=` 文本会被误当成参数；对取值只做两端 `"` 的 Trim，
  不会按 quoted-pair 处理反斜杠转义（例如 `rel="alter\nate"` 应解码为
  `alternate`）。

- **违反 rel 取值语法（RFC 8288 §3.3）：**
  `relation-type *( 1*SP relation-type )`。一个 rel 参数可含多个空格分隔的
  关系类型，各自独立成立；旧代码把整个值与单个关系词做全等比较。已注册关系
  类型还应按 RFC 8288 §2.1.1 大小写不敏感比较。

- **不符合 RFC 8288 §1.2 援引的 RFC 7230 §2.5 健壮性原则。**
  语法不完整的条目应跳过而不是中断整个字段/响应的处理，且本函数没有错误返回
  通道——这与题面“跳过坏条目、不产生错误值”的要求一致。

## 3. 为什么只在部分部署路径间歇出现

同一份客户端二进制，故障是否显形取决于链路上的中间设备如何改写线路形态，以及
CA 给出的 URL/参数长什么样：

- **直连 CA 正常：** CA（例如 Go 服务端多次 `Header().Add("Link", ...)`）
  通常输出多行独立的 `Link:` 字段。Go 客户端的 `h["Link"]` 每个字段行是
  slice 中一个独立元素，旧循环“每行一条链接”的简单形态恰好能工作。
- **经过会合并响应头的反向代理才丢链接：** 这类代理/CDN/规范化中间件会把多个
  `Link` 行按 `#rule` 合并成一行逗号列表（这是标准允许的合法序列化）。
  旧解析器没有逗号列表概念，于是多链接丢失/错位。而透传多行的代理、或
  HTTP/2 下保留多字段的路径不触发——部署拓扑不同，现象不同。
- **分号截断是 URL 形态依赖：** 只有备用链目标本身带 `;`（矩阵参数或查询串
  分隔风格）时才触发；不同 CA、证书/订单路径的 URL 形态不同，因此表现为
  “有时 404”。
- **大小写/空白丢弃是代理规范化依赖：** 有的中间件会把参数名规范化成
  `Rel`/`REL`、或在 `=` 两侧补空白；有的原样透传。只有做了前一类改写的路径
  才命中解析器的脆弱点。
- **静默放大“间歇性”观感：** 解析层不返回错误，候选变少或被截断都无日志；
  最终症状可能是默认链与备用链差异、部分老设备不信任证书，或下载阶段的 404，
  时间和位置都远离真正的解析错误。

## 4. 修复与设计取舍

重写仍放在 `acme/acme.go`，保持唯一已知入口签名
`func linkHeader(h http.Header, rel string) []string` 不变，新增一个光标语义的
`linkValueParser`：

- 逐字符扫描，先按 `#link-value` 恢复条目，再从当前条目的第一个 `>` 前
  **原文切片** URI-Reference：逗号、分号、空白一律不截断、不 Trim、不改写，
  也不做相对 URI 解析（沿用旧 API“返回 URI-Reference 原文”的契约；ACME 的
  备用链都是绝对 URL，题面也明确要求不改写）。
- 参数名按 token 读取并 `strings.EqualFold` 匹配 `rel`；`;` 前后与 `=` 两侧的
  OWS（SP/HTAB，即 RFC 8288 的 BWS）全部跳过。
- 引号串按 RFC 7230 §3.2.6 扫描并解码 quoted-pair；引号内的 `,`、`;` 不参与
  分隔，引号内的 `rel=` 文本只属于某个参数值。
- rel 值用 `strings.Fields` 拆成多个关系词，逐词匹配；关系词按 RFC 8288
  §2.1.1 对已注册关系类型做大小写不敏感比较（ACME 查询的 `alternate` 属此类；
  扩展关系类型 URI 的大小写敏感性在此调用面不涉及）。
- **顺序与去重：** 严格按 `h["Link"]` 的字段行顺序、字段值内的出现顺序追加；
  重复目标不去重、不合并（既有 `TestLinkHeader` 的 `<dup>` 用例与题面均锁定
  此行为）。无命中时 `links` 仍为 nil，保持既有测试用 `reflect.DeepEqual`
  对 `nil` 的断言。
- **多候选的“取舍”：** 同一关系的所有候选全部按序返回。没有把“选哪条链”
  塞进 `ListCertAlternates`：该导出 API 的文档契约就是把备用 URL 全量交给调用方
  再自行 `FetchCert`；选择涉及信任库、链兼容性与验证策略，应由调用方决定。
  解析层擅自取第一条反而会重新引入单点丢失。
- **坏条目策略（自行设计部分）：** 语法不完整的单条 link-value 跳过，不影响
  同一字段值/同一响应中的其他条目，也不产生 error。恢复点是引号感知的“下一个
  顶层逗号”；对“左尖括号未闭合、但后面又出现新 `<...>`”的形态，会在第二个
  `<` 处重启，尽量保住后续好条目。完全没有 `>` 的字段行只作废该字段行，其他
  `Link` 字段行照常处理。末尾分号、连续分号产生的空参数段按宽容方式跳过
  （旧实现也能容忍这类常见写法）。
- 对裸参数值采取比 ABNF token 略宽松的扫描（读到下一个 `;` 或顶层逗号为止），
  以便兼容未加引号的空格多关系值；这不会影响任何合法形态。

## 5. 回归覆盖与验证结果

新增 `acme/linkheader_t122_test.go`（未改动既有两个测试文件）：

- `TestLinkHeaderT122RFC8288Matrix`：30 个表驱动子用例，覆盖
  合并多链接、目标含分号、目标含逗号、引号内逗号与分号、引号内 rel 诱饵、
  quoted-pair 转义解码、参数名大小写、等号两侧/分号周围空白（含 HTAB）、
  多关系取值（含未加引号形态与大小写）、重复目标不合并、跨字段行顺序、
  好坏条目共存、游离 `;rel=`、未闭合尖括号恢复、空值/空列表元素、
  末尾/连续分号空参数段等。
- `TestListCertAlternatesT122MergingProxy`：用 `httptest` +
  `httputil.ReverseProxy` 搭了一个真实的“合并响应头反向代理”夹具：CA 发出 6 行
  `Link`，代理在 `ModifyResponse` 中合并为一行，客户端经代理调用
  `ListCertAlternates`，断言 4 个备用链（含分号/逗号目标、`REL =` 变体、
  多关系值）全部按序返回，index 与坏条目被排除。
- `TestLinkHeaderT122SemicolonDownloadProbe`：回环夹具证明分号目标原文 GET
  为 200，而旧解析器的分号前截断形式为 404，闭环复现线上症状。

既有 `TestLinkHeader`（`acme/acme_test.go:669`）与
`TestRFC_ListCertAlternates`（`acme/rfc8555_test.go:1208`）原样保持通过。

TDD 留痕：新矩阵在旧实现上如预期大面积 FAIL（第一条丢失、分号截断、诱饵误中、
大小写/空白全丢等），重写后全绿。

验收命令与结果（`-count=1` 禁缓存）：

```
go test -count=1 ./acme/... ./cryptobyte/...
ok  	golang.org/x/crypto/acme                      24.828s
ok  	golang.org/x/crypto/acme/autocert              8.183s
?   	golang.org/x/crypto/acme/autocert/internal/acmetest  [no test files]
?   	golang.org/x/crypto/acme/internal/acmeprobe         [no test files]
ok  	golang.org/x/crypto/cryptobyte                  1.921s
?   	golang.org/x/crypto/cryptobyte/asn1             [no test files]
```

`go vet ./acme/` 无告警，`gofmt -l` 对改动文件无输出。

备注：工作区中 `go.sum` 的修改在本次会话开始前的 git 快照状态里就已存在
（初始 `git status` 即为 `M go.sum`），本次修复未改动它。
