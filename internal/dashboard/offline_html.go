package dashboard

import (
	"bytes"
	"fmt"
	htmltext "html"
	"net/url"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/i18n"
	"golang.org/x/net/html"
)

func offlineReplayHTML(raw []byte, locale i18n.Locale) ([]byte, error) {
	return offlineReplayHTMLSelection(raw, locale, ReplaySelection{Scope: "whole_run"}, false)
}

func offlineReplayHTMLSelection(raw []byte, locale i18n.Locale, selection ReplaySelection, analysisOmitted bool) ([]byte, error) {
	partial := selection.Scope == "session" || len(selection.ExcludeRecords) > 0 || len(selection.ExcludeCategories) > 0 || len(selection.ExcludeAttachments) > 0
	return offlineReplayHTMLSet(raw, locale, []ReplaySelection{selection}, partial, analysisOmitted)
}

func offlineReplayHTMLSet(raw []byte, locale i18n.Locale, selections []ReplaySelection, partial, analysisOmitted bool) ([]byte, error) {
	return renderReadingPage(raw, locale, selections, partial, analysisOmitted, "", false)
}

func renderReadingPage(raw []byte, locale i18n.Locale, selections []ReplaySelection, partial, analysisOmitted bool, defaultRun string, gallery bool) ([]byte, error) {
	delivery := DeliveryReading
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	var head, body *html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "head" {
				head = n
			} else if n.Data == "body" {
				body = n
			}
			for i, a := range n.Attr {
				if a.Key != "href" && a.Key != "src" {
					continue
				}
				u, parseErr := url.Parse(a.Val)
				if parseErr != nil {
					continue
				}
				switch {
				case u.Path == "/assets/i18n.js":
					n.Attr[i].Val = "../assets/i18n." + string(locale) + ".js"
				case strings.HasPrefix(u.Path, "/assets/"):
					n.Attr[i].Val = ".." + u.Path
				case u.Path == "/":
					lang := u.Query().Get("lang")
					if lang != "zh-CN" {
						lang = "en"
					}
					n.Attr[i].Val = "../" + lang + "/index.html"
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if head == nil || body == nil {
		return nil, fmt.Errorf("dashboard HTML is missing its head or body")
	}
	if partial {
		head.AppendChild(&html.Node{Type: html.ElementNode, Data: "meta", Attr: []html.Attribute{{Key: "name", Val: "agentprov-replay-selection"}, {Key: "content", Val: "partial"}}})
	}
	defaultMeta := ""
	if defaultRun != "" {
		defaultMeta = `<meta name="agentprov-default-run" content="` + htmltext.EscapeString(defaultRun) + `">`
	}
	prepend := func(parent *html.Node, text string) error {
		nodes, err := html.ParseFragment(strings.NewReader(text), parent)
		if err != nil {
			return err
		}
		first := parent.FirstChild
		for _, n := range nodes {
			parent.InsertBefore(n, first)
		}
		return nil
	}
	// No network connections, embedded documents or form submissions are needed
	// to view an export. The application scripts are the same trusted reader.
	if err = prepend(head, `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'"><meta name="agentprov-site-root" content="../">`+defaultMeta+`<script src="../assets/catalog.js"></script><script src="../assets/offline.js"></script><script src="../assets/replay.js"></script><style>#live{display:none}.offline-replay-bar{padding:10px 26px;border-bottom:1px solid var(--line);font-size:12px;color:var(--mut);display:flex;gap:16px;flex-wrap:wrap}.offline-replay-bar a{color:var(--acc)}</style>`); err != nil {
		return nil, err
	}
	label, verification, err := offlineDeliveryText(locale, delivery)
	if err != nil {
		return nil, err
	}
	scope, inventory := "Whole run · recorded content", "Export inventory"
	if locale == i18n.Chinese {
		scope, inventory = "整个 Run · 已保存内容", "导出清单"
	}
	selection := selections[0]
	if len(selections) > 1 {
		scope = fmt.Sprintf("Selected runs: %d; see inventory for each scope", len(selections))
		if locale == i18n.Chinese {
			scope = fmt.Sprintf("已选 %d 个 Run，各自范围见导出清单", len(selections))
		}
	} else if selection.Scope == "session" {
		scope = "Session selection · " + selection.Harness + " / " + selection.SessionID
		if locale == i18n.Chinese {
			scope = "会话范围 · " + selection.Harness + " / " + selection.SessionID
		}
	}
	if len(selections) == 1 && (len(selection.ExcludeRecords) > 0 || len(selection.ExcludeCategories) > 0 || len(selection.ExcludeAttachments) > 0) {
		scope += " · exclusions applied"
		if locale == i18n.Chinese {
			scope = strings.TrimSuffix(scope, " · exclusions applied") + " · 已按选择排除记录"
		}
	}
	if analysisOmitted {
		if locale == i18n.Chinese {
			scope += " · 部分分析未纳入，详见导出清单"
		} else {
			scope += " · some analyses omitted; see inventory"
		}
	}
	links := ""
	if gallery {
		links = `<a data-site-navigation href="../../../` + string(locale) + `/index.html">` + i18n.T(locale, "← Demo library") + `</a><a data-site-navigation href="../../../` + string(locale) + `/guides/start.html">` + i18n.T(locale, "Documentation") + `</a><a data-site-navigation href="https://github.com/ByteYellow/AgentProvenance/releases/latest">` + i18n.T(locale, "Download CLI") + `</a>`
	}
	if err = prepend(body, `<nav class="offline-replay-bar" data-delivery-mode="`+delivery+`" data-verification-state="not_checked">`+links+`<strong>`+label+`</strong><span>`+htmltext.EscapeString(scope)+`</span><span class="offline-signature-status">`+verification+`</span><a href="../export-inventory.json" target="_blank" rel="noopener">`+inventory+`</a></nav>`); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = html.Render(&out, doc)
	return out.Bytes(), err
}

func offlineDeliveryText(locale i18n.Locale, delivery string) (label, verification string, err error) {
	label, verification = "Offline replay · unsigned sharing copy", "Recipient verification: not run"
	if locale == i18n.Chinese {
		label, verification = "离线回放 · 未签名的分享副本", "接收方验证：尚未执行"
	}
	switch delivery {
	case DeliveryReading:
	case DeliveryDerived, DeliveryOriginals:
		label, verification = "Offline replay · exporter-signed reader", "Signatures supplied · recipient verification pending"
		if delivery == DeliveryOriginals {
			label = "Offline replay · original bundles and signed reader"
		}
		if locale == i18n.Chinese {
			label, verification = "离线回放 · 导出者签名的阅读副本", "已附签名 · 等待接收方验证"
			if delivery == DeliveryOriginals {
				label = "离线回放 · 原始证据包与签名阅读副本"
			}
		}
	default:
		err = fmt.Errorf("invalid offline delivery mode")
	}
	return
}

// A prepared reading copy can be signed later. Its presentation is part of the
// signed payload, so update it before computing the final manifest hashes.
func signedOfflineHTML(raw []byte, locale i18n.Locale, delivery string) ([]byte, error) {
	label, verification, err := offlineDeliveryText(locale, delivery)
	if err != nil {
		return nil, err
	}
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	var bars int
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "nav" && strings.Contains(" "+htmlAttribute(n, "class")+" ", " offline-replay-bar ") {
			bars++
			for i := range n.Attr {
				if n.Attr[i].Key == "data-delivery-mode" {
					n.Attr[i].Val = delivery
				}
			}
			for child := n.FirstChild; child != nil; child = child.NextSibling {
				text := ""
				if child.Data == "strong" {
					text = label
				} else if child.Data == "span" && htmlAttribute(child, "class") == "offline-signature-status" {
					text = verification
				}
				if text != "" {
					for child.FirstChild != nil {
						child.RemoveChild(child.FirstChild)
					}
					child.AppendChild(&html.Node{Type: html.TextNode, Data: text})
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if bars != 1 {
		return nil, fmt.Errorf("prepared reader must have one delivery banner")
	}
	var out bytes.Buffer
	err = html.Render(&out, doc)
	return out.Bytes(), err
}

func htmlAttribute(n *html.Node, key string) string {
	for _, attr := range n.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

const offlineReplayIndex = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><link rel="icon" href="assets/favicon.svg" type="image/svg+xml"><title>AgentProvenance offline replay</title></head><body><p><a href="en/index.html">English replay</a> · <a href="zh-CN/index.html">中文回放</a></p><script>
const q=new URLSearchParams(location.search),lang=/^zh/i.test(q.get('lang')||navigator.language)?'zh-CN':'en';q.set('live','0');addEventListener('DOMContentLoaded',()=>location.replace(lang+'/index.html?'+q.toString()),{once:true});
</script></body></html>`
