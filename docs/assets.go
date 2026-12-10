// Package docs embeds the public documentation shared by local and online demos.
package docs

import (
	"embed"
	"strings"
)

// Files excludes acceptance reports, internal plans and implementation proposals.
//
//go:embed release-start.md capabilities.md agent-context.md graph-commands.md amd64-kvm-k3s.md native-capture-spool.md deployment-modes.md security-commands.md compliance.md python-sdk.md ai-tools.md ai-access.md telemetry-schema.md comparisons.md supply-chain-demo.md falco-receiver.md openapi.yaml agent-context-api.yaml releases/*.md zh-CN/release-start.md zh-CN/capabilities.md zh-CN/agent-context.md zh-CN/graph-commands.md zh-CN/amd64-kvm-k3s.md zh-CN/native-capture-spool.md zh-CN/deployment-modes.md zh-CN/security-commands.md zh-CN/compliance.md zh-CN/python-sdk.md zh-CN/ai-tools.md zh-CN/ai-access.md zh-CN/telemetry-schema.md zh-CN/comparisons.md zh-CN/supply-chain-demo.md zh-CN/falco-receiver.md zh-CN/openapi.yaml zh-CN/releases/*.md img/*.png img/*.gif assets/*.svg assets/*.png assets/brand/*.svg assets/brand/*.png
//go:embed audit-associations-api.yaml replay-export-api.yaml zh-CN/audit-associations-api.yaml
//go:embed upgrading-v0.10.1.md zh-CN/upgrading-v0.10.1.md
//go:embed demo-library.md zh-CN/demo-library.md execution-handoff.md zh-CN/execution-handoff.md execution-handoff-api.yaml
//go:embed gvisor-seccheck.md zh-CN/gvisor-seccheck.md notebook-context.md zh-CN/notebook-context.md browser-context.md browser-context.zh-CN.md
//go:embed capture-manifest-api.yaml
//go:embed derived-evidence.md zh-CN/derived-evidence.md
//go:embed workspace.md zh-CN/workspace.md runtime-adapters.md zh-CN/runtime-adapters.md
//go:embed validation/kata-qemu.md zh-CN/validation/kata-qemu.md
//go:embed execution-attribution.md zh-CN/execution-attribution.md harness-attribution.md zh-CN/harness-attribution.md
var Files embed.FS

type Entry struct{ ID, Title, Path, Group string }
type Group struct {
	Title   string
	Entries []Entry
}

func (e Entry) Source(chinese bool) string {
	if !chinese {
		return e.Path
	}
	if e.Path == "docs/browser-context.md" {
		return "docs/browser-context.zh-CN.md"
	}
	if strings.HasPrefix(e.Path, "docs/") {
		return "docs/zh-CN/" + strings.TrimPrefix(e.Path, "docs/")
	}
	return strings.TrimSuffix(e.Path, ".md") + ".zh-CN.md"
}

func Catalog() []Entry {
	return []Entry{
		{"start", "Project overview", "README.md", "Start here"},
		{"quickstart", "Getting started", "docs/release-start.md", "Start here"},
		{"capabilities", "Capabilities and architecture", "docs/capabilities.md", "Start here"},
		{"agent-session", "Agent session", "docs/agent-context.md", "Record and deploy"},
		{"capture", "Linux, KVM and Kubernetes", "docs/amd64-kvm-k3s.md", "Record and deploy"},
		{"deployment", "Deployment modes", "docs/deployment-modes.md", "Record and deploy"},
		{"durable-capture", "Continuous capture and recovery", "docs/native-capture-spool.md", "Record and deploy"},
		{"execution-handoff", "Cross-sandbox execution", "docs/execution-handoff.md", "Record and deploy"},
		{"workspace", "Controlled remote workspace", "docs/workspace.md", "Record and deploy"},
		{"runtime-adapters", "Runtime adapters", "docs/runtime-adapters.md", "Record and deploy"},
		{"gvisor-seccheck", "gVisor collection", "docs/gvisor-seccheck.md", "Record and deploy"},
		{"demo-library", "Choose an investigation", "docs/demo-library.md", "Investigate evidence"},
		{"graph", "Trace and compare", "docs/graph-commands.md", "Investigate evidence"},
		{"execution-attribution", "Execution attribution", "docs/execution-attribution.md", "Investigate evidence"},
		{"derived-evidence", "Evidence delivery and verification", "docs/derived-evidence.md", "Investigate evidence"},
		{"security", "Security and policies", "docs/security-commands.md", "Investigate evidence"},
		{"compliance", "Compliance evidence", "docs/compliance.md", "Investigate evidence"},
		{"supply-chain", "Supply-chain investigation", "docs/supply-chain-demo.md", "Investigate evidence"},
		{"ai-tools", "AI tools and MCP", "docs/ai-tools.md", "Integrate"},
		{"ai-access", "API access and permissions", "docs/ai-access.md", "Integrate"},
		{"python", "Python integration", "docs/python-sdk.md", "Integrate"},
		{"telemetry", "Telemetry schema", "docs/telemetry-schema.md", "Integrate"},
		{"harness-attribution", "Harness attribution", "docs/harness-attribution.md", "Integrate"},
		{"notebook-context", "Notebook context", "docs/notebook-context.md", "Integrate"},
		{"browser-context", "Browser context", "docs/browser-context.md", "Integrate"},
		{"comparisons", "Related projects", "docs/comparisons.md", "Reference"},
		{"falco", "Falco compatibility", "docs/falco-receiver.md", "Reference"},
		{"release-notes", "Release notes", "docs/releases/v1.1.0.md", "Reference"},
		{"upgrade-v0.10.1", "Upgrade to v0.10.1", "docs/upgrading-v0.10.1.md", "Reference"},
		{"changelog", "Release history", "CHANGELOG.md", "Reference"},
	}
}
func Groups() []Group {
	var groups []Group
	for _, entry := range Catalog() {
		if len(groups) == 0 || groups[len(groups)-1].Title != entry.Group {
			groups = append(groups, Group{Title: entry.Group})
		}
		groups[len(groups)-1].Entries = append(groups[len(groups)-1].Entries, entry)
	}
	return groups
}

// Pages adds linked reference pages without crowding current documentation navigation.
func Pages() []Entry {
	pages := Catalog()
	pages = append(pages, Entry{"kata-qemu-acceptance", "Kata/QEMU acceptance", "docs/validation/kata-qemu.md", "Reference"})
	for _, version := range []string{"v0.7.2", "v0.8.0", "v0.8.1", "v0.8.2-rc.1", "v0.8.2-rc.2", "v0.8.2", "v0.9.0", "v0.10.0", "v0.10.1", "v1.0.0-preview", "v1.0.0", "v1.1.0"} {
		pages = append(pages, Entry{"release-" + version, version, "docs/releases/" + version + ".md", "Reference"})
	}
	return pages
}
