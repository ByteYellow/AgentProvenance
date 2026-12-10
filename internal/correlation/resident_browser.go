package correlation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"time"
)

const ResidentBrowserRule = "agentprov.linux_cdp_download/v1"

type residentBrowserDownload struct {
	guid, frame, urlSHA, from string
	tid                       int
}

type cdpBrowserTrace struct {
	Schema      string `json:"schema"`
	Run         string `json:"run"`
	Boot        string `json:"boot_id"`
	BrowserStat string `json:"browser_stat"`
	ThreadStat  string `json:"thread_stat"`
	ThreadGroup int    `json:"thread_group"`
	RequestID   string `json:"request_id"`
	At          string `json:"observed_at"`
	Rename      string `json:"rename"`
	FileSHA     string `json:"file_sha256"`
	FileBytes   *int   `json:"file_bytes"`
	Policy      struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Behavior string `json:"behavior"`
			Path     string `json:"downloadPath"`
			Events   bool   `json:"eventsEnabled"`
		} `json:"params"`
	} `json:"download_policy"`
	PolicyReply struct {
		ID     int       `json:"id"`
		Result *struct{} `json:"result"`
	} `json:"policy_reply"`
	Begin struct {
		Method string `json:"method"`
		Params struct {
			Frame    string `json:"frameId"`
			GUID     string `json:"guid"`
			URL      string `json:"url"`
			Filename string `json:"suggestedFilename"`
		} `json:"params"`
	} `json:"will_begin"`
	Complete struct {
		Method string `json:"method"`
		Params struct {
			GUID     string `json:"guid"`
			State    string `json:"state"`
			Path     string `json:"filePath"`
			Received *int   `json:"receivedBytes"`
			Total    *int   `json:"totalBytes"`
		} `json:"params"`
	} `json:"completed"`
}

var chromeRename = regexp.MustCompile(`^renameat\(AT_FDCWD(?:<[^>]+>)?, "(/[a-zA-Z0-9._/-]+)", AT_FDCWD(?:<[^>]+>)?, "(/[a-zA-Z0-9._/-]+)"\)$`)

// The local receiver reserves a target for one navigation to a unique URL.
// The request/reply frames are also required at readback: neither a GUID in
// an application record nor a successful rename is a dispatch on its own.
func parseCDPBrowserTrace(raw []byte, run string) (ResidentFile, error) {
	bad := errors.New("incomplete or inconsistent Chromium download witness")
	var t cdpBrowserTrace
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&t) != nil || t.Schema != ResidentBrowserRule || t.Run != run || !residentID.MatchString(run) ||
		!bootID.MatchString(t.Boot) || !residentID.MatchString(t.RequestID) || !residentHash.MatchString(t.FileSHA) {
		return ResidentFile{}, bad
	}
	pid, parent, start, ok := linuxProcessStat(t.BrowserStat)
	tid, _, threadStart, threadOK := linuxProcessStat(t.ThreadStat)
	_, timeErr := time.Parse(time.RFC3339Nano, t.At)
	if !ok || parent <= 0 || !threadOK || t.ThreadGroup != pid || threadStart < start || timeErr != nil {
		return ResidentFile{}, bad
	}
	if t.Policy.ID <= 0 || t.Policy.Method != "Browser.setDownloadBehavior" || t.Policy.Params.Behavior != "allowAndName" ||
		!t.Policy.Params.Events || t.PolicyReply.ID != t.Policy.ID || t.PolicyReply.Result == nil {
		return ResidentFile{}, bad
	}
	begin, complete := t.Begin.Params, t.Complete.Params
	u, err := url.Parse(begin.URL)
	if t.Begin.Method != "Browser.downloadWillBegin" || t.Complete.Method != "Browser.downloadProgress" ||
		!residentID.MatchString(begin.Frame) || !bootID.MatchString(begin.GUID) || complete.GUID != begin.GUID ||
		complete.State != "completed" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return ResidentFile{}, bad
	}
	if t.FileBytes == nil || *t.FileBytes < 0 || *t.FileBytes > 8<<20 || complete.Received == nil ||
		complete.Total == nil || *complete.Received != *t.FileBytes || *complete.Total != *t.FileBytes {
		return ResidentFile{}, bad
	}
	call, ret := traceResult(t.Rename)
	rename := chromeRename.FindStringSubmatch(call)
	if ret != "0" || rename == nil || rename[2] != complete.Path || path.Clean(rename[2]) != rename[2] ||
		path.Dir(rename[2]) != t.Policy.Params.Path || path.Base(rename[2]) != begin.GUID || rename[1] != rename[2]+".crdownload" {
		return ResidentFile{}, bad
	}
	return ResidentFile{
		Witness: ResidentBrowserWitness + "-" + traceSHA(raw), Path: rename[2], Bytes: *t.FileBytes,
		FileSHA: t.FileSHA, Child: pid, Parent: parent, At: t.At, RequestID: t.RequestID,
		Executor: fmt.Sprintf("linux:%s:%d:%d", t.Boot, pid, start),
		browser:  &residentBrowserDownload{guid: begin.GUID, frame: begin.Frame, urlSHA: traceSHA([]byte(begin.URL)), from: rename[1], tid: tid},
	}, nil
}
