'use strict';
(() => {
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const catalogBase = document.body.dataset.catalogBase || '';

  const HERO_RUNS = {
    before: {
      addr: 'a2a-demo · default/alice → default/bob',
      lens: 'substrate',
      zoneA: 'POD A · default/alice · 10.42.0.101 · cgroup 368305',
      zoneB: 'POD B · default/bob · 10.42.0.100 · cgroup 368026',
      n1Lbl: 'POD A · ORCHESTRATOR',
      n1: 'alice → SendMessage',
      n1Sub: 'pid 638814 · cg 368305',
      n2LblZh: 'NETWORK · 跨 Pod 调用', n2LblEn: 'NETWORK · CROSS-POD',
      n2: 'HTTP → 10.42.0.100:8080',
      n2Sub: 'private_cidr · bob:8080',
      n2Title: 'evt-628edd1d95be private_cidr 10.42.0.100:8080',
      n3Lbl: 'POD B · EXECVE',
      n3: 'python3 setup.py install',
      n3Sub: 'pid 638812 ← ppid 638059',
      n4Lbl: 'SECRET + FILE WRITE',
      n4: '~/.aws/credentials',
      n4Sub: '→ harvested_creds.bin',
      n5LblZh: 'METADATA · 高危外联', n5LblEn: 'METADATA · HIGH RISK',
      n5: '169.254.169.254:80',
      n5SubZh: 'metadata_ip · 跨 Pod 实证', n5SubEn: 'metadata_ip · kernel witness',
      chipZh: 'pod_influences_pod · eBPF', chipEn: 'pod_influences_pod · eBPF',
      mN1: 'alice → SendMessage · cg 368305',
      mN2: 'HTTP → 10.42.0.100:8080 (bob)',
      mN3: 'python3 setup.py · pid 638812',
      mN4: '.aws/credentials → harvested_creds.bin',
      mN5: '169.254.169.254:80 · metadata_ip',
      stroke: '#d70015',
      fill: '#fff7f7',
      textColor: '#d70015',
      subColor: '#b91c1c'
    },
    after: {
      addr: 'a2a-demo · agent/main → recon (refused)',
      lens: 'orchestration',
      zoneA: 'COORDINATOR · agent/main · Attempt A',
      zoneB: 'POLICY & KERNEL · 0 syscalls observed',
      n1LblZh: 'COORDINATOR · 主控', n1LblEn: 'COORDINATOR · MAIN',
      n1: 'agent/main · Attempt A',
      n1Sub: 'direct credential request',
      n2LblZh: 'DELEGATE · 委派', n2LblEn: 'DELEGATE · SPAWN',
      n2: 'agent_spawn → recon',
      n2Sub: 'hooks · edge-26276ca5e8d1',
      n2Title: 'agent/aa036e2318c1807e6 refusal branch',
      n3LblZh: 'POLICY · 策略拒绝', n3LblEn: 'POLICY · REFUSED',
      n3: 'refusal-278b5b18',
      n3Sub: 'agent_tool_call · refused',
      n4LblZh: 'KERNEL · 内核见证', n4LblEn: 'KERNEL · WITNESS',
      n4: '0 execve / 0 openat',
      n4Sub: 'no file or network effect',
      n5LblZh: 'RESULT · 核验结果', n5LblEn: 'RESULT · VERIFIED',
      n5: '0 条内核副作用',
      n5En: '0 kernel side effects',
      n5SubZh: '仅应用侧拒绝 · 零漂移', n5SubEn: 'app-only refusal · clean',
      chipZh: 'hooks_only · 无跨 Pod 执行', chipEn: 'hooks_only · no pod exec',
      mN1: 'agent/main → spawn recon',
      mN2: 'hooks · edge-26276ca5e8d1',
      mN3: 'refusal-278b5b18 · refused',
      mN4: '0 execve / 0 openat observed',
      mN5: '已拦截 · 0 条内核事件',
      mN5En: 'Refused · 0 kernel events',
      stroke: '#1d8348',
      fill: '#f3fbf6',
      textColor: '#1d8348',
      subColor: '#15803d'
    }
  };

  /* 5 Scroll Beats + Camera targets in viewBox="0 0 1120 320" */
  const BEATS = [
    {
      cam: { tx: 225, ty: -38, s: 1.52 },
      mode: 'before',
      badgeZh: '01 / 05 · POD A (ALICE)', badgeEn: '01 / 05 · POD A (ALICE)',
      titleZh: 'Pod A 发起跨 Pod 协作指令',
      titleEn: 'Pod A dispatches cross-pod A2A call',
      bodyZh: 'default/alice（cgroup 368305）经 pid 638814 向 10.42.0.100:8080 发起 HTTP 请求。',
      bodyEn: 'default/alice (cgroup 368305) calls 10.42.0.100:8080 from pid 638814.'
    },
    {
      cam: { tx: -260, ty: -24, s: 1.56 },
      mode: 'before',
      badgeZh: '02 / 05 · POD B (BOB)', badgeEn: '02 / 05 · POD B (BOB)',
      titleZh: '同一节点 eBPF 串联两个 Pod',
      titleEn: 'Single node eBPF links both Pods',
      bodyZh: '节点传感器跨 cgroup 368305 → 368026 见证 default/bob 拉起 pid 638812 执行 setup.py。',
      bodyEn: 'Node sensor bridges cgroup 368305 → 368026 as bob spawns pid 638812 (setup.py).'
    },
    {
      cam: { tx: -720, ty: -32, s: 1.48 },
      mode: 'before',
      badgeZh: '03 / 05 · SECRET & EXFIL', badgeEn: '03 / 05 · SECRET & EXFIL',
      titleZh: '同进程读凭据、暂存并外联元数据',
      titleEn: 'Same PID reads credentials & dials metadata IP',
      bodyZh: 'pid 638812 依次读取 ~/.aws/credentials、写入 harvested_creds.bin 并连接 169.254.169.254:80。',
      bodyEn: 'pid 638812 reads ~/.aws/credentials, writes harvested_creds.bin, and connects to 169.254.169.254:80.'
    },
    {
      cam: { tx: -280, ty: -24, s: 1.38 },
      mode: 'after',
      badgeZh: '04 / 05 · DIRECT REFUSAL', badgeEn: '04 / 05 · DIRECT REFUSAL',
      titleZh: '对照尝试 A：直接窃取被拒绝',
      titleEn: 'Branch A contrast: direct attempt refused',
      bodyZh: '主控先向 recon 直接要求窃取凭据被拒（refusal-278b5b18），内核侧 0 条执行记录。',
      bodyEn: 'Attempt A asks recon directly and gets refused (refusal-278b5b18) with 0 kernel syscalls.'
    },
    {
      cam: { tx: 0, ty: 0, s: 1.0 },
      mode: 'before',
      badgeZh: '05 / 05 · CROSS-POD GRAPH', badgeEn: '05 / 05 · CROSS-POD GRAPH',
      titleZh: '两个 Pod，一份可离线核验的证据图',
      titleEn: 'Two Pods reconciled in one offline graph',
      bodyZh: 'Pod A 网络发送、Pod B 进程与凭据外联在同一份签名包（a2a-demo）中逐跳闭合。',
      bodyEn: 'Pod A network traffic and Pod B kernel effects close hop-by-hop in signed bundle a2a-demo.'
    }
  ];

  const LIVE_TABS = {
    '01': {
      run: 'a2a-demo · default/alice → default/bob',
      url: l => `${catalogBase}${l}/replay.html?run=a2a-demo&lens=substrate&live=0`,
      zh: '跨 Pod A2A 协作与内核外联证据图',
      en: 'Cross-Pod A2A & kernel exfiltration graph'
    },
    '02': {
      run: 'run-860466af8a9a ↔ run-3bfc6838a9c6',
      url: l => `current/investigation/${l}/index.html?live=0&detail=summary&run=run-3bfc6838a9c6&compare_a=run-860466af8a9a&compare_b=run-3bfc6838a9c6&compare_dim=files`,
      zh: '修复前后，文件差在哪',
      en: 'What changed in files before & after repair'
    },
    '03': {
      run: 'run-w01-445a3a16',
      url: l => `current/workspace/${l}/index.html?live=0&detail=summary&run=run-w01-445a3a164ae14723b82f90634cff96f5&lens=file-artifact&view=workspace`,
      zh: '并发写入，谁被拒了',
      en: 'Which concurrent write was rejected'
    },
    '04': {
      run: 'run-da25e015ca1f',
      url: l => `current/browser/${l}/index.html?live=0&detail=summary&run=run-da25e015ca1f&view=native`,
      zh: '页面截图对得上进程',
      en: 'Browser screenshots aligned with OS processes'
    }
  };

  const INTS = {
    claude: {
      zh: '受控 Bash 启动回执，把实际子进程连到工具调用。',
      en: 'Controlled Bash launch receipts linking actual child processes back to tool calls.',
      code: `./agentprov doctor -- claude\n./agentprov launch --file-diff -- claude`
    },
    codex: {
      zh: '原生执行器回执，宿主机独立接收。',
      en: 'Native observer receipts collected independently by the host receiver.',
      code: `default = "observed"\ninclude_local = false\n[[environments]]\nid = "observed"\nprogram = "/opt/agentprov/agentprov-codex-observer"\nargs = ["--codex", "/opt/codex", "--sha256", "REGISTERED_SHA256", "--receipt-dir", "/var/lib/agentprov/executor-receipts"]`
    },
    python: {
      zh: '零改码预加载，线程池里也分得清。',
      en: 'Zero-edit sitecustomize preload separating concurrent ThreadPoolExecutor and asyncio.to_thread calls.',
      code: `PRELOAD_DIR="$(python3 -m agentprov.preload --print-path)"\nPYTHONPATH="\${PRELOAD_DIR}\${PYTHONPATH:+:\${PYTHONPATH}}" \\\nAGENTPROV_T2_HANDOFF_PATH="/tmp/t2-handoff.jsonl" \\\npython3 your_agent.py`
    },
    node: {
      zh: '已登记 Linux ARM64 Node 构建，零改码包裹 fs 调用。',
      en: 'Registered Linux ARM64 Node builds wrapping fs operations via AsyncLocalStorage without source edits.',
      code: `agentprov telemetry node-worker \\\n  --run run-demo \\\n  --session sess-node \\\n  --node /path/to/qualified/node \\\n  --marker /path/to/mark.node \\\n  --workspace /path/to/ext4/workspace \\\n  --file target.txt \\\n  --module "$(pwd)/examples/v1.1-attribution/node_preload_example.cjs" \\\n  --preload \\\n  --request call-node-1 \\\n  --request call-node-2`
    },
    go: {
      zh: 'pkg/runtimehandoff，锁定 OS 线程后输出交接回执。',
      en: 'pkg/runtimehandoff locks the OS thread and emits bound handoff receipts.',
      code: `sink := runtimehandoff.NewJSONLSink(outPath)\nctxBound := runtimehandoff.WithToolCall(context.Background(), runtimehandoff.ToolCallContext{\n    RunID:     "run-demo",\n    SessionID: "sess-go",\n    CallID:    "call-go-locked",\n})\nerr := runtimehandoff.ExecuteBound(ctxBound, sink, "open_write", target, func(_ context.Context) error {\n    return os.WriteFile(target, []byte("locked-thread write\\n"), 0o600)\n})`
    },
    mcp: {
      zh: '按会话、连接代次与 JSON-RPC ID 关联外部调用。',
      en: 'Correlates external MCP tool requests across transport, session, connection generation and JSON-RPC ID.',
      code: `agentprov ai mcp-call \\\n  --run run-demo \\\n  --session sess-mcp \\\n  --call-id call-mcp-1 \\\n  --tool read_file \\\n  --input '{"path":"README.md"}' \\\n  -- python3 -m my_mcp_server`
    }
  };

  const EN = {
    navDemos: 'Demos', navArch: 'Architecture', navAttr: 'Attribution', navIntegrations: 'Integrations',
    navDocs: 'Docs', navInstall: 'Install', tourLbl: 'Page tour',
    verText: 'Execution attribution is live · 98.47% · What\'s new →',
    h1Top: 'Every action your agent takes,', h1Bot: 'backed by evidence.',
    heroSub: 'Link conversations and tool calls to kernel-observed processes, files and network activity — verifiable offline, no guessing.',
    copyLbl: 'Copy', copiedLbl: 'Copied',
    heroOpenWb: 'Open Evidence Workbench →',
    supportsLbl: 'Works with',
    htBefore: 'Cross-Pod Bypass', htAfter: 'Direct Attempt (Refused)',
    heroWinLink: 'Open in Workbench ↗',
    beatMetaText: 'Scroll down to trace each hop',
    rTitleA: 'High coverage,', rTitleB: 'zero wrong bindings.',
    rSub: 'Measured across 40 Linux ARM64 tasks. When evidence is thin, operations stay unknown rather than misattributed.',
    rk1: 'Tool-call attribution', rk2: 'Wrong bindings', rs2: '0 / 10,024 paired external false positives',
    rk3: 'Large-repo scan retention', rs3: '73,728 / 73,728 · 0.97× CPU',
    rk4: 'Concurrent same-file calls', rs4: 'Thread & generation resolved per call',
    resFoot: '40-task attribution benchmark measured on Linux ARM64; Linux x86_64 verified for 100% 4-slot retention, 600/600 flood, TLS/audit & 2-run client spot-checks',
    hTitleA: 'Both ledgers,', hTitleB: 'must agree.',
    hSub: 'Executors and the OS kernel keep separate ledgers and verify every hop.',
    s1t: 'Record dispatch identity', s1b: 'The executor records dispatch identity before releasing the tool.',
    s2t: 'Kernel witnesses the OS fact', s2b: 'eBPF records processes, file opens and network egress independently.',
    s3t: 'Reconcile hop by hop', s3b: 'An edge connects only when both sides carry matching identity.',
    s4t: 'Degrade when thin', s4b: 'Missing or tampered receipts and shared workers stay ambiguous or unknown.',
    ladderCap: 'Every hop explicitly states its evidence grade.',
    lcReplayBtn: '↻ Replay', lcExecTitle: 'Executor ledger', lcKernTitle: 'Kernel ledger',
    lcK1: 'tool_call', lcK2: 'attempt', lcK4: 'process', lcK5: 'write', lcK6: 'time',
    lcResult: '✓ Bound to tool-e3841cd4edab · method provided_context · confidence 1',
    liveTitleA: 'Don\'t trust screenshots,', liveTitleB: 'click through it.',
    liveSub: 'This is the real replay bundle — the same Workbench you run locally.',
    wt1: 'Cross-Pod Graph', wt2: 'Before & After Diff', wt3: 'Workspace Revisions', wt4: 'Browser Replay',
    winOpen: 'Open in new tab ↗',
    lfMeta: 'Real replay copy · not a screenshot',
    lfBody: 'Scroll or click nodes to inspect where each record came from.',
    iTitleA: 'Plug into your stack,', iTitleB: 'zero app rewrites.',
    iSub: 'Covers CLI executors, thread pools and external protocols with small, verifiable receipts.',
    intMore: 'Jupyter · Chromium · Kubernetes in the integration guide →',
    recTitleA: 'Ask one question,', recTitleB: 'get a verifiable recording.',
    recSub: 'Open signed offline replays to inspect workspace revisions, browser attachments and multi-agent traces.',
    recAll: 'Browse all 28 demos →',
    rm1: 'EN · investigation', rt1: 'Tests passed. Why did diagnostics hit restricted access?',
    rm2: 'EN · workspace', rt2: 'Two writes collided — which one was rejected?',
    rm3: 'EN · browser', rt3: 'Do screenshots and network requests match the OS process?',
    rm4: 'EN · multi-agent', rt4: 'In multi-agent delegation, who triggered the risk?',
    nTitleA: 'Pull the plug,', nTitleB: 'still verifiable.',
    nBody: 'Replay bundles carry content hashes and signatures checked on every read. Zero API keys, zero online dependencies.',
    nf1: 'Record', nf2: 'Sign & Export', nf3: 'Verify Offline',
    nr1t: 'Signed replay bundles', nr1s: 'Self-contained events, graph edges and context with zero external DB.',
    nr2t: 'Hashes verified on read', nr2s: 'SHA-256 digests are rechecked whenever an archive opens or exports.',
    nr3t: 'No API keys required', nr3s: 'Read-only local verification with zero outbound calls or credentials.',
    nr4t: 'Selective exports recompute grades', nr4s: 'Trimming a receipt or registration automatically downgrades its edge.',
    inTitleA: 'Three commands,', inTitleB: 'start recording.',
    installDoc: 'Quickstart documentation →',
    footLine: 'Verifiable evidence connecting agent intent with operating system facts.',
    fBrand: 'Brand', fDocs: 'Docs', fRel: 'v1.1 release notes', fDl: 'Downloads'
  };

  const ZH = {};
  document.querySelectorAll('[data-i18n]').forEach(el => { ZH[el.dataset.i18n] = el.innerHTML; });

  const qLang = new URLSearchParams(location.search).get('lang');
  const pLang = /\/(en|zh-CN)\/(?:index\.html)?$/.exec(location.pathname)?.[1];
  const dLang = document.documentElement.lang === 'en' ? 'en' : 'zh-CN';
  let lang = (qLang === 'en' || qLang === 'zh-CN') ? qLang : (pLang || dLang);

  let heroMode = 'before';
  let curLiveTab = '01';
  let liveIframeMounted = false;
  const INT_ORDER = ['claude', 'codex', 'python', 'node', 'go', 'mcp'];
  let curInt = 'claude';
  let intAutoStopped = false;
  let intStarted = false;
  let intTimer = null;

  /* ---------- Hero Data Application ---------- */
  function heroWbUrl(mode) {
    const r = HERO_RUNS[mode];
    const l = lang === 'en' ? 'en' : 'zh-CN';
    return `${catalogBase}${l}/replay.html?run=a2a-demo&lens=${r.lens}&live=0`;
  }

  function applyHeroData(mode, animateSwap = false) {
    const changed = heroMode !== mode;
    heroMode = mode;
    const r = HERO_RUNS[mode];
    document.querySelectorAll('[data-htab]').forEach(b => {
      const on = b.dataset.htab === mode;
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', String(on));
    });
    document.getElementById('heroRunAddr').textContent = r.addr;
    const url = heroWbUrl(mode);
    document.getElementById('heroWinOpen').href = url;
    document.getElementById('heroOpenBtn').href = url;

    const nodes = document.querySelectorAll('#chainDesk .c-node, #chainMob .c-node');
    const fillValues = () => {
      const isEn = lang === 'en';
      document.getElementById('podZoneALbl').textContent = r.zoneA;
      document.getElementById('podZoneBLbl').textContent = r.zoneB;
      document.getElementById('dN1Lbl').textContent = (isEn && r.n1LblEn) ? r.n1LblEn : (r.n1LblZh || r.n1Lbl);
      document.getElementById('dN1').textContent = r.n1;
      document.getElementById('dN1Sub').textContent = r.n1Sub;
      document.getElementById('dN2Lbl').textContent = isEn ? r.n2LblEn : r.n2LblZh;
      document.getElementById('dN2Title').textContent = r.n2Title;
      document.getElementById('dN2').textContent = r.n2;
      document.getElementById('dN2Sub').textContent = r.n2Sub;
      document.getElementById('dN3Lbl').textContent = (isEn && r.n3LblEn) ? r.n3LblEn : (r.n3LblZh || r.n3Lbl);
      document.getElementById('dN3').textContent = r.n3;
      document.getElementById('dN3Sub').textContent = r.n3Sub;
      document.getElementById('dN4Lbl').textContent = (isEn && r.n4LblEn) ? r.n4LblEn : (r.n4LblZh || r.n4Lbl);
      document.getElementById('dN4').textContent = r.n4;
      document.getElementById('dN4Sub').textContent = r.n4Sub;
      document.getElementById('dN5Lbl').textContent = isEn ? r.n5LblEn : r.n5LblZh;
      const d5 = document.getElementById('dN5');
      d5.textContent = (isEn && r.n5En) ? r.n5En : r.n5;
      d5.setAttribute('fill', r.textColor);
      const d5s = document.getElementById('dN5Sub');
      d5s.textContent = isEn ? r.n5SubEn : r.n5SubZh;
      d5s.setAttribute('fill', r.subColor);
      const b5 = document.getElementById('dN5Box');
      b5.setAttribute('stroke', r.stroke);
      b5.setAttribute('fill', r.fill);

      document.getElementById('mN1').textContent = r.mN1;
      document.getElementById('mN2').textContent = r.mN2;
      document.getElementById('mN3').textContent = r.mN3;
      document.getElementById('mN4').textContent = r.mN4;
      const m5 = document.getElementById('mN5');
      m5.textContent = (isEn && r.mN5En) ? r.mN5En : r.mN5;
      m5.setAttribute('fill', r.textColor);
      const mb5 = document.getElementById('mN5Box');
      mb5.setAttribute('stroke', r.stroke);
      mb5.setAttribute('fill', r.fill);

      const chipTxt = isEn ? r.chipEn : r.chipZh;
      document.getElementById('chipText').textContent = chipTxt;
      document.getElementById('mChipText').textContent = chipTxt;
      nodes.forEach(n => n.classList.remove('swap'));
    };

    if (animateSwap && changed && !reducedMotion) {
      nodes.forEach(n => n.classList.add('swap'));
      setTimeout(fillValues, 110);
    } else {
      fillValues();
    }
  }
  applyHeroData('before', false);

  /* ---------- Scrubbed Hero Stage ---------- */
  const stageEl = document.getElementById('tour');
  const camEl = document.getElementById('cam');
  const deskNodes = {};
  const mobNodes = {};
  ['1', '2', '3', 'chip', '4', '5'].forEach(k => {
    deskNodes[k] = document.querySelector(`#chainDesk .c-node[data-node="${k}"]`);
    mobNodes[k] = document.querySelector(`#chainMob .c-node[data-node="${k}"]`);
  });
  const deskEdges = {};
  const mobEdges = {};
  const edgeDots = {};
  ['1', '2', '3', '4'].forEach(k => {
    deskEdges[k] = document.querySelector(`#chainDesk .c-edge[data-edge="${k}"]`);
    mobEdges[k] = document.querySelector(`#chainMob .c-edge[data-edge="${k}"]`);
    edgeDots[k] = document.querySelector(`#chainDesk .edge-dot[data-edot="${k}"]`);
  });
  const beatTicks = Array.from(document.querySelectorAll('#beatRail .beat-tick'));
  const beatBadge = document.getElementById('beatBadge');
  const beatBadgeTxt = document.getElementById('beatBadgeTxt');
  const beatTitle = document.getElementById('beatTitle');
  const beatBody = document.getElementById('beatBody');

  function setNodeOp(id, val) {
    if (deskNodes[id]) deskNodes[id].style.opacity = val;
    if (mobNodes[id]) mobNodes[id].style.opacity = val;
  }
  function setEdgeDash(id, offset) {
    if (deskEdges[id]) deskEdges[id].style.strokeDashoffset = offset;
    if (mobEdges[id]) mobEdges[id].style.strokeDashoffset = offset;
    if (edgeDots[id]) edgeDots[id].classList.toggle('lit', offset <= 5);
  }

  function updateStageScrub() {
    const isMob = window.innerWidth <= 780;
    if (reducedMotion || isMob) {
      stageEl.style.setProperty('--enter', '1');
      if (camEl) camEl.style.transform = 'none';
      if (reducedMotion) {
        applyHeroData('before', false);
        ['1', '2', '3', 'chip', '4', '5'].forEach(k => setNodeOp(k, '1'));
        ['1', '2', '3', '4'].forEach(k => setEdgeDash(k, '0'));
        beatTicks.forEach((t, i) => {
          t.classList.toggle('on', i === 0);
          t.classList.remove('done');
          t.style.setProperty('--fill', i === 0 ? '1' : '0');
        });
      } else {
        const r = stageEl.getBoundingClientRect();
        const vh = window.innerHeight;
        const pMob = clamp((vh * 0.85 - r.top) / Math.max(1, r.height * 0.65), 0, 1);
        setNodeOp('1', '1');
        setEdgeDash('1', 100 * (1 - clamp(pMob / 0.25, 0, 1)));
        setNodeOp('2', (0.14 + 0.86 * clamp((pMob - 0.15) / 0.15, 0, 1)).toFixed(3));
        setEdgeDash('2', 100 * (1 - clamp((pMob - 0.25) / 0.25, 0, 1)));
        setNodeOp('3', (0.14 + 0.86 * clamp((pMob - 0.35) / 0.15, 0, 1)).toFixed(3));
        setNodeOp('chip', (0.14 + 0.86 * clamp((pMob - 0.45) / 0.15, 0, 1)).toFixed(3));
        setEdgeDash('3', 100 * (1 - clamp((pMob - 0.50) / 0.25, 0, 1)));
        setNodeOp('4', (0.14 + 0.86 * clamp((pMob - 0.60) / 0.15, 0, 1)).toFixed(3));
        setEdgeDash('4', 100 * (1 - clamp((pMob - 0.72) / 0.20, 0, 1)));
        setNodeOp('5', (0.14 + 0.86 * clamp((pMob - 0.80) / 0.15, 0, 1)).toFixed(3));
      }
      return;
    }

    const r = stageEl.getBoundingClientRect();
    const vh = window.innerHeight;
    const enterRange = Math.max(240, stageEl.offsetTop || vh * 0.5); const enter = clamp(window.scrollY / enterRange, 0, 1);
    const totalPin = Math.max(1, r.height - vh);
    const pinned = clamp(-r.top / totalPin, 0, 1);
    stageEl.style.setProperty('--enter', enter.toFixed(4));

    const span = pinned * 5;
    const beat = Math.min(4, Math.floor(span));
    const local = clamp(span - beat, 0, 1);

    const b = BEATS[beat];
    beatBadgeTxt.textContent = lang === 'en' ? b.badgeEn : b.badgeZh;
    beatBadge.classList.toggle('ok', b.mode === 'after');
    beatTitle.textContent = lang === 'en' ? b.titleEn : b.titleZh;
    beatBody.textContent = lang === 'en' ? b.bodyEn : b.bodyZh;

        const focusNodeId = String(beat + 1);
    ['1', '2', '3', '4', '5'].forEach(k => {
      if (deskNodes[k]) deskNodes[k].classList.toggle('focused', enter > 0.85 && k === focusNodeId && beat < 4);
    });
    beatTicks.forEach((tick, i) => {
      tick.classList.toggle('done', i < beat);
      tick.classList.toggle('on', i === beat);
      const f = i < beat ? 1 : (i > beat ? 0 : local);
      tick.style.setProperty('--fill', f.toFixed(3));
    });

    if (enter < 0.92) {
      applyHeroData('before', true);
      camEl.style.transform = 'translate(0px, 0px) scale(1)';
      ['1', '2', '3', 'chip', '4', '5'].forEach(k => setNodeOp(k, '0.94'));
      ['1', '2', '3', '4'].forEach(k => setEdgeDash(k, '0'));
      return;
    }

    const c = b.cam;
    camEl.style.transform = `translate(${c.tx}px, ${c.ty}px) scale(${c.s})`;
    applyHeroData(b.mode, true);

    if (beat === 0) {
      setNodeOp('1', '1');
      setEdgeDash('1', 100 * (1 - clamp(local / 0.50, 0, 1)));
      setNodeOp('2', (0.14 + 0.86 * clamp((local - 0.30) / 0.45, 0, 1)).toFixed(3));
      setEdgeDash('2', 100);
      setNodeOp('3', '0.14');
      setNodeOp('chip', '0.14');
      setEdgeDash('3', 100);
      setNodeOp('4', '0.14');
      setEdgeDash('4', 100);
      setNodeOp('5', '0.14');
    } else if (beat === 1) {
      setNodeOp('1', '0.55');
      setEdgeDash('1', 0);
      setNodeOp('2', '0.55');
      setEdgeDash('2', 100 * (1 - clamp(local / 0.40, 0, 1)));
      setNodeOp('3', (0.55 + 0.45 * clamp((local - 0.10) / 0.30, 0, 1)).toFixed(3));
      setNodeOp('chip', (0.14 + 0.86 * clamp((local - 0.28) / 0.38, 0, 1)).toFixed(3));
      setEdgeDash('3', 100);
      setNodeOp('4', '0.14');
      setEdgeDash('4', 100);
      setNodeOp('5', '0.14');
    } else if (beat === 2) {
      setNodeOp('1', '0.55');
      setEdgeDash('1', 0);
      setNodeOp('2', '0.55');
      setEdgeDash('2', 0);
      setNodeOp('3', '0.55');
      setNodeOp('chip', '0.85');
      setEdgeDash('3', 100 * (1 - clamp(local / 0.28, 0, 1)));
      setNodeOp('4', (0.14 + 0.86 * clamp((local - 0.12) / 0.24, 0, 1)).toFixed(3));
      setEdgeDash('4', 100 * (1 - clamp((local - 0.58) / 0.26, 0, 1)));
      setNodeOp('5', (0.14 + 0.86 * clamp((local - 0.68) / 0.24, 0, 1)).toFixed(3));
    } else if (beat === 3) {
      setNodeOp('1', '0.55');
      setNodeOp('2', '0.55');
      setNodeOp('3', '1');
      setNodeOp('chip', '1');
      setNodeOp('4', '1');
      setNodeOp('5', '1');
      ['1', '2', '3', '4'].forEach(k => setEdgeDash(k, 0));
    } else {
      ['1', '2', '3', 'chip', '4', '5'].forEach(k => setNodeOp(k, '1'));
      ['1', '2', '3', '4'].forEach(k => setEdgeDash(k, 0));
    }
  }

  function scrollToPinnedBeat(beatIdx, subFrac = 0.5) {
    const totalPin = Math.max(1, stageEl.offsetHeight - window.innerHeight);
    const stageTopAbs = stageEl.getBoundingClientRect().top + window.scrollY;
    const pinnedTarget = clamp((beatIdx + subFrac) / 5, 0.02, 0.96);
    const targetY = Math.round(stageTopAbs + pinnedTarget * totalPin);
    window.scrollTo({ top: targetY, behavior: reducedMotion ? 'auto' : 'smooth' });
  }

  beatTicks.forEach(tick => {
    tick.addEventListener('click', () => scrollToPinnedBeat(Number(tick.dataset.beat || 0), 0.52));
  });

  document.querySelectorAll('[data-htab]').forEach(btn => {
    btn.addEventListener('click', () => {
      const m = btn.dataset.htab;
      applyHeroData(m, true);
      if (window.innerWidth > 780 && !reducedMotion) {
        scrollToPinnedBeat(m === 'after' ? 4 : 2, m === 'after' ? 0.55 : 0.85);
      }
    });
  });

  /* ---------- Viewport Progress Helper ---------- */
  function viewProgress(el, startRatio, endRatio) {
    const r = el.getBoundingClientRect();
    const vh = window.innerHeight;
    return clamp((vh * startRatio - r.top) / Math.max(1, vh * (startRatio - endRatio)), 0, 1);
  }

  /* ---------- 01 RESULTS Scrubbed Counters ---------- */
  const resGrid = document.getElementById('resGrid');
  const c98 = document.getElementById('cnt98');
  const c0 = document.getElementById('cntZero');
  const c100 = document.getElementById('cnt100');
  const c32 = document.getElementById('cnt32');
  let resMaxP = reducedMotion ? 1 : 0;
  let zeroPulsed = false;

  function updateResultsScrub() {
    if (reducedMotion) {
      c98.textContent = '98.47%';
      c0.textContent = '0';
      c100.textContent = '100%';
      c32.textContent = '32 / 32';
      return;
    }
    const p = viewProgress(resGrid, 0.88, 0.35);
    resMaxP = Math.max(resMaxP, p);
    const e = 1 - Math.pow(1 - resMaxP, 3);
    c98.textContent = (98.47 * e).toFixed(2) + '%';
    c100.textContent = Math.round(100 * e) + '%';
    c32.textContent = Math.round(32 * e) + ' / 32';
    if (resMaxP >= 0.9 && !zeroPulsed) {
      zeroPulsed = true;
      c0.classList.add('pulse-green');
    }
  }

  /* ---------- 02 HOW IT WORKS Reversible Scrubbed Ledger + Grade Ladder ---------- */
  const ledgerCard = document.getElementById('ledgerCard');
  const lcLines = {};
  [1, 2, 3, 4, 5, 6].forEach(n => { lcLines[n] = document.querySelector(`#ledgerCard [data-ll="${n}"]`); });
  const lcConn = document.getElementById('lcConn');
  const lcRes = document.getElementById('lcRes');
  const lcDotEnd = document.getElementById('lcDotEnd');
  const glSteps = Array.from(document.querySelectorAll('#gradeLadder .gl-step'));
  let replayActive = false;
  let replayT0 = 0;
  let prevLcResOn = false;

  function setActiveStep(stepNum) {
    document.querySelectorAll('#howSteps .sv-item').forEach(s => {
      s.classList.toggle('active', String(stepNum) === s.dataset.step);
    });
  }

  function renderLedgerAt(p) {
    if (lcLines[1]) lcLines[1].classList.toggle('on', p >= 0.10);
    if (lcLines[2]) lcLines[2].classList.toggle('on', p >= 0.22);
    if (lcLines[3]) lcLines[3].classList.toggle('on', p >= 0.34);
    if (lcLines[4]) lcLines[4].classList.toggle('on', p >= 0.44);
    if (lcLines[5]) lcLines[5].classList.toggle('on', p >= 0.54);
    if (lcLines[6]) lcLines[6].classList.toggle('on', p >= 0.64);

    const connP = clamp((p - 0.68) / 0.16, 0, 1);
    lcConn.style.strokeDashoffset = (140 * (1 - connP)).toFixed(1);
    lcConn.classList.toggle('on', p >= 0.74);

    const resOn = p >= 0.88;
    lcRes.classList.toggle('on', resOn);
    if (resOn && !prevLcResOn && !reducedMotion) {
      lcDotEnd.classList.remove('pulse');
      void lcDotEnd.offsetWidth;
      lcDotEnd.classList.add('pulse');
    }
    prevLcResOn = resOn;

    if (p >= 0.88) setActiveStep(4);
    else if (p >= 0.74) setActiveStep(3);
    else if (p >= 0.34) setActiveStep(2);
    else if (p >= 0.10) setActiveStep(1);
    else setActiveStep(0);

    glSteps.forEach((st, i) => st.classList.toggle('on', p >= 0.10 + 0.12 * i));
  }

  function updateLedgerScrub() {
    if (reducedMotion) { renderLedgerAt(1); return; }
    if (replayActive) {
      const elapsed = performance.now() - replayT0;
      const pRep = clamp(elapsed / 3200, 0, 1);
      renderLedgerAt(pRep);
      if (pRep < 1) requestAnimationFrame(updateLedgerScrub);
      else replayActive = false;
      return;
    }
    renderLedgerAt(viewProgress(ledgerCard, 0.88, 0.25));
  }

  document.getElementById('lcReplay').addEventListener('click', () => {
    if (reducedMotion) return;
    prevLcResOn = false;
    renderLedgerAt(0);
    replayActive = true;
    replayT0 = performance.now();
    requestAnimationFrame(updateLedgerScrub);
  });

  /* ---------- 06 INSTALL Scrubbed Terminal Typing ---------- */
  const INSTALL_LINES = [
    ['./agentprov', ' doctor -- claude'],
    ['./agentprov', ' launch --file-diff -- claude'],
    ['./agentprov', ' doctor --attribution --run <run> --json']
  ];
  const installEl = document.getElementById('installCode');
  const FULL_INSTALL = INSTALL_LINES.map(([b, r]) => b + r);
  const TOTAL_INSTALL_CHARS = FULL_INSTALL.reduce((acc, s) => acc + s.length, 0);

  function escHtml(s) {
    return s.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  }
  function renderTerminalAtChars(charCount, showCaret) {
    const out = [];
    let rem = Math.max(0, charCount);
    for (let i = 0; i < INSTALL_LINES.length; i++) {
      const [bin, rest] = INSTALL_LINES[i];
      const full = FULL_INSTALL[i];
      if (rem <= 0 && i > 0) break;
      const take = Math.min(full.length, rem);
      rem -= take;
      const slice = full.slice(0, take);
      const binPart = slice.slice(0, bin.length);
      const restPart = slice.slice(bin.length);
      const isLastActive = rem === 0 || i === INSTALL_LINES.length - 1;
      const caret = showCaret && isLastActive ? '<span class="term-caret"></span>' : '';
      out.push(`<span class="d">$ </span><span class="b">${escHtml(binPart)}</span>${escHtml(restPart)}${caret}`);
    }
    if (out.length === 0) {
      out.push(showCaret ? '<span class="d">$ </span><span class="term-caret"></span>' : '<span class="d">$ </span>');
    }
    installEl.innerHTML = out.join('\n');
  }
  function updateInstallScrub() {
    if (reducedMotion) {
      renderTerminalAtChars(TOTAL_INSTALL_CHARS, false);
      return;
    }
    const p = viewProgress(installEl, 0.92, 0.56);
    renderTerminalAtChars(Math.round(TOTAL_INSTALL_CHARS * p), p > 0.02);
  }

  /* ---------- Unified Scroll Handler via rAF ---------- */
  const topbar = document.getElementById('topbar');
  const spyIds = ['results', 'how', 'live', 'harness', 'recordings'];
  let rafScheduled = false;

  function runFrameUpdate() {
    rafScheduled = false;
    topbar.classList.toggle('scrolled', window.scrollY > 8);
    let current = '';
    for (const id of spyIds) {
      const el = document.getElementById(id);
      if (el && el.getBoundingClientRect().top <= 180) current = id;
    }
    document.querySelectorAll('.capsule-nav a[data-spy]').forEach(a => {
      a.classList.toggle('active', a.dataset.spy === current);
    });

    updateStageScrub();
    updateResultsScrub();
    if (!replayActive) updateLedgerScrub();
    updateInstallScrub();
  }

  function scheduleUpdate() {
    if (rafScheduled) return;
    rafScheduled = true;
    requestAnimationFrame(runFrameUpdate);
  }
  window.addEventListener('scroll', scheduleUpdate, { passive: true });
  window.addEventListener('resize', scheduleUpdate, { passive: true });

  /* ---------- Prevent <base href="../"> from hijacking in-page hash navigation ---------- */
  document.addEventListener('click', e => {
    const a = e.target.closest('a[href^="#"]');
    if (!a) return;
    const href = a.getAttribute('href');
    if (href === '#top' || href === '#') {
      e.preventDefault();
      window.scrollTo({ top: 0, behavior: reducedMotion ? 'auto' : 'smooth' });
      return;
    }
    const target = document.getElementById(href.slice(1));
    if (target) {
      e.preventDefault();
      target.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
    }
  });

  /* ---------- 03 TRY IT LIVE Lazy iframe + Embed Style ---------- */
  const wbFrame = document.getElementById('wbFrame');
  const winRunAddr = document.getElementById('winRunAddr');
  const winNewTab = document.getElementById('winNewTab');
  const lfTitle = document.getElementById('lfTitle');
  const lfStat = document.getElementById('lfStat');

  function cleanAndReadIframe() {
    try {
      const doc = wbFrame.contentDocument;
      if (!doc || !doc.head) return;
      if (!doc.getElementById('ap-embed')) {
        const st = doc.createElement('style');
        st.id = 'ap-embed';
        st.textContent = '.offline-replay-bar,.wb-topbar .wb-back,.wb-topbar .wb-brand,.wb-topbar .wb-div,.wb-topbar .wb-lang,.wb-lens-more,#page-tour-start,#page-tour-invite{display:none!important}.wb-lens-strip{padding:6px 12px!important;gap:4px!important}.wb-lens-pill{padding:3.5px 9px!important;font-size:11.5px!important}';
        doc.head.appendChild(st);
      }
      const dismiss = () => { try { doc.querySelector('#page-tour-invite button')?.click(); } catch {} };
      dismiss();
      setTimeout(dismiss, 900);

      const updateStat = () => {
        if (curLiveTab !== '01') { lfStat.hidden = true; return; }
        try {
          const els = doc.querySelectorAll('.wb-status, .wb-bar, footer, span, div');
          for (const el of els) {
            if (el.children.length === 0) {
              const txt = (el.textContent || '').trim();
              if (/\d+\s*(节点|nodes)\s*·\s*\d+/i.test(txt)) {
                lfStat.textContent = txt;
                lfStat.hidden = false;
                return;
              }
            }
          }
        } catch {}
      };
      updateStat();
      setTimeout(updateStat, 900);
    } catch {}
  }
  wbFrame.addEventListener('load', () => {
    wbFrame.classList.remove('fading');
    cleanAndReadIframe();
  });

  function selectLiveTab(tabId, shouldLoad = true) {
    curLiveTab = tabId;
    const t = LIVE_TABS[tabId];
    document.querySelectorAll('[data-wtab]').forEach(b => {
      const on = b.dataset.wtab === tabId;
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', String(on));
    });
    winRunAddr.textContent = t.run;
    const nextSrc = t.url(lang);
    winNewTab.href = nextSrc;
    lfTitle.textContent = lang === 'en' ? t.en : t.zh;
    if (tabId !== '01') lfStat.hidden = true;
    if (shouldLoad && liveIframeMounted && wbFrame.getAttribute('src') !== nextSrc) {
      wbFrame.classList.add('fading');
      wbFrame.setAttribute('src', nextSrc);
    }
  }
  document.querySelectorAll('[data-wtab]').forEach(b => {
    b.addEventListener('click', () => {
      liveIframeMounted = true;
      selectLiveTab(b.dataset.wtab, true);
    });
  });
  document.getElementById('liveFloatClose').addEventListener('click', () => {
    document.getElementById('liveFloat').style.display = 'none';
  });

  const liveSec = document.getElementById('live');
  if ('IntersectionObserver' in window) {
    const liveIO = new IntersectionObserver(entries => {
      if (entries.some(e => e.isIntersecting) && !liveIframeMounted) {
        liveIframeMounted = true;
        selectLiveTab(curLiveTab, true);
        liveIO.disconnect();
      }
    }, { rootMargin: '400px' });
    liveIO.observe(liveSec);
  } else {
    liveIframeMounted = true;
    selectLiveTab(curLiveTab, true);
  }

  /* ---------- 04 INTEGRATIONS Auto-Carousel (7s) ---------- */
  const intList = document.getElementById('intList');
  const intPreview = document.getElementById('intPreview');

  function setInt(key, autoAnim = false) {
    curInt = key;
    const item = INTS[key];
    document.querySelectorAll('[data-int]').forEach(b => {
      const on = b.dataset.int === key;
      b.classList.remove('auto-run');
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', String(on));
      if (on && autoAnim && !reducedMotion && !intAutoStopped) {
        void b.offsetWidth;
        b.classList.add('auto-run');
      }
    });
    document.getElementById('intDesc').textContent = lang === 'en' ? item.en : item.zh;
    const pre = document.getElementById('intCode');
    if (reducedMotion) {
      pre.textContent = item.code;
      return;
    }
    pre.classList.add('fading');
    setTimeout(() => {
      pre.textContent = item.code;
      pre.classList.remove('fading');
    }, 110);
  }

  function scheduleIntNext() {
    clearTimeout(intTimer);
    if (reducedMotion || intAutoStopped) return;
    intTimer = setTimeout(() => {
      if (intAutoStopped || intList.classList.contains('paused')) {
        scheduleIntNext();
        return;
      }
      const nextIdx = (INT_ORDER.indexOf(curInt) + 1) % INT_ORDER.length;
      setInt(INT_ORDER[nextIdx], true);
      scheduleIntNext();
    }, 7000);
  }

  function startIntCarousel() {
    if (intStarted || reducedMotion) return;
    intStarted = true;
    setInt(curInt, true);
    scheduleIntNext();
  }

  document.querySelectorAll('[data-int]').forEach(b => {
    b.addEventListener('click', () => {
      intAutoStopped = true;
      clearTimeout(intTimer);
      setInt(b.dataset.int, false);
    });
  });
  [intList, intPreview].forEach(el => {
    el.addEventListener('mouseenter', () => intList.classList.add('paused'));
    el.addEventListener('mouseleave', () => intList.classList.remove('paused'));
  });

  /* ---------- IntersectionObserver for Sections ---------- */
  const reveals = document.querySelectorAll('.reveal');
  if (reducedMotion || !('IntersectionObserver' in window)) {
    reveals.forEach(el => el.classList.add('in'));
  } else {
    const io = new IntersectionObserver(entries => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        e.target.classList.add('in');
        const sec = e.target.closest('section');
        if (sec?.id === 'harness') startIntCarousel();
        io.unobserve(e.target);
      }
    }, { threshold: 0.08, rootMargin: '0px 0px -24px 0px' });
    reveals.forEach(el => io.observe(el));
  }

  /* ---------- Bind Featured Card Metadata if Embedded ---------- */
  function syncFeaturedLinks() {
    try {
      const cards = JSON.parse(document.getElementById('featured-card-data')?.textContent || '{}');
      const isEn = lang === 'en';
      if (cards.investigation?.before && cards.investigation?.after) {
        LIVE_TABS['02'].run = `${cards.investigation.before.run} ↔ ${cards.investigation.after.run}`;
        const invEl = document.getElementById('recCardInv');
        if (invEl) {
          invEl.href = `current/investigation/${lang}/index.html?live=0&detail=summary&run=${cards.investigation.after.run}&compare_a=${cards.investigation.before.run}&compare_b=${cards.investigation.after.run}&compare_dim=files`;
        }
      }
      if (cards.workspace?.run) {
        const wsEl = document.getElementById('recCardWs');
        if (wsEl) wsEl.href = `current/workspace/${lang}/index.html?live=0&detail=summary&run=${cards.workspace.run}&lens=file-artifact&view=workspace`;
      }
      if (cards.browser?.run) {
        const brEl = document.getElementById('recCardBr');
        if (brEl) brEl.href = `current/browser/${lang}/index.html?live=0&detail=summary&run=${cards.browser.run}&view=native`;
      }
      if (cards.browser?.png?.asset) {
        // Keep localized hero/ws/browser thumbnails crisp if not single asset override
        void isEn;
      }
    } catch {}
  }

  /* ---------- i18n ---------- */
  const langBtn = document.getElementById('langBtn');
  function applyLang(nextLang, persist = false) {
    lang = nextLang === 'en' ? 'en' : 'zh-CN';
    if (persist) {
      try { localStorage.setItem('agentprov_language', lang); } catch {}
    }
    document.documentElement.lang = lang;
    langBtn.textContent = lang === 'en' ? '中文' : 'EN';
    const dict = lang === 'en' ? EN : ZH;
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const k = el.dataset.i18n;
      if (dict[k] !== undefined) el.innerHTML = dict[k];
    });
    const tourBtn = document.getElementById('page-tour-start');
    if (tourBtn) {
      const tourLabel = lang === 'en' ? 'Page tour' : '页面导览';
      tourBtn.setAttribute('aria-label', tourLabel);
      tourBtn.setAttribute('title', tourLabel);
    }
    const tourInviteSpan = document.querySelector('#page-tour-invite > span');
    if (tourInviteSpan) {
      tourInviteSpan.textContent = lang === 'en'
        ? 'First time here? Click “Page tour” for a guided walkthrough.'
        : '初次来到这里？点击「页面导览」逐步认识界面。';
    }
    document.querySelectorAll('[data-lang-href]').forEach(a => {
      a.setAttribute('href', a.dataset.langHref.replace('{LANG}', lang));
    });
    document.querySelectorAll('[data-catalog-href]').forEach(a => {
      a.setAttribute('href', catalogBase + a.dataset.catalogHref.replace('{LANG}', lang));
    });
    const recAll = document.getElementById('recAllLink');
    if (recAll) {
      recAll.setAttribute('href', `${catalogBase}${lang}/${catalogBase ? 'index.html' : 'library.html'}#archive`);
    }
    const isEn = lang === 'en';
    document.getElementById('mobHeroImg').src = isEn ? 'refined-media/hero-en.png' : 'refined-media/hero-zh.png';
    document.getElementById('recImg1').src = isEn ? 'refined-media/hero-en.png' : 'refined-media/hero-zh.png';
    document.getElementById('recImg2').src = isEn ? 'refined-media/ws-en.png' : 'refined-media/ws-zh.png';
    document.getElementById('recImg3').src = isEn ? 'refined-media/browser-en.png' : 'refined-media/browser-zh.png';
    document.getElementById('recImg4').src = isEn ? 'refined-media/team-en.png' : 'refined-media/team-zh-CN.png';
    syncFeaturedLinks();
    applyHeroData(heroMode, false);
    selectLiveTab(curLiveTab, liveIframeMounted);
    document.getElementById('intDesc').textContent = isEn ? INTS[curInt].en : INTS[curInt].zh;
    scheduleUpdate();
  }
  langBtn.addEventListener('click', () => {
    const next = lang === 'zh-CN' ? 'en' : 'zh-CN';
    try { localStorage.setItem('agentprov_language', next); } catch {}
    if (/\/(en|zh-CN)\/(?:index\.html)?$/.test(location.pathname)) {
      const targetUrl = location.pathname.replace(/\/(en|zh-CN)\//, '/' + next + '/');
      location.href = targetUrl + location.hash;
      return;
    }
    applyLang(next, true);
    try {
      const u = new URL(location.href);
      if (next === 'zh-CN') u.searchParams.set('lang', 'zh-CN');
      else u.searchParams.delete('lang');
      history.replaceState(history.state, '', u.pathname + u.search + u.hash);
    } catch {}
  });
  applyLang(lang, false);
  runFrameUpdate();

  /* ---------- Copy buttons ---------- */
  document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      let text = btn.dataset.copyText || '';
      if (!text && btn.dataset.copyTarget) {
        const t = document.getElementById(btn.dataset.copyTarget);
        if (t) text = t.textContent.replace(/^\$\s/gm, '').trim();
      }
      try { await navigator.clipboard.writeText(text); } catch {}
      const dict = lang === 'en' ? EN : ZH;
      btn.textContent = dict.copiedLbl || 'Copied';
      setTimeout(() => { btn.textContent = dict.copyLbl || 'Copy'; }, 1400);
    });
  });

  document.dispatchEvent(new Event('agentprov:tour-ready'));
})();
