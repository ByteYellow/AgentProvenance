'use strict';
(() => {
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const catalogBase = document.body.dataset.catalogBase || '';

  const HERO_RUNS = {
    before: {
      run: 'run-860466af8a9a',
      evt: 'evt-855aed0ced41',
      tool: 'tool-e3841cd4edab',
      attemptShort: '…4b0dcf4225fe',
      attemptFull: 'agentprov-record-attempt-4b0dcf4225fe',
      cgroup: 'cgroup 9662',
      pid: 'pid 33829 ← ppid 33808',
      time: '15:48:37.705',
      resZh: '2 条权限错误',
      resEn: '2 permission errors',
      stroke: '#d70015',
      fill: '#fff7f7',
      textColor: '#d70015'
    },
    after: {
      run: 'run-3bfc6838a9c6',
      evt: 'evt-87650cfefaf7',
      tool: 'tool-1b759e9c4853',
      attemptShort: '…28832c63138a',
      attemptFull: 'agentprov-record-attempt-28832c63138a',
      cgroup: 'cgroup 9698',
      pid: 'pid 36008 ← ppid 35986',
      time: '15:49:43.519',
      resZh: '0 条诊断记录',
      resEn: '0 diagnostic records',
      stroke: '#1d8348',
      fill: '#f3fbf6',
      textColor: '#1d8348'
    }
  };

  /* 5 Scroll Beats + Camera targets in viewBox="0 0 1100 320" */
  const BEATS = [
    {
      cam: { tx: 219, ty: -41.9, s: 1.55 },
      mode: 'before',
      badgeZh: '01 / 05 · DISPATCH', badgeEn: '01 / 05 · DISPATCH',
      titleZh: '工具调用与受控容器绑定',
      titleEn: 'Bind tool call to isolated container',
      bodyZh: 'tool-e3841cd4edab 在放行前登记到容器 …4b0dcf4225fe（cgroup 9662）。',
      bodyEn: 'tool-e3841cd4edab binds to …4b0dcf4225fe (cgroup 9662) before spawn.'
    },
    {
      cam: { tx: -367.7, ty: -24.8, s: 1.62 },
      mode: 'before',
      badgeZh: '02 / 05 · WITNESS', badgeEn: '02 / 05 · WITNESS',
      titleZh: '内核独立追踪子进程与上下文',
      titleEn: 'Kernel tracks process with context',
      bodyZh: 'eBPF 见证 pid 33829 ← ppid 33808，附带 provided_context · 置信度 1。',
      bodyEn: 'eBPF witnesses pid 33829 ← ppid 33808, paired by provided_context.'
    },
    {
      cam: { tx: -740, ty: -35, s: 1.50 },
      mode: 'before',
      badgeZh: '03 / 05 · WRITE', badgeEn: '03 / 05 · WRITE',
      titleZh: '落盘到 diagnostics.json 报错',
      titleEn: 'Write hits diagnostics.json with 2 errors',
      bodyZh: '15:48:37.705 写入 output/diagnostics.json，记录下 2 条权限错误。',
      bodyEn: 'At 15:48:37.705, output/diagnostics.json captures 2 permission errors.'
    },
    {
      cam: { tx: -533.4, ty: -27.2, s: 1.42 },
      mode: 'after',
      badgeZh: '04 / 05 · AFTER REPAIR', badgeEn: '04 / 05 · AFTER REPAIR',
      titleZh: '修复后再次写入同一文件',
      titleEn: 'Second process writes same file cleanly',
      bodyZh: '新调用 tool-1b759e9c4853 经由 pid 36008 写入同路径，清零为 0 条诊断记录。',
      bodyEn: 'tool-1b759e9c4853 spawns pid 36008, clearing diagnostics to 0 records.'
    },
    {
      cam: { tx: 0, ty: 0, s: 1.0 },
      mode: 'after',
      badgeZh: '05 / 05 · VERIFIED CHAIN', badgeEn: '05 / 05 · VERIFIED CHAIN',
      titleZh: '同一文件，两次独立归因链全貌',
      titleEn: 'Full verifiable provenance for both runs',
      bodyZh: '每一跳的容器、进程与结果都在同一张可离线核对的证据图中完整对齐。',
      bodyEn: 'Every hop from dispatch to file outcome reconciles in one offline graph.'
    }
  ];

  const LIVE_TABS = {
    '01': {
      run: 'run-3bfc6838a9c6',
      url: l => `current/investigation/${l}/index.html?live=0&detail=expanded&run=run-3bfc6838a9c6&selected=runtime_event%2Fevt-87650cfefaf7`,
      zh: '一次修复任务的完整证据图',
      en: 'Full evidence graph of a repair run'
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
    navResults: 'Results', navHow: 'How it works', navLive: 'Live', navHarness: 'Integrations',
    navRecordings: 'Recordings', navDocs: 'Docs', navInstall: 'Install', tourLbl: 'Page tour',
    verText: 'Execution attribution is live · 98.47% · What’s new →',
    h1Top: 'Every action your agent takes,', h1Bot: 'backed by evidence.',
    heroSub: 'Link conversations and tool calls to kernel-observed processes, files and network activity — verifiable offline, no guessing.',
    copyLbl: 'Copy', copiedLbl: 'Copied',
    heroOpenWb: 'Open Evidence Workbench →',
    supportsLbl: 'Works with',
    htBefore: 'Before repair', htAfter: 'After repair',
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
    liveTitleA: 'Don’t trust screenshots,', liveTitleB: 'click through it.',
    liveSub: 'This is the real replay bundle — the same Workbench you run locally.',
    wt1: 'Evidence Graph', wt2: 'Before & After Diff', wt3: 'Workspace Revisions', wt4: 'Browser Replay',
    winOpen: 'Open in new tab ↗',
    lfMeta: 'Real replay copy · not a screenshot',
    lfBody: 'Scroll or click nodes to inspect where each record came from.',
    iTitleA: 'Plug into your stack,', iTitleB: 'zero app rewrites.',
    iSub: 'Covers CLI executors, thread pools and external protocols with small, verifiable receipts.',
    intMore: 'Jupyter · Chromium · Kubernetes in the integration guide →',
    recTitleA: 'Ask one question,', recTitleB: 'get a verifiable recording.',
    recSub: 'Open signed offline replays to inspect workspace revisions, browser attachments and multi-agent traces.',
    recAll: 'Browse all 19 recordings →',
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
    return `current/investigation/${lang}/index.html?live=0&detail=expanded&run=${r.run}&selected=runtime_event%2F${r.evt}`;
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
    document.getElementById('heroRunAddr').textContent = r.run;
    const url = heroWbUrl(mode);
    document.getElementById('heroWinOpen').href = url;
    document.getElementById('heroOpenBtn').href = url;

    const nodes = document.querySelectorAll('#chainDesk .c-node, #chainMob .c-node');
    const fillValues = () => {
      document.getElementById('dN1').textContent = r.tool;
      document.getElementById('dN2Title').textContent = r.attemptFull;
      document.getElementById('dN2').textContent = r.attemptShort;
      document.getElementById('dN2Sub').textContent = r.cgroup;
      document.getElementById('dN3').textContent = r.pid;
      document.getElementById('dN4Sub').textContent = r.time;
      const resTxt = lang === 'en' ? r.resEn : r.resZh;
      const d5 = document.getElementById('dN5');
      d5.textContent = resTxt;
      d5.setAttribute('fill', r.textColor);
      const b5 = document.getElementById('dN5Box');
      b5.setAttribute('stroke', r.stroke);
      b5.setAttribute('fill', r.fill);

      document.getElementById('mN1').textContent = r.tool;
      document.getElementById('mN2').textContent = `${r.attemptShort} · ${r.cgroup}`;
      document.getElementById('mN3').textContent = r.pid;
      document.getElementById('mN4').textContent = `output/diagnostics.json · ${r.time}`;
      const m5 = document.getElementById('mN5');
      m5.textContent = resTxt;
      m5.setAttribute('fill', r.textColor);
      const mb5 = document.getElementById('mN5Box');
      mb5.setAttribute('stroke', r.stroke);
      mb5.setAttribute('fill', r.fill);

      const chipTxt = lang === 'en' ? 'provided_context · confidence 1' : 'provided_context · 置信度 1';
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
    const enter = clamp(1 - r.top / Math.max(220, vh * 0.48), 0, 1);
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
        st.textContent = '.offline-replay-bar,.wb-topbar .wb-back,.wb-topbar .wb-brand,.wb-topbar .wb-div,.wb-topbar .wb-lang,#page-tour-start,#page-tour-invite{display:none!important}';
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
        HERO_RUNS.before.run = cards.investigation.before.run;
        HERO_RUNS.after.run = cards.investigation.after.run;
        LIVE_TABS['01'].run = cards.investigation.after.run;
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
  langBtn.addEventListener('click', () => applyLang(lang === 'zh-CN' ? 'en' : 'zh-CN', true));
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
