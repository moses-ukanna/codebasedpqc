(() => {
  "use strict";

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  // ---------------------------------------------------------------- storage
  const store = {
    get(k, d) {
      try {
        const v = localStorage.getItem("mlab." + k);
        return v === null ? d : JSON.parse(v);
      } catch (e) {
        return d;
      }
    },
    set(k, v) {
      try {
        localStorage.setItem("mlab." + k, JSON.stringify(v));
      } catch (e) {
        /* private mode etc. */
      }
    },
  };

  // ---------------------------------------------------------------- console
  const consoleEl = $("#console");
  function log(text, cls) {
    const span = document.createElement("span");
    if (cls) span.className = cls;
    span.textContent = String(text).endsWith("\n") ? text : text + "\n";
    consoleEl.appendChild(span);
    while (consoleEl.childNodes.length > 4000) consoleEl.removeChild(consoleEl.firstChild);
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  // ---------------------------------------------------------------- isolation
  const isolated = self.crossOriginIsolated === true;
  if (!isolated) $("#isolation-warning").hidden = false;
  const syncSab = isolated ? new SharedArrayBuffer(8) : null;
  const intSab = isolated ? new SharedArrayBuffer(1) : null;
  const intBuf = intSab ? new Uint8Array(intSab) : null;

  // ---------------------------------------------------------------- workers
  class PyWorker {
    constructor(url, role) {
      this.url = url;
      this.role = role;
      this.pending = new Map();
      this.nextId = 1;
      this.start();
    }
    start() {
      this.ready = new Promise((res, rej) => {
        this._res = res;
        this._rej = rej;
      });
      this.ready.catch(() => {});
      this.w = new Worker(this.url);
      this.w.onmessage = (e) => this.onmsg(e.data);
      this.w.onerror = (e) => log(`[${this.role}] ${e.message || "worker error"}`, "err");
    }
    onmsg(d) {
      if (d.type === "out") log(d.text);
      else if (d.type === "err") log(d.text, "err");
      else if (d.type === "ready") this._res(d);
      else if (d.type === "fatal") {
        log(`Could not start Python (${d.role}): ${d.error}`, "err");
        this._rej(new Error(d.error));
      } else if (d.type === "reply") {
        const p = this.pending.get(d.id);
        if (!p) return;
        this.pending.delete(d.id);
        if (d.error) p.reject(new Error(d.error));
        else p.resolve(d.result);
      }
    }
    call(cmd, args = {}, extra = {}, transfer = []) {
      const id = this.nextId++;
      return new Promise((resolve, reject) => {
        this.pending.set(id, { resolve, reject });
        this.w.postMessage({ id, cmd, args, ...extra }, transfer);
      });
    }
    restart() {
      this.w.terminate();
      for (const p of this.pending.values()) p.reject(new Error("__stopped__"));
      this.pending.clear();
      this.start();
    }
  }

  const host = new PyWorker("workers/host.js", "host");
  let student = new PyWorker("workers/student.js", "student");

  function connect() {
    if (!isolated) return;
    const ch = new MessageChannel();
    host.call("port", {}, { port: ch.port1, sab: syncSab }, [ch.port1]);
    student.call("port", {}, { port: ch.port2, sab: syncSab }, [ch.port2]);
    student.call("interrupt", {}, { sab: intSab });
  }
  connect();

  // ---------------------------------------------------------------- state
  let info = null;
  let current = null; // { pub: string, obj: object, live: bool, label: string }
  let running = null; // { kind, stopReason }
  let studentReady = false;

  const statusEl = $("#status");
  function setStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "pill pill-" + kind;
  }

  function refreshButtons() {
    const ready = !!info && studentReady;
    const busy = !!running;
    $("#btn-new").disabled = !info || busy;
    $("#btn-run").disabled = !ready || busy || !current;
    $("#btn-baseline").disabled = !ready || busy || !current;
    $("#btn-stop").disabled = !busy || running.kind === "tool";
    $$(".tool").forEach((b) => (b.disabled = !info || busy));
    $("#btn-download").disabled = !current;
    $("#btn-answer").disabled = !current || !current.live;
    $("#btn-reveal").disabled = !current || !current.live || busy;
    if (busy) setStatus(running.kind === "tool" ? "Working…" : "Running…", "busy");
    else if (ready) setStatus("Ready", "ok");
    else if (info) setStatus("Restarting Python…", "wait");
  }

  // ---------------------------------------------------------------- editor
  const editor = CodeMirror($("#editor"), {
    value: "# loading template…\n",
    mode: "python",
    lineNumbers: true,
    indentUnit: 4,
    tabSize: 4,
    indentWithTabs: false,
    extraKeys: {
      Tab: (cm) => (cm.somethingSelected() ? cm.indentSelection("add") : cm.replaceSelection("    ")),
      "Shift-Tab": (cm) => cm.indentSelection("subtract"),
      "Ctrl-Enter": () => runAttack(),
      "Cmd-Enter": () => runAttack(),
    },
  });
  let template = "";
  fetch("py/template.py")
    .then((r) => r.text())
    .then((t) => {
      template = t;
      editor.setValue(store.get("code", t));
    });
  let saveTimer = null;
  editor.on("change", () => {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => store.set("code", editor.getValue()), 400);
  });

  // ---------------------------------------------------------------- boot
  host.ready.then((d) => {
    info = JSON.parse(d.info);
    const lvl = $("#level");
    for (const [k, v] of Object.entries(info.levels)) {
      const o = document.createElement("option");
      o.value = k;
      o.textContent = `${k} · ${v.name} (n=${v.n}, t=${v.t})`;
      lvl.appendChild(o);
    }
    lvl.value = String(store.get("level", 1));
    const sc = $("#scenario");
    for (const k of Object.keys(info.scenarios)) {
      const o = document.createElement("option");
      o.value = k;
      o.textContent = k;
      sc.appendChild(o);
    }
    sc.value = store.get("scenario", "standard");
    if (!sc.value) sc.value = "standard";
    updateHint();
    log(`McEliece Lab ${info.version} ready. Pick a level and press "New challenge".`, "sys");
    refreshButtons();
  });
  student.ready.then(() => {
    studentReady = true;
    refreshButtons();
  });

  function updateHint() {
    const lv = info && info.levels[$("#level").value];
    const sc = $("#scenario").value;
    let txt = info ? info.scenarios[sc] : "";
    if (lv) txt = `${lv.note} ${txt}`;
    if (sc === "oracle" && !isolated) txt += " (Needs an isolated page, see the warning above.)";
    $("#scenario-hint").textContent = txt;
  }
  $("#level").addEventListener("change", () => {
    store.set("level", $("#level").value);
    updateHint();
  });
  $("#scenario").addEventListener("change", () => {
    store.set("scenario", $("#scenario").value);
    updateHint();
  });

  // ---------------------------------------------------------------- challenge
  function setChallenge(pub, live, label) {
    const obj = JSON.parse(pub);
    current = { pub, obj, live, label };
    const p = obj.params;
    const lv = obj.level != null && info.levels[obj.level] ? `${obj.level} · ${info.levels[obj.level].name}` : "custom";
    const box = $("#challenge-box");
    box.classList.remove("empty");
    box.innerHTML = "";
    const dl = document.createElement("dl");
    const rows = [
      ["Source", label],
      ["Level", lv],
      ["Scenario", obj.scenario],
      ["n / k / t", `${p.n} / ${p.k} / ${p.t}`],
      ["Public key", `${p.k} × ${p.n} bits (${Math.ceil((p.k * p.n) / 8).toLocaleString()} bytes)`],
      ["Ciphertexts", String(obj.ciphertexts.length)],
    ];
    for (const [k, v] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      dl.append(dt, dd);
    }
    box.appendChild(dl);
    $("#result").hidden = true;
    refreshButtons();
  }

  $("#btn-new").addEventListener("click", async () => {
    const level = Number($("#level").value);
    const scenario = $("#scenario").value;
    running = { kind: "tool" };
    refreshButtons();
    try {
      const pub = await host.call("new", { level, scenario });
      setChallenge(pub, true, "made here");
      log(`New challenge: level ${level}, scenario '${scenario}'.`, "sys");
    } catch (e) {
      log("Could not create challenge: " + e.message, "err");
    } finally {
      running = null;
      refreshButtons();
    }
  });

  $("#file-input").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (!f) return;
    try {
      const text = await f.text();
      const obj = JSON.parse(text);
      if (obj.format !== "mceliece-lab-challenge-v1") throw new Error("not a McEliece Lab challenge file");
      if (obj.scenario === "oracle") throw new Error("oracle challenges can't come from a file");
      await host.call("forget");
      setChallenge(JSON.stringify(obj), false, f.name);
      log(`Loaded ${f.name}.`, "sys");
    } catch (err) {
      log("Could not load file: " + err.message, "err");
    }
  });

  function download(name, text) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 1000);
  }
  const fileBase = () => `level${current.obj.level}_${current.obj.scenario}`;

  $("#btn-download").addEventListener("click", () => {
    if (current) download(`challenge_${fileBase()}.json`, JSON.stringify(current.obj, null, 1));
  });
  $("#btn-answer").addEventListener("click", async () => {
    const a = await host.call("answerFile");
    if (a) download(`ANSWER_${fileBase()}.json`, a);
  });
  $("#btn-reveal").addEventListener("click", async () => {
    const r = await host.call("reveal", { pub: current.pub });
    if (!r) return;
    const o = JSON.parse(r);
    log("Answer revealed:", "sys");
    log("  message = " + o.message_bits);
    if (o.message_text) log("  text    = " + o.message_text);
    log("  error   = " + o.error_bits);
    current.revealed = true;
  });

  // ---------------------------------------------------------------- running
  let stopTimer = null;
  function stop(reason) {
    if (!running || running.kind === "tool") return;
    running.stopReason = reason;
    if (intBuf) intBuf[0] = 2;
    clearTimeout(stopTimer);
    stopTimer = setTimeout(() => {
      if (!running) return;
      log("Python didn't stop in time, restarting it…", "sys");
      studentReady = false;
      student.restart();
      connect();
      student.ready.then(() => {
        studentReady = true;
        refreshButtons();
      });
    }, intBuf ? 3000 : 0);
  }
  $("#btn-stop").addEventListener("click", () => stop("user"));

  function showResult(r, extraLabel) {
    const el = $("#result");
    el.hidden = false;
    el.className = "result " + (r.success ? "ok" : "bad");
    const parts = [];
    parts.push(`<span class="big">${r.success ? "✓ Message recovered!" : "✗ " + r.headline}</span>`);
    let meta = `Time ${r.seconds.toFixed(2)}s`;
    if (r.queries) meta += ` · Oracle queries ${r.queries}`;
    if (r.work != null) meta += ` · ${r.work} tries/rounds`;
    if (extraLabel) meta += ` · ${extraLabel}`;
    parts.push(`<span class="meta">${meta}</span>`);
    el.innerHTML = parts.join("");
  }

  function recordResult(row) {
    const all = store.get("results", []);
    all.unshift(row);
    store.set("results", all.slice(0, 500));
    renderResults();
  }

  async function execute(kind, cmd, args, label) {
    if (!current || running) return;
    running = { kind, stopReason: null };
    refreshButtons();
    $("#result").hidden = true;
    if (intBuf) intBuf[0] = 0;
    if (current.live) await host.call("resetOracle");
    const limit = kind === "attack" ? Math.max(1, Number($("#time-limit").value) || 300) : Number($("#baseline-seconds").value) + 10;
    log(`▶ ${label} on level ${current.obj.level}, scenario '${current.obj.scenario}' (n=${current.obj.params.n}, t=${current.obj.params.t})`, "sys");
    const timer = setTimeout(() => stop("time"), limit * 1000);
    let r;
    try {
      r = JSON.parse(await student.call(cmd, args));
    } catch (e) {
      r = e.message === "__stopped__" ? { status: "stopped", seconds: limit } : { status: "crashed", error: e.message, seconds: 0 };
    }
    clearTimeout(timer);
    clearTimeout(stopTimer);
    const reason = running.stopReason;
    let success = false;
    if (r.status === "answered") {
      try {
        success = await host.call("check", { pub: current.pub, message: r.message });
      } catch (e) {
        log("Answer check failed: " + e.message, "err");
      }
    }
    const headline = {
      answered: "Wrong answer (or no answer)",
      stopped: reason === "time" ? "Time limit reached" : "Stopped",
      crashed: "Your code crashed",
      bad_answer: "Couldn't read your answer",
    }[r.status] || r.status;
    if (r.error) log(r.error, "err");
    showResult({ success, headline, seconds: r.seconds || 0, queries: r.queries, work: r.work }, kind === "baseline" ? args.method : "");
    log(success ? "✓ Success: message recovered." : "✗ " + headline + ".", success ? "ok" : "err");
    recordResult({
      time: new Date().toLocaleString(),
      name: ($("#name").value || "").trim(),
      what: kind === "baseline" ? "baseline: " + args.method : "my attack",
      level: current.obj.level,
      scenario: current.obj.scenario,
      source: current.label,
      success: success && !current.revealed,
      revealed: !!current.revealed,
      seconds: Number((r.seconds || 0).toFixed(3)),
      queries: r.queries || 0,
    });
    running = null;
    refreshButtons();
  }

  function runAttack() {
    if ($("#btn-run").disabled) return;
    if (current.obj.scenario === "oracle" && !isolated) {
      log("The oracle scenario needs a cross-origin isolated page.", "err");
      return;
    }
    store.set("code", editor.getValue());
    execute("attack", "run", { code: editor.getValue(), pub: current.pub, oracle: current.obj.scenario === "oracle" }, "Running your attack");
  }
  $("#btn-run").addEventListener("click", runAttack);

  $("#btn-baseline").addEventListener("click", () => {
    const method = $("#baseline-method").value;
    const seconds = Math.max(1, Number($("#baseline-seconds").value) || 60);
    execute("baseline", "baseline", { method, pub: current.pub, seconds }, `Baseline ${method}`);
  });

  // ---------------------------------------------------------------- tools
  $$(".tool").forEach((b) =>
    b.addEventListener("click", async () => {
      const lvl = $("#level").value;
      const argv = {
        demo: ["demo", "--level", String(Math.min(Number(lvl), 3))],
        levels: ["levels"],
        estimate: ["estimate", "--level", lvl],
        selftest: ["selftest", "--max-level", "3"],
      }[b.dataset.tool];
      running = { kind: "tool" };
      refreshButtons();
      log(`▶ ${b.textContent}${b.dataset.tool === "estimate" ? " (level " + lvl + ")" : ""}`, "sys");
      try {
        await host.call("cli", { argv });
      } catch (e) {
        log(e.message, "err");
      }
      running = null;
      refreshButtons();
    })
  );

  // ---------------------------------------------------------------- editor buttons
  $("#btn-reset").addEventListener("click", () => {
    if (template) editor.setValue(template);
  });
  $("#btn-save").addEventListener("click", () => download("my_attack.py", editor.getValue()));
  $("#py-input").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (f) editor.setValue(await f.text());
  });
  $("#btn-clear").addEventListener("click", () => (consoleEl.textContent = ""));

  const nameEl = $("#name");
  nameEl.value = store.get("name", "");
  nameEl.addEventListener("input", () => store.set("name", nameEl.value));

  // ---------------------------------------------------------------- tabs & results
  $$(".tab").forEach((t) =>
    t.addEventListener("click", () => {
      $$(".tab").forEach((x) => x.classList.toggle("active", x === t));
      $$(".tabpane").forEach((p) => (p.hidden = p.id !== "tab-" + t.dataset.tab));
    })
  );

  const COLS = ["time", "name", "what", "level", "scenario", "source", "success", "seconds", "queries"];
  function renderResults() {
    const rows = store.get("results", []);
    const table = $("#results-table");
    table.innerHTML = "";
    const head = document.createElement("tr");
    for (const c of COLS) {
      const th = document.createElement("th");
      th.textContent = c;
      head.appendChild(th);
    }
    table.appendChild(head);
    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = COLS.length;
      td.textContent = "No runs yet.";
      tr.appendChild(td);
      table.appendChild(tr);
      return;
    }
    for (const r of rows) {
      const tr = document.createElement("tr");
      for (const c of COLS) {
        const td = document.createElement("td");
        if (c === "success") {
          td.textContent = r.revealed ? "revealed" : r.success ? "yes" : "no";
          td.className = r.success ? "yes" : "no";
        } else td.textContent = r[c] ?? "";
        tr.appendChild(td);
      }
      table.appendChild(tr);
    }
  }
  renderResults();
  $("#btn-export").addEventListener("click", () => {
    const rows = store.get("results", []);
    const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const csv = [COLS.join(",")].concat(rows.map((r) => COLS.map((c) => esc(r[c])).join(","))).join("\n");
    download("mceliece_lab_results.csv", csv);
  });
  $("#btn-clear-results").addEventListener("click", () => {
    store.set("results", []);
    renderResults();
  });

  refreshButtons();
})();
