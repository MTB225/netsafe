const TICK = 400;                          // milliseconds between updates
const MAX_PACKETS = 400;                   // rows kept, like the desktop app
const MAX_THREATS = 200;
const MAX_SCORED = 300;
const MAX_FLOWS = 50000;                   // flows read from one CSV file
const MAX_CAPTURE = 200 * 1024 * 1024;     // biggest capture in bytes
const NOTICE_TIME = 8000;

// dataset flows per second, capture packets per second
const SPEEDS = {SLOW: [5, 30], NORMAL: [20, 120], FAST: [100, 600],
    INSTANT: [Infinity, Infinity]};
const REPLAYS = {
    ddos: "Friday DDoS attack begins",
    mixed: "Mixed traffic, random flows",
    classes: "Every attack type",
    monday: "Normal Monday, no attacks",
    capture: "Generated packet capture"
};

// threat categories of backend/categories.py
const CATEGORIES = ["DoS", "Port Scan", "Brute Force", "Botnet",
    "Infiltration", "Web Attack", "Exploit", "Blocklist"];
const MODEL_TYPES = [null, "DoS", "Port Scan", "DoS", "DoS", "Brute Force",
    "Brute Force", "DoS", "DoS", "Botnet", "Brute Force", "Web Attack",
    "Web Attack", "Infiltration", "Exploit"];
const RULE_TYPES = {port_scan: "Port Scan", conn_flood: "DoS",
    packet_flood: "DoS", bruteforce: "Brute Force"};
const SERVICES = {20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
    25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "TLS", 445: "SMB", 3389: "RDP", 8080: "HTTP"};
const STATUS_TEXT = {new: "NEW", quarantined: "QUARANTINED",
    allowed: "ALLOWED"};

let model = null;
let samples = null;
let rules = null;
let settings = {speed: "NORMAL", traffic: "ddos", block: 300, ml: true,
    alertAt: 0.6, blockAt: 0.9, allowlist: []};

let capture = "stopped";                   // stopped, running or paused
let starting = false;
let packets = [];                          // newest first, like the app
let threats = [];
let scored = [];
let selected = new Set();
let stats = null;
let nextId = 1;

let traffic = null;                        // what is being replayed
let position = 0;                          // next packet or flow
let nextFlow = 0;                          // next capture flow to score
let engine = null;
let active = null;                         // settings of this run
let owed = 0;                              // part of a row still due
let timer = null;
let userFile = null;                       // traffic from the user's file
let loadId = 0;                            // the newest file wins
let noticeTimer = null;
let stageScale = 1;
let packetList = null;
let threatList = null;

function showNotice(text, failed)
{
    clearTimeout(noticeTimer);
    el("notice").textContent = text;
    el("notice").title = text;
    el("notice").classList.toggle("failed", Boolean(failed));
    noticeTimer = setTimeout(() => el("notice").textContent = "",
        NOTICE_TIME);
}

function trafficNames()
{
    return Object.keys(REPLAYS).concat(userFile ? ["file"] : []);
}

function trafficLabel(name)
{
    return name === "file" ? userFile.name : REPLAYS[name];
}

function showTraffic()
{
    const usesFile = settings.traffic === "file";
    el("replayName").textContent = usesFile ? "Choose a replay"
        : REPLAYS[settings.traffic];
    el("replayName").classList.toggle("unused", usesFile);
    el("fileName").textContent = userFile ? userFile.name
        : "Choose your own file";
    el("fileName").classList.toggle("unused", !usesFile);
    el("choose").title = "Opens a .csv, .pcap or .pcapng file";
}

function showState()
{
    const isStopped = capture === "stopped" && !starting;
    document.body.classList.toggle("running", capture === "running");
    el("start").disabled = capture === "running" || starting;
    el("pause").disabled = capture !== "running";
    el("stop").disabled = capture === "stopped";
    el("replay").disabled = !isStopped;
    el("choose").disabled = !isStopped;
    for (const id of ["quarantine", "allow", "remove"])
    {
        el(id).disabled = selected.size === 0;
    }
    packetList.draw();
    threatList.draw();
}

// ids of the label names used in the CICIDS2017 files
function labelId(text)
{
    const clean = s => s.toLowerCase().replace(/[^a-z]/g, "");
    const name = clean(text);
    const id = LABELS.findIndex(l => clean(l) === name);
    return id < 0 ? null : id;
}

function sampleFlows(name)
{
    const replay = samples.replays[name];
    return replay.flows.map((values, i) =>
    {
        const row = {};
        samples.columns.forEach((c, j) => row[c] = values[j]);
        return {row: row, actual: replay.labels[i]};
    });
}

function readCapture(buffer)
{
    const file = new CaptureFile(buffer);
    if (file.packets.length === 0)
    {
        throw new Error("No IPv4 TCP or UDP packets found in this file.");
    }
    file.packets.sort((a, b) => a.time - b.time);
    const flows = buildFlows(file.packets).map(f => ({row: f.features(),
        actual: null, id: flowId(f), source: f.src, src: f.src, dst: f.dst,
        ts: f.latest, doneAt: f.doneAt}));
    return {packets: file.packets, flows: flows, skipped: file.skipped};
}

function splitLine(line)
{
    return line.split(",").map(s => s.trim().replace(/^"|"$/g, ""));
}

// reading the file in pieces, because the original CSVs are very large
async function readCsv(file)
{
    const reader = file.stream().getReader();
    const decoder = new TextDecoder("latin1");
    const flows = [];
    let header = null;
    let rest = "";
    let finished = false;
    while (!finished && flows.length < MAX_FLOWS)
    {
        const piece = await reader.read();
        finished = piece.done;
        rest += finished ? "\n" : decoder.decode(piece.value, {stream: true});
        const lines = rest.split(/\r?\n/);
        rest = lines.pop();
        for (const line of lines)
        {
            if (line.trim() === "" || flows.length >= MAX_FLOWS)
            {
                continue;
            }
            if (!header)
            {
                header = splitLine(line.replace(/^\u00ef\u00bb\u00bf/, ""));
                checkHeader(header);
                continue;
            }
            const cells = splitLine(line);
            const row = {};
            header.forEach((name, i) =>
            {
                // the original files repeat one column, the first one counts
                if (!(name in row))
                {
                    row[name] = cells[i];
                }
            });
            const label = row["Label"];
            flows.push({row: row, actual: label ? labelId(label) : null});
        }
    }
    reader.cancel();
    if (flows.length === 0)
    {
        throw new Error("There are no flows in this file.");
    }
    return flows;
}

function checkHeader(header)
{
    const skipped = new Set(model.spec.drop);
    model.spec.neg_cols.forEach(name => skipped.delete(name));
    const missing = model.spec.raw_columns
        .filter(name => !skipped.has(name) && !header.includes(name));
    if (missing.length > 0)
    {
        throw new Error(`This CSV needs the CICIDS2017 columns. Missing `
            + `${missing.length}, for example "${missing[0]}".`);
    }
}

async function openFile(file)
{
    const id = ++loadId;
    showNotice(`Reading ${file.name}...`);
    try
    {
        let data = null;
        let about = "";
        if (/\.csv$/i.test(file.name))
        {
            data = {flows: await readCsv(file)};
            about = `${data.flows.length} flows`
                + (data.flows.length >= MAX_FLOWS ? " (the first part)" : "");
        }
        else
        {
            if (file.size > MAX_CAPTURE)
            {
                throw new Error("Captures can be up to 200 MB here.");
            }
            data = readCapture(await file.arrayBuffer());
            about = `${data.packets.length} packets`
                + (data.skipped > 0 ? `, ${data.skipped} left out` : "");
        }
        if (id !== loadId)
        {
            return;
        }
        userFile = {name: file.name, data: data};
        settings.traffic = "file";
        showTraffic();
        showNotice(`Traffic file: ${file.name}, ${about}. Press START to `
            + "check it.");
    }
    catch (error)
    {
        if (id === loadId)
        {
            showNotice(error.message, true);
        }
    }
}

async function loadJson(path)
{
    const reply = await fetch(path);
    if (!reply.ok)
    {
        throw new Error(`${path} could not be loaded.`);
    }
    return reply.json();
}

async function loadTraffic(name)
{
    if (name === "file")
    {
        return userFile.data;
    }
    if (name === "capture")
    {
        const data = await loadJson("data/capture.json");
        const bytes = Uint8Array.from(atob(data.pcap), c => c.charCodeAt(0));
        return readCapture(bytes.buffer);
    }
    return {flows: sampleFlows(name)};
}

async function start()
{
    if (capture === "stopped")
    {
        starting = true;
        showState();
        try
        {
            traffic = await loadTraffic(settings.traffic);
        }
        catch (error)
        {
            showNotice(error.message, true);
            return;
        }
        finally
        {
            starting = false;
            showState();
        }
        active = {...settings};
        engine = new RuleEngine(rules, active.block, active.allowlist);
        for (const threat of threats)
        {
            // decisions from an earlier run still count
            if (threat.src && threat.status === "allowed")
            {
                engine.allow(threat.src);
            }
        }
        position = 0;
        nextFlow = 0;
        owed = 1;
        stats.sessions++;
        showNotice(`Replaying: ${trafficLabel(active.traffic)}, MONITOR, `
            + (active.ml ? "MLP loaded" : "MLP off"), !active.ml);
    }
    stats.since = Date.now();
    capture = "running";
    timer = setInterval(tick, TICK);
    showState();
    tick();
}

function endRun(next)
{
    clearInterval(timer);
    if (stats.since !== null)
    {
        stats.time += Date.now() - stats.since;
        stats.since = null;
    }
    capture = next;
    showState();
}

function captureSeconds()
{
    const now = stats.since === null ? 0 : Date.now() - stats.since;
    return (stats.time + now) / 1000;
}

// replaying the rows that are due since the last tick
function tick()
{
    const isCapture = Boolean(traffic.packets);
    const speed = SPEEDS[settings.speed][isCapture ? 1 : 0];
    const total = (traffic.packets ?? traffic.flows).length;
    owed += speed * TICK / 1000;
    const deadline = performance.now() + TICK / 2;
    const fresh = [];
    const found = [];
    while (owed >= 1 && position < total && performance.now() < deadline)
    {
        if (isCapture)
        {
            fresh.push(replayPacket(found));
        }
        else
        {
            fresh.push(replayFlow(found));
        }
        owed--;
    }
    const isDone = position >= total;
    if (isCapture && isDone)
    {
        scoreFinished(total, found);
    }
    if (speed === Infinity)
    {
        owed = 0;
    }
    addRows(fresh, found);
    if (isDone)
    {
        endRun("stopped");
        showNotice(`Replay finished: ${total} `
            + `${isCapture ? "packets" : "flows"} checked.`);
    }
}

function addRows(fresh, found)
{
    packets = fresh.reverse().concat(packets).slice(0, MAX_PACKETS);

    // one threat for each flow of this run
    const known = new Set(threats.filter(t => t.run === engine)
        .map(t => t.id));
    const added = [];
    for (const threat of found)
    {
        if (!known.has(threat.id))
        {
            known.add(threat.id);
            threat.run = engine;
            added.push(threat);
            stats.threats++;
            stats.byType[threat.type] = (stats.byType[threat.type] ?? 0) + 1;
        }
    }
    threats = added.slice().reverse().concat(threats).slice(0, MAX_THREATS);

    // the model flags a flow after its packets were already shown
    const flagged = new Set(added.map(t => t.id));
    for (const p of packets)
    {
        if (flagged.has(p.flowId))
        {
            p.level = "threat";
        }
    }
    selected = new Set(threats.filter(t => selected.has(t)));
    packetList.setItems(packets, fresh.length);
    threatList.setItems(threats, added.length);
}

function scoreFlow(flow)
{
    flow.result = model.score(flow.row);
    scored.unshift(flow);
    if (scored.length > MAX_SCORED)
    {
        scored.pop();
    }
}

// one row of the dataset, which holds whole flows without addresses
function replayFlow(found)
{
    const flow = {...traffic.flows[position++]};
    const number = name => Number(flow.row[name]) || 0;
    const port = number("Destination Port");
    const isTcp = number("Init_Win_bytes_forward") !== -1;
    const count = number("Total Fwd Packets")
        + number("Total Backward Packets");
    const bytes = number("Total Length of Fwd Packets")
        + number("Total Length of Bwd Packets");
    const id = nextId++;
    flow.id = `dataset-${id}`;
    flow.ts = Date.now() / 1000;
    flow.source = `flow ${id}`;
    const packet = {isFlow: true, id: id, ts: flow.ts, src: flow.source,
        dst: `port ${port}`, proto: SERVICES[port] ?? (isTcp ? "TCP" : "UDP"),
        length: bytes, count: count, level: isTcp ? "normal" : "info",
        flowId: flow.id, flow: flow, info: "lasted "
            + `${(number("Flow Duration") / 1e6).toFixed(3)} s`};
    stats.packets += count;
    stats.bytes += bytes;
    if (active.ml)
    {
        scoreFlow(flow);
        const result = flow.result;
        const isAttack = result.label !== 0
            && result.confidence >= active.alertAt;
        if (isAttack)
        {
            found.push({id: flow.id, ts: flow.ts, src: null, flow: flow,
                route: `${flow.source} > ${packet.dst}`, status: "new",
                type: MODEL_TYPES[result.label],
                confidence: result.confidence});
        }
        if (flow.actual === 0)
        {
            stats.normal++;
            stats.alarms += isAttack ? 1 : 0;
        }
        else if (flow.actual !== null)
        {
            stats.attacks++;
            stats.caught += isAttack ? 1 : 0;
        }
    }
    return packet;
}

function replayPacket(found)
{
    scoreFinished(position, found);
    const p = traffic.packets[position++];
    const hit = engine.check(p);
    const id = flowId(p);
    const names = [[2, "SYN"], [1, "FIN"], [4, "RST"], [8, "PSH"],
        [32, "URG"], [16, "ACK"]].filter(([bit]) => p.flags & bit)
        .map(([, name]) => name);
    const flags = p.proto === "tcp" ? ` [${names.join(", ") || "none"}]` : "";
    const service = SERVICES[p.dport] ?? SERVICES[p.sport];
    const packet = {id: nextId++, ts: p.time, src: p.src, dst: p.dst,
        sport: p.sport, dport: p.dport, length: p.length, flowId: id,
        proto: service ?? p.proto.toUpperCase(), rule: hit.rule,
        level: hit.rule ? "threat" : p.proto === "udp" ? "info" : "normal",
        info: `${p.sport} > ${p.dport}${flags} Len=${p.payloadLength}`
            + (hit.rule ? ` [${hit.rule}] (monitor)` : "")};
    stats.packets++;
    stats.bytes += p.length;
    if (hit.detail)
    {
        found.push({id: id, ts: p.time, src: p.src, status: "new",
            route: `${p.src} > ${p.dst}`, confidence: 1,
            type: RULE_TYPES[hit.rule]
                ?? (/^(sqli|xss)/.test(hit.rule) ? "Web Attack" : "Exploit")});
    }
    return packet;
}

// scoring the capture flows that had ended before this packet
function scoreFinished(index, found)
{
    while (nextFlow < traffic.flows.length
        && traffic.flows[nextFlow].doneAt <= index)
    {
        const flow = {...traffic.flows[nextFlow++]};
        if (!active.ml)
        {
            continue;
        }
        scoreFlow(flow);
        judgeFlow(flow, found);
    }
}

// same decisions as _ml_result() in nips/engine.py
function judgeFlow(flow, found)
{
    const {label, confidence} = flow.result;
    if (label === 0 || confidence < active.alertAt
        || engine.isAllowed(flow.src))
    {
        return;
    }
    const block = engine.blockOf(flow.src, flow.ts);
    if (block?.reported)
    {
        return;
    }
    if (block)
    {
        block.reported = true;
    }
    else if (confidence >= active.blockAt)
    {
        engine.block(flow.src, LABELS[label], flow.ts);
        engine.blockOf(flow.src, flow.ts).reported = true;
    }
    found.push({id: flow.id, ts: flow.ts, src: flow.src, flow: flow,
        route: `${flow.src} > ${flow.dst}`, status: "new",
        type: MODEL_TYPES[label], confidence: confidence});
}

function setStatus(status)
{
    const chosen = threats.filter(t => selected.has(t));
    let known = 0;
    for (const threat of chosen)
    {
        threat.status = status;
        if (!threat.src || !engine)
        {
            continue;
        }
        known++;
        if (status === "allowed")
        {
            engine.allow(threat.src);
        }
        else if (!engine.isAllowed(threat.src))
        {
            engine.block(threat.src, "quarantine", threat.ts);
        }
    }
    const what = `${chosen.length} threat${chosen.length === 1 ? "" : "s"}`;
    if (status === "allowed")
    {
        showNotice(`Allowed ${what}: ` + (known > 0
            ? "source IP added to the allowlist"
            : "marked only, the dataset has no source IP"));
    }
    else
    {
        showNotice(`Quarantined ${what}: ` + (known > 0
            ? "recorded, real blocking needs the desktop app"
            : "marked only, the dataset has no source IP"));
    }
    selected.clear();
    showState();
}

function removeSelected()
{
    threats = threats.filter(t => !selected.has(t));
    selected.clear();
    threatList.setItems(threats);
    showState();
}

function clearPackets()
{
    packets = [];
    packetList.setItems(packets);
}

function clearThreats()
{
    threats = [];
    selected.clear();
    threatList.setItems(threats);
    showState();
}

function resetStats()
{
    const isOn = capture !== "stopped";
    stats = {packets: 0, bytes: 0, threats: 0, byType: {}, time: 0,
        since: capture === "running" ? Date.now() : null,
        sessions: isOn ? 1 : 0, attacks: 0, caught: 0, normal: 0, alarms: 0};
}

function openMenu()
{
    const menu = el("menu");
    menu.replaceChildren(...Object.keys(REPLAYS).map(name =>
    {
        const item = makeButton(REPLAYS[name], "", () =>
        {
            settings.traffic = name;
            closeMenu();
            showTraffic();
            showNotice(`Replay: ${REPLAYS[name]}. Press START to run it.`);
        });
        item.setAttribute("role", "menuitemradio");
        item.setAttribute("aria-checked", name === settings.traffic);
        return item;
    }));
    menu.hidden = false;
    menu.firstChild.focus({focusVisible: false});
}

function closeMenu()
{
    el("menu").hidden = true;
    el("replay").focus({focusVisible: false});
}

// arrow keys, Escape and clicks outside work like in a normal menu
function addMenuKeys()
{
    el("replay").addEventListener("click", openMenu);
    el("menu").addEventListener("keydown", event =>
    {
        const step = {ArrowDown: 1, ArrowUp: -1}[event.key];
        if (event.key === "Escape")
        {
            closeMenu();
        }
        else if (step)
        {
            const items = [...el("menu").children];
            const i = items.indexOf(document.activeElement) + step;
            items[(i + items.length) % items.length].focus();
            event.preventDefault();
        }
    });
    document.addEventListener("pointerdown", event =>
    {
        if (!event.target.closest("#menu"))
        {
            el("menu").hidden = true;
        }
    });
}

// one scale for the whole window, like resizeEvent() in main_window.py
function fitStage()
{
    const stage = el("stage");
    const w = window.innerWidth;
    const h = window.innerHeight;
    stageScale = Math.min(w / stage.offsetWidth, h / stage.offsetHeight);
    stage.style.transform = `scale(${stageScale})`;
    place(stage, (w - stage.offsetWidth * stageScale) / 2,
        (h - stage.offsetHeight * stageScale) / 2);
    el("help").style.transform = `scale(${stageScale}) `
        + "translate(-5px, -5px)";
}

function drawShapes()
{
    let ticks = "";
    for (let i = 0; i < 90; i++)
    {
        const a = i / 90 * 2 * Math.PI;
        const inner = i % 5 === 0 ? 61 : 63;
        const x = Math.cos(a);
        const y = Math.sin(a);
        ticks += `M${inner * x} ${inner * y}L${69 * x} ${69 * y}`;
    }
    el("ticks").setAttribute("d", ticks);

    const teeth = [];
    for (let i = 0; i < 8; i++)
    {
        for (const [turn, r] of [[-15, 19], [-10, 26], [10, 26], [15, 19]])
        {
            const a = (i * 45 + turn) * Math.PI / 180;
            teeth.push(`${r * Math.cos(a)} ${r * Math.sin(a)}`);
        }
    }
    el("gearPath").setAttribute("d", `M${teeth.join("L")}Z`
        + "M9 0A9 9 0 1 0 -9 0A9 9 0 1 0 9 0Z");
}

function makeLists()
{
    packetList = new RowList(el("packets"), 31, p => ({
        className: p.level,
        cells: [[formatClock(p.ts), 52], [p.src, 84], [p.dst, 84],
            [p.proto, 34], [p.length, 34, true]]
    }), () => capture === "stopped"
        ? "Press START to begin capturing packets"
        : "Waiting for packets...", openDetails);
    threatList = new RowList(el("threats"), 35, t => ({
        className: t.status + (selected.has(t) ? " chosen" : ""),
        cells: [[formatClock(t.ts), 50], [t.route, 160],
            [t.type.toUpperCase(), 72],
            [`${Math.round(t.confidence * 100)}%`, 34, true],
            [STATUS_TEXT[t.status], 74, true]]
    }), () => capture === "stopped" ? "No threats detected"
        : "Monitoring flows...", threat =>
    {
        if (!selected.delete(threat))
        {
            selected.add(threat);
        }
        showState();
    });
}

function addActions()
{
    const actions = {start: start, pause: () => endRun("paused"),
        stop: () => endRun("stopped"), openStats: openStatistics,
        openVisual: openVisualisation, gear: openSettings, help: openHelp,
        quarantine: () => setStatus("quarantined"),
        allow: () => setStatus("allowed"), remove: removeSelected,
        choose: () => el("file").click()};
    for (const id in actions)
    {
        el(id).addEventListener("click", actions[id]);
    }
    el("file").addEventListener("change", event =>
    {
        if (event.target.files.length > 0)
        {
            openFile(event.target.files[0]);
        }
        event.target.value = "";
    });
    addMenuKeys();
    window.addEventListener("resize", fitStage);
}

async function main()
{
    resetStats();
    drawShapes();
    makeLists();
    fitStage();
    addActions();
    try
    {
        const files = await Promise.all(["data/model.json",
            "data/samples.json", "data/rules.json"].map(loadJson));
        model = new Model(files[0]);
        samples = files[1];
        rules = files[2];
    }
    catch (error)
    {
        showNotice(`${error.message} Reload the page to try again.`, true);
        return;
    }
    el("gear").disabled = false;
    el("openVisual").disabled = false;
    showTraffic();
    showState();
}

main();
