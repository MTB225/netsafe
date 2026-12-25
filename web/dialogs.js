const BLOCK_TIMES = [30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 86400];

// "Web Attack - XSS" becomes "XSS", the rest stays
function shortClass(label)
{
    return label.split(" - ").pop();
}

function openStatistics()
{
    const height = 60 + 2 * 62 + 12 + 16 + 26 + CATEGORIES.length * 25 + 14;
    const dialog = new NeonDialog("STATISTICS", 640, height + 22);
    const tiles = ["TOTAL PACKETS", "TOTAL THREATS", "CAPTURE TIME",
        "DATA CAPTURED", "AVG PACKETS / SEC", "SESSIONS | THREAT %"]
        .map((label, i) =>
        {
            const tile = makeElement("div", "tile");
            tile.append(makeElement("span", "", label),
                makeElement("b", ""));
            const wide = (640 - 40 - 24) / 3;
            return dialog.add(tile, 20 + (i % 3) * (wide + 12),
                60 + Math.floor(i / 3) * 74, wide, 62).lastChild;
        });
    dialog.add(makeElement("div", "caption", "THREATS BY TYPE"), 20, 212);
    const rows = CATEGORIES.map((name, i) =>
    {
        const y = 238 + i * 25;
        const label = makeElement("div", "", name.toUpperCase());
        label.style.cssText = "font-size:11px;letter-spacing:1px;"
            + "line-height:14px";
        dialog.add(label, 20, y);
        const meter = makeElement("div", "meter");
        const bar = document.createElement("i");
        meter.append(bar);
        dialog.add(meter, 134, y + 2, 426, 10);
        const number = makeElement("div", "number");
        number.style.cssText = "font-size:12px;line-height:14px;"
            + "text-align:right";
        dialog.add(number, 576, y, 44);
        return {bar: bar, number: number};
    });
    const truth = dialog.add(makeElement("div", "small"), 20, height - 6);

    const update = () =>
    {
        const s = stats;
        const seconds = captureSeconds();
        const rate = seconds >= 1 ? s.packets / seconds : 0;
        const share = s.packets ? s.threats / s.packets * 100 : 0;
        const values = [s.packets.toLocaleString("en-US"),
            s.threats.toLocaleString("en-US"), formatDuration(seconds),
            formatBytes(s.bytes), rate.toFixed(1),
            `${s.sessions} | ${share.toFixed(2)}%`];
        values.forEach((value, i) =>
        {
            // one letter is a little over half as wide as it is high
            const size = Math.min(22, Math.floor(168 / value.length / 0.54));
            tiles[i].textContent = value;
            tiles[i].style.fontSize = size + "px";
        });
        const top = Math.max(1, ...Object.values(s.byType));
        CATEGORIES.forEach((name, i) =>
        {
            const n = s.byType[name] ?? 0;
            rows[i].bar.style.width = n / top * 100 + "%";
            rows[i].number.textContent = n;
        });
        truth.textContent = s.attacks + s.normal === 0
            ? "True labels: none in this traffic"
            : `True labels: ${s.caught} of ${s.attacks} attack flows caught, `
                + `${s.alarms} of ${s.normal} normal flows falsely flagged`;
    };
    update();
    const timer = setInterval(update, 500);
    dialog.open(() => clearInterval(timer));
}

function openDetails(packet)
{
    const flow = packet.flow ?? scored.find(f => f.id === packet.flowId);
    const result = flow?.result;
    const verdict = result
        ? `${LABELS[result.label]}  ${Math.round(result.confidence * 100)}%`
            + (result.uncertain ? "  (not sure)" : "")
        : "Not scored yet";
    const kinds = {normal: "Normal", info: "Informational", threat: "Threat"};
    let rows = [];
    if (packet.isFlow)
    {
        rows = [["FLOW #", packet.id], ["TIME", formatClock(packet.ts, true)],
            ["SOURCE", "not in the dataset"], ["DESTINATION", packet.dst],
            ["PROTOCOL", packet.proto],
            ["LENGTH", `${packet.length} bytes in ${packet.count} packets`],
            ["CLASSIFICATION", kinds[packet.level]],
            ["MODEL VERDICT", verdict],
            ["TRUE LABEL", flow.actual === null ? "not in the file"
                : LABELS[flow.actual]],
            ["INFO", packet.info]];
    }
    else
    {
        rows = [["PACKET #", packet.id],
            ["TIME", formatClock(packet.ts, true)],
            ["SOURCE", `${packet.src}:${packet.sport}`],
            ["DESTINATION", `${packet.dst}:${packet.dport}`],
            ["PROTOCOL", packet.proto], ["LENGTH", `${packet.length} bytes`],
            ["FLOW", packet.flowId], ["CLASSIFICATION", kinds[packet.level]],
            ["MODEL VERDICT", verdict]];
        if (packet.rule)
        {
            rows.push(["NIPS VERDICT",
                `Would drop (monitor mode)  [${packet.rule}]`]);
        }
        rows.push(["INFO", packet.info]);
    }
    const dialog = new NeonDialog(packet.isFlow ? "FLOW DETAILS"
        : "PACKET DETAILS", 560, 60 + rows.length * 28 + 24);
    rows.forEach(([name, value], i) =>
    {
        const row = makeElement("div", "detail");
        row.append(makeElement("span", "", name), String(value));
        row.style.top = 60 + i * 28 + "px";
        row.style.overflow = "hidden";
        row.style.textOverflow = "ellipsis";
        dialog.box.append(row);
    });
    dialog.open();
}

function openHelp()
{
    // narrow and tall on phones, so the text stays readable
    const width = Math.min(720, window.innerWidth - 16);
    const dialog = new NeonDialog("ABOUT THIS DEMO", width,
        width < 600 ? 600 : 440);
    const text = makeElement("div", "about");
    text.tabIndex = 0;
    text.innerHTML = el("helpText").innerHTML;
    dialog.box.append(text);
    dialog.open();
}

function openSettings()
{
    const dialog = new NeonDialog("SETTINGS", 760, 470);
    const draft = {...settings};
    const wasRunning = capture !== "stopped";
    const steppers = {};
    const addStepper = (key, label, x, y, onStep) =>
    {
        steppers[key] = new Stepper(label, 340, d =>
        {
            onStep(d);
            refresh();
        });
        dialog.add(steppers[key].node, x, y);
    };
    const move = (key, options) => d =>
        draft[key] = options[options.indexOf(draft[key]) + d];
    const percentStep = key => d =>
        draft[key] = Math.round(draft[key] * 100 + d * 5) / 100;
    const speeds = Object.keys(SPEEDS);

    addStepper("speed", "REPLAY SPEED", 20, 80, move("speed", speeds));
    addStepper("traffic", "TRAFFIC", 20, 126, move("traffic",
        trafficNames()));
    addStepper("mode", "MODE", 20, 172, () => {});
    addStepper("block", "BLOCK DURATION", 20, 218,
        move("block", BLOCK_TIMES));
    addStepper("ml", "MLP SCORING", 400, 80, () => draft.ml = !draft.ml);
    addStepper("alertAt", "ALERT CONFIDENCE", 400, 126,
        percentStep("alertAt"));
    addStepper("blockAt", "BLOCK CONFIDENCE", 400, 172,
        percentStep("blockAt"));
    addStepper("outbound", "SCORE FLOWS THIS PC STARTS", 400, 218,
        () => {});

    const refresh = () =>
    {
        const edges = (key, options) => [options.indexOf(draft[key]) > 0,
            options.indexOf(draft[key]) < options.length - 1];
        steppers.speed.set(draft.speed, ...edges("speed", speeds));
        steppers.traffic.set(trafficLabel(draft.traffic),
            ...edges("traffic", trafficNames()), wasRunning);
        steppers.mode.set("MONITOR", false, false, true);
        const t = draft.block;
        steppers.block.set(t < 60 ? `${t} s` : t < 3600 ? `${t / 60} min`
            : `${t / 3600} h`, ...edges("block", BLOCK_TIMES));
        steppers.ml.set(draft.ml ? "ON" : "OFF", draft.ml, !draft.ml);
        for (const [key, low] of [["alertAt", 0.3], ["blockAt", 0.5]])
        {
            steppers[key].set(`${Math.round(draft[key] * 100)}%`,
                draft[key] > low, draft[key] < 1, !draft.ml);
        }
        steppers.outbound.set("DESKTOP APP ONLY", false, false, true);
    };

    for (const [text, x, y] of [["CAPTURE", 20, 58],
        ["DETECTION (MLP)", 400, 58],
        ["ALLOWLIST - IPs / CIDRs that are never blocked", 20, 272],
        ["DATA", 20, 338]])
    {
        dialog.add(makeElement("div", "caption", text), x, y);
    }
    const allow = makeElement("input", "entry");
    allow.placeholder = "e.g. 192.168.1.1, 10.0.0.0/8";
    allow.setAttribute("aria-label", "Allowlist");
    allow.value = draft.allowlist.join(", ");
    dialog.add(allow, 20, 296, 720);

    const message = makeElement("div", "small");
    const say = (text, failed) =>
    {
        message.textContent = text;
        message.style.color = failed ? "var(--danger)" : "var(--ok)";
    };
    [["Clear Packets", clearPackets], ["Clear Threats", clearThreats],
        ["Reset Stats", resetStats]].forEach(([text, action], i) =>
    {
        const button = makeButton(text, "dark", () =>
        {
            action();
            say("Done.");
        });
        dialog.add(button, 20 + i * 162, 362, 154, 28);
    });

    const apply = makeButton("Apply", "teal", () =>
    {
        const items = allow.value.split(/[,;]/).map(s => s.trim())
            .filter(s => s !== "");
        const isAddress = s =>
        {
            const parts = s.match(
                /^(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\/(\d+))?$/);
            return parts && parts.slice(1, 5).every(n => Number(n) < 256)
                && Number(parts[5] ?? 32) <= 32;
        };
        const wrong = items.find(s => !isAddress(s));
        if (wrong)
        {
            say(`Not saved: ${wrong} is not an IPv4 address or range.`, true);
            return;
        }
        draft.allowlist = items;
        settings = {...draft};
        showTraffic();
        say(wasRunning ? "Saved. Applies at the next capture start."
            : "Saved.");
    });
    apply.style.paddingLeft = "38px";
    dialog.add(apply, 620, 358, 120, 34);
    dialog.add(makeElement("div", "small", "The model runs in this browser. "
        + "Enforce mode, live capture and outbound scoring need the desktop "
        + "app."), 20, 404);
    dialog.add(message, 20, 424);
    if (wasRunning)
    {
        say("Capture is running: changes apply at the next start.");
    }
    refresh();
    dialog.open();
}

// every neuron of the MLP for one flow (ModelNetworkView in dialogs.py)
class NetworkView
{
    constructor(dialog)
    {
        this.dialog = dialog;
        this.canvas = document.createElement("canvas");
        this.canvas.setAttribute("role", "img");
        this.tip = makeElement("div", "tip");
        this.tip.hidden = true;
        this.layers = null;
        this.message = "";
        this.hover = null;
        this.canvas.addEventListener("pointermove", e => this.point(e));
        this.canvas.addEventListener("pointerleave", () =>
        {
            this.hover = null;
            this.tip.hidden = true;
            this.draw();
        });
    }

    show(flow, message)
    {
        this.flow = flow;
        this.message = message;
        this.layers = null;
        this.hover = null;
        this.tip.hidden = true;
        if (flow)
        {
            this.layers = model.forward(model.preprocess(flow.row));
            this.logits = this.layers.pop();
            this.layers.push(Float32Array.from(flow.result.probs));
            this.computeLayout();
        }
        this.canvas.setAttribute("aria-label", flow
            ? `Neuron activations. Verdict: ${LABELS[flow.result.label]}`
            : message);
        this.draw();
    }

    computeLayout()
    {
        const columns = this.layers.map((l, k) =>
            k === 4 ? 1 : {256: 16, 128: 8, 64: 8}[l.length] ?? 8);
        const total = columns.reduce((sum, c) => sum + c * 14, 0)
            + 28 * 4 + 160;
        let x = (870 - total) / 2;
        this.grid = this.layers.map((layer, k) =>
        {
            const rows = Math.ceil(layer.length / columns[k]);
            const spot = {x: x, y: 152 - rows * 7, columns: columns[k],
                rows: rows};
            x += columns[k] * 14 + 28;
            return spot;
        });

        // brightness of every neuron from 0 to 1
        this.strength = this.layers.map((layer, k) =>
        {
            const top = Math.max(1e-6, ...layer.map(Math.abs));
            return Array.from(layer, v => k === 4 ? v : Math.abs(v) / top);
        });
    }

    centre(k, i)
    {
        const g = this.grid[k];
        return [g.x + (i % g.columns) * 14 + 7,
            g.y + Math.floor(i / g.columns) * 14 + 7];
    }

    point(event)
    {
        if (!this.layers)
        {
            return;
        }
        const box = this.canvas.getBoundingClientRect();
        const x = (event.clientX - box.left) / box.width * 870;
        const y = (event.clientY - box.top) / box.height * 340;
        let hit = null;
        this.grid.forEach((g, k) =>
        {
            const column = Math.floor((x - g.x) / 14);
            const row = Math.floor((y - g.y) / 14);
            const i = row * g.columns + column;
            if (column >= 0 && column < g.columns && row >= 0
                && i < this.layers[k].length)
            {
                hit = [k, i];
            }
        });
        this.hover = hit;
        this.tip.hidden = !hit;
        if (hit)
        {
            this.tip.textContent = this.describe(...hit);
            place(this.tip, 292 + Math.min(x + 12, 600), 62 + y + 14);
        }
        this.draw();
    }

    describe(k, i)
    {
        const value = this.layers[k][i];
        if (k === 0)
        {
            return `${model.spec.output_columns[i]}\n`
                + `standardised value ${value.toFixed(3)}`;
        }
        if (k === 4)
        {
            return `${LABELS[i]}\nprobability ${(value * 100).toFixed(2)}%`
                + `  (logit ${this.logits[i].toFixed(3)})`;
        }
        return `H${k} neuron ${i}\nactivation ${value.toFixed(4)}`;
    }

    draw()
    {
        const ratio = this.dialog.scale * (window.devicePixelRatio || 1);
        this.canvas.width = 870 * ratio;
        this.canvas.height = 340 * ratio;
        const g = this.canvas.getContext("2d");
        g.scale(ratio, ratio);
        g.textBaseline = "middle";
        this.write = (text, x, y, size, color, align, spacing) =>
        {
            g.font = `${size}px "Share Tech Mono", monospace`;
            g.letterSpacing = (spacing ?? 0) + "px";
            g.fillStyle = color;
            g.textAlign = align;
            g.fillText(text, x, y);
        };
        if (!this.layers)
        {
            g.fillStyle = "rgba(25, 211, 230, 0.04)";
            g.strokeStyle = "rgba(25, 211, 230, 0.235)";
            g.fillRect(0.5, 0.5, 869, 339);
            g.strokeRect(0.5, 0.5, 869, 339);
            const lines = this.message.split("\n");
            lines.forEach((line, i) => this.write(line, 435,
                170 + (i - (lines.length - 1) / 2) * 16, 12, "#8fa7b3",
                "center", 1));
            return;
        }
        this.drawLinks(g);
        this.drawNeurons(g);
        this.drawText(g);
    }

    // faint links between the strongest neurons of neighbouring layers
    drawLinks(g)
    {
        const tops = this.strength.map(s => s.map((v, i) => [v, i])
            .sort((a, b) => b[0] - a[0]).slice(0, 3));
        g.lineWidth = 1;
        for (let k = 0; k < 4; k++)
        {
            for (const [a, i] of tops[k])
            {
                for (const [b, j] of tops[k + 1])
                {
                    g.strokeStyle =
                        `rgba(25, 211, 230, ${0.06 + 0.3 * a * b})`;
                    g.beginPath();
                    g.moveTo(...this.centre(k, i));
                    g.lineTo(...this.centre(k + 1, j));
                    g.stroke();
                }
            }
        }
    }

    drawNeurons(g)
    {
        this.layers.forEach((layer, k) => layer.forEach((value, i) =>
        {
            const a = this.strength[k][i];
            const color = k === 0 && value < 0 ? "255, 106, 168"
                : "25, 211, 230";
            const isHover = this.hover?.[0] === k && this.hover[1] === i;
            g.beginPath();
            g.arc(...this.centre(k, i), k === 4 ? 6 : 5, 0, 2 * Math.PI);
            g.fillStyle = `rgba(${color}, ${0.06 + a * 0.94})`;
            g.strokeStyle = isHover ? "#fff"
                : `rgba(${color}, ${0.35 + a * 0.65})`;
            g.fill();
            g.stroke();
        }));
    }

    drawText(g)
    {
        ["INPUT", "H1", "H2", "H3", "OUTPUT"].forEach((name, k) =>
        {
            const spot = this.grid[k];
            const x = spot.x + spot.columns * 7;
            const n = this.layers[k].length;
            const active = this.layers[k].filter(v => v > 0).length / n;
            this.write(name, x, 8, 11, "#f1f6f8", "center", 1);
            this.write(k > 0 && k < 4
                ? `${n} | ${Math.round(active * 100)}% active` : n,
                x, 24, 10, "#8fa7b3", "center");
        });
        const r = this.flow.result;
        r.probs.forEach((p, i) =>
        {
            const [x, y] = this.centre(4, i);
            const text = `${(p * 100).toFixed(1).padStart(5)}% `
                + shortClass(LABELS[i]);
            this.write(text, x + 15, y, 10,
                i === r.label ? "#f1f6f8" : "#8fa7b3", "left");
        });
        const color = r.label === 0 ? "#5be37a" : "#ff4d5a";
        g.fillStyle = "rgba(255, 255, 255, 0.031)";
        g.strokeStyle = color;
        g.fillRect(0.5, 290.5, 869, 44);
        g.strokeRect(0.5, 290.5, 869, 44);
        this.write("MODEL VERDICT", 14, 313, 11, "#8fa7b3", "left", 2);
        this.write(`${LABELS[r.label]}  ${Math.round(r.confidence * 100)}%`,
            856, 313, 18, color, "right", 1);
    }
}

function openVisualisation()
{
    const dialog = new NeonDialog("VISUALISATION", 1180, 420);
    let current = null;
    dialog.add(makeElement("div", "caption", "SCORED FLOWS"), 20, 59);
    const box = dialog.add(makeElement("div", "rows"), 20, 88, 254, 310);
    const view = new NetworkView(dialog);
    dialog.add(view.canvas, 292, 62, 870, 340);
    dialog.box.append(view.tip);

    const select = flow =>
    {
        current = flow;
        view.show(flow);
        list.draw();
    };
    const list = new RowList(box, 25, flow => ({
        className: (flow.result.label === 0 ? "normal" : "threat")
            + (flow === current ? " chosen" : ""),
        cells: [[formatClock(flow.ts), 48], [flow.source, 96],
            [shortClass(LABELS[flow.result.label]).toUpperCase(), 58],
            [`${Math.round(flow.result.confidence * 100)}%`, 30, true]]
    }), () => "No scored flows yet.\nA flow is scored once it ends.", select);

    const refresh = () =>
    {
        list.setItems(scored.slice(0, 100));
        if (list.items.includes(current))
        {
            return;
        }
        const wanted = scored.find(flow =>
            [...selected].some(threat => threat.flow === flow));
        if (wanted || scored.length > 0)
        {
            select(wanted ?? scored[0]);
        }
        else
        {
            view.show(null, "No scored flows yet.\n\nA flow is one "
                + "connection between two programs (one download, one web "
                + "page fetch).\nThe MLP scores it once it has ended."
                + (capture === "running" ? ""
                    : "\n\nPress START to replay traffic."));
        }
    };
    const button = makeButton("Refresh", "dark", refresh);
    button.style.fontSize = "10px";
    button.style.letterSpacing = "1.5px";
    dialog.add(button, 194, 56, 80, 24);
    const timer = setInterval(refresh, 3000);
    const redraw = () => view.draw();
    dialog.open(() =>
    {
        clearInterval(timer);
        window.removeEventListener("resize", redraw);
    });
    window.addEventListener("resize", redraw);
    refresh();
}
