const el = id => document.getElementById(id);

function makeElement(tag, className, text)
{
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = text ?? "";
    return node;
}

// putting a node at a fixed place, in the units of the desktop app
function place(node, x, y, width, height)
{
    node.style.left = x + "px";
    node.style.top = y + "px";
    if (width !== undefined)
    {
        node.style.width = width + "px";
    }
    if (height !== undefined)
    {
        node.style.height = height + "px";
    }
    return node;
}

function makeButton(text, className, onClick)
{
    const button = makeElement("button", className, text);
    button.addEventListener("click", onClick);
    return button;
}

const pad = (n, length = 2) => String(n).padStart(length, "0");

function formatClock(seconds, withMs)
{
    const d = new Date(seconds * 1000);
    const text = [d.getHours(), d.getMinutes(), d.getSeconds()]
        .map(n => pad(n)).join(":");
    return withMs ? `${text}.${pad(d.getMilliseconds(), 3)}` : text;
}

function formatDuration(seconds)
{
    const t = Math.floor(seconds);
    return [Math.floor(t / 3600), Math.floor(t / 60) % 60, t % 60]
        .map(n => pad(n)).join(":");
}

function formatBytes(n)
{
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1)
    {
        n /= 1024;
        i++;
    }
    return `${i === 0 ? n : n.toFixed(i === 3 ? 2 : 1)} ${units[i]}`;
}

// scrolling list of coloured rows, newest first (RowList in widgets.py)
class RowList
{
    // drawRow(item) gives {className, cells: [[text, width, isNumber]]}
    constructor(box, pitch, drawRow, emptyText, onClick)
    {
        this.box = box;
        this.pitch = pitch;
        this.drawRow = drawRow;
        this.emptyText = emptyText;
        this.items = [];
        this.pressed = null;
        this.track = makeElement("div", "track");
        this.thumb = makeElement("div", "thumb");
        this.empty = makeElement("div", "empty");
        this.rows = [];
        box.append(this.track, this.empty);
        this.track.append(this.thumb);
        box.addEventListener("scroll", () => this.draw());

        // new rows can arrive between press and release, so the row that
        // was pressed is the one that counts
        box.addEventListener("pointerdown", event =>
        {
            this.pressed = event.target.closest("button")?.item ?? null;
        });
        box.addEventListener("click", event =>
        {
            const button = event.target.closest("button");
            const item = event.detail ? this.pressed : button?.item;
            if (button && item)
            {
                onClick(item);
            }
        });
    }

    setItems(items, added)
    {
        // staying on the rows the user is reading
        const top = this.box.scrollTop;
        this.items = items;
        this.track.style.height = items.length * this.pitch + "px";
        if (added && top > 0.5)
        {
            this.box.scrollTop = top + added * this.pitch;
        }
        this.draw();
    }

    draw()
    {
        const height = this.box.clientHeight;
        const top = this.box.scrollTop;
        this.empty.hidden = this.items.length > 0;
        this.empty.textContent = this.emptyText();

        // only the rows in view exist, they are filled again on each draw
        const count = Math.ceil(height / this.pitch) + 1;
        while (this.rows.length < count)
        {
            const row = makeElement("button", "");
            this.rows.push(row);
            this.track.append(row);
        }
        const first = Math.floor(top / this.pitch);
        this.rows.forEach((row, i) =>
        {
            const item = this.items[first + i];
            row.hidden = !item;
            row.item = item;
            if (!item)
            {
                return;
            }
            const look = this.drawRow(item);
            row.className = look.className;
            row.style.top = (first + i) * this.pitch + "px";
            while (row.children.length < look.cells.length)
            {
                row.append(makeElement("span", ""));
            }
            look.cells.forEach(([text, width, isNumber], k) =>
            {
                const cell = row.children[k];
                cell.textContent = text;
                cell.style.width = width + "px";
                cell.className = isNumber ? "number" : "";
            });
        });

        const total = this.items.length * this.pitch;
        this.thumb.hidden = total <= height;
        if (total > height)
        {
            const size = Math.max(18, height * height / total);
            const share = top / (total - height);
            this.thumb.style.height = size + "px";
            this.thumb.style.top = top + (height - size) * share + "px";
        }
    }
}

// label and value with [-] [+] buttons
class Stepper
{
    constructor(label, width, onStep)
    {
        this.node = makeElement("div", "stepper");
        this.node.style.width = width + "px";
        this.value = makeElement("b", "");
        this.minus = makeButton("-", "dark", () => onStep(-1));
        this.plus = makeButton("+", "dark", () => onStep(1));
        this.minus.setAttribute("aria-label", `${label}: lower`);
        this.plus.setAttribute("aria-label", `${label}: higher`);
        this.minus.style.left = width - 66 + "px";
        this.plus.style.left = width - 30 + "px";
        this.node.append(makeElement("span", "", label), this.value,
            this.minus, this.plus);
    }

    set(value, canLower, canRaise, isOff)
    {
        this.value.textContent = value;
        this.minus.disabled = isOff || !canLower;
        this.plus.disabled = isOff || !canRaise;
        this.node.classList.toggle("off", Boolean(isOff));
    }
}

// neon window with a cut corner, title bar and close button
class NeonDialog
{
    constructor(title, width, height)
    {
        this.width = width;
        this.height = height;
        this.modal = document.createElement("dialog");
        this.modal.setAttribute("aria-label", title);
        this.box = makeElement("div", "window");
        place(this.box, 0, 0, width, height);
        const shape = `M1 1H${width - 21}L${width - 1} 21V${height - 1}`
            + `H21L1 ${height - 21}Z`;
        this.box.innerHTML = `<svg class="art" aria-hidden="true"
            viewBox="0 0 ${width} ${height}">
            <path d="${shape}" fill="rgba(4, 9, 18, 0.98)"/>
            <path class="frame glow" d="${shape}"/>
            <path class="frame" d="${shape}"/>
            <path d="M16 46H${width - 16}" stroke="#19d3e6"
                stroke-opacity="0.353"/></svg>`;
        this.bar = makeElement("div", "bar", title);
        this.closeButton = makeButton("", "close", () => this.modal.close());
        this.closeButton.setAttribute("aria-label", "Close");
        this.closeButton.innerHTML =
            `<svg viewBox="0 0 28 28"><path d="M7 7L21 21M21 7L7 21"/></svg>`;
        this.box.append(this.bar, this.closeButton);
        this.modal.append(this.box);
        this.addDragging();
        this.onResize = () => this.centre();
    }

    add(node, x, y, width, height)
    {
        this.box.append(place(node, x, y, width, height));
        return node;
    }

    addDragging()
    {
        this.bar.addEventListener("pointerdown", event =>
        {
            const startX = event.clientX - this.box.offsetLeft;
            const startY = event.clientY - this.box.offsetTop;
            this.bar.setPointerCapture(event.pointerId);
            this.bar.onpointermove = move => place(this.box,
                move.clientX - startX, move.clientY - startY);
        });
        const release = () => this.bar.onpointermove = null;
        this.bar.addEventListener("pointerup", release);
        this.bar.addEventListener("pointercancel", release);
    }

    // growing with the window, but small screens scroll instead
    centre()
    {
        const w = window.innerWidth;
        const h = window.innerHeight;
        const fit = Math.min((w - 16) / this.width, (h - 16) / this.height);
        this.scale = Math.max(0.6, Math.min(fit, Math.max(1, stageScale)));
        this.box.style.transform = `scale(${this.scale})`;
        place(this.box, Math.max(0, (w - this.width * this.scale) / 2),
            Math.max(0, (h - this.height * this.scale) / 2));
    }

    open(onClose)
    {
        document.body.append(this.modal);
        this.modal.showModal();
        this.centre();
        this.modal.scrollTo(0, 0);
        window.addEventListener("resize", this.onResize);
        this.modal.addEventListener("close", () =>
        {
            window.removeEventListener("resize", this.onResize);
            this.modal.remove();
            onClose?.();
        });
    }
}
