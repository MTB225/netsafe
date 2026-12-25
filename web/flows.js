// numbers the desktop app uses when it closes a flow (seconds)
const FLOW_SILENCE = 15;
const FLOW_MAX_LENGTH = 90;
const CLOSE_GRACE = 2;
const HEADER_BYTES = 40;
const LINK_ETHERNET = 1;

// short text for a TCP or UDP conversation
function flowId(p)
{
    const a = p.src + ":" + p.sport;
    const b = p.dst + ":" + p.dport;
    return p.proto + "|" + (a < b ? a + "|" + b : b + "|" + a);
}

// reading .pcap and .pcapng files into a list of IPv4 packets
class CaptureFile
{
    constructor(buffer)
    {
        this.view = new DataView(buffer);
        this.bytes = new Uint8Array(buffer);
        this.packets = [];
        this.skipped = 0;
        if (buffer.byteLength < 24)
        {
            throw new Error("This file is too small to be a capture.");
        }
        const magic = this.view.getUint32(0, false);
        if (magic === 0x0a0d0d0a)
        {
            this.readPcapng();
        }
        else
        {
            this.readPcap(magic);
        }
    }

    readPcap(magic)
    {
        // magic number gives the byte order and the time unit
        const kinds = {
            0xd4c3b2a1: [true, 1e6], 0xa1b2c3d4: [false, 1e6],
            0x4d3cb2a1: [true, 1e9], 0xa1b23c4d: [false, 1e9]
        };
        if (!kinds[magic])
        {
            throw new Error("This is not a .pcap or .pcapng file.");
        }
        const [little, unit] = kinds[magic];
        const link = this.view.getUint32(20, little) & 0xffff;
        let at = 24;
        while (at + 16 <= this.bytes.length)
        {
            const seconds = this.view.getUint32(at, little);
            const part = this.view.getUint32(at + 4, little);
            const size = this.view.getUint32(at + 8, little);
            at += 16;
            if (at + size > this.bytes.length)
            {
                break;                     // file was cut off
            }
            this.addFrame(link, seconds + part / unit, at, size);
            at += size;
        }
    }

    readPcapng()
    {
        let little = true;
        let links = [];
        let at = 0;
        while (at + 12 <= this.bytes.length)
        {
            const isSection = this.view.getUint32(at, false) === 0x0a0d0d0a;
            if (isSection)
            {
                const order = this.view.getUint32(at + 8, true);
                little = order === 0x1a2b3c4d;
                links = [];
            }
            const type = this.view.getUint32(at, little);
            const size = this.view.getUint32(at + 4, little);
            if (size < 12 || at + size > this.bytes.length)
            {
                break;
            }
            if (type === 1)
            {
                links.push(this.readInterface(at, size, little));
            }
            else if (type === 6 && size >= 32)
            {
                const link = links[this.view.getUint32(at + 8, little)];
                const high = this.view.getUint32(at + 12, little);
                const low = this.view.getUint32(at + 16, little);
                const length = this.view.getUint32(at + 20, little);
                const time = (high * 4294967296 + low) / (link?.unit ?? 1e6);
                if (link && length <= size - 32)
                {
                    this.addFrame(link.type, time, at + 28, length);
                }
            }
            at += size;
        }
    }

    readInterface(at, size, little)
    {
        const link = {type: this.view.getUint16(at + 8, little), unit: 1e6};
        const end = at + size - 4;
        let pos = at + 16;

        // looking for the option that changes the time unit
        while (pos + 4 <= end)
        {
            const code = this.view.getUint16(pos, little);
            const length = this.view.getUint16(pos + 2, little);
            if (code === 0)
            {
                break;
            }
            if (code === 9)
            {
                const value = this.bytes[pos + 4];
                link.unit = value & 0x80 ? 2 ** (value & 0x7f) : 10 ** value;
            }
            pos += 4 + Math.ceil(length / 4) * 4;
        }
        return link;
    }

    // finding where the IPv4 header starts, or -1 for other traffic
    findIp(link, at, end)
    {
        if (link === LINK_ETHERNET)
        {
            let pos = at + 12;
            let type = pos + 2 <= end ? this.view.getUint16(pos) : 0;
            while ((type === 0x8100 || type === 0x88a8) && pos + 6 <= end)
            {
                pos += 4;                  // stepping over a VLAN tag
                type = this.view.getUint16(pos);
            }
            return type === 0x0800 ? pos + 2 : -1;
        }
        const headers = {0: 4, 108: 4, 12: 0, 14: 0, 101: 0, 228: 0,
            113: 16, 276: 20};
        return link in headers ? at + headers[link] : -1;
    }

    addFrame(link, time, at, size)
    {
        const end = at + size;
        const ip = this.findIp(link, at, end);
        if (ip < 0 || ip + 20 > end || this.bytes[ip] >> 4 !== 4)
        {
            this.skipped++;
            return;
        }
        const ipHeader = (this.bytes[ip] & 15) * 4;
        const number = this.bytes[ip + 9];
        const fragment = this.view.getUint16(ip + 6) & 0x1fff;
        const l4 = ip + ipHeader;
        const smallest = number === 6 ? 20 : 8;
        if ((number !== 6 && number !== 17) || fragment > 0
            || ipHeader < 20 || l4 + smallest > end)
        {
            this.skipped++;
            return;
        }
        const isTcp = number === 6;
        const l4Header = isTcp ? (this.bytes[l4 + 12] >> 4) * 4 : 8;
        const payloadAt = Math.min(l4 + l4Header, end);

        // a snap length can cut the frame, so trusting the IP length too
        const length = Math.max(end - ip, this.view.getUint16(ip + 2));
        this.packets.push({
            time: time,
            src: this.bytes.slice(ip + 12, ip + 16).join("."),
            dst: this.bytes.slice(ip + 16, ip + 20).join("."),
            sport: this.view.getUint16(l4),
            dport: this.view.getUint16(l4 + 2),
            proto: isTcp ? "tcp" : "udp",
            flags: isTcp ? this.bytes[l4 + 13] : 0,
            window: isTcp ? this.view.getUint16(l4 + 14) : 0,
            ipHeader: ipHeader,
            length: length,
            payloadLength: Math.max(length - ipHeader - l4Header, 0),
            payload: this.bytes.subarray(payloadAt,
                Math.min(payloadAt + 4096, end))
        });
    }
}

// one conversation, measured the way the desktop app measures it
class Flow
{
    constructor(p)
    {
        this.src = p.src;
        this.dst = p.dst;
        this.sport = p.sport;
        this.dport = p.dport;
        this.proto = p.proto;
        this.start = p.time;
        this.latest = p.time;
        this.finTimes = {};                // direction -> last FIN or RST
        this.gaps = [];                    // time between packets
        this.sides = {
            fwd: {times: [], lengths: [], headers: [], data: 0, window: 0},
            bwd: {times: [], lengths: [], headers: [], data: 0, window: 0}
        };
        // cicflowmeter counts the first packet twice, so doing the same
        this.store(p, "fwd");
    }

    directionOf(p)
    {
        return p.src === this.src && p.sport === this.sport ? "fwd" : "bwd";
    }

    store(p, direction)
    {
        const side = this.sides[direction];
        side.times.push(p.time);
        side.lengths.push(p.length);
        side.headers.push(p.ipHeader);
        side.data += p.payloadLength > 0 ? 1 : 0;
        if (side.window === 0)
        {
            side.window = p.window;
        }
    }

    add(p)
    {
        const direction = this.directionOf(p);
        this.store(p, direction);
        this.gaps.push(p.time - this.latest);
        this.latest = Math.max(this.latest, p.time);
        if (p.flags & 5)
        {
            this.finTimes[direction] = p.time;
        }
    }

    isFinished(now)
    {
        const closed = Object.values(this.finTimes)
            .some(t => now - t >= CLOSE_GRACE);
        return closed || now - this.latest >= FLOW_SILENCE
            || this.latest - this.start >= FLOW_MAX_LENGTH;
    }

    // total, max, min, mean and std of a list (all 0 below minCount)
    stats(list, minCount)
    {
        if (list.length < minCount)
        {
            return {total: 0, max: 0, min: 0, mean: 0, std: 0};
        }
        let total = 0;
        let max = -Infinity;
        let min = Infinity;
        for (const v of list)
        {
            total += v;
            max = Math.max(max, v);
            min = Math.min(min, v);
        }
        const mean = total / list.length;
        let spread = 0;
        for (const v of list)
        {
            spread += (v - mean) ** 2;
        }
        return {total: total, max: max, min: min, mean: mean,
            std: Math.sqrt(spread / list.length)};
    }

    gapStats(times)
    {
        const gaps = times.slice(1).map((t, i) => (t - times[i]) * 1e6);
        return this.stats(gaps, 2);
    }

    // CICIDS2017 column names and units (microseconds)
    features()
    {
        const fwd = this.sides.fwd;
        const bwd = this.sides.bwd;
        const seconds = this.latest - this.start;
        const perSecond = n => seconds > 0 ? n / seconds : 0;
        const f = this.stats(fwd.lengths, 1);
        const b = this.stats(bwd.lengths, 1);
        const all = this.stats(fwd.lengths.concat(bwd.lengths), 1);
        const gap = this.stats(this.gaps.map(g => g * 1e6), 2);
        const fwdGap = this.gapStats(fwd.times);
        const bwdGap = this.gapStats(bwd.times);
        const count = fwd.times.length + bwd.times.length;
        const isTcp = this.proto === "tcp";

        // same corrections as serve/cicflow_adapter.py
        const withoutHeader = n => Math.max(n - HEADER_BYTES, 0);
        const row = {
            "Destination Port": this.dport,
            "Flow Duration": seconds * 1e6,
            "Total Fwd Packets": fwd.times.length,
            "Total Backward Packets": bwd.times.length,
            "Total Length of Fwd Packets": f.total,
            "Total Length of Bwd Packets": b.total,
            "Fwd Packet Length Max": f.max,
            "Fwd Packet Length Min": withoutHeader(f.min),
            "Fwd Packet Length Mean": f.mean,
            "Fwd Packet Length Std": f.std,
            "Bwd Packet Length Max": b.max,
            "Bwd Packet Length Min": withoutHeader(b.min),
            "Bwd Packet Length Mean": b.mean,
            "Bwd Packet Length Std": b.std,
            "Flow Bytes/s": perSecond(all.total),
            "Flow Packets/s": perSecond(count),
            "Bwd Packets/s": perSecond(bwd.times.length),
            "Flow IAT Mean": gap.mean,
            "Flow IAT Std": gap.std,
            "Flow IAT Max": gap.max,
            "Flow IAT Min": gap.min,
            "Fwd IAT Total": fwdGap.total,
            "Fwd IAT Mean": fwdGap.mean,
            "Fwd IAT Std": fwdGap.std,
            "Fwd IAT Min": fwdGap.min,
            "Bwd IAT Total": bwdGap.total,
            "Bwd IAT Std": bwdGap.std,
            "Bwd IAT Min": bwdGap.min,
            "Fwd Header Length": this.stats(fwd.headers, 1).total,
            "Bwd Header Length": this.stats(bwd.headers, 1).total,
            "Min Packet Length": withoutHeader(all.min),
            "Max Packet Length": all.max,
            "Packet Length Mean": all.mean,
            "Packet Length Std": all.std,
            "Down/Up Ratio": bwd.times.length / fwd.times.length,
            "Init_Win_bytes_forward": isTcp ? fwd.window : -1,
            "Init_Win_bytes_backward": isTcp ? bwd.window : -1,
            "act_data_pkt_fwd": fwd.data,
            "min_seg_size_forward":
                Math.max(this.stats(fwd.headers, 1).min, 32)
        };
        for (const name of ["Fwd PSH Flags", "Fwd URG Flags",
            "FIN Flag Count", "RST Flag Count", "PSH Flag Count",
            "ACK Flag Count", "URG Flag Count", "Active Mean", "Active Std",
            "Idle Mean", "Idle Std"])
        {
            row[name] = 0;
        }
        return row;
    }
}

// grouping packets into flows, in the order the flows finish
function buildFlows(packets)
{
    const open = new Map();
    const done = [];
    let index = 0;                         // packet being looked at
    let nextTick = packets.length ? Math.floor(packets[0].time) + 1 : 0;

    const close = (key, flow) =>
    {
        open.delete(key);
        flow.doneAt = index;
        done.push(flow);
    };
    for (const p of packets)
    {
        // checking once a second which flows have finished
        if (p.time >= nextTick)
        {
            const now = Math.floor(p.time);
            for (const [key, flow] of open)
            {
                if (flow.isFinished(now))
                {
                    close(key, flow);
                }
            }
            nextTick = now + 1;
        }
        const key = flowId(p);
        let flow = open.get(key);
        if (flow && p.time - flow.latest > FLOW_SILENCE)
        {
            close(key, flow);
            flow = undefined;
        }
        if (!flow)
        {
            flow = new Flow(p);
            open.set(key, flow);
        }
        flow.add(p);
        index++;
    }
    for (const [key, flow] of open)
    {
        close(key, flow);
    }
    return done;
}

// true if an address is inside "10.0.0.0/8" or equal to a plain address
function inNetwork(address, network)
{
    const toNumber = text => text.split(".")
        .reduce((sum, part) => sum * 256 + Number(part), 0);
    const [base, bits] = network.split("/");
    const size = 2 ** (32 - Number(bits ?? 32));
    return Math.floor(toNumber(address) / size)
        === Math.floor(toNumber(base) / size);
}

// rule layer of nips/engine.py: thresholds and payload signatures
class RuleEngine
{
    constructor(rules, blockSeconds, allowlist)
    {
        this.rules = rules;
        this.blockSeconds = blockSeconds;
        this.allowlist = allowlist.slice();
        this.signatures = rules.signatures.map(s => ({
            name: s.name, regex: new RegExp(s.pattern, "i")}));
        this.starter = new Map();          // flow id -> who opened it
        this.opened = new Map();           // source -> recent connections
        this.recent = new Map();           // source -> recent packet times
        this.blocked = new Map();          // source -> rule and end time
    }

    isAllowed(source)
    {
        return this.allowlist.some(n => inNetwork(source, n));
    }

    block(source, rule, now)
    {
        this.blocked.set(source, {rule: rule, until: now + this.blockSeconds,
            reported: false});
    }

    allow(source)
    {
        this.allowlist.push(source);
        this.blocked.delete(source);
    }

    blockOf(source, now)
    {
        const block = this.blocked.get(source);
        return block && now < block.until ? block : null;
    }

    // rule: why the app would drop this packet, detail: set on a new threat
    check(p)
    {
        if (this.isAllowed(p.src))
        {
            return {rule: "", detail: ""};
        }
        const block = this.blockOf(p.src, p.time);
        if (block)
        {
            return {rule: block.rule, detail: ""};
        }
        const key = flowId(p);
        const sender = p.src + ":" + p.sport;
        const isNew = !this.starter.has(key);
        if (isNew)
        {
            // TCP without a SYN was already open before the capture
            const midstream = p.proto === "tcp" && (p.flags & 18) !== 2;
            this.starter.set(key, midstream ? null : sender);
        }
        if (this.starter.get(key) !== sender)
        {
            return {rule: "", detail: ""};
        }
        const hit = this.checkLimits(p, isNew) ?? this.checkPayload(p);
        if (!hit)
        {
            return {rule: "", detail: ""};
        }
        this.block(p.src, hit[0], p.time);
        return {rule: hit[0], detail: hit[1]};
    }

    // keeping only the entries inside the time window
    trim(map, source, now, window)
    {
        if (!map.has(source))
        {
            map.set(source, []);
        }
        const list = map.get(source);
        let old = 0;
        while (old < list.length && list[old].time < now - window)
        {
            old++;
        }
        list.splice(0, old);
        return list;
    }

    checkLimits(p, isNew)
    {
        const r = this.rules;
        const flood = r.packet_flood;
        const times = this.trim(this.recent, p.src, p.time, flood.window);
        times.push({time: p.time});
        if (times.length >= flood.count)
        {
            return ["packet_flood",
                `${times.length} packets in ${flood.window}s`];
        }
        if (!isNew)
        {
            return null;
        }
        const longest = Math.max(r.portscan.window, r.conn_flood.window,
            r.bruteforce.window);
        const list = this.trim(this.opened, p.src, p.time, longest);
        list.push({time: p.time, port: p.dport});
        const within = window => list.filter(c => p.time - c.time <= window);

        const ports = new Set(within(r.portscan.window).map(c => c.port));
        if (ports.size >= r.portscan.distinct_ports)
        {
            return ["port_scan",
                `${ports.size} different ports in ${r.portscan.window}s`];
        }
        const count = within(r.conn_flood.window).length;
        if (count >= r.conn_flood.count)
        {
            return ["conn_flood",
                `${count} new connections in ${r.conn_flood.window}s`];
        }
        if (r.protected_ports.includes(p.dport))
        {
            const tries = within(r.bruteforce.window)
                .filter(c => c.port === p.dport).length;
            if (tries >= r.bruteforce.count)
            {
                return ["bruteforce", `${tries} connections to port `
                    + `${p.dport} in ${r.bruteforce.window}s`];
            }
        }
        return null;
    }

    checkPayload(p)
    {
        const d = p.payload;
        if (p.proto !== "tcp" || d.length === 0)
        {
            return null;
        }

        // heartbeat request that claims more data than it carries
        if (d.length >= 8 && d[0] === 0x18 && d[1] === 3 && d[5] === 1)
        {
            const record = d[3] * 256 + d[4];
            const claimed = d[6] * 256 + d[7];
            if (claimed + 19 > record)
            {
                return ["heartbleed", `heartbeat claims ${claimed} bytes, `
                    + `record holds ${record}`];
            }
        }
        let text = "";
        for (const byte of d)
        {
            text += String.fromCharCode(byte);
        }
        text = text.replace(/\+/g, " ").replace(/%([0-9a-f]{2})/gi,
            (_, hex) => String.fromCharCode(parseInt(hex, 16)));
        for (const s of this.signatures)
        {
            const match = s.regex.exec(text);
            if (match)
            {
                return [s.name, `matched "${match[0].slice(0, 60)}"`];
            }
        }
        return null;
    }
}
