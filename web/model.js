// class names in the same order as the training ids
const LABELS = ["Benign", "DoS Hulk", "PortScan", "DDoS", "DoS GoldenEye",
    "FTP-Patator", "SSH-Patator", "DoS slowloris", "DoS Slowhttptest",
    "Bot", "Web Attack - Brute Force", "Web Attack - XSS",
    "Web Attack - SQL Injection", "Infiltration", "Heartbleed"];

// the trained MLP, running in plain JavaScript
class Model
{
    constructor(data)
    {
        this.spec = data.spec;
        this.temperature = data.temperature;
        this.rejectThreshold = data.rejectThreshold;
        this.layers = data.layers.map(layer => ({
            rows: layer.rows,
            cols: layer.cols,
            weights: this.unpackFloats(layer.weights),
            bias: this.unpackFloats(layer.bias)
        }));
        this.sentinel = new Set(this.spec.sentinel);
    }

    unpackFloats(text)
    {
        const bytes = Uint8Array.from(atob(text), c => c.charCodeAt(0));
        return new Float32Array(bytes.buffer);
    }

    // same steps as preprocess() in serve/inference.py
    preprocess(row)
    {
        const spec = this.spec;
        const x = {};

        // missing, broken and infinite values all become NaN
        for (const name of spec.raw_columns)
        {
            const value = row[name];
            const usable = value !== null && value !== undefined
                && Number.isFinite(Number(value)) && value !== "";
            x[name] = usable ? Math.fround(Number(value)) : NaN;
        }

        const flags = {};
        for (const name of spec.sentinel)
        {
            flags[name + "__was_neg1"] = x[name] === -1 ? 1 : 0;
            x[name] = Math.max(x[name], -1);
        }
        for (const name of spec.neg_cols)
        {
            flags[name + "__was_neg"] = x[name] < 0 ? 1 : 0;
        }
        for (const name of spec.raw_columns)
        {
            if (!this.sentinel.has(name))
            {
                x[name] = Math.max(x[name], 0);
            }
        }
        Object.assign(x, flags);

        // filling gaps with the training medians
        for (const name in spec.medians)
        {
            if (Number.isNaN(x[name]))
            {
                x[name] = Math.fround(spec.medians[name]);
            }
        }
        for (const name of spec.clip_cols)
        {
            const low = Math.fround(spec.clip_lo[name]);
            const high = Math.fround(spec.clip_hi[name]);
            x[name] = Math.min(Math.max(x[name], low), high);
        }
        for (const name of spec.log_cols)
        {
            x[name] = Math.fround(Math.log1p(Math.max(x[name], 0)));
        }
        spec.scale_cols.forEach((name, i) =>
        {
            x[name] = (x[name] - spec.scale_center[i]) / spec.scale_scale[i];
        });
        return Float32Array.from(spec.output_columns, name => x[name]);
    }

    // returning the output of every layer, ReLU on all but the last
    forward(input)
    {
        const outputs = [input];
        let current = input;
        this.layers.forEach((layer, k) =>
        {
            const next = new Float32Array(layer.rows);
            for (let i = 0; i < layer.rows; i++)
            {
                let sum = layer.bias[i];
                const start = i * layer.cols;
                for (let j = 0; j < layer.cols; j++)
                {
                    sum += layer.weights[start + j] * current[j];
                }
                const isLast = k === this.layers.length - 1;
                next[i] = isLast ? sum : Math.max(sum, 0);
            }
            outputs.push(next);
            current = next;
        });
        return outputs;
    }

    softmax(logits)
    {
        const scaled = Array.from(logits, z => z / this.temperature);
        const top = Math.max(...scaled);
        const exps = scaled.map(z => Math.exp(z - top));
        const total = exps.reduce((a, b) => a + b, 0);
        return exps.map(e => e / total);
    }

    score(row)
    {
        const outputs = this.forward(this.preprocess(row));
        const probs = this.softmax(outputs[outputs.length - 1]);
        const label = probs.indexOf(Math.max(...probs));
        return {label: label, confidence: probs[label], probs: probs,
            uncertain: probs[label] < this.rejectThreshold};
    }
}
