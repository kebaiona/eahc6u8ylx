#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const CliMiner = require("./core.cjs");

const DEFAULT_CONFIG_PATH = path.resolve(__dirname, "config.json");

function printHelp() {
    console.log("Xelis (XEL / XelisHash v3) Terminal Miner");
    console.log("");
    console.log("Usage: node ./cli.cjs [--config path] [--pool url] [--threads n] [--debug-stratum]");
    console.log("");
    console.log("Options:");
    console.log(`  --config, -c <path>   Path to JSON config file (default: ${DEFAULT_CONFIG_PATH})`);
    console.log("  --pool, -p <url>      Override pool (host:port, stratum+tcp://, stratum+ssl://, ws://, wss://)");
    console.log("  --threads, -t <n>     Override CPU worker thread count");
    console.log("  --debug-stratum       Log raw Stratum JSON-RPC traffic and proxy status frames");
    console.log("  --help, -h            Show this help");
    console.log("");
    console.log("Verified live XEL pools (XelisHash v3):");
    console.log("  HeroMiners : de.xelis.herominers.com:1225 (TCP/TLS, diff 250000)");
    console.log("  Kryptex    : xel.kryptex.network:7019 (TLS :8019, diff 1048576)");
}

function parseArgs(argv) {
    const options = {
        configPath: DEFAULT_CONFIG_PATH,
        pool: null,
        threads: null,
        debugStratum: false,
        help: false
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === "--help" || arg === "-h") {
            options.help = true;
            continue;
        }
        if (arg === "--debug-stratum") {
            options.debugStratum = true;
            continue;
        }
        if (arg === "--config" || arg === "-c") {
            const value = argv[++i];
            if (!value) throw new Error("--config requires a file path.");
            options.configPath = path.resolve(process.cwd(), value);
            continue;
        }
        if (arg === "--pool" || arg === "-p") {
            const value = argv[++i];
            if (!value) throw new Error("--pool requires a pool host or URL.");
            options.pool = value;
            continue;
        }
        if (arg === "--threads" || arg === "-t") {
            const value = Number(argv[++i]);
            if (!Number.isFinite(value) || value < 1) {
                throw new Error("--threads requires a positive integer.");
            }
            options.threads = Math.floor(value);
            continue;
        }
        throw new Error(`Unknown argument: ${arg}`);
    }

    return options;
}

function readConfig(configPath) {
    const raw = fs.readFileSync(configPath, "utf8").replace(/^\uFEFF/, "");
    const config = JSON.parse(raw);
    config._baseDir = path.dirname(configPath);
    if (!config.user && config.wallet) config.user = config.wallet;
    if (config.pass == null && config.password != null) config.pass = config.password;
    if (config.threads == null && config.workers != null) config.threads = config.workers;
    if (!config.algo && config.algorithm) config.algo = config.algorithm;
    if (!config.host && config.pool) config.host = config.pool;
    return config;
}

function validateConfig(config) {
    const missing = [];
    if (!config.host) missing.push("host");
    if (!config.user) missing.push("user");
    if (!Number.isFinite(Number(config.threads)) || Number(config.threads) < 1) missing.push("threads");
    if (missing.length > 0) {
        throw new Error(`Missing/invalid required config fields: ${missing.join(", ")}`);
    }
}

function formatHashrate(hashrate) {
    const value = Number(hashrate) || 0;
    if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)} MH/s`;
    if (value >= 1_000) return `${(value / 1_000).toFixed(2)} kH/s`;
    return `${value.toFixed(2)} H/s`;
}

function formatDifficulty(diff) {
    const value = Number(diff) || 0;
    if (value <= 0) return "0";
    if (value >= 1) return String(Math.round(value));
    return value.toPrecision(3);
}

function formatUptime(ms) {
    const totalSec = Math.max(0, Math.floor(ms / 1000));
    const days = Math.floor(totalSec / 86400);
    const hours = Math.floor((totalSec % 86400) / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    const hh = String(hours).padStart(2, "0");
    const mm = String(mins).padStart(2, "0");
    const ss = String(secs).padStart(2, "0");
    return days > 0 ? `${days}d ${hh}:${mm}:${ss}` : `${hh}:${mm}:${ss}`;
}

function createLine(state) {
    const up = formatUptime(Date.now() - state.startedAt);
    return `${state.status} | ${formatHashrate(state.hashrate)} | Diff: ${formatDifficulty(state.difficulty)} | A: ${state.accepted} | R: ${state.rejected} | Up: ${up}`;
}

function main() {
    const options = parseArgs(process.argv.slice(2));
    if (options.help) {
        printHelp();
        return;
    }

    const config = readConfig(options.configPath);
    if (options.pool) config.host = options.pool;
    if (options.threads != null) config.threads = options.threads;
    if (options.debugStratum) config.debugStratum = true;
    validateConfig(config);

    const alphaRaw = Number(config.hashrateSmoothing);
    const hashrateSmoothing = Number.isFinite(alphaRaw)
        ? Math.max(0, Math.min(1, alphaRaw))
        : 0.25;
    const holdRaw = Number(config.hashrateHoldMs);
    const hashrateHoldMs = Number.isFinite(holdRaw) && holdRaw >= 0 ? holdRaw : 10000;
    const statsIntervalMs = Math.max(250, Number(config.statsIntervalMs) || 1000);

    const state = {
        status: "Idle",
        hashrate: 0,
        difficulty: 0,
        accepted: 0,
        rejected: 0,
        startedAt: Date.now()
    };

    const miner = new CliMiner(config);
    let lastLineLength = 0;
    let isShuttingDown = false;
    let outputBroken = false;
    let smoothedHashrate = 0;
    let lastNonZeroAt = 0;
    let lastHashrateUpdateAt = 0;

    function updateDisplayHashrate(rawValue) {
        const now = Date.now();
        const raw = Number(rawValue) || 0;
        lastHashrateUpdateAt = now;

        if (raw > 0) {
            lastNonZeroAt = now;
        } else if (lastNonZeroAt > 0 && (now - lastNonZeroAt) <= hashrateHoldMs) {
            return;
        }

        if (smoothedHashrate <= 0 || hashrateSmoothing >= 1) {
            smoothedHashrate = raw;
        } else {
            smoothedHashrate = (hashrateSmoothing * raw) + ((1 - hashrateSmoothing) * smoothedHashrate);
        }

        if (raw === 0 && smoothedHashrate < 0.01) {
            smoothedHashrate = 0;
        }
        state.hashrate = smoothedHashrate;
    }

    function safeWrite(text) {
        if (outputBroken) return;
        if (!process.stdout || process.stdout.destroyed || !process.stdout.writable) {
            outputBroken = true;
            return;
        }
        try {
            process.stdout.write(text);
        } catch (err) {
            if (err && err.code === "EPIPE") {
                outputBroken = true;
                clearInterval(renderTimer);
                return;
            }
            throw err;
        }
    }

    function render() {
        if (outputBroken) return;
        if (smoothedHashrate > 0) {
            const idleMs = Date.now() - lastHashrateUpdateAt;
            if (idleMs > hashrateHoldMs) {
                smoothedHashrate *= 0.97;
                if (smoothedHashrate < 0.01) smoothedHashrate = 0;
                state.hashrate = smoothedHashrate;
            }
        }
        const line = createLine(state);
        const padded = line.padEnd(Math.max(lastLineLength, line.length), " ");
        safeWrite(`\r${padded}`);
        lastLineLength = line.length;
    }

    function log(message) {
        if (outputBroken) {
            console.log(message);
            return;
        }
        const clear = " ".repeat(lastLineLength || 0);
        safeWrite(`\r${clear}\r`);
        console.log(message);
    }

    function shutdown(code = 0) {
        if (isShuttingDown) return;
        isShuttingDown = true;
        clearInterval(renderTimer);
        try {
            miner.stop();
        } catch (_) {
            // Ignore shutdown errors.
        }
        render();
        safeWrite("\n");
        process.exit(code);
    }

    miner.on("status", (status) => {
        state.status = status;
    });

    miner.on("hashrate", (value) => {
        updateDisplayHashrate(value);
    });

    miner.on("difficulty", (diff) => {
        state.difficulty = Number(diff) || 0;
    });

    miner.on("stats", (stats) => {
        state.accepted = Number(stats.accepted) || 0;
        state.rejected = Number(stats.rejected) || 0;
        if (stats.difficulty != null) state.difficulty = Number(stats.difficulty) || 0;
        if (stats.hashrate != null) updateDisplayHashrate(stats.hashrate);
    });

    miner.on("warning", (message) => {
        log(`[warn] ${message}`);
    });

    miner.on("error", (err) => {
        const message = err && err.message ? err.message : String(err);
        log(`[error] ${message}`);
    });

    miner.on("stratum_debug", (line) => {
        log(`[stratum] ${line}`);
    });

    miner.on("close", () => {
        log("[info] Connection closed.");
    });

    const renderTimer = setInterval(render, statsIntervalMs);
    process.stdout.on("error", (err) => {
        if (err && err.code === "EPIPE") {
            outputBroken = true;
            clearInterval(renderTimer);
        }
    });

    const poolDisplay = miner.endpoint.mode === "ws"
        ? miner.endpoint.url
        : `${miner.endpoint.mode}://${miner.endpoint.host}:${miner.endpoint.port}`;
    log(`[info] Starting Xelis (XEL / XelisHash v3) miner -> ${poolDisplay}`);
    log(`[info] Threads: ${miner.threads} | Worker: ${miner.workerName} | Config: ${options.configPath}`);

    miner.start();
    render();

    process.on("SIGINT", () => shutdown(0));
    process.on("SIGTERM", () => shutdown(0));
}

try {
    main();
} catch (err) {
    const message = err && err.message ? err.message : String(err);
    console.error(`[fatal] ${message}`);
    process.exit(1);
}
