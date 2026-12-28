"use strict";

const fs = require("fs");
const net = require("net");
const tls = require("tls");
const path = require("path");
const { Worker } = require("worker_threads");
const { EventEmitter } = require("events");

const MAX_U256 = (1n << 256n) - 1n;
const BLOCK_WORK_SIZE = 112;
const NONCE_OFFSET = 40;
const EXTRA_NONCE_OFFSET = 48;
const EXTRA_NONCE_SIZE = 32;
const MINER_PUBKEY_OFFSET = 80;
const MINER_PUBKEY_SIZE = 32;
const MAX_RX_BUFFER = 1024 * 1024;
const MAX_RECENT_JOBS = 16;

// Xelis Bech32 constants (from xelis-project/xelis-blockchain xelis_common/src/crypto/bech32.rs)
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_SEPARATOR = ":";

function resolveWebSocketImpl() {
    if (typeof globalThis.WebSocket === "function") {
        return globalThis.WebSocket;
    }
    try {
        // eslint-disable-next-line global-require
        return require("ws");
    } catch (_) {
        throw new Error("WebSocket is not available. Use Node 22+ or install ws: npm i ws");
    }
}

function toUtf8(data) {
    if (typeof data === "string") return data;
    if (data instanceof ArrayBuffer) return Buffer.from(data).toString("utf8");
    if (ArrayBuffer.isView(data)) {
        return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString("utf8");
    }
    if (Buffer.isBuffer(data)) return data.toString("utf8");
    return String(data);
}

function encodeBase64(target) {
    return Buffer.from(target, "utf8").toString("base64");
}

function bech32Polymod(values) {
    let chk = 1;
    for (let i = 0; i < values.length; i++) {
        const top = chk >>> 25;
        chk = (((chk & 0x1ffffff) << 5) ^ values[i]) >>> 0;
        for (let j = 0; j < 5; j++) {
            if ((top >>> j) & 1) {
                chk = (chk ^ BECH32_GENERATOR[j]) >>> 0;
            }
        }
    }
    return chk >>> 0;
}

function bech32HrpExpand(hrp) {
    const out = [];
    for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
    out.push(0);
    for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
    return out;
}

function convertBits(data, fromBits, toBits, pad) {
    let acc = 0;
    let bits = 0;
    const out = [];
    const maxv = (1 << toBits) - 1;
    for (let i = 0; i < data.length; i++) {
        const value = data[i];
        if (value < 0 || (value >> fromBits) !== 0) return null;
        acc = (acc << fromBits) | value;
        bits += fromBits;
        while (bits >= toBits) {
            bits -= toBits;
            out.push((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
    } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
        return null;
    }
    return Buffer.from(out);
}

function verifyXelisBech32(address) {
    if (typeof address !== "string") return { valid: false, reason: "Address must be a string" };
    const trimmed = address.trim();
    if (!trimmed) return { valid: false, reason: "Address is empty" };
    if (trimmed !== trimmed.toLowerCase() && trimmed !== trimmed.toUpperCase()) {
        return { valid: false, reason: "Mixed case is not allowed in Xelis Bech32 address" };
    }
    const lower = trimmed.toLowerCase();
    const sepIndex = lower.indexOf(BECH32_SEPARATOR);
    if (sepIndex <= 0) {
        return { valid: false, reason: "Missing ':' Bech32 separator (expected xel:... or xet:...)" };
    }
    const hrp = lower.slice(0, sepIndex);
    if (hrp !== "xel" && hrp !== "xet") {
        return { valid: false, reason: `Invalid HRP '${hrp}' (expected 'xel' or 'xet')` };
    }
    const dataPart = lower.slice(sepIndex + 1);
    if (dataPart.length < 7) {
        return { valid: false, reason: "Address payload too short" };
    }
    const values = [];
    for (let i = 0; i < dataPart.length; i++) {
        const idx = BECH32_CHARSET.indexOf(dataPart[i]);
        if (idx === -1) {
            return { valid: false, reason: `Invalid Bech32 character '${dataPart[i]}'` };
        }
        values.push(idx);
    }
    if (bech32Polymod(bech32HrpExpand(hrp).concat(values)) !== 1) {
        return { valid: false, reason: "Invalid Bech32 checksum" };
    }
    const payload5 = values.slice(0, values.length - 6);
    const bytes = convertBits(payload5, 5, 8, false);
    if (!bytes || bytes.length < 33) {
        return { valid: false, reason: "Decoded address payload too short (expected >= 33 bytes)" };
    }
    const addrType = bytes[32];
    return {
        valid: true,
        hrp,
        mainnet: hrp === "xel",
        isIntegrated: addrType === 1,
        publicKeyHex: bytes.subarray(0, 32).toString("hex")
    };
}

function splitWalletAndWorker(userRaw, workerOverride) {
    const raw = String(userRaw || "").trim();
    let wallet = raw;
    let worker = workerOverride != null ? String(workerOverride).trim() : "";

    // Split wallet.worker, wallet+worker, or wallet/worker if present.
    const match = raw.match(/^([^.+/\s]+(?::[^.+/\s]+)?)[.+/](.+)$/);
    if (match) {
        wallet = match[1].trim();
        if (!worker) worker = match[2].trim();
    }

    if (!worker) worker = "worker";
    return { wallet, worker };
}

function validateXelisAddress(userRaw) {
    const { wallet } = splitWalletAndWorker(userRaw, "");
    return verifyXelisBech32(wallet);
}

function normalizeAlgoName(algo) {
    const raw = String(algo || "xel/v3").trim().toLowerCase();
    if (raw === "xel/3" || raw === "xel/v3" || raw === "xelishashv3" || raw === "xelis-hash-v3" || raw === "v3") {
        return "xel/v3";
    }
    if (raw === "xel/2" || raw === "xel/v2" || raw === "xelishashv2" || raw === "xelis-hash-v2" || raw === "v2") {
        return "xel/v2";
    }
    if (raw === "xel/1" || raw === "xel/v1" || raw === "xelishashv1" || raw === "xelis-hash-v1" || raw === "v1") {
        return "xel/v1";
    }
    return raw;
}

function parsePoolEndpoint(config) {
    const rawHost = String(config.host || config.pool || "").trim();
    if (!rawHost) {
        throw new Error("Missing required config field: host (or --pool)");
    }

    const proxy = String(config.proxy || "").trim();
    const forceTls = config.tls === true || config.ssl === true;

    // Explicit WebSocket URL (direct or pre-encoded proxy URL).
    if (/^wss?:\/\//i.test(rawHost)) {
        return { mode: "ws", url: rawHost, host: rawHost, port: null };
    }

    // Scheme-prefixed TCP / TLS pool URLs.
    const schemeMatch = rawHost.match(/^(stratum\+tcp|stratum\+ssl|stratum\+tls|tcp|ssl|tls):\/\/([^/:?#]+)(?::(\d+))?/i);
    if (schemeMatch) {
        const scheme = schemeMatch[1].toLowerCase();
        const host = schemeMatch[2];
        const port = schemeMatch[3] ? Number(schemeMatch[3]) : Number(config.port);
        if (!Number.isFinite(port) || port <= 0 || port > 65535) {
            throw new Error(`Invalid pool port for ${rawHost}`);
        }
        const useTls = forceTls || scheme.includes("ssl") || scheme.includes("tls");
        if (proxy) {
            const proxyBase = proxy.replace(/\/+$/, "");
            return {
                mode: "ws",
                url: `${proxyBase}/${encodeBase64(`${host}:${port}`)}`,
                host,
                port,
                upstreamTls: useTls
            };
        }
        return { mode: useTls ? "tls" : "tcp", host, port };
    }

    // Bare host:port string.
    let host = rawHost;
    let port = Number(config.port);
    const hpMatch = rawHost.match(/^\[?([^\]]+)\]?:(\d+)$/);
    if (hpMatch) {
        host = hpMatch[1];
        port = Number(hpMatch[2]);
    }

    if (!Number.isFinite(port) || port <= 0 || port > 65535) {
        throw new Error("Missing or invalid config.port");
    }

    if (proxy) {
        const proxyBase = proxy.replace(/\/+$/, "");
        return {
            mode: "ws",
            url: `${proxyBase}/${encodeBase64(`${host}:${port}`)}`,
            host,
            port,
            upstreamTls: forceTls
        };
    }

    return { mode: forceTls ? "tls" : "tcp", host, port };
}

function bigIntToBe32(value) {
    let v = BigInt(value);
    if (v < 0n) v = 0n;
    if (v > MAX_U256) v = MAX_U256;
    const out = Buffer.alloc(32);
    for (let i = 31; i >= 0; i--) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
    }
    return out;
}

function be32ToBigInt(buf) {
    let v = 0n;
    for (let i = 0; i < 32; i++) {
        v = (v << 8n) | BigInt(buf[i]);
    }
    return v;
}

function computeTargetFromDifficulty(difficulty) {
    const num = Number(difficulty);
    if (!Number.isFinite(num) || num <= 0) {
        return { targetBigInt: MAX_U256, targetBuf: bigIntToBe32(MAX_U256) };
    }
    // Preserve precision for fractional difficulties (e.g. 0.5) as well as large integers.
    let targetBigInt;
    if (Number.isInteger(num)) {
        targetBigInt = MAX_U256 / BigInt(num);
    } else {
        const scale = 1_000_000;
        const scaled = BigInt(Math.max(1, Math.round(num * scale)));
        targetBigInt = (MAX_U256 * BigInt(scale)) / scaled;
        if (targetBigInt > MAX_U256) targetBigInt = MAX_U256;
    }
    return { targetBigInt, targetBuf: bigIntToBe32(targetBigInt) };
}

function difficultyFromTarget(targetBuf) {
    const target = be32ToBigInt(targetBuf);
    if (target <= 0n) return 0;
    const diff = MAX_U256 / target;
    return Number(diff);
}

function parseHexBytes(hex, expectedLen) {
    const clean = String(hex || "").trim().replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]*$/.test(clean)) {
        throw new Error(`Invalid hex string: ${hex}`);
    }
    const padded = clean.length % 2 === 1 ? `0${clean}` : clean;
    const buf = Buffer.from(padded, "hex");
    if (expectedLen != null && buf.length !== expectedLen) {
        throw new Error(`Expected ${expectedLen} bytes, got ${buf.length} bytes`);
    }
    return buf;
}

function parseTimestampHex(tsHex) {
    const clean = String(tsHex || "0").trim().replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]+$/.test(clean)) {
        throw new Error(`Invalid timestamp hex: ${tsHex}`);
    }
    return BigInt(`0x${clean}`);
}

/**
 * Build the canonical 112-byte Xelis MinerWork buffer:
 *   0..32   header_work_hash (32 bytes raw)
 *   32..40  timestamp (u64 BE, milliseconds)
 *   40..48  nonce (u64 BE, mutated by worker)
 *   48..80  extra_nonce (32 bytes raw, kept identical to pool template)
 *   80..112 miner compressed Ristretto public key (32 bytes raw)
 */
function buildMinerWork(headerWorkHash, timestampBigInt, extraNonce, minerPubKey) {
    const work = Buffer.alloc(BLOCK_WORK_SIZE);
    headerWorkHash.copy(work, 0, 0, 32);
    work.writeBigUInt64BE(BigInt.asUintN(64, timestampBigInt), 32);
    // Nonce at 40..48 left as 0; workers write disjoint u64 BE nonces directly.
    if (extraNonce && extraNonce.length === EXTRA_NONCE_SIZE) {
        extraNonce.copy(work, EXTRA_NONCE_OFFSET, 0, EXTRA_NONCE_SIZE);
    }
    if (minerPubKey && minerPubKey.length === MINER_PUBKEY_SIZE) {
        minerPubKey.copy(work, MINER_PUBKEY_OFFSET, 0, MINER_PUBKEY_SIZE);
    }
    return work;
}

/**
 * Extracts JSON objects from a potentially newline-stripped or fragmented stream
 * (handles both raw TCP/TLS line-delimited JSON and Koyeb WS->TCP concatenated frames).
 */
function extractJsonObjects(buffer) {
    const messages = [];
    let i = 0;
    const len = buffer.length;

    while (i < len) {
        // Skip whitespace and stray delimiters.
        while (i < len && (buffer[i] === " " || buffer[i] === "\t" || buffer[i] === "\r" || buffer[i] === "\n")) {
            i++;
        }
        if (i >= len) {
            return { messages, remainder: "" };
        }

        const start = i;
        if (buffer[i] !== "{") {
            // Skip non-JSON junk up to next '{' or end.
            const nextObj = buffer.indexOf("{", i);
            const nextNl = buffer.indexOf("\n", i);
            if (nextObj === -1) {
                return { messages, remainder: nextNl === -1 ? buffer.slice(i) : "" };
            }
            i = nextObj;
            continue;
        }

        let depth = 0;
        let inString = false;
        let escaped = false;
        let end = -1;

        for (let j = i; j < len; j++) {
            const ch = buffer[j];
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (ch === "\\") {
                    escaped = true;
                } else if (ch === "\"") {
                    inString = false;
                }
                continue;
            }
            if (ch === "\"") {
                inString = true;
            } else if (ch === "{") {
                depth++;
            } else if (ch === "}") {
                depth--;
                if (depth === 0) {
                    end = j + 1;
                    break;
                }
            }
        }

        if (end === -1) {
            // Incomplete object — wait for next chunk.
            return { messages, remainder: buffer.slice(start) };
        }

        const slice = buffer.slice(start, end);
        i = end;
        try {
            messages.push(JSON.parse(slice));
        } catch (_) {
            // Drop malformed object and keep scanning.
        }
    }

    return { messages, remainder: "" };
}

class CliMiner extends EventEmitter {
    constructor(config) {
        super();

        this.config = { ...config };
        this.algo = normalizeAlgoName(this.config.algo || this.config.algorithm || "xel/v3");
        this.clientVersion = String(
            this.config.clientVersion
            ?? this.config.version
            ?? this.config.minerVersion
            ?? "xelis-terminal/1.0"
        ).trim() || "xelis-terminal/1.0";

        this.endpoint = parsePoolEndpoint(this.config);
        const { wallet, worker } = splitWalletAndWorker(
            this.config.user || this.config.wallet,
            this.config.worker
        );
        this.wallet = wallet;
        this.workerName = worker;
        this.pass = this.config.pass != null ? String(this.config.pass) : "x";
        this.debugStratum = Boolean(this.config.debugStratum);

        const requestedThreads = Number(this.config.threads ?? this.config.workers ?? 1);
        this.threads = Number.isFinite(requestedThreads) && requestedThreads > 0
            ? Math.floor(requestedThreads)
            : 1;

        const configBaseDir = this.config._baseDir || __dirname;
        const rawWasmPath = this.config.wasmPath || path.resolve(__dirname, "wasm", "xelishash_v3.wasm");
        this.wasmPath = path.isAbsolute(rawWasmPath)
            ? rawWasmPath
            : path.resolve(configBaseDir, rawWasmPath);

        const maxRetriesRaw = Number(
            this.config.reconnectMaxAttempts
            ?? this.config.maxReconnectAttempts
            ?? 5
        );
        this.reconnectMaxAttempts = Number.isFinite(maxRetriesRaw) && maxRetriesRaw >= 0
            ? Math.floor(maxRetriesRaw)
            : 5;

        const delayRaw = Number(this.config.reconnectDelayMs ?? 10000);
        this.reconnectDelayMs = Number.isFinite(delayRaw) && delayRaw >= 0
            ? Math.floor(delayRaw)
            : 10000;

        const connectTimeoutRaw = Number(this.config.connectTimeoutMs ?? 25000);
        this.connectTimeoutMs = Number.isFinite(connectTimeoutRaw) && connectTimeoutRaw > 0
            ? Math.floor(connectTimeoutRaw)
            : 25000;

        const batchRaw = Number(this.config.batchSize);
        this.batchSize = Number.isFinite(batchRaw) && batchRaw >= 1
            ? Math.floor(batchRaw)
            : 16;

        this.rejectUnauthorized = this.config.tlsRejectUnauthorized !== false;
        this.workerPath = path.resolve(__dirname, "worker.cjs");

        this.socket = null;
        this.transportMode = this.endpoint.mode;
        this.connected = false;
        this.running = false;
        this.rxBuffer = "";
        this.reconnectTimer = null;
        this.reconnectAttempts = 0;
        this.connectTimer = null;
        this.authFallbackTimer = null;
        this.authorized = false;
        this.subscribed = false;

        this.msgId = 1;
        this.pendingRequests = new Map();

        this.sessionId = "";
        this.extraNonce = Buffer.alloc(EXTRA_NONCE_SIZE);
        this.minerPubKey = Buffer.alloc(MINER_PUBKEY_SIZE);
        this.difficulty = 0;
        this.targetBuf = bigIntToBe32(MAX_U256);
        this.currentJob = null;
        this.recentJobs = new Map();
        this.jobGeneration = 0;

        this.workers = [];
        this.workerReady = [];
        this.workerHashrates = new Array(this.threads).fill(0);
        this.workerRestartCounts = new Array(this.threads).fill(0);
        this.fatalWasmError = false;

        this.status = "Idle";
        this.accepted = 0;
        this.rejected = 0;
        this.hashrate = 0;
    }

    setStatus(status) {
        this.status = status;
        this.emit("status", status);
    }

    debugLog(direction, payload) {
        if (!this.debugStratum) return;
        const text = typeof payload === "string" ? payload.trim() : JSON.stringify(payload);
        this.emit("stratum_debug", `${direction} ${text}`);
    }

    emitStats() {
        this.emit("stats", {
            hashrate: this.hashrate,
            difficulty: this.difficulty,
            accepted: this.accepted,
            rejected: this.rejected
        });
    }

    start() {
        if (this.running) return;

        // Fail fast if wasm file is missing.
        if (!fs.existsSync(this.wasmPath)) {
            const err = new Error(
                `WASM file not found: ${this.wasmPath}. Build or place xelishash_v3.wasm at that path first.`
            );
            this.fatalWasmError = true;
            this.setStatus("Missing WASM");
            this.emit("error", err);
            return;
        }

        // Warn (do not hard-block unless strictAddress is enabled) on invalid Xelis address.
        const addrCheck = verifyXelisBech32(this.wallet);
        if (!addrCheck.valid) {
            const msg = `Invalid Xelis wallet address (${this.wallet}): ${addrCheck.reason}`;
            if (this.config.strictAddress) {
                this.setStatus("Invalid Address");
                this.emit("error", new Error(msg));
                return;
            }
            this.emit("warning", msg);
        }

        this.running = true;
        this.fatalWasmError = false;
        this.clearTimers();
        this.reconnectAttempts = 0;
        this.accepted = 0;
        this.rejected = 0;
        this.hashrate = 0;
        this.workerHashrates = new Array(this.threads).fill(0);
        this.workerRestartCounts = new Array(this.threads).fill(0);

        this.ensureWorkers();
        this.emitStats();
        this.connect();
    }

    stop() {
        this.running = false;
        this.connected = false;
        this.subscribed = false;
        this.authorized = false;
        this.jobGeneration++;
        this.clearTimers();
        this.pendingRequests.clear();
        this.destroySocket();
        this.terminateWorkers();
        this.hashrate = 0;
        this.emit("hashrate", 0);
        this.emitStats();
        this.setStatus("Stopped");
    }

    clearTimers() {
        if (this.reconnectTimer) {
            clearTimeout(this.reconnectTimer);
            this.reconnectTimer = null;
        }
        if (this.connectTimer) {
            clearTimeout(this.connectTimer);
            this.connectTimer = null;
        }
        if (this.authFallbackTimer) {
            clearTimeout(this.authFallbackTimer);
            this.authFallbackTimer = null;
        }
    }

    armConnectTimeout(label) {
        if (this.connectTimer) {
            clearTimeout(this.connectTimer);
            this.connectTimer = null;
        }
        this.connectTimer = setTimeout(() => {
            this.connectTimer = null;
            if (!this.running || this.connected) return;
            this.emit("error", new Error(`Connection timed out after ${this.connectTimeoutMs}ms (${label})`));
            this.destroySocket();
            this.handleDisconnect({ reason: "connect_timeout" });
        }, this.connectTimeoutMs);
    }

    clearConnectTimeout() {
        if (this.connectTimer) {
            clearTimeout(this.connectTimer);
            this.connectTimer = null;
        }
    }

    destroySocket() {
        const sock = this.socket;
        this.socket = null;
        this.rxBuffer = "";
        if (!sock) return;

        try {
            if (this.transportMode === "ws") {
                sock.onopen = null;
                sock.onmessage = null;
                sock.onerror = null;
                sock.onclose = null;
                sock.close();
            } else {
                sock.removeAllListeners();
                sock.destroy();
            }
        } catch (_) {
            // Ignore close errors.
        }
    }

    connect() {
        if (!this.running || this.fatalWasmError) return;
        this.clearTimers();
        this.destroySocket();
        this.rxBuffer = "";
        this.subscribed = false;
        this.authorized = false;
        this.pendingRequests.clear();
        this.transportMode = this.endpoint.mode;

        if (this.endpoint.mode === "ws") {
            this.connectWebSocket();
        } else {
            this.connectRawSocket(this.endpoint.mode === "tls");
        }
    }

    connectRawSocket(useTls) {
        const { host, port } = this.endpoint;
        this.setStatus(`Connecting (${useTls ? "TLS" : "TCP"})...`);

        const socket = useTls
            ? tls.connect({
                host,
                port,
                servername: net.isIP(host) ? undefined : host,
                rejectUnauthorized: this.rejectUnauthorized
            })
            : net.connect({ host, port });

        socket.setNoDelay(true);
        socket.setKeepAlive(true, 30000);
        this.socket = socket;

        const onConnected = () => {
            if (this.socket !== socket) return;
            this.clearConnectTimeout();
            this.connected = true;
            this.reconnectAttempts = 0;
            this.setStatus("Connected, Subscribing...");
            this.emit("connect", { mode: useTls ? "tls" : "tcp", host, port });
            this.startStratum();
        };

        this.armConnectTimeout(`${useTls ? "tls" : "tcp"}://${host}:${port}`);
        socket.on(useTls ? "secureConnect" : "connect", onConnected);

        socket.on("data", (chunk) => {
            if (this.socket !== socket) return;
            this.handleIncomingData(chunk);
        });

        socket.on("error", (err) => {
            if (this.socket !== socket) return;
            this.setStatus("Error");
            this.emit("error", err);
        });

        socket.on("close", (hadError) => {
            if (this.socket !== socket) return;
            this.handleDisconnect({ hadError });
        });
    }

    connectWebSocket() {
        const WebSocketImpl = resolveWebSocketImpl();
        this.setStatus("Connecting (WS)...");

        const socket = new WebSocketImpl(this.endpoint.url);
        socket.binaryType = "arraybuffer";
        this.socket = socket;

        this.armConnectTimeout(this.endpoint.url);
        socket.onopen = () => {
            if (this.socket !== socket) return;
            this.clearConnectTimeout();
            this.connected = true;
            this.reconnectAttempts = 0;
            this.setStatus("Connected, Subscribing...");
            this.emit("connect", { mode: "ws", url: this.endpoint.url });
            this.startStratum();
        };

        socket.onmessage = (event) => {
            if (this.socket !== socket) return;
            this.handleIncomingData(event.data);
        };

        socket.onerror = (event) => {
            if (this.socket !== socket) return;
            const err = event && event.error ? event.error : new Error("WebSocket error");
            this.setStatus("Error");
            this.emit("error", err);
        };

        socket.onclose = (event) => {
            if (this.socket !== socket) return;
            this.handleDisconnect(event);
        };
    }

    handleDisconnect(event) {
        this.clearConnectTimeout();
        this.socket = null;
        this.connected = false;
        this.subscribed = false;
        this.authorized = false;
        this.rxBuffer = "";
        this.pendingRequests.clear();
        if (this.authFallbackTimer) {
            clearTimeout(this.authFallbackTimer);
            this.authFallbackTimer = null;
        }
        this.pauseWorkers();
        if (this.running && !this.fatalWasmError) {
            this.emit("close", event);
            this.scheduleReconnect();
        }
    }

    scheduleReconnect() {
        if (!this.running || this.fatalWasmError) return;
        if (this.reconnectTimer) {
            clearTimeout(this.reconnectTimer);
            this.reconnectTimer = null;
        }

        if (this.reconnectMaxAttempts > 0 && this.reconnectAttempts >= this.reconnectMaxAttempts) {
            this.setStatus("Disconnected (max retries)");
            this.emit("reconnect_failed", {
                attempts: this.reconnectAttempts,
                maxAttempts: this.reconnectMaxAttempts
            });
            return;
        }

        const nextAttempt = this.reconnectAttempts + 1;
        const waitSeconds = Math.max(1, Math.round(this.reconnectDelayMs / 1000));
        const capLabel = this.reconnectMaxAttempts > 0 ? `${nextAttempt}/${this.reconnectMaxAttempts}` : `${nextAttempt}`;
        this.setStatus(`Reconnecting in ${waitSeconds}s (${capLabel})`);
        this.emit("reconnect_scheduled", {
            attempt: nextAttempt,
            maxAttempts: this.reconnectMaxAttempts,
            delayMs: this.reconnectDelayMs
        });

        this.reconnectTimer = setTimeout(() => {
            this.reconnectTimer = null;
            if (!this.running || this.fatalWasmError) return;
            this.reconnectAttempts = nextAttempt;
            this.connect();
        }, this.reconnectDelayMs);
    }

    handleIncomingData(rawData) {
        const text = toUtf8(rawData);
        this.rxBuffer += text;
        if (this.rxBuffer.length > MAX_RX_BUFFER) {
            this.rxBuffer = "";
            this.emit("error", new Error("Stratum receive buffer exceeded 1MB; cleared"));
            return;
        }

        const { messages, remainder } = extractJsonObjects(this.rxBuffer);
        this.rxBuffer = remainder;

        for (const msg of messages) {
            // Filter Koyeb / WebSocket proxy status frames.
            if (msg && msg.type === "status" && !msg.method && msg.result === undefined) {
                this.debugLog("<<< [proxy]", msg);
                this.emit("proxy_status", msg);
                continue;
            }
            this.debugLog("<<<", msg);
            this.processStratumMessage(msg);
        }
    }

    sendRawJson(obj, requestType = null) {
        if (!this.connected || !this.socket) return null;
        const line = `${JSON.stringify(obj)}\n`;
        this.debugLog(">>>", obj);

        if (requestType && obj.id != null) {
            this.pendingRequests.set(obj.id, requestType);
        }

        try {
            if (this.transportMode === "ws") {
                const WebSocketImpl = resolveWebSocketImpl();
                if (this.socket.readyState !== WebSocketImpl.OPEN) return null;
                this.socket.send(line);
            } else {
                if (this.socket.destroyed || !this.socket.writable) return null;
                this.socket.write(line);
            }
        } catch (err) {
            this.emit("error", err);
            return null;
        }
        return obj.id ?? null;
    }

    sendRequest(method, params, requestType = "generic") {
        const id = this.msgId++;
        return this.sendRawJson({ id, method, params }, requestType);
    }

    startStratum() {
        this.sendRequest("mining.subscribe", [this.clientVersion, [this.algo]], "subscribe");
        // Fallback in case a proxy swallows subscribe response id.
        this.authFallbackTimer = setTimeout(() => {
            this.authFallbackTimer = null;
            if (this.running && this.connected && !this.authorized) {
                this.sendAuthorize();
            }
        }, 1200);
    }

    sendAuthorize() {
        if (this.authorized || !this.connected) return;
        this.setStatus("Authorizing...");
        // Xelis Stratum requires 3 params: [wallet, worker, password] (required by HeroMiners & xelis-mining-proxy;
        // also verified accepted by Kryptex & Vipor).
        this.sendRequest("mining.authorize", [this.wallet, this.workerName, this.pass], "authorize");
    }

    processStratumMessage(msg) {
        if (!msg || typeof msg !== "object") return;

        // Server-initiated messages carry `method` (note: HeroMiners also puts `id: 1` on notifications!).
        if (typeof msg.method === "string") {
            this.handleNotification(msg);
            return;
        }

        // JSON-RPC responses (no `method`).
        const pendingType = msg.id != null ? this.pendingRequests.get(msg.id) : null;
        if (pendingType) {
            this.pendingRequests.delete(msg.id);
        }

        if (pendingType === "subscribe") {
            if (msg.error) {
                this.emit("error", new Error(`Subscribe failed: ${JSON.stringify(msg.error)}`));
                return;
            }
            if (Array.isArray(msg.result) && msg.result.length >= 2) {
                this.sessionId = String(msg.result[0] || "");
                try {
                    const enHex = String(msg.result[1] || "");
                    if (enHex) {
                        const enBuf = parseHexBytes(enHex);
                        this.extraNonce = Buffer.alloc(EXTRA_NONCE_SIZE);
                        enBuf.copy(this.extraNonce, 0, 0, Math.min(enBuf.length, EXTRA_NONCE_SIZE));
                    }
                    if (typeof msg.result[3] === "string" && msg.result[3].length > 0) {
                        const pkBuf = parseHexBytes(msg.result[3], MINER_PUBKEY_SIZE);
                        pkBuf.copy(this.minerPubKey, 0, 0, MINER_PUBKEY_SIZE);
                    }
                } catch (err) {
                    this.emit("error", new Error(`Failed parsing subscribe result: ${err.message}`));
                    return;
                }
                this.subscribed = true;
                this.emit("subscribe", {
                    sessionId: this.sessionId,
                    extraNonceHex: this.extraNonce.toString("hex"),
                    minerPubKeyHex: this.minerPubKey.toString("hex")
                });
            }
            if (this.authFallbackTimer) {
                clearTimeout(this.authFallbackTimer);
                this.authFallbackTimer = null;
            }
            this.sendAuthorize();
            return;
        }

        if (pendingType === "authorize") {
            if (msg.result === true && !msg.error) {
                this.authorized = true;
                this.setStatus("Authorized, Waiting Job...");
                this.emit("authorized", { wallet: this.wallet, worker: this.workerName });
            } else {
                this.setStatus("Auth Failed");
                const detail = msg.error ? JSON.stringify(msg.error) : "rejected";
                this.emit("error", new Error(`Worker authorization failed: ${detail}`));
            }
            return;
        }

        if (pendingType === "submit") {
            const ok = msg.result === true && !msg.error;
            if (ok) {
                this.accepted += 1;
                this.emit("accepted", this.accepted);
            } else {
                this.rejected += 1;
                const reason = msg.error ? JSON.stringify(msg.error) : "rejected";
                this.emit("rejected", { count: this.rejected, reason });
            }
            this.emitStats();
        }
    }

    handleNotification(msg) {
        const params = Array.isArray(msg.params) ? msg.params : [];

        switch (msg.method) {
            case "mining.set_difficulty": {
                const rawDiff = Number(params[0]);
                if (!Number.isFinite(rawDiff) || rawDiff <= 0) return;
                this.difficulty = rawDiff;
                const { targetBuf } = computeTargetFromDifficulty(rawDiff);
                this.targetBuf = targetBuf;
                this.emit("difficulty", rawDiff);
                this.emitStats();
                this.broadcastTarget();
                break;
            }

            case "mining.set_target": {
                if (typeof params[0] !== "string") return;
                try {
                    const tBuf = parseHexBytes(params[0], 32);
                    this.targetBuf = tBuf;
                    this.difficulty = difficultyFromTarget(tBuf);
                    this.emit("difficulty", this.difficulty);
                    this.emitStats();
                    this.broadcastTarget();
                } catch (err) {
                    this.emit("error", new Error(`Invalid mining.set_target: ${err.message}`));
                }
                break;
            }

            case "mining.set_extranonce": {
                if (typeof params[0] !== "string") return;
                try {
                    const enBuf = parseHexBytes(params[0]);
                    this.extraNonce = Buffer.alloc(EXTRA_NONCE_SIZE);
                    enBuf.copy(this.extraNonce, 0, 0, Math.min(enBuf.length, EXTRA_NONCE_SIZE));
                } catch (err) {
                    this.emit("error", new Error(`Invalid mining.set_extranonce: ${err.message}`));
                }
                break;
            }

            case "mining.notify": {
                // Xelis Stratum format: [jobId, timestampHex, headerWorkHashHex, algorithm, cleanJobs]
                const [jobId, tsHex, headerWorkHashHex, rawAlgo, cleanJobs] = params;
                if (jobId == null || !tsHex || !headerWorkHashHex) {
                    this.emit("error", new Error(`Malformed mining.notify: ${JSON.stringify(params)}`));
                    return;
                }

                const jobAlgo = normalizeAlgoName(rawAlgo || this.algo);
                if (jobAlgo !== "xel/v3") {
                    this.emit("warning", `Pool sent algorithm '${rawAlgo}' but worker uses XelisHash v3 (xel/v3)`);
                }

                try {
                    const headerWorkHash = parseHexBytes(headerWorkHashHex, 32);
                    const timestamp = parseTimestampHex(tsHex);
                    const workBuf = buildMinerWork(headerWorkHash, timestamp, this.extraNonce, this.minerPubKey);

                    this.jobGeneration += 1;
                    const job = {
                        jobId: String(jobId),
                        generation: this.jobGeneration,
                        algo: jobAlgo,
                        cleanJobs: Boolean(cleanJobs),
                        timestamp: timestamp.toString(10),
                        headerWorkHashHex: headerWorkHash.toString("hex"),
                        workHex: workBuf.toString("hex"),
                        targetHex: this.targetBuf.toString("hex"),
                        difficulty: this.difficulty
                    };

                    this.currentJob = job;
                    this.recentJobs.set(job.jobId, job);
                    if (this.recentJobs.size > MAX_RECENT_JOBS) {
                        const oldestKey = this.recentJobs.keys().next().value;
                        this.recentJobs.delete(oldestKey);
                    }

                    this.setStatus("Mining");
                    this.emit("job", job);
                    this.broadcastJob(job);
                } catch (err) {
                    this.emit("error", new Error(`Failed building MinerWork: ${err.message}`));
                }
                break;
            }

            case "mining.ping": {
                this.sendRawJson({ id: msg.id ?? null, method: "mining.pong", params: null });
                break;
            }

            default:
                break;
        }
    }

    ensureWorkers() {
        if (this.workers.length === this.threads) return;
        for (let i = 0; i < this.threads; i++) {
            if (!this.workers[i]) {
                this.spawnWorker(i);
            }
        }
    }

    spawnWorker(index) {
        if (!this.running || this.fatalWasmError) return;

        const worker = new Worker(this.workerPath, {
            workerData: {
                workerId: index,
                totalWorkers: this.threads,
                wasmPath: this.wasmPath,
                batchSize: this.batchSize
            }
        });

        this.workers[index] = worker;
        this.workerReady[index] = false;

        worker.on("message", (msg) => {
            if (this.workers[index] !== worker) return;
            this.handleWorkerMessage(index, msg);
        });

        worker.on("error", (err) => {
            if (this.workers[index] !== worker) return;
            this.emit("error", new Error(`Worker ${index} error: ${err.message}`));
            if (/WASM|WebAssembly|ENOENT/i.test(err.message || "")) {
                this.fatalWasmError = true;
                this.setStatus("WASM Error");
            }
        });

        worker.on("exit", (code) => {
            if (this.workers[index] !== worker) return;
            this.workers[index] = null;
            this.workerReady[index] = false;
            this.workerHashrates[index] = 0;
            this.recomputeTotalHashrate();

            if (!this.running || this.fatalWasmError) return;

            const restarts = (this.workerRestartCounts[index] || 0) + 1;
            this.workerRestartCounts[index] = restarts;
            if (restarts > 5) {
                this.emit("error", new Error(`Worker ${index} exited repeatedly (code ${code}); not restarting`));
                return;
            }
            this.emit("warning", `Worker ${index} exited (code ${code}); restarting (${restarts}/5)`);
            setTimeout(() => {
                if (this.running && !this.fatalWasmError && !this.workers[index]) {
                    this.spawnWorker(index);
                }
            }, 1000);
        });
    }

    pauseWorkers() {
        this.jobGeneration += 1;
        this.currentJob = null;
        for (let i = 0; i < this.workers.length; i++) {
            const w = this.workers[i];
            if (w) {
                try {
                    w.postMessage({ type: "stop" });
                } catch (_) {
                    // Ignore.
                }
            }
            this.workerHashrates[i] = 0;
        }
        this.recomputeTotalHashrate();
    }

    terminateWorkers() {
        for (let i = 0; i < this.workers.length; i++) {
            const w = this.workers[i];
            this.workers[i] = null;
            this.workerReady[i] = false;
            if (w) {
                try {
                    w.terminate();
                } catch (_) {
                    // Ignore.
                }
            }
        }
        this.workers = [];
        this.workerHashrates = new Array(this.threads).fill(0);
        this.hashrate = 0;
    }

    broadcastJob(job) {
        this.ensureWorkers();
        for (let i = 0; i < this.workers.length; i++) {
            const w = this.workers[i];
            if (!w) continue;
            try {
                w.postMessage({
                    type: "job",
                    jobId: job.jobId,
                    generation: job.generation,
                    workHex: job.workHex,
                    targetHex: job.targetHex
                });
            } catch (_) {
                // Ignore transient worker send errors.
            }
        }
    }

    broadcastTarget() {
        const targetHex = this.targetBuf.toString("hex");
        for (let i = 0; i < this.workers.length; i++) {
            const w = this.workers[i];
            if (!w) continue;
            try {
                w.postMessage({ type: "target", targetHex });
            } catch (_) {
                // Ignore.
            }
        }
    }

    recomputeTotalHashrate() {
        let total = 0;
        for (let i = 0; i < this.workerHashrates.length; i++) {
            total += Number(this.workerHashrates[i]) || 0;
        }
        this.hashrate = total;
        this.emit("hashrate", total);
        this.emitStats();
    }

    handleWorkerMessage(index, msg) {
        if (!msg || typeof msg !== "object") return;

        switch (msg.type) {
            case "ready": {
                this.workerReady[index] = true;
                this.workerRestartCounts[index] = 0;
                this.emit("worker_ready", { workerId: index, nonceOffset: msg.nonceOffset });
                if (this.currentJob && this.workers[index]) {
                    this.workers[index].postMessage({
                        type: "job",
                        jobId: this.currentJob.jobId,
                        generation: this.currentJob.generation,
                        workHex: this.currentJob.workHex,
                        targetHex: this.targetBuf.toString("hex")
                    });
                }
                break;
            }

            case "hashrate": {
                this.workerHashrates[index] = Number(msg.value) || 0;
                this.recomputeTotalHashrate();
                break;
            }

            case "share": {
                if (!this.connected || !msg.jobId || !msg.nonceHex) return;
                if (msg.generation !== this.jobGeneration && !this.recentJobs.has(msg.jobId)) {
                    return;
                }
                const nonceHex = String(msg.nonceHex).toLowerCase().padStart(16, "0");
                this.sendRequest("mining.submit", [this.workerName, msg.jobId, nonceHex], "submit");
                this.emit("share_submitted", {
                    workerId: index,
                    jobId: msg.jobId,
                    nonceHex,
                    hashHex: msg.hashHex
                });
                break;
            }

            case "error": {
                const errText = msg.message || "Unknown worker error";
                if (msg.fatal) {
                    this.fatalWasmError = true;
                    this.setStatus("WASM Error");
                }
                this.emit("error", new Error(`Worker ${index}: ${errText}`));
                break;
            }

            case "warning": {
                if (msg.message) this.emit("warning", `Worker ${index}: ${msg.message}`);
                break;
            }

            default:
                break;
        }
    }
}

CliMiner.validateXelisAddress = validateXelisAddress;
CliMiner.verifyXelisBech32 = verifyXelisBech32;
CliMiner.parsePoolEndpoint = parsePoolEndpoint;
CliMiner.computeTargetFromDifficulty = computeTargetFromDifficulty;
CliMiner.bigIntToBe32 = bigIntToBe32;
CliMiner.be32ToBigInt = be32ToBigInt;
CliMiner.extractJsonObjects = extractJsonObjects;
CliMiner.buildMinerWork = buildMinerWork;
CliMiner.splitWalletAndWorker = splitWalletAndWorker;
CliMiner.normalizeAlgoName = normalizeAlgoName;
CliMiner.MAX_U256 = MAX_U256;
CliMiner.BLOCK_WORK_SIZE = BLOCK_WORK_SIZE;
CliMiner.NONCE_OFFSET = NONCE_OFFSET;

module.exports = CliMiner;
