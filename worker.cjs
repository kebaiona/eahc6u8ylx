"use strict";

const fs = require("fs");
const crypto = require("crypto");
const { performance } = require("perf_hooks");
const { parentPort, workerData } = require("worker_threads");

const BLOCK_WORK_SIZE = 112;
const EXPECTED_NONCE_OFFSET = 40;
const HASH_SIZE = 32;
const U64_MASK = 0xffffffffffffffffn;
const U64_MAX = 0xffffffffffffffffn;
const REPORT_INTERVAL_MS = 1000;
const TARGET_BATCH_MS = 200;

const workerId = Number(workerData && workerData.workerId) || 0;
const wasmPath = workerData && workerData.wasmPath;
let batchSize = Math.max(1, Math.min(4096, Number(workerData && workerData.batchSize) || 16));

let wasmMemory = null;
let exportsObj = null;
let workPtr = 0;
let hashPtr = 0;
let targetPtr = 0;
let nonceOffset = EXPECTED_NONCE_OFFSET;
let mineRangeMode = "loop"; // "u64" | "split" | "loop"

let active = false;
let loopScheduled = false;
let currentJobId = null;
let currentGeneration = 0;
let currentTargetBigInt = (1n << 256n) - 1n;
let currentNonce = 0n;
let workerPartitionPrefix = BigInt(workerId & 0xffff) << 48n;

let reportWindowHashes = 0;
let reportWindowStart = performance.now();

function be32ToBigInt(bytes, offset = 0) {
    let v = 0n;
    for (let i = 0; i < 32; i++) {
        v = (v << 8n) | BigInt(bytes[offset + i]);
    }
    return v;
}

function writeU64BE(bytes, offset, value) {
    let v = BigInt.asUintN(64, value);
    for (let i = 7; i >= 0; i--) {
        bytes[offset + i] = Number(v & 0xffn);
        v >>= 8n;
    }
}

function readU64BE(bytes, offset) {
    let v = 0n;
    for (let i = 0; i < 8; i++) {
        v = (v << 8n) | BigInt(bytes[offset + i]);
    }
    return v;
}

function randomStartNonce() {
    // Partition u64 nonce space cleanly across threads (high 16 bits = workerId, low 48 bits = random)
    // so extra_nonce stays 100% identical to the pool template and threads never collide.
    const rand = crypto.randomBytes(6);
    let low48 = 0n;
    for (let i = 0; i < 6; i++) {
        low48 = (low48 << 8n) | BigInt(rand[i]);
    }
    return (workerPartitionPrefix | low48) & U64_MASK;
}

function buildImportStubs(wasmModule) {
    const imports = {};
    const needed = WebAssembly.Module.imports(wasmModule);
    for (const entry of needed) {
        if (!imports[entry.module]) imports[entry.module] = {};
        if (entry.kind === "function") {
            imports[entry.module][entry.name] = () => 0;
        } else if (entry.kind === "memory") {
            imports[entry.module][entry.name] = new WebAssembly.Memory({ initial: 256, maximum: 2048 });
        } else if (entry.kind === "global") {
            imports[entry.module][entry.name] = new WebAssembly.Global({ value: "i32", mutable: true }, 0);
        } else if (entry.kind === "table") {
            imports[entry.module][entry.name] = new WebAssembly.Table({ initial: 0, element: "anyfunc" });
        }
    }
    return imports;
}

async function initWasm() {
    if (!wasmPath || !fs.existsSync(wasmPath)) {
        throw new Error(`WASM binary not found at ${wasmPath}`);
    }

    const wasmBytes = fs.readFileSync(wasmPath);
    const wasmModule = await WebAssembly.compile(wasmBytes);
    const importObj = buildImportStubs(wasmModule);
    const instance = await WebAssembly.instantiate(wasmModule, importObj);
    exportsObj = instance.exports;

    wasmMemory = exportsObj.memory || (importObj.env && importObj.env.memory) || null;
    if (!wasmMemory) {
        throw new Error("WASM module does not export 'memory'");
    }

    const required = [
        "xelis_get_work_ptr",
        "xelis_get_hash_ptr",
        "xelis_get_target_ptr",
        "xelis_get_nonce_offset",
        "xelis_hash_one",
        "xelis_mine_range",
        "xelis_get_last_hashes"
    ];
    for (const name of required) {
        if (typeof exportsObj[name] !== "function") {
            throw new Error(`WASM module missing required export '${name}'`);
        }
    }

    workPtr = Number(exportsObj.xelis_get_work_ptr());
    hashPtr = Number(exportsObj.xelis_get_hash_ptr());
    targetPtr = Number(exportsObj.xelis_get_target_ptr());
    nonceOffset = Number(exportsObj.xelis_get_nonce_offset());

    if (nonceOffset !== EXPECTED_NONCE_OFFSET) {
        parentPort.postMessage({
            type: "warning",
            message: `WASM reported nonce offset ${nonceOffset} (expected ${EXPECTED_NONCE_OFFSET})`
        });
    }

    // Detect xelis_mine_range calling convention: (start_u64, count) vs (start_lo, start_hi, count).
    const arity = exportsObj.xelis_mine_range.length;
    if (arity === 2) {
        mineRangeMode = "u64";
    } else if (arity === 3) {
        mineRangeMode = "split";
    } else {
        mineRangeMode = "loop";
    }

    parentPort.postMessage({
        type: "ready",
        workerId,
        nonceOffset,
        mineRangeMode,
        exports: Object.keys(exportsObj)
    });
}

function writeJobToWasm(workHex, targetHex) {
    const mem = new Uint8Array(wasmMemory.buffer);
    const workBytes = Buffer.from(workHex, "hex");
    if (workBytes.length !== BLOCK_WORK_SIZE) {
        throw new Error(`Expected ${BLOCK_WORK_SIZE}-byte MinerWork, got ${workBytes.length}`);
    }
    mem.set(workBytes, workPtr);

    if (targetHex) {
        writeTargetToWasm(targetHex);
    }
}

function writeTargetToWasm(targetHex) {
    const mem = new Uint8Array(wasmMemory.buffer);
    const targetBytes = Buffer.from(targetHex, "hex");
    if (targetBytes.length !== HASH_SIZE) {
        throw new Error(`Expected ${HASH_SIZE}-byte target, got ${targetBytes.length}`);
    }
    mem.set(targetBytes, targetPtr);
    currentTargetBigInt = be32ToBigInt(targetBytes, 0);
}

function verifyAndEmitShare(candidateNonce, jobId, generation) {
    let mem = new Uint8Array(wasmMemory.buffer);
    const currentBufNonce = readU64BE(mem, workPtr + nonceOffset);
    let winningNonce = candidateNonce != null ? BigInt.asUintN(64, candidateNonce) : currentBufNonce;

    // Ensure work buffer holds the exact winning nonce and hash buffer matches it.
    if (winningNonce !== currentBufNonce) {
        writeU64BE(mem, workPtr + nonceOffset, winningNonce);
        exportsObj.xelis_hash_one();
        mem = new Uint8Array(wasmMemory.buffer);
    }

    const hashBigInt = be32ToBigInt(mem, hashPtr);
    if (hashBigInt > currentTargetBigInt) {
        return false;
    }

    const nonceHex = Buffer.from(mem.subarray(workPtr + nonceOffset, workPtr + nonceOffset + 8)).toString("hex");
    const hashHex = Buffer.from(mem.subarray(hashPtr, hashPtr + HASH_SIZE)).toString("hex");
    parentPort.postMessage({
        type: "share",
        jobId,
        generation,
        nonceHex,
        hashHex
    });
    return true;
}

function interpretMineRangeResult(rawResult, startNonce, count) {
    if (rawResult === undefined || rawResult === null || rawResult === false) {
        return { found: false, nonce: null };
    }
    if (rawResult === true) {
        return { found: true, nonce: null };
    }

    if (typeof rawResult === "bigint") {
        const u = BigInt.asUintN(64, rawResult);
        if (u === U64_MAX && startNonce !== U64_MAX) {
            return { found: false, nonce: null };
        }
        // Boolean-style i64 return (0 = not found, 1 = found).
        if (u === 0n && startNonce !== 0n) {
            return { found: false, nonce: null };
        }
        if (u === 1n && startNonce !== 1n) {
            return { found: true, nonce: null };
        }
        // Winning nonce return inside scanned range.
        const end = startNonce + BigInt(count);
        if (u >= startNonce && u < end) {
            return { found: true, nonce: u };
        }
        return { found: false, nonce: null };
    }

    const num = Number(rawResult);
    if (num === 0 || num === -1 || !Number.isFinite(num)) {
        return { found: false, nonce: null };
    }
    if (num === 1) {
        return { found: true, nonce: null };
    }
    return { found: false, nonce: null };
}

function mineBatch() {
    loopScheduled = false;
    if (!active || !exportsObj || !wasmMemory) return;

    const jobId = currentJobId;
    const generation = currentGeneration;
    const startNonce = currentNonce;
    const count = batchSize;

    const t0 = performance.now();
    let hashesDone = 0;

    try {
        if (mineRangeMode === "u64") {
            const res = exportsObj.xelis_mine_range(startNonce, count);
            const last = Number(exportsObj.xelis_get_last_hashes());
            hashesDone = Number.isFinite(last) && last > 0 ? last : count;

            const interpreted = interpretMineRangeResult(res, startNonce, count);
            if (interpreted.found) {
                verifyAndEmitShare(interpreted.nonce, jobId, generation);
            }
        } else if (mineRangeMode === "split") {
            const lo = Number(startNonce & 0xffffffffn) >>> 0;
            const hi = Number((startNonce >> 32n) & 0xffffffffn) >>> 0;
            const res = exportsObj.xelis_mine_range(lo, hi, count);
            const last = Number(exportsObj.xelis_get_last_hashes());
            hashesDone = Number.isFinite(last) && last > 0 ? last : count;

            const interpreted = interpretMineRangeResult(res, startNonce, count);
            if (interpreted.found) {
                verifyAndEmitShare(interpreted.nonce, jobId, generation);
            }
        } else {
            let mem = new Uint8Array(wasmMemory.buffer);
            for (let i = 0; i < count; i++) {
                const n = (startNonce + BigInt(i)) & U64_MASK;
                writeU64BE(mem, workPtr + nonceOffset, n);
                exportsObj.xelis_hash_one();
                mem = new Uint8Array(wasmMemory.buffer);
                hashesDone += 1;
                if (be32ToBigInt(mem, hashPtr) <= currentTargetBigInt) {
                    verifyAndEmitShare(n, jobId, generation);
                }
            }
        }
    } catch (err) {
        parentPort.postMessage({
            type: "error",
            fatal: false,
            message: err && err.message ? err.message : String(err)
        });
        active = false;
        return;
    }

    // Advance strictly within this worker's 48-bit slice.
    const nextLow48 = ((startNonce & 0xffffffffffffn) + BigInt(Math.max(1, hashesDone))) & 0xffffffffffffn;
    currentNonce = workerPartitionPrefix | nextLow48;

    const elapsed = performance.now() - t0;
    reportWindowHashes += hashesDone;

    // Gentle adaptive batch sizing to keep event loop responsive (~200ms slices).
    if (elapsed > 0 && hashesDone === count) {
        const msPerHash = elapsed / hashesDone;
        if (msPerHash > 0) {
            const ideal = Math.round(TARGET_BATCH_MS / msPerHash);
            const clamped = Math.max(1, Math.min(4096, ideal));
            batchSize = Math.max(1, Math.round((batchSize * 0.7) + (clamped * 0.3)));
        }
    }

    const now = performance.now();
    const windowElapsed = now - reportWindowStart;
    if (windowElapsed >= REPORT_INTERVAL_MS) {
        const hashrate = (reportWindowHashes * 1000) / Math.max(windowElapsed, 1);
        parentPort.postMessage({
            type: "hashrate",
            value: hashrate,
            hashes: reportWindowHashes,
            elapsedMs: windowElapsed
        });
        reportWindowHashes = 0;
        reportWindowStart = now;
    }

    scheduleNextBatch();
}

function scheduleNextBatch() {
    if (!active || loopScheduled) return;
    loopScheduled = true;
    setImmediate(mineBatch);
}

parentPort.on("message", (msg) => {
    if (!msg || typeof msg !== "object" || !exportsObj) return;

    if (msg.type === "job") {
        try {
            currentJobId = msg.jobId;
            currentGeneration = Number(msg.generation) || 0;
            writeJobToWasm(msg.workHex, msg.targetHex);
            currentNonce = randomStartNonce();
            if (!active) {
                reportWindowHashes = 0;
                reportWindowStart = performance.now();
            }
            active = true;
            scheduleNextBatch();
        } catch (err) {
            parentPort.postMessage({
                type: "error",
                fatal: false,
                message: err && err.message ? err.message : String(err)
            });
        }
        return;
    }

    if (msg.type === "target") {
        try {
            writeTargetToWasm(msg.targetHex);
        } catch (err) {
            parentPort.postMessage({
                type: "error",
                fatal: false,
                message: err && err.message ? err.message : String(err)
            });
        }
        return;
    }

    if (msg.type === "stop") {
        active = false;
        reportWindowHashes = 0;
        reportWindowStart = performance.now();
    }
});

initWasm().catch((err) => {
    parentPort.postMessage({
        type: "error",
        fatal: true,
        message: err && err.message ? err.message : String(err)
    });
    process.exit(1);
});
