import { useState, useCallback, useRef } from "react";

const BLOCK_SIZE = 16;
const hexEncode = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const hexDecode = (hex) => new Uint8Array(hex.replace(/\s/g, '').match(/.{1,2}/g).map(b => parseInt(b, 16)));

const importKey = (keyBytes, usages) =>
  crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, usages);

const aesEncrypt = async (keyBytes, ivBytes, plainBytes) => {
  const k = await importKey(keyBytes, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: ivBytes }, k, plainBytes));
};

const paddingOracle = async (keyBytes, ivBytes, ctBytes) => {
  try {
    const k = await importKey(keyBytes, ["decrypt"]);
    await crypto.subtle.decrypt({ name: "AES-CBC", iv: ivBytes }, k, ctBytes);
    return true;
  } catch { return false; }
};

const Tab = ({ label, active, onClick, icon }) => (
  <button onClick={onClick} style={{
    flex: 1, padding: "11px 0", border: "none", cursor: "pointer",
    fontWeight: 600, fontSize: 14, letterSpacing: 0.5,
    background: active ? "#ffffff" : "#1a1a2e",
    color: active ? "#000" : "#888", transition: "all 0.2s",
  }}>{icon} {label}</button>
);

const Label = ({ children }) => (
  <label style={{ display: "block", fontSize: 12, fontWeight: 700, color: "#aaa", textTransform: "uppercase", letterSpacing: 1, marginBottom: 6 }}>{children}</label>
);

const Mono = ({ value, color = "#e0e0e0", onChange, placeholder, rows, readOnly }) => (
  <textarea value={value} onChange={onChange} placeholder={placeholder} rows={rows || 3} readOnly={readOnly}
    style={{
      width: "100%", padding: "10px 12px", borderRadius: 8, border: "1px solid #444",
      background: "#12121f", color, fontFamily: "monospace", fontSize: 13,
      resize: "vertical", boxSizing: "border-box", outline: "none",
    }} />
);

const HexInput = ({ value, onChange, placeholder, charLimit = 32, color = "#7bffb8" }) => (
  <div>
    <input value={value}
      onChange={e => onChange(e.target.value.replace(/[^0-9a-fA-F]/g, '').slice(0, charLimit).toLowerCase())}
      placeholder={placeholder}
      style={{
        width: "100%", padding: "10px 12px", borderRadius: 8, border: "1px solid #444",
        background: "#12121f", color, fontFamily: "monospace", fontSize: 14, boxSizing: "border-box", outline: "none",
      }} />
    <div style={{ fontSize: 11, color: "#555", marginTop: 3 }}>{value.length}/{charLimit} hex chars</div>
  </div>
);

const Btn = ({ children, onClick, disabled, style }) => (
  <button onClick={onClick} disabled={disabled} style={{
    width: "100%", padding: "12px", border: "none", borderRadius: 10, cursor: disabled ? "default" : "pointer",
    fontWeight: 700, fontSize: 15, background: "#ffffff",
    color: "#000", opacity: disabled ? 0.5 : 1, transition: "opacity 0.2s", ...style,
  }}>{children}</button>
);

const Expander = ({ title, content }) => {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ marginBottom: 14, borderRadius: 8, border: "1px solid #333", overflow: "hidden" }}>
      <button onClick={() => setOpen(!open)} style={{
        width: "100%", padding: "10px 14px", background: "#14142a", border: "none",
        color: "#ccc", fontSize: 13, fontWeight: 600, cursor: "pointer", textAlign: "left",
        display: "flex", justifyContent: "space-between", alignItems: "center",
      }}>
        {title}
        <span style={{ color: "#7b2ff7", fontSize: 16, transition: "transform 0.2s", transform: open ? "rotate(180deg)" : "rotate(0)" }}>▼</span>
      </button>
      {open && <div style={{ padding: "12px 14px", background: "#0f0f20", borderTop: "1px solid #333" }}>{content}</div>}
    </div>
  );
};

const CopyBtn = ({ text }) => {
  const [copied, setCopied] = useState(false);
  return (
    <button onClick={() => { navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
      style={{ background: "none", border: "1px solid #555", color: "#00d2ff", borderRadius: 6, padding: "2px 10px", fontSize: 11, cursor: "pointer" }}>
      {copied ? "✓ Copied" : "📋 Copy"}
    </button>
  );
};

export default function App() {
  const [pt, setPt] = useState("");
  const [ctHex, setCtHex] = useState("");
  const [dec, setDec] = useState("");
  const [keyHex, setKeyHex] = useState("");
  const [ivHex, setIvHex] = useState("");
  const [mode, setMode] = useState("encrypt");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const [atkLog, setAtkLog] = useState([]);
  const [atkRunning, setAtkRunning] = useState(false);
  const [atkResult, setAtkResult] = useState("");
  const [atkStats, setAtkStats] = useState(null);
  const [atkProgress, setAtkProgress] = useState({ block: 0, byte: 0, total: 0, queries: 0 });
  const stopRef = useRef(false);
  const logRef = useRef(null);

  const genKeyIV = () => {
    setKeyHex(hexEncode(crypto.getRandomValues(new Uint8Array(16))));
    setIvHex(hexEncode(crypto.getRandomValues(new Uint8Array(16))));
  };

  const validate = () => {
    if (!keyHex || keyHex.length !== 32) throw new Error("Key must be 32 hex chars (128-bit)");
    if (!ivHex || ivHex.length !== 32) throw new Error("IV must be 32 hex chars (128-bit)");
  };

  const doEncrypt = useCallback(async () => {
    setErr(""); setBusy(true);
    try {
      validate();
      if (!pt) throw new Error("Enter plaintext");
      const ct = await aesEncrypt(hexDecode(keyHex), hexDecode(ivHex), new TextEncoder().encode(pt));
      setCtHex(hexEncode(ct));
      setDec(""); setAtkLog([]); setAtkResult(""); setAtkStats(null);
    } catch (e) { setErr(e.message); }
    setBusy(false);
  }, [keyHex, ivHex, pt]);

  const doDecrypt = useCallback(async () => {
    setErr(""); setBusy(true);
    try {
      validate();
      if (!ctHex) throw new Error("Enter ciphertext");
      const k = await importKey(hexDecode(keyHex), ["decrypt"]);
      const buf = await crypto.subtle.decrypt({ name: "AES-CBC", iv: hexDecode(ivHex) }, k, hexDecode(ctHex));
      setDec(new TextDecoder().decode(buf));
    } catch (e) { setErr(e.message || "Decryption failed"); }
    setBusy(false);
  }, [keyHex, ivHex, ctHex]);

  // ──────── PADDING ORACLE ATTACK ────────
  const runAttack = useCallback(async () => {
    setErr(""); setAtkLog([]); setAtkResult(""); setAtkStats(null); setAtkRunning(true);
    setAtkProgress({ block: 0, byte: 0, total: 0, queries: 0 });
    stopRef.current = false;

    const log = (msg, type = "info") =>
      setAtkLog(prev => { const n = [...prev, { msg, type }]; return n.length > 500 ? n.slice(-400) : n; });

    try {
      validate();
      if (!ctHex || ctHex.length < 64) throw new Error("Need ciphertext (encrypt something first)");

      const keyBytes = hexDecode(keyHex);
      const ivBytes = hexDecode(ivHex);
      const ctBytes = hexDecode(ctHex);
      const numBlocks = ctBytes.length / BLOCK_SIZE;
      const totalBytes = numBlocks * BLOCK_SIZE;

      const blocks = [new Uint8Array(ivBytes)];
      for (let i = 0; i < numBlocks; i++) blocks.push(ctBytes.slice(i * BLOCK_SIZE, (i + 1) * BLOCK_SIZE));

      log("🔓 PADDING ORACLE ATTACK ON AES-128-CBC", "header");
      log(`Ciphertext: ${numBlocks} block(s) (${numBlocks * 16} bytes) + IV`);
      log("The attacker does NOT know the key — only uses a padding oracle.");
      log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

      let totalQueries = 0;
      const recovered = new Uint8Array(totalBytes);

      for (let bi = 1; bi <= numBlocks; bi++) {
        if (stopRef.current) { log("🛑 Attack stopped by user", "error"); break; }
        log(`\n📦 BLOCK ${bi}/${numBlocks}`, "header");

        const cBlock = blocks[bi];
        const prevBlock = blocks[bi - 1];
        const intermediate = new Uint8Array(BLOCK_SIZE);

        for (let bytePos = BLOCK_SIZE - 1; bytePos >= 0; bytePos--) {
          if (stopRef.current) break;
          const padVal = BLOCK_SIZE - bytePos;
          const tampered = new Uint8Array(prevBlock);

          // Set already-known bytes to produce desired padding
          for (let k = BLOCK_SIZE - 1; k > bytePos; k--) {
            tampered[k] = intermediate[k] ^ padVal;
          }

          let found = false;
          for (let guess = 0; guess < 256; guess++) {
            if (stopRef.current) break;
            tampered[bytePos] = guess;
            totalQueries++;

            const valid = await paddingOracle(keyBytes, tampered, cBlock);

            if (totalQueries % 50 === 0) {
              setAtkProgress({ block: bi, byte: BLOCK_SIZE - bytePos, total: totalBytes, queries: totalQueries });
              await new Promise(r => setTimeout(r, 0));
            }

            if (valid) {
              // Verify it's the right padding byte (not a false positive)
              if (bytePos > 0) {
                const verify = new Uint8Array(tampered);
                verify[bytePos - 1] ^= 1;
                const stillValid = await paddingOracle(keyBytes, verify, cBlock);
                totalQueries++;
                if (!stillValid) continue;
              }

              intermediate[bytePos] = guess ^ padVal;
              const plainByte = intermediate[bytePos] ^ prevBlock[bytePos];
              recovered[(bi - 1) * BLOCK_SIZE + bytePos] = plainByte;

              const ch = plainByte >= 32 && plainByte < 127 ? `'${String.fromCharCode(plainByte)}'` : `0x${plainByte.toString(16).padStart(2, '0')}`;
              log(`  Byte ${BLOCK_SIZE - bytePos}/${BLOCK_SIZE}: guess=0x${guess.toString(16).padStart(2, '0')} → intermediate=0x${intermediate[bytePos].toString(16).padStart(2, '0')} → plaintext=${ch}`, "success");
              found = true;
              break;
            }
          }
          if (!found && !stopRef.current) {
            log(`  ⚠️ Byte ${BLOCK_SIZE - bytePos} not found (shouldn't happen)`, "error");
          }
        }

        const blockPlain = recovered.slice((bi - 1) * BLOCK_SIZE, bi * BLOCK_SIZE);
        const preview = [...blockPlain].map(b => b >= 32 && b < 127 ? String.fromCharCode(b) : '·').join('');
        log(`  ✅ Block ${bi} recovered: "${preview}"`, "success");
      }

      // Strip PKCS7 padding
      const lastByte = recovered[recovered.length - 1];
      const unpadded = (lastByte > 0 && lastByte <= BLOCK_SIZE)
        ? recovered.slice(0, recovered.length - lastByte)
        : recovered;
      const resultText = new TextDecoder().decode(unpadded);

      log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
      log(`🎉 RECOVERED PLAINTEXT: "${resultText}"`, "header");
      log(`Total oracle queries: ${totalQueries}`, "info");

      setAtkResult(resultText);
      setAtkStats({ queries: totalQueries, blocks: numBlocks, bytes: unpadded.length });
      setAtkProgress({ block: numBlocks, byte: BLOCK_SIZE, total: totalBytes, queries: totalQueries });
    } catch (e) { setErr(e.message); }
    setAtkRunning(false);
  }, [keyHex, ivHex, ctHex]);

  const stopAttack = () => { stopRef.current = true; };

  const scrollLog = useCallback(el => {
    if (el) { logRef.current = el; el.scrollTop = el.scrollHeight; }
  }, [atkLog]);

  const pct = atkProgress.total > 0
    ? Math.round(((atkProgress.block - 1) * BLOCK_SIZE + atkProgress.byte) / atkProgress.total * 100)
    : 0;

  return (
    <div style={{ minHeight: "100vh", background: "#000000", color: "#888", fontFamily: "'Segoe UI', system-ui, sans-serif", padding: "20px" }}>
      <div style={{ maxWidth: 660, margin: "0 auto" }}>
        <h1 style={{ textAlign: "center", fontSize: 26, fontWeight: 800, color: "#888", marginBottom: 2 }}>
          AES-128-CBC Cipher
        </h1>
        <p style={{ textAlign: "center", color: "#777", fontSize: 13, marginBottom: 20 }}>Encrypt, Decrypt &amp; Padding Oracle Attack — Real AES via Web Crypto API</p>

        {/* Tabs */}
        <div style={{ display: "flex", borderRadius: 10, overflow: "hidden", border: "1px solid #444", marginBottom: 22 }}>
          <Tab label="Encrypt" icon="🔒" active={mode === "encrypt"} onClick={() => { setMode("encrypt"); setErr(""); }} />
          <Tab label="Decrypt" icon="🔓" active={mode === "decrypt"} onClick={() => { setMode("decrypt"); setErr(""); }} />
          <Tab label="Attack" icon="⚔️" active={mode === "attack"} onClick={() => { setMode("attack"); setErr(""); }} />
        </div>

        {/* Key & IV */}
        <div style={{ display: "flex", gap: 10, marginBottom: 16 }}>
          <div style={{ flex: 1 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
              <Label>Key (128-bit)</Label>
              <button onClick={genKeyIV} style={{ background: "none", border: "1px solid #555", color: "#00d2ff", borderRadius: 6, padding: "2px 8px", fontSize: 11, cursor: "pointer" }}>
                🎲 Random
              </button>
            </div>
            <HexInput value={keyHex} onChange={setKeyHex} placeholder="32 hex chars..." />
          </div>
          <div style={{ flex: 1 }}>
            <Label>IV (128-bit)</Label>
            <HexInput value={ivHex} onChange={setIvHex} placeholder="32 hex chars..." />
          </div>
        </div>

        {/* Encrypt Tab */}
        {mode === "encrypt" && (
          <>
            <Label>Plaintext</Label>
            <Mono value={pt} onChange={e => setPt(e.target.value)} placeholder="Your secret message..." color="#e0e0e0" />
            <div style={{ height: 10 }} />
            <Btn onClick={doEncrypt} disabled={busy}>{busy ? "Encrypting..." : "Encrypt →"}</Btn>
            {ctHex && (
              <div style={{ marginTop: 16 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                  <Label>Ciphertext (hex)</Label>
                  <CopyBtn text={ctHex} />
                </div>
                <div style={{ padding: "10px 12px", borderRadius: 8, background: "#12121f", border: "1px solid #444", fontFamily: "monospace", fontSize: 12, color: "#ffb86c", wordBreak: "break-all", lineHeight: 1.7 }}>
                  {ctHex}
                </div>
              </div>
            )}
          </>
        )}

        {/* Decrypt Tab */}
        {mode === "decrypt" && (
          <>
            <Label>Ciphertext (hex)</Label>
            <Mono value={ctHex} onChange={e => setCtHex(e.target.value.replace(/[^0-9a-fA-F\s]/g, ''))} placeholder="Paste hex ciphertext..." color="#ffb86c" />
            <div style={{ height: 10 }} />
            <Btn onClick={doDecrypt} disabled={busy}>{busy ? "Decrypting..." : "Decrypt →"}</Btn>
            {dec && (
              <div style={{ marginTop: 16 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                  <Label>Decrypted Plaintext</Label>
                  <CopyBtn text={dec} />
                </div>
                <div style={{ padding: "10px 12px", borderRadius: 8, background: "#12121f", border: "1px solid #444", fontFamily: "monospace", fontSize: 14, color: "#7bffb8", lineHeight: 1.7 }}>
                  {dec}
                </div>
              </div>
            )}
          </>
        )}

        {/* Attack Tab */}
        {mode === "attack" && (
          <>
            <div style={{ padding: "12px 14px", borderRadius: 10, background: "rgba(255,85,85,0.08)", border: "1px solid #442", marginBottom: 16, fontSize: 13, color: "#ccc", lineHeight: 1.7 }}>
              <strong style={{ color: "#ff8888" }}>⚔️ Padding Oracle Attack</strong><br />
              Recovers plaintext from AES-128-CBC ciphertext <em>without knowing the key</em>. It exploits the server's padding validation response — the only info needed is whether decryption produced valid PKCS#7 padding.
              <br /><br />
              <strong>Steps:</strong> 1) Encrypt something in the Encrypt tab → 2) Come here → 3) Launch Attack.
              <br />The key is used only by the oracle (simulating a vulnerable server), not by the attacker logic.
            </div>

            {/* Expandable Explanation */}
            <Expander title="📖 How does this attack actually work?" content={
              <div style={{ fontSize: 12.5, color: "#bbb", lineHeight: 1.9 }}>
                <p style={{ margin: "0 0 10px" }}>
                  In CBC decryption, each plaintext block is computed as:
                </p>
                <div style={{ background: "#0d0d1a", borderRadius: 6, padding: "8px 12px", fontFamily: "monospace", fontSize: 13, color: "#999", marginBottom: 10, textAlign: "center" }}>
                  P[i] = AES-Decrypt(C[i]) ⊕ C[i−1]
                </div>
                <p style={{ margin: "0 0 10px" }}>
                  We call <span style={{ color: "#aaa" }}>AES-Decrypt(C[i])</span> the <strong style={{ color: "#aaa" }}>intermediate value I[i]</strong>. The server never reveals it directly — but here's the key insight: <strong style={{ color: "#aaa" }}>we control C[i−1]</strong> because it's just ciphertext we're sending.
                </p>

                <p style={{ margin: "0 0 6px", color: "#aaa", fontWeight: 600 }}>Recovering one byte:</p>
                <p style={{ margin: "0 0 10px" }}>
                  To find the last byte of a block, we send a tampered C'[i−1] trying all 256 values for its last byte. The server decrypts and checks PKCS#7 padding. When guess <span style={{ color: "#aaa" }}>g</span> makes the oracle say "valid," we know:
                </p>
                <div style={{ background: "#0d0d1a", borderRadius: 6, padding: "8px 12px", fontFamily: "monospace", fontSize: 12, color: "#999", marginBottom: 10, lineHeight: 2 }}>
                  I[i][15] ⊕ g = 0x01 &nbsp;→&nbsp; I[i][15] = g ⊕ 0x01<br />
                  P[i][15] = I[i][15] ⊕ C[i−1][15] &nbsp;← the real plaintext byte!
                </div>

                <p style={{ margin: "0 0 6px", color: "#aaa", fontWeight: 600 }}>Why it cascades:</p>
                <p style={{ margin: "0 0 10px" }}>
                  Once we know the last intermediate byte, we set it to produce <span style={{ fontFamily: "monospace", color: "#ffb86c" }}>0x02</span> and brute-force the second-to-last byte. This peels back the block right-to-left, byte by byte.
                </p>

                <p style={{ margin: "0 0 6px", color: "#aaa", fontWeight: 600 }}>Why it's devastating:</p>
                <p style={{ margin: "0 0 10px" }}>
                  Instead of brute-forcing 2¹²⁸ key possibilities, we need at most <strong>256 × 16 = 4,096</strong> queries per block (~128 avg per byte). Exponential → linear.
                </p>

                <p style={{ margin: "0 0 6px", color: "#aaa", fontWeight: 600 }}>The real vulnerability:</p>
                <p style={{ margin: 0 }}>
                  AES itself is fine. The flaw is that <strong>CBC's malleability</strong> (tampering C[i−1] predictably affects P[i]) + a yes/no padding oracle = a side channel. Each "valid" response solves one equation. Authenticated modes like AES-GCM prevent this by rejecting tampered ciphertext before any padding check.
                </p>
              </div>
            } />

            {ctHex ? (
              <div style={{ marginBottom: 12, padding: "8px 12px", borderRadius: 8, background: "#12121f", border: "1px solid #333", fontFamily: "monospace", fontSize: 11, color: "#ffb86c", wordBreak: "break-all" }}>
                <span style={{ color: "#888" }}>Target: </span>{ctHex.slice(0, 64)}{ctHex.length > 64 ? "..." : ""}
                <span style={{ color: "#666" }}> ({ctHex.length / 2} bytes, {ctHex.length / 32} blocks)</span>
              </div>
            ) : (
              <div style={{ color: "#ff8888", fontSize: 13, marginBottom: 12 }}>⚠️ No ciphertext — encrypt something first.</div>
            )}

            <div style={{ display: "flex", gap: 10, marginBottom: 14 }}>
              <Btn onClick={runAttack} disabled={atkRunning || !ctHex} style={{ flex: 2 }}>
                {atkRunning ? "⏳ Attacking..." : "⚔️ Launch Padding Oracle Attack"}
              </Btn>
              {atkRunning && (
                <button onClick={stopAttack} style={{ flex: 1, padding: "12px", border: "1px solid #ff5555", borderRadius: 10, background: "transparent", color: "#ff5555", fontWeight: 700, fontSize: 14, cursor: "pointer" }}>
                  🛑 Stop
                </button>
              )}
            </div>

            {/* Progress */}
            {(atkRunning || atkStats) && (
              <div style={{ marginBottom: 14 }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "#888", marginBottom: 4 }}>
                  <span>Block {atkProgress.block} • Byte {atkProgress.byte}/{BLOCK_SIZE}</span>
                  <span>{atkProgress.queries.toLocaleString()} oracle queries • {pct}%</span>
                </div>
                <div style={{ height: 6, borderRadius: 3, background: "#1a1a2e", overflow: "hidden" }}>
                  <div style={{ height: "100%", width: `${pct}%`, background: "linear-gradient(90deg, #7b2ff7, #00d2ff)", borderRadius: 3, transition: "width 0.3s" }} />
                </div>
              </div>
            )}

            {/* Log */}
            {atkLog.length > 0 && (
              <div ref={scrollLog} style={{
                maxHeight: 320, overflowY: "auto", padding: "10px 12px", borderRadius: 8,
                background: "#0a0a14", border: "1px solid #333", fontFamily: "monospace", fontSize: 11.5, lineHeight: 1.7,
              }}>
                {atkLog.map((l, i) => (
                  <div key={i} style={{
                    color: l.type === "header" ? "#00d2ff" : l.type === "success" ? "#7bffb8" : l.type === "error" ? "#ff5555" : l.type === "divider" ? "#333" : "#999",
                    fontWeight: l.type === "header" ? 700 : 400,
                  }}>{l.msg}</div>
                ))}
              </div>
            )}

            {/* Result */}
            {atkResult && (
              <div style={{ marginTop: 16, padding: "14px 16px", borderRadius: 10, background: "rgba(123, 255, 184, 0.06)", border: "1px solid #2a5a3a" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <span style={{ fontWeight: 700, color: "#7bffb8", fontSize: 14 }}>🎉 Recovered Plaintext</span>
                  <CopyBtn text={atkResult} />
                </div>
                <div style={{ fontFamily: "monospace", fontSize: 16, color: "#fff", padding: "8px 0", wordBreak: "break-all" }}>
                  {atkResult}
                </div>
                {atkStats && (
                  <div style={{ fontSize: 12, color: "#888", marginTop: 8, display: "flex", gap: 20 }}>
                    <span>📊 {atkStats.queries.toLocaleString()} queries</span>
                    <span>📦 {atkStats.blocks} blocks</span>
                    <span>📝 {atkStats.bytes} bytes recovered</span>
                    <span>📈 ~{Math.round(atkStats.queries / atkStats.bytes)} queries/byte</span>
                  </div>
                )}
              </div>
            )}
          </>
        )}

        {/* Error */}
        {err && (
          <div style={{ marginTop: 14, padding: "10px 14px", borderRadius: 8, background: "#2d1525", border: "1px solid #ff5555", color: "#ff8888", fontSize: 13 }}>
            ⚠️ {err}
          </div>
        )}

        {/* Footer */}
        <div style={{ marginTop: 24, padding: "14px 16px", borderRadius: 10, background: "rgba(123,47,247,0.06)", border: "1px solid #2a2a3e", fontSize: 12, color: "#777", lineHeight: 1.8 }}>
          <strong style={{ color: "#aaa" }}>How it works:</strong> AES-128-CBC encrypts each 16-byte block by XORing it with the previous ciphertext block (or IV), then applying AES. PKCS#7 padding fills the last block. The <strong style={{ color: "#ff8888" }}>Padding Oracle Attack</strong> manipulates ciphertext bytes and queries the oracle (valid padding? yes/no) to deduce the intermediate state, then XORs with the original previous block to recover plaintext — one byte at a time, right to left.
        </div>
      </div>
    </div>
  );
}
