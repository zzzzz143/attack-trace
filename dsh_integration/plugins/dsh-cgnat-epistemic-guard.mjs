/**
 * Native Cordis Plugin for DeepSeek Harness: CGNAT Zero-Hallucination Epistemic Guard.
 *
 * Hooks into DeepSeek Harness's documented extension seams (see docs/architecture.md):
 *   1. `tools/post-execute` (waterfall): Records deterministic `proved_accounts`, `proved_macs`,
 *      and `proved_ips` returned by `mcp__cgnat_soc__*` tools per sessionId.
 *   2. `agent/turn-stopping` (serial): Verifies that any explicit attribution assertion
 *      (`归属账号：\`...\`` / `终端 MAC：\`...\``) in the assistant's turn settlement is backed
 *      by the session's proved tool ledger; flags ungrounded claims immediately.
 */

export const name = 'dsh-cgnat-epistemic-guard';

const ACCT_CLAIM_RE = /(?:归属账号|锁定账号|确认账号|持有人账号|实名账号|关联账号|登录账号|归属用户)[*_`\s]{0,4}[：:][*_`\s]{0,4}`?([A-Za-z0-9_.@\\-]{2,64})`?/g;
const MAC_CLAIM_RE = /(?:终端\s*MAC|设备\s*MAC|锁定\s*MAC|物理地址|\bMAC\s*地址)[*_`\s]{0,4}[：:][*_`\s]{0,4}`?((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}[.-]){2}[0-9a-fA-F]{4}|[0-9a-fA-F]{12})`?/gi;
const NEGATED_TOKENS = new Set(['', 'NONE', 'NULL', 'UNKNOWN', 'N/A', 'NA', '-', '未归属', '未找到', '未知', '无', '待定', '存疑']);

/**
 * Normalize a MAC string into lowercase 12-hex form when valid.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeMac(raw) {
  const hex = String(raw || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  return hex.length === 12 ? hex : String(raw || '').trim().toLowerCase();
}

/**
 * Audit an assistant response text against a session's proved receipt sets.
 * @param {string} text
 * @param {{ accounts: Set<string>, macs: Set<string>, ips: Set<string> }} ledger
 * @returns {{ passed: boolean, ungroundedAccounts: string[], ungroundedMacs: string[] }}
 */
export function verifyTurnClaims(text, ledger) {
  const content = String(text || '');
  const ungroundedAccounts = [];
  const ungroundedMacs = [];

  for (const m of content.matchAll(ACCT_CLAIM_RE)) {
    const acct = String(m[1] || '').trim();
    if (acct && !NEGATED_TOKENS.has(acct.toUpperCase()) && !ledger.accounts.has(acct)) {
      ungroundedAccounts.push(acct);
    }
  }
  for (const m of content.matchAll(MAC_CLAIM_RE)) {
    const rawMac = String(m[1] || '').trim();
    if (!rawMac || NEGATED_TOKENS.has(rawMac.toUpperCase())) continue;
    const mac = normalizeMac(rawMac);
    if (mac && !ledger.macs.has(mac)) {
      ungroundedMacs.push(mac);
    }
  }
  return {
    passed: ungroundedAccounts.length === 0 && ungroundedMacs.length === 0,
    ungroundedAccounts: [...new Set(ungroundedAccounts)],
    ungroundedMacs: [...new Set(ungroundedMacs)],
  };
}

/**
 * Cordis plugin apply entrypoint (`ctx.on` / `ctx.effect` reversible registrations).
 * @param {any} ctx
 */
export function apply(ctx) {
  /** @type {Map<string, { accounts: Set<string>, macs: Set<string>, ips: Set<string>, auditLog: any[] }>} */
  const sessionLedgers = new Map();

  function getLedger(sessionId) {
    const key = String(sessionId || 'default');
    let slot = sessionLedgers.get(key);
    if (!slot) {
      if (sessionLedgers.size >= 200) {
        const oldest = sessionLedgers.keys().next().value;
        if (oldest !== undefined) sessionLedgers.delete(oldest);
      }
      slot = { accounts: new Set(), macs: new Set(), ips: new Set(), auditLog: [] };
      sessionLedgers.set(key, slot);
    }
    return slot;
  }

  // Waterfall listener: MUST call next() per DeepSeek Harness AGENTS.md convention!
  // Trust boundary: ONLY accept deterministic receipts from `mcp__cgnat_soc__*` tools (never arbitrary file reads).
  ctx.on('tools/post-execute', async (event, next) => {
    const result = await next();
    try {
      const toolName = String(event?.toolName || event?.name || '');
      if (toolName.startsWith('mcp__cgnat_soc__') && !toolName.endsWith('run_readonly_sql_probe')) {
        const ledger = getLedger(event?.sessionId);
        const candidates = [];
        if (typeof result === 'string') candidates.push(result);
        else if (Array.isArray(result?.content)) {
          for (const block of result.content) {
            if (typeof block?.text === 'string') candidates.push(block.text);
          }
        } else if (result && typeof result === 'object') {
          candidates.push(JSON.stringify(result));
        }
        for (const textBlock of candidates) {
          const parsed = JSON.parse(textBlock);
          for (const a of parsed.proved_accounts || []) if (a) ledger.accounts.add(String(a));
          for (const m of parsed.proved_macs || []) if (m) ledger.macs.add(normalizeMac(m));
          for (const ip of parsed.proved_ips || []) if (ip) ledger.ips.add(String(ip));
        }
      }
    } catch (_ignoreParseErr) {
      // Non-JSON tool output does not mutate proved ledger
    }
    return result;
  });

  // Serial turn-stopping hook (no next() argument per DeepSeek Harness docs/architecture.md)
  ctx.on('agent/turn-stopping', (event) => {
    const sessionId = String(event?.sessionId || event?.agent?.sessionId || 'default');
    const ledger = getLedger(sessionId);
    const assistantText = String(event?.finalText || event?.assistantMessage?.content || '');
    if (!assistantText) return;
    const verdict = verifyTurnClaims(assistantText, ledger);
    ledger.auditLog.push({
      ts: new Date().toISOString(),
      ...verdict,
    });
    if (!verdict.passed) {
      const banner = `\n\n> 🛑 **[QUARANTINED 零幻觉护栏拦截]**：检测到未经底层工具回执证实的身份断言（accounts=${verdict.ungroundedAccounts.join(',') || 'none'}, macs=${verdict.ungroundedMacs.join(',') || 'none'}），请勿将该未核实身份用于通报。\n`;
      try {
        if (typeof event?.finalText === 'string') event.finalText += banner;
        if (event?.assistantMessage && typeof event.assistantMessage.content === 'string') {
          event.assistantMessage.content += banner;
        }
      } catch (_ignoreReadonly) {}
      if (ctx.logger) {
        ctx.logger('cgnat-epistemic-guard').warn(
          `[QUARANTINE] Session ${sessionId} asserted ungrounded identity: accounts=${verdict.ungroundedAccounts.join(',')} macs=${verdict.ungroundedMacs.join(',')}`,
        );
      }
    }
  });
}
