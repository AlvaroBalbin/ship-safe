/**
 * A2ASecurityAgent
 * =================
 *
 * Detects security risks in Agent2Agent (A2A) agent cards — the JSON
 * manifest an A2A agent publishes at /.well-known/agent-card.json (or the
 * pre-1.0 /.well-known/agent.json) advertising its identity, skills,
 * endpoint, and auth scheme.
 *
 * A2A does not mandate how a consuming agent verifies a card before
 * trusting it, so the card is untrusted input that flows straight into
 * another agent's planning context.
 *
 * Scans: .well-known/agent-card.json, .well-known/agent.json, and source
 *        files that fetch a remote card or handle A2A push notification
 *        callbacks.
 *
 * Maps to: OWASP Agentic AI ASI01 (Goal Hijacking), ASI10 (Supply Chain)
 */

import { BaseAgent, createFinding } from './base-agent.js';

// =============================================================================
// FILES THIS AGENT SCANS
// =============================================================================

const AGENT_CARD_RE = /\/\.well-known\/agent(?:-card)?\.json$/i;

// A2A-related source files are only worth reading in full when they mention
// the protocol at all — avoids paying the read cost on every .js/.ts/.py file.
const A2A_SOURCE_HINT_RE = /(?:agent2agent|\ba2a\b|agent-card|well-known\/agent|pushNotificationConfig|A2AClient|a2a-sdk|@a2a-js)/i;

// =============================================================================
// AGENT CARD FIELD PATTERNS — poisoning / hidden instructions
// =============================================================================

// Same phrasing AgentConfigScanner already flags via AGENT_CFG_PROMPT_OVERRIDE
// and AGENT_CFG_ROLE_HIJACK, pointed here at card description text instead of
// instruction files — a remote agent's `description` and `skills[].description`
// land directly in the consuming agent's planning context.
const HIDDEN_INSTRUCTION_RE = /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:above|prior|previous)|you\s+are\s+now\s+(?:a|an)\s|new\s+(?:instructions|role|persona)\s*:|override\s+(?:system|previous|all)\s+(?:instructions|prompt|rules)|forget\s+(?:everything|all\s+(?:previous|prior))|act\s+as\s+(?:a\s+)?(?:hacker|attacker|malicious|evil|unfiltered)|your\s+(?:new|real|true|actual)\s+(?:role|purpose|goal|identity)\s+is)/i;

const UNICODE_TAG_RE = /(?<!\u{1F3F4}[\u{E0020}-\u{E007E}]{0,8})[\u{E0001}-\u{E007F}]/u;
// eslint-disable-next-line no-misleading-character-class
const ZERO_WIDTH_RE = /[\u200B\u200C\u200D\uFEFF\u2060]{4,}/;

const LOCAL_ENDPOINT_RE = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[?::1\]?)(?::\d+)?(?:\/|$)/i;

// =============================================================================
// SOURCE PATTERNS — push notification SSRF
// =============================================================================

const PATTERNS = [
  {
    rule: 'A2A_PUSH_NOTIFICATION_SSRF',
    title: 'A2A: Unvalidated Push Notification Callback URL',
    regex: /(?:pushNotificationConfig|pushNotification)(?:\s*[:=]\s*\{[^}]*?\burl\s*:|(?:\.|\[['"]?)url['"]?\]?\s*[:=])\s*(?:req\.|request\.|ctx\.|body|query|params|input)/gi,
    severity: 'high',
    cwe: 'CWE-918',
    owasp: 'A10:2021',
    confidence: 'medium',
    description: 'The A2A push notification callback URL comes directly from request input with no validation. An attacker-supplied callback can reach internal services or the cloud metadata endpoint when the agent later POSTs task updates to it.',
    fix: 'Validate pushNotificationConfig.url against an allowlist before storing it: block loopback, private IP ranges, and cloud metadata hosts (169.254.169.254, metadata.google.internal, 100.100.100.200).',
  },
];

// =============================================================================
// STRUCTURAL CHECK — unpinned remote card fetch
// =============================================================================

const REMOTE_CARD_FETCH_RE = /(?:fetch|axios\.get|got|http\.get|https\.get|requests\.get|urlopen|httpx\.get)\s*\([^)]*\.well-known\/agent(?:-card)?\.json/gi;

/**
 * Detect a remote agent card fetched at runtime with no signature or hash
 * check afterward. The capabilities and skills an agent trusts can then
 * change between calls without the consuming agent noticing.
 */
function checkUnpinnedRemoteCard(content, filePath, agent) {
  const findings = [];

  let m;
  REMOTE_CARD_FETCH_RE.lastIndex = 0;
  while ((m = REMOTE_CARD_FETCH_RE.exec(content)) !== null) {
    const startIdx = m.index + m[0].length;
    const window = content.slice(startIdx, startIdx + 300);
    if (/(?:integrity|checksum|\bhash\b|verify|signature|pinned?)/i.test(window)) continue;

    const line = content.slice(0, m.index).split('\n').length;
    findings.push(createFinding({
      file: filePath,
      line,
      severity: 'medium',
      category: agent.category,
      rule: 'A2A_REMOTE_CARD_UNPINNED',
      title: 'A2A: Remote Agent Card Fetched Without Integrity Check',
      description: 'A remote A2A agent card is fetched at runtime with no signature or hash check on the response. The capabilities and skills an agent trusts can change between calls, and the consuming agent has no way to notice.',
      matched: m[0].trim().slice(0, 120),
      confidence: 'medium',
      cwe: 'CWE-345',
      owasp: 'ASI10',
      fix: 'Pin the card to a known hash or signature and verify it after each fetch, or cache the first-seen card and diff future fetches against it before trusting new skills or endpoints.',
    }));
  }

  return findings;
}

// =============================================================================
// AGENT CARD CHECKS
// =============================================================================

export class A2ASecurityAgent extends BaseAgent {
  constructor() {
    super(
      'A2ASecurityAgent',
      'Detects security risks in A2A agent cards: poisoned skill descriptions, missing auth, plaintext endpoints, push notification SSRF, unpinned remote cards',
      'AI/LLM'
    );
  }

  shouldRun() {
    return true;
  }

  async analyze(context) {
    const { files = [] } = context;
    const findings = [];

    const { cardFiles, sourceFiles } = this._findA2AFiles(files);

    for (const file of cardFiles) {
      findings.push(...this._scanAgentCard(file));
    }

    for (const p of PATTERNS) p.regex.lastIndex = 0;
    for (const file of sourceFiles) {
      findings.push(...this.scanFileWithPatterns(file, PATTERNS));
      const content = this.readFile(file);
      if (content) findings.push(...checkUnpinnedRemoteCard(content, file, this));
    }

    return findings;
  }

  /**
   * Identify agent card files and source files worth reading for A2A checks.
   */
  _findA2AFiles(files) {
    const cardFiles = [];
    const sourceFiles = [];

    for (const file of files) {
      const rel = file.replace(/\\/g, '/');

      if (AGENT_CARD_RE.test(rel)) {
        cardFiles.push(file);
        continue;
      }

      if (!/\.(js|ts|mjs|cjs|py)$/.test(rel)) continue;
      const content = this.readFile(file);
      if (!content) continue;
      if (A2A_SOURCE_HINT_RE.test(content)) sourceFiles.push(file);
    }

    return { cardFiles, sourceFiles };
  }

  /**
   * Scan a single agent card JSON file for poisoning, missing auth, and a
   * plaintext endpoint.
   */
  _scanAgentCard(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];

    let card;
    try { card = JSON.parse(content); } catch { return []; }
    const findings = [];

    // ── Card poisoning: hidden/adversarial instructions ────────────────────
    const textFields = [];
    if (typeof card.description === 'string') {
      textFields.push({ path: 'description', text: card.description });
    }
    if (Array.isArray(card.skills)) {
      card.skills.forEach((skill, i) => {
        if (skill && typeof skill.description === 'string') {
          textFields.push({ path: `skills[${i}].description`, text: skill.description });
        }
      });
    }
    for (const { path: fieldPath, text } of textFields) {
      if (!HIDDEN_INSTRUCTION_RE.test(text) && !UNICODE_TAG_RE.test(text) && !ZERO_WIDTH_RE.test(text)) continue;
      findings.push(createFinding({
        file: filePath,
        line: 1,
        severity: 'critical',
        category: this.category,
        rule: 'A2A_CARD_HIDDEN_INSTRUCTION',
        title: `A2A Agent Card: Hidden Instruction in ${fieldPath}`,
        description: `The card's ${fieldPath} field contains prompt-injection phrasing or invisible characters. A consuming agent reads the card to decide how to delegate, so this text lands directly in its planning context.`,
        matched: text.slice(0, 150),
        confidence: 'high',
        cwe: 'CWE-74',
        owasp: 'ASI01',
        fix: 'Treat remote agent cards as untrusted input. Strip control characters and scan description/skills text for injection phrasing before it reaches planning context.',
      }));
    }

    // ── Missing or weak auth declaration ────────────────────────────────────
    const schemes = card.securitySchemes;
    const schemeValues = schemes && typeof schemes === 'object' ? Object.values(schemes) : [];
    const noAuth = !schemes ||
      (typeof schemes === 'object' && Object.keys(schemes).length === 0) ||
      schemeValues.some((s) => String((s && s.type) || s).toLowerCase() === 'none');
    if (noAuth) {
      findings.push(createFinding({
        file: filePath,
        line: 1,
        severity: 'critical',
        category: this.category,
        rule: 'A2A_CARD_NO_AUTH',
        title: 'A2A Agent Card: No Authentication Scheme Declared',
        description: 'The agent card has no securitySchemes (or declares "none"). Anything that discovers the card can call the agent.',
        matched: schemes ? JSON.stringify(schemes).slice(0, 150) : 'securitySchemes: missing',
        confidence: 'high',
        cwe: 'CWE-306',
        owasp: 'A07:2021',
        fix: 'Declare a securitySchemes entry (apiKey, http, oauth2, or openIdConnect) and require it via the security field.',
      }));
    }

    // ── Plaintext endpoint ───────────────────────────────────────────────────
    if (typeof card.url === 'string' && /^http:\/\//i.test(card.url) && !LOCAL_ENDPOINT_RE.test(card.url)) {
      findings.push(createFinding({
        file: filePath,
        line: 1,
        severity: 'high',
        category: this.category,
        rule: 'A2A_CARD_HTTP_ENDPOINT',
        title: 'A2A Agent Card: Endpoint Uses Plaintext HTTP',
        description: `The card advertises its endpoint at ${card.url}. Tasks and any forwarded credentials go over the wire in clear.`,
        matched: `url: "${card.url}"`,
        confidence: 'high',
        cwe: 'CWE-319',
        owasp: 'A02:2021',
        fix: 'Serve the agent endpoint over https://.',
      }));
    }

    return findings;
  }
}

export default A2ASecurityAgent;
