/**
 * PromptShield Core — Span-Based Non-Overlapping DLP & Secret Detection Engine
 * Zero external dependencies. Runs identically in MV3 Extension, Web Sandbox, and Node.js tests.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.PromptShieldScanner = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SEVERITY = {
    SECRET: 100,
    PRIVATE_KEY: 100,
    DB_URI: 98,
    SSN: 92,
    CARD: 90,
    IBAN: 88,
    CUSTOM_RULE: 85,
    EMAIL: 75,
    CLIENT_TERM: 70,
    PHONE: 55,
    PRIVATE_IP: 50
  };

  /** Shannon entropy in bits/char */
  function shannonEntropy(str) {
    if (!str || !str.length) return 0;
    const freq = new Map();
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      freq.set(ch, (freq.get(ch) || 0) + 1);
    }
    let ent = 0;
    const len = str.length;
    for (const count of freq.values()) {
      const p = count / len;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  /** Luhn Mod-10 checksum + major card network IIN check */
  function isValidCreditCard(raw) {
    const digits = String(raw).replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(digits)) return false;
    // Reject all-same digit strings like 0000000000000000
    if (/^(\d)\1+$/.test(digits)) return false;
    // Major card network IIN prefix check (Visa 4, MC 51-55 / 2221-2720, Amex 34/37, Discover 6011/65, JCB 35, UnionPay 62)
    const p2 = Number(digits.slice(0, 2));
    const p4 = Number(digits.slice(0, 4));
    const validPrefix =
      digits[0] === '4' ||
      (p2 >= 51 && p2 <= 55) ||
      (p4 >= 2221 && p4 <= 2720) ||
      p2 === 34 || p2 === 37 || p2 === 35 || p2 === 62 || p2 === 65 ||
      p4 === 6011;
    if (!validPrefix) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /** US Social Security Number structural validation (SSA rules) */
  function isValidUS_SSN(raw) {
    const m = String(raw).match(/^(\d{3})-(\d{2})-(\d{4})$/);
    if (!m) return false;
    const area = Number(m[1]);
    const group = Number(m[2]);
    const serial = Number(m[3]);
    if (area === 0 || area === 666 || area >= 900) return false;
    if (group === 0 || serial === 0) return false;
    return true;
  }

  /** ISO 13616 IBAN Mod-97 checksum validation */
  function isValidIBAN(raw) {
    const clean = String(raw).replace(/\s+/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
    const rearranged = clean.slice(4) + clean.slice(0, 4);
    let remainder = 0;
    for (let i = 0; i < rearranged.length; i++) {
      const code = rearranged.charCodeAt(i);
      const val = code >= 65 && code <= 90 ? String(code - 55) : rearranged[i];
      for (let j = 0; j < val.length; j++) {
        remainder = (remainder * 10 + (val.charCodeAt(j) - 48)) % 97;
      }
    }
    return remainder === 1;
  }

  /** Verify 3-part JWT has a valid Base64URL JSON header containing "alg" */
  function isValidJWT(raw) {
    const parts = String(raw).split('.');
    if (parts.length !== 3) return false;
    try {
      let b64 = parts[0].replace(/-/g, '+').replace(/_/g, '/');
      while (b64.length % 4) b64 += '=';
      const jsonStr = typeof atob === 'function'
        ? atob(b64)
        : Buffer.from(b64, 'base64').toString('utf8');
      const hdr = JSON.parse(jsonStr);
      return Boolean(hdr && typeof hdr === 'object' && typeof hdr.alg === 'string');
    } catch (_e) {
      return false;
    }
  }

  const BUILTIN_RULES = [
    {
      id: 'PEM_PRIVATE_KEY',
      category: 'PRIVATE_KEY',
      tokenPrefix: 'PRIVATE_KEY',
      re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{32,8192}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g
    },
    {
      id: 'DB_CONNECTION_URI',
      category: 'DB_URI',
      tokenPrefix: 'DB_URI',
      re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?):\/\/[^\s"'<>`]+/gi
    },
    {
      id: 'ANTHROPIC_KEY',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,140}\b/g
    },
    {
      id: 'OPENAI_KEY',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,160}\b/g
    },
    {
      id: 'GOOGLE_API_KEY',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\bAIza[0-9A-Za-z_-]{35}\b/g
    },
    {
      id: 'AWS_ACCESS_KEY',
      category: 'SECRET',
      tokenPrefix: 'AWS_KEY',
      re: /\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/g
    },
    {
      id: 'GITHUB_TOKEN',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\b(?:gh[pousr]_[A-Za-z0-9]{24,80}|github_pat_[A-Za-z0-9_]{30,120})\b/g
    },
    {
      id: 'STRIPE_SECRET_KEY',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,120}\b/g
    },
    {
      id: 'SLACK_TOKEN',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\bxox[baprs]-[A-Za-z0-9-]{12,120}\b/g
    },
    {
      id: 'HUGGINGFACE_OR_AI_KEY',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\b(?:hf_[A-Za-z0-9]{30,90}|gsk_[A-Za-z0-9]{32,90}|pplx-[A-Za-z0-9]{32,90})\b/g
    },
    {
      id: 'SENDGRID_OR_NPM_PYPI',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\b(?:SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{24,80}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,200})\b/g
    },
    {
      id: 'AGENCY_ECOM_SAAS_TOKENS',
      category: 'SECRET',
      tokenPrefix: 'API_KEY',
      re: /\b(?:shpat_[a-fA-F0-9]{32}|shpca_[a-fA-F0-9]{32}|shpss_[a-fA-F0-9]{32}|sbp_[a-f0-9]{40}|lin_api_[A-Za-z0-9]{32,64}|r8_[A-Za-z0-9]{30,64}|dapi[a-f0-9]{32})\b/g
    },
    {
      id: 'AZURE_STORAGE_ACCOUNT_KEY',
      category: 'SECRET',
      tokenPrefix: 'AZURE_KEY',
      re: /\bAccountKey=([A-Za-z0-9+/]{40,100}={0,2})/g,
      extractSubgroup: 1
    },
    {
      id: 'WEBHOOK_SECRET_URL',
      category: 'SECRET',
      tokenPrefix: 'WEBHOOK',
      re: /https:\/\/(?:hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+|discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{24,120})/gi
    },
    {
      id: 'BEARER_AUTH_HEADER',
      category: 'SECRET',
      tokenPrefix: 'BEARER_TOKEN',
      re: /\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9._~+/-]{20,512})/gi,
      extractSubgroup: 1,
      validate: (val) => shannonEntropy(val) >= 3.5 && !/^(?:your_|example|placeholder|token|null|undefined)/i.test(val)
    },
    {
      id: 'JWT_TOKEN',
      category: 'SECRET',
      tokenPrefix: 'JWT',
      re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      validate: isValidJWT
    },
    {
      id: 'GENERIC_SECRET_ASSIGNMENT',
      category: 'SECRET',
      tokenPrefix: 'SECRET',
      re: /\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|password|passwd|pwd)\s*[:=]\s*["']([A-Za-z0-9/+_=.-]{16,128})["']/gi,
      extractSubgroup: 1,
      validate: (val) => shannonEntropy(val) >= 3.7 && !/^(?:your_|example|placeholder|changeme|xxxx)/i.test(val)
    },
    {
      id: 'CREDIT_CARD_PAN',
      category: 'CARD',
      tokenPrefix: 'CARD',
      re: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,
      validate: isValidCreditCard
    },
    {
      id: 'US_SSN',
      category: 'SSN',
      tokenPrefix: 'SSN',
      re: /\b\d{3}-\d{2}-\d{4}\b/g,
      validate: isValidUS_SSN
    },
    {
      id: 'IBAN_ACCOUNT',
      category: 'IBAN',
      tokenPrefix: 'IBAN',
      re: /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b/g,
      validate: isValidIBAN
    },
    {
      id: 'EMAIL_ADDRESS',
      category: 'EMAIL',
      tokenPrefix: 'EMAIL',
      re: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g
    },
    {
      id: 'PHONE_NUMBER',
      category: 'PHONE',
      tokenPrefix: 'PHONE',
      // Matches structured phones: +1 415-555-0198, (415) 555-0198, 415-555-0198, +86 138 0013 8000 (avoids ISO dates 2026-12-30)
      re: /(?:(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\b\d{3}[\s.-])\d{3,4}[\s.-]\d{4}\b|\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}\b)/g,
      validate: (raw) => {
        const digits = raw.replace(/\D/g, '');
        if (digits.length < 10 || digits.length > 15) return false;
        // Reject YYYY-MM-DD or numeric ranges
        if (/^\d{4}-\d{2}-\d{2}$/.test(raw.trim())) return false;
        return true;
      }
    },
    {
      id: 'PRIVATE_IPV4',
      category: 'PRIVATE_IP',
      tokenPrefix: 'INTERNAL_IP',
      defaultDisabled: true,
      re: /\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
      validate: (ip) => ip.split('.').every((oct) => Number(oct) >= 0 && Number(oct) <= 255)
    }
  ];

  function escapeRegExp(s) {
    return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  /** Build Unicode-safe boundary regex for custom client names & project codenames */
  function buildCustomTermRegex(term) {
    const clean = String(term || '').trim();
    if (!clean) return null;
    const escaped = escapeRegExp(clean);
    const startsAsciiWord = /^[A-Za-z0-9_]/.test(clean);
    const endsAsciiWord = /[A-Za-z0-9_]$/.test(clean);
    const pre = startsAsciiWord ? '(?<![A-Za-z0-9_])' : '';
    const post = endsAsciiWord ? '(?![A-Za-z0-9_])' : '';
    return new RegExp(`${pre}${escaped}${post}`, 'gi');
  }

  /**
   * Collect all candidate spans across built-in rules, custom client terms, and custom regexes,
   * then resolve overlaps via deterministic Longest-Span -> Highest-Severity arbitration.
   */
  function detectSpans(text, policy = {}) {
    const input = String(text || '');
    if (!input) return [];

    const disabledCategories = new Set(policy.disabledCategories || []);
    const enablePrivateIp = Boolean(policy.enablePrivateIp);
    const candidates = [];

    // 1. Built-in deterministic & checksum rules
    for (const rule of BUILTIN_RULES) {
      if (disabledCategories.has(rule.category)) continue;
      if (rule.defaultDisabled && !(rule.category === 'PRIVATE_IP' && enablePrivateIp)) continue;

      const re = new RegExp(rule.re.source, rule.re.flags);
      let m;
      while ((m = re.exec(input)) !== null) {
        if (m[0].length === 0) { re.lastIndex++; continue; }
        let start = m.index;
        let raw = m[0];
        if (rule.extractSubgroup && m[rule.extractSubgroup]) {
          const sub = m[rule.extractSubgroup];
          const subOffset = m[0].lastIndexOf(sub);
          start = m.index + subOffset;
          raw = sub;
        }
        const end = start + raw.length;
        // Skip anything that is already a PromptShield token like [EMAIL_1]
        if (input[start - 1] === '[' && input[end] === ']') continue;
        if (rule.validate && !rule.validate(raw)) continue;

        candidates.push({
          start,
          end,
          raw,
          category: rule.category,
          ruleId: rule.id,
          tokenPrefix: rule.tokenPrefix,
          severity: SEVERITY[rule.category] || 50
        });
      }
    }

    // 2. Custom client terms / project codenames (supports comma, semicolon, and newline delimiters)
    const customTerms = Array.isArray(policy.customTerms)
      ? policy.customTerms
      : String(policy.customTerms || '').split(/[,;\n]+/).map((s) => s.trim()).filter(Boolean);

    if (!disabledCategories.has('CLIENT_TERM')) {
      for (const term of customTerms) {
        if (term.length < 2) continue;
        const re = buildCustomTermRegex(term);
        if (!re) continue;
        let m;
        while ((m = re.exec(input)) !== null) {
          if (!m[0].length) { re.lastIndex++; continue; }
          const start = m.index;
          const end = start + m[0].length;
          // Never re-match inside an existing [TOKEN_1] placeholder
          if (input[start - 1] === '[' && input[end] === ']') continue;
          candidates.push({
            start,
            end,
            raw: m[0],
            category: 'CLIENT_TERM',
            ruleId: 'CUSTOM_CLIENT_TERM',
            tokenPrefix: 'CLIENT',
            severity: SEVERITY.CLIENT_TERM
          });
        }
      }
    }

    // 3. Custom tenant regex rules [{ name, pattern, flags, tokenPrefix }] with ReDoS safety guard
    const customRegexes = Array.isArray(policy.customRegexes) ? policy.customRegexes : [];
    for (const cr of customRegexes) {
      if (!cr || !cr.pattern || String(cr.pattern).length > 400) continue;
      // Reject catastrophic nested quantifiers like (a+)+ or (.*)*
      if (/\([^()]*[+*][^()]*\)[+*{]/.test(String(cr.pattern))) continue;
      try {
        const flags = String(cr.flags || 'g').includes('g') ? String(cr.flags || 'g') : String(cr.flags || '') + 'g';
        const re = new RegExp(cr.pattern, flags);
        let m;
        let guard = 0;
        while ((m = re.exec(input)) !== null && guard < 5000) {
          guard++;
          if (!m[0].length) { re.lastIndex++; continue; }
          if (input[m.index - 1] === '[' && input[m.index + m[0].length] === ']') continue;
          candidates.push({
            start: m.index,
            end: m.index + m[0].length,
            raw: m[0],
            category: 'CUSTOM_RULE',
            ruleId: cr.name || 'CUSTOM_REGEX',
            tokenPrefix: (cr.tokenPrefix || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9_]/g, '') || 'CUSTOM',
            severity: SEVERITY.CUSTOM_RULE
          });
        }
      } catch (_e) {
        // Ignore malformed custom regex rather than crashing protection
      }
    }

    return resolveSpans(candidates);
  }

  /**
   * Non-overlapping interval arbitration:
   * Sort by longest span first, then highest severity, then earliest start.
   * Greedily accept spans that do not overlap any already-accepted higher-priority span,
   * then return accepted spans sorted ascending by document position.
   */
  function resolveSpans(candidates) {
    if (candidates.length <= 1) return candidates.slice();

    const ranked = candidates.slice().sort((a, b) => {
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      if (b.severity !== a.severity) return b.severity - a.severity;
      return a.start - b.start;
    });

    const accepted = [];
    for (const cand of ranked) {
      let overlaps = false;
      for (const acc of accepted) {
        if (cand.start < acc.end && cand.end > acc.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) accepted.push(cand);
    }

    return accepted.sort((a, b) => a.start - b.start);
  }

  /**
   * Scrub text using resolved non-overlapping spans and an ephemeral session vault object.
   * Vault shape: { tokenToRaw: { "[EMAIL_1]": "sarah@acme.com" }, rawToToken: { "EMAIL::sarah@acme.com": "[EMAIL_1]" }, counters: { EMAIL: 1 } }
   */
  function createEmptyVault() {
    return { tokenToRaw: {}, rawToToken: {}, counters: {} };
  }

  function scrubWithVault(text, policy = {}, existingVault = null) {
    const vault = existingVault
      ? {
          tokenToRaw: { ...existingVault.tokenToRaw },
          rawToToken: { ...existingVault.rawToToken },
          counters: { ...existingVault.counters }
        }
      : createEmptyVault();

    const spans = detectSpans(text, policy);
    if (!spans.length) {
      return {
        sanitizedText: String(text || ''),
        spans: [],
        categoryCounts: {},
        totalRedacted: 0,
        hasHighSeveritySecret: false,
        vault
      };
    }

    const categoryCounts = {};
    let hasHighSeveritySecret = false;
    const enrichedSpans = spans.map((sp) => {
      categoryCounts[sp.category] = (categoryCounts[sp.category] || 0) + 1;
      if (sp.severity >= 98) hasHighSeveritySecret = true;

      const normKey = `${sp.tokenPrefix}::${sp.category === 'CLIENT_TERM' || sp.category === 'EMAIL' ? sp.raw.toLowerCase() : sp.raw}`;
      let token = vault.rawToToken[normKey];
      if (!token) {
        const nextIdx = (vault.counters[sp.tokenPrefix] || 0) + 1;
        vault.counters[sp.tokenPrefix] = nextIdx;
        token = `[${sp.tokenPrefix}_${nextIdx}]`;
        vault.rawToToken[normKey] = token;
        vault.tokenToRaw[token] = sp.raw;
      }
      return { ...sp, token };
    });

    // Replace right-to-left so character offsets never shift
    let out = String(text);
    for (let i = enrichedSpans.length - 1; i >= 0; i--) {
      const sp = enrichedSpans[i];
      out = out.slice(0, sp.start) + sp.token + out.slice(sp.end);
    }

    return {
      sanitizedText: out,
      spans: enrichedSpans,
      categoryCounts,
      totalRedacted: enrichedSpans.length,
      hasHighSeveritySecret,
      vault
    };
  }

  /** Restore ephemeral tokens inside AI response text locally */
  function restoreFromVault(text, vault) {
    if (!text || !vault || !vault.tokenToRaw) return { restoredText: String(text || ''), restoredCount: 0 };
    let restoredCount = 0;
    const restoredText = String(text).replace(/\[[A-Z0-9_]+_\d+\]/g, (tok) => {
      if (Object.prototype.hasOwnProperty.call(vault.tokenToRaw, tok)) {
        restoredCount++;
        return vault.tokenToRaw[tok];
      }
      return tok;
    });
    return { restoredText, restoredCount };
  }

  return {
    SEVERITY,
    BUILTIN_RULES,
    shannonEntropy,
    isValidCreditCard,
    isValidUS_SSN,
    isValidIBAN,
    isValidJWT,
    detectSpans,
    resolveSpans,
    createEmptyVault,
    scrubWithVault,
    restoreFromVault
  };
});
