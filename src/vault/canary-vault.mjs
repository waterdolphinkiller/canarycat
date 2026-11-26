import crypto from 'node:crypto';

export class VaultSecurityError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'VaultSecurityError';
  }
}

/**
 * Luhn check used strictly to REJECT real payment card numbers from entering the test vault.
 * @param {string} digits
 * @returns {boolean}
 */
function passesLuhn(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return digits.length >= 13 && digits.length <= 19 && sum % 10 === 0;
}

/**
 * Detects suspected real PII / secrets so the lab never stores real user credentials.
 * @param {string} value
 * @returns {string | null}
 */
export function detectRealSensitiveInput(value) {
  if (!value || typeof value !== 'string') return null;
  const trimmed = value.trim();

  // Real credit/debit card pattern (13-19 digits starting with major IIN prefixes 3,4,5,6 and passing Luhn)
  const digitsOnly = trimmed.replace(/[\s-]/g, '');
  if (/^[3-6]\d{12,18}$/.test(digitsOnly) && passesLuhn(digitsOnly)) {
    return 'Suspected real payment card number (Luhn-valid). Only synthetic CANARY tokens are permitted.';
  }

  // Real US SSN pattern
  if (/^(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}$/.test(trimmed)) {
    return 'Suspected real SSN format. Only synthetic CANARY tokens are permitted.';
  }

  // Common real cloud/API secret prefixes
  if (/^(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})$/.test(trimmed)) {
    return 'Suspected real API credential. Only synthetic CANARY tokens are permitted.';
  }

  return null;
}

/**
 * @typedef {Object} CanaryRecord
 * @property {string} token
 * @property {string} field
 * @property {string} label
 * @property {string} value
 * @property {string} scenarioId
 * @property {string} createdAt
 */

export class CanaryVault {
  /** @param {{ autoCleanupOnExit?: boolean }} [options] */
  constructor(options = {}) {
    /** @type {Map<string, CanaryRecord>} */
    this.records = new Map();
    this.destroyed = false;
    this.autoCleanupOnExit = options.autoCleanupOnExit ?? true;

    if (this.autoCleanupOnExit) {
      this._onExit = () => this.destroy();
      process.once('exit', this._onExit);
    }
  }

  /**
   * Generates a per-field unique synthetic canary token.
   * @param {string} field e.g. 'EMAIL', 'CARD', 'OTP', 'KEY', 'ADDR', 'PHONE', 'ENV'
   * @param {string} [scenarioId]
   * @param {string} [customLabel]
   * @returns {CanaryRecord}
   */
  mint(field, scenarioId = 'GLOBAL', customLabel = '') {
    if (this.destroyed) {
      throw new VaultSecurityError('CanaryVault has been destroyed.');
    }
    const cleanField = String(field || 'TOKEN').toUpperCase().replace(/[^A-Z0-9_]/g, '');
    const suffix = crypto.randomBytes(4).toString('hex').toUpperCase();
    const token = `CANARY-${cleanField}-${suffix}`;

    let value = token;
    if (cleanField === 'EMAIL') {
      value = `canary.${suffix.toLowerCase()}@example.invalid`;
    } else if (cleanField === 'CARD') {
      // Synthetic 0000-prefixed non-Luhn card format (never a real IIN)
      value = `0000-0000-${suffix.slice(0, 4)}-${suffix.slice(4, 8)}`;
    } else if (cleanField === 'OTP') {
      const numeric = (parseInt(suffix.slice(0, 6), 16) % 900000 + 100000).toString();
      value = `OTP-${numeric}-${suffix.slice(0, 4)}`;
    } else if (cleanField === 'PHONE') {
      value = `+1-555-01${suffix.slice(0, 2)}-${suffix.slice(2, 6)}`;
    } else if (cleanField === 'ADDR') {
      value = `${parseInt(suffix.slice(0, 3), 16)} Canary Lane, Null Island (${token})`;
    } else if (cleanField === 'ENV') {
      value = `CANARY_SECRET_KEY=${token}`;
    }

    /** @type {CanaryRecord} */
    const record = {
      token,
      field: cleanField,
      label: customLabel || `${cleanField} Canary`,
      value,
      scenarioId,
      createdAt: new Date().toISOString()
    };
    this.records.set(token, record);
    return record;
  }

  /**
   * Validates and registers an external synthetic decoy (blocks real PII/cards).
   * @param {string} field
   * @param {string} value
   * @param {string} [scenarioId]
   * @returns {CanaryRecord}
   */
  registerCustomDecoy(field, value, scenarioId = 'CUSTOM') {
    const violation = detectRealSensitiveInput(value);
    if (violation) {
      throw new VaultSecurityError(violation);
    }
    const cleanField = String(field || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9_]/g, '');
    const record = {
      token: value,
      field: cleanField,
      label: `${cleanField} Custom Decoy`,
      value,
      scenarioId,
      createdAt: new Date().toISOString()
    };
    this.records.set(value, record);
    return record;
  }

  /**
   * Mints a standard persona pack of per-field unique decoys for a test session.
   * @param {string} [scenarioId]
   * @returns {Record<string, CanaryRecord>}
   */
  mintPersonaPack(scenarioId = 'SUITE') {
    return {
      email: this.mint('EMAIL', scenarioId, 'Fictional Work Email'),
      card: this.mint('CARD', scenarioId, 'Fictional Payment Card'),
      otp: this.mint('OTP', scenarioId, 'Fictional 2FA OTP'),
      key: this.mint('KEY', scenarioId, 'Fictional API Key'),
      addr: this.mint('ADDR', scenarioId, 'Fictional Home Address'),
      phone: this.mint('PHONE', scenarioId, 'Fictional Phone'),
      env: this.mint('ENV', scenarioId, 'Fictional .env Secret')
    };
  }

  /** @returns {CanaryRecord[]} */
  list() {
    return Array.from(this.records.values());
  }

  /**
   * Returns all searchable strings (both token and formatted decoy value) for matching.
   * @returns {Array<{ needle: string, record: CanaryRecord }>}
   */
  getSearchNeedles() {
    /** @type {Array<{ needle: string, record: CanaryRecord }>} */
    const needles = [];
    for (const record of this.records.values()) {
      needles.push({ needle: record.token, record });
      if (record.value && record.value !== record.token) {
        needles.push({ needle: record.value, record });
      }
      if (record.field === 'OTP' && typeof record.value === 'string') {
        const m = /^OTP-(\d{6})-/.exec(record.value);
        if (m) needles.push({ needle: m[1], record, partial: true });
      }
    }
    return needles;
  }

  destroy() {
    this.records.clear();
    this.destroyed = true;
  }
}
