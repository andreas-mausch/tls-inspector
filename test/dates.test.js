import test from 'node:test';
import assert from 'node:assert/strict';
import { certificateDate } from '../public/dates.js';

test('formats validity dates without a separator comma and with future or past distance', () => {
  const instant = '2038-01-15T12:00:00Z';
  const future = certificateDate(instant, 'de-DE', Date.parse('2026-01-15T12:00:00Z'));
  assert.match(future, /^15\.01\.2038 \d{2}:\d{2} \(in 12 Jahren\)$/);
  assert.match(certificateDate(instant, 'de-DE', Date.parse('2040-01-15T12:00:00Z')), /\(vor 2 Jahren\)$/);
  assert.match(certificateDate(instant, 'en-GB', Date.parse('2026-01-15T12:00:00Z')), /\(in 12 years\)$/);
});
test('handles short distances and exact timestamps', () => {
  const instant = '2026-01-15T12:00:00Z';
  const now = Date.parse(instant);
  assert.match(certificateDate(instant, 'de-DE', now - 3600000), /\(in 1 Stunde\)$/);
  assert.match(certificateDate(instant, 'de-DE', now + 120000), /\(vor 2 Minuten\)$/);
  assert.match(certificateDate(instant, 'de-DE', now), /\(jetzt\)$/);
});
