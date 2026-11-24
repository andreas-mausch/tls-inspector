import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { locales, resolveLocale, translate } from '../public/i18n.js';

test('resolves stored preferences, regional tags, browser languages and fallback', () => {
  assert.equal(resolveLocale(['de', 'en-US']), 'de');
  assert.equal(resolveLocale(['fr', 'en-US', 'de']), 'en');
  assert.equal(resolveLocale(['de_AT']), 'de');
  assert.equal(resolveLocale(['unknown', 'constructor', '__proto__']), 'en');
  assert.equal(resolveLocale([]), 'en');
});
test('locale catalogs have matching keys, plural forms and placeholders', () => {
  const reference = locales.en.messages;
  const placeholders = value => [...value.matchAll(/\{(\w+)\}/g)].map(match => match[1]).sort();
  for (const { messages } of Object.values(locales)) {
    assert.deepEqual(Object.keys(messages).sort(), Object.keys(reference).sort());
    for (const key of Object.keys(reference)) {
      assert.equal(typeof messages[key], typeof reference[key], key);
      const forms = typeof reference[key] === 'object' ? Object.keys(reference[key]) : [null];
      for (const form of forms) {
        const value = form ? messages[key][form] : messages[key];
        assert.ok(value.length, key);
        assert.deepEqual(placeholders(value), placeholders(form ? reference[key][form] : reference[key]), key);
      }
    }
  }
});
test('interpolates literally and selects singular and plural forms', () => {
  assert.equal(translate('en', 'certificateCount', { count: 1 }), '1 certificate');
  assert.equal(translate('en', 'certificateCount', { count: 2 }), '2 certificates');
  assert.equal(translate('de', 'daysRemaining', { count: 1 }), '1 Tag verbleibend');
  assert.equal(translate('de', 'daysRemaining', { count: -3 }), '-3 Tage verbleibend');
  assert.equal(translate('en', 'failed', { reason: '$& <script>' }), 'Inspection failed: $& <script>');
  assert.equal(translate('xx', 'ready'), 'Ready');
  assert.equal(translate('en', 'missingKey'), 'missingKey');
});
test('all declarative HTML translation keys exist', async () => {
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  for (const match of html.matchAll(/data-i18n(?:-aria-label)?="([^"]+)"/g)) assert.ok(Object.hasOwn(locales.en.messages, match[1]), match[1]);
});
