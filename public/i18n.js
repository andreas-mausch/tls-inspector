import de from './locales/de.js';
import en from './locales/en.js';

// Register additional locales here. English is the fallback for missing keys.
export const locales = {
  de: { label: 'Deutsch', format: 'de-DE', messages: de },
  en: { label: 'English', format: 'en-GB', messages: en }
};
export const fallbackLocale = 'en';
export function resolveLocale(preferences = []) {
  for (const preference of preferences) {
    if (typeof preference !== 'string') continue;
    const normalized = preference.toLowerCase().replaceAll('_', '-');
    if (Object.hasOwn(locales, normalized)) return normalized;
    const base = normalized.split('-')[0];
    if (Object.hasOwn(locales, base)) return base;
  }
  return fallbackLocale;
}
export function translate(locale, key, params = {}) {
  let message = locales[locale]?.messages[key] ?? locales[fallbackLocale].messages[key] ?? key;
  if (typeof message === 'object') {
    const category = new Intl.PluralRules(locales[locale]?.format || fallbackLocale).select(params.count);
    message = message[category] ?? message.other;
  }
  return message.replace(/\{(\w+)\}/g, (match, name) => Object.hasOwn(params, name) ? String(params[name]) : match);
}
