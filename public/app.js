import { locales, fallbackLocale, resolveLocale, translate } from './i18n.js';

const $ = selector => document.querySelector(selector);
let storedLocale;
try { storedLocale = localStorage.getItem('tls-inspector.locale'); } catch { /* Storage may be disabled. */ }
let locale = resolveLocale([storedLocale, ...(navigator.languages || [navigator.language])]);
let result = null;
let selectedCertificate = 0;
let selectedField = 0;
let currentTab = 'general';
let request = null;
let errorCode = null;
let helpTopic = null;
const t = (key, params) => translate(locale, key, params);
const escape = value => String(value ?? '–').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const text = (key, params) => escape(t(key, params));
const date = value => new Intl.DateTimeFormat(locales[locale].format, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));
const commonName = subject => subject.match(/(?:^|\n)CN=(.*)/)?.[1] || subject;
const validationType = cert => ['DV', 'OV', 'EV'].includes(cert.validation.type) ? cert.validation.type : t(cert.validation.type === 'NA' ? 'notApplicable' : 'unknown');
function properties(items) { return `<dl class="properties">${items.map(([key, value]) => `<div class="property"><dt>${text(key)}</dt><dd>${escape(value)}</dd></div>`).join('')}</dl>`; }

function renderState() {
  document.querySelectorAll('[data-requires-result]').forEach(button => { button.disabled = !result; });
  $('#check-button').disabled = Boolean(request);
  $('#check-button').textContent = t(request ? 'checking' : 'check');
  $('#message').hidden = !request && !errorCode;
  $('#message').className = errorCode ? 'message error' : 'message';
  $('#message').textContent = errorCode ? t('failed', { reason: t(`error_${errorCode}`) }) : request ? t('loading') : '';
  $('#status').textContent = request ? t('running') : errorCode ? t('noResults') : result ? t('resultStatus', {
    domain: result.domain, certificates: t('certificateCount', { count: result.certificates.length }),
    time: new Intl.DateTimeFormat(locales[locale].format, { timeStyle: 'medium' }).format(new Date(result.checkedAt))
  }) : t('ready');
}

function applyLocale() {
  document.documentElement.lang = locale;
  document.querySelectorAll('[data-i18n]').forEach(element => { element.textContent = t(element.dataset.i18n); });
  document.querySelectorAll('[data-i18n-aria-label]').forEach(element => { element.setAttribute('aria-label', t(element.dataset.i18nAriaLabel)); });
  $('#language').value = locale;
  if (result) render();
  if (helpTopic) renderHelp();
  renderState();
}
for (const [code, configuration] of Object.entries(locales)) {
  const option = document.createElement('option'); option.value = code; option.lang = code; option.textContent = configuration.label; $('#language').append(option);
}
$('#language').addEventListener('change', event => {
  locale = resolveLocale([event.target.value]);
  try { localStorage.setItem('tls-inspector.locale', locale); } catch { /* Continue without persistence. */ }
  applyLocale();
});

// Native disclosures and buttons keep normal Tab/Enter/Space navigation.
// Do not use ARIA menu roles without implementing their full keyboard model.
function closeMenus() {
  document.querySelectorAll('.menu[open]').forEach(menu => { menu.open = false; });
}
document.querySelectorAll('.menu summary').forEach(summary => {
  summary.addEventListener('click', () => {
    document.querySelectorAll('.menu').forEach(menu => { if (menu !== summary.parentElement) menu.open = false; });
  });
});
document.addEventListener('click', event => { if (!event.target.closest('.menu')) closeMenus(); });
document.addEventListener('focusin', event => { if (!event.target.closest('.menu')) closeMenus(); });
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  const menu = document.querySelector('.menu[open]');
  if (menu) { event.preventDefault(); closeMenus(); menu.querySelector('summary').focus(); }
});

function renderHelp() {
  $('#help-title').textContent = t(helpTopic === 'scope' ? 'helpScope' : 'helpValidation');
  $('#help-content').innerHTML = helpTopic === 'scope'
    ? `<p>${text('scopeDescription')}</p><h2>${text('limits')}</h2><ul class="limitations">${['limitRevocation', 'limitHandshake', 'limitTrust', 'limitNetwork'].map(key => `<li>${text(key)}</li>`).join('')}</ul><p>${text('notice')}</p>`
    : `<dl>${['DV', 'OV', 'EV'].map(type => `<dt>${type}</dt><dd>${text(`validation${type}`)}</dd>`).join('')}</dl><p>${text('validationHelpNote')}</p>`;
}
$('#help-dialog').addEventListener('close', () => { helpTopic = null; });
document.querySelectorAll('[data-action]').forEach(button => {
  button.addEventListener('click', () => {
    closeMenus();
    button.closest('.menu').querySelector('summary').focus();
    const action = button.dataset.action;
    if (action === 'export') exportCertificate();
    else if (action === 'reset') resetInspection();
    else if (['general', 'details', 'chain', 'connection'].includes(action)) switchTab(action, true);
    else {
      helpTopic = action; renderHelp();
      // Return focus to a visible trigger, not the now-hidden popup button.
      $('#help-dialog').showModal();
    }
  });
});

function switchTab(tab, focus = false) {
  currentTab = tab;
  document.querySelectorAll('.tab').forEach(button => {
    const selected = button.dataset.tab === tab;
    button.classList.toggle('active', selected); button.setAttribute('aria-selected', selected); button.tabIndex = selected ? 0 : -1;
    if (selected && focus) button.focus();
  });
  for (const name of ['general', 'details', 'chain', 'connection']) $(`#panel-${name}`).hidden = !result || tab !== name;
  $('#empty').hidden = Boolean(result);
}
document.querySelectorAll('.tab').forEach(button => {
  button.addEventListener('click', () => switchTab(button.dataset.tab));
  button.addEventListener('keydown', event => {
    const names = ['general', 'details', 'chain', 'connection'];
    let index = names.indexOf(currentTab);
    if (event.key === 'ArrowRight') index = (index + 1) % 4;
    else if (event.key === 'ArrowLeft') index = (index + 3) % 4;
    else if (event.key === 'Home') index = 0;
    else if (event.key === 'End') index = 3;
    else return;
    event.preventDefault(); switchTab(names[index], true);
  });
});

function selectCertificate(index) {
  selectedCertificate = index;
  selectedField = 0;
  renderDetails();
  $('#panel-chain').querySelectorAll('[data-certificate]').forEach(button => {
    const selected = Number(button.dataset.certificate) === index;
    button.classList.toggle('active', selected);
    button.setAttribute('aria-pressed', String(selected));
  });
}

function renderCertificateContext() {
  let context = $('#certificate-context');
  if (!context) {
    context = document.createElement('div'); context.id = 'certificate-context'; context.className = 'certificate-context';
    $('#panel-details').prepend(context);
  }
  const cert = result.certificates[selectedCertificate];
  context.innerHTML = `<div class="context-picker"><label for="certificate-select">${text('selectedCertificate')}</label><select id="certificate-select">${result.certificates.map((item, index) => `<option value="${index}"${index === selectedCertificate ? ' selected' : ''}>${index + 1}. ${escape(commonName(item.subject))}</option>`).join('')}</select><p class="context-position">${text(selectedCertificate === 0 ? 'serverCertificate' : cert.ca ? 'ca' : 'issuerCertificate')} · ${text('chainPosition', { position: selectedCertificate + 1, total: result.certificates.length })}</p></div><button type="button" id="context-chain">${text('showChain')}</button>`;
  $('#certificate-select').addEventListener('change', event => {
    selectCertificate(Number(event.target.value));
    $('#certificate-select').focus();
  });
  $('#context-chain').addEventListener('click', () => switchTab('chain', true));
}

function renderDetails() {
  renderCertificateContext();
  const cert = result.certificates[selectedCertificate];
  const fields = [
    ['version', t('fullViewHint')], ['serial', cert.serialNumber], ['signature', cert.signatureAlgorithm || t('unknown')], ['issuer', cert.issuer],
    ['validFrom', date(cert.validFrom)], ['validTo', date(cert.validTo)], ['subject', cert.subject], ['san', cert.subjectAltName || t('none')],
    ['publicKey', `${cert.publicKey.type}\n${JSON.stringify(cert.publicKey.details, null, 2)}`], ['keyUsage', cert.keyUsage.join('\n') || t('none')],
    ['ca', t(cert.ca ? 'yes' : 'no')], ['validation', validationType(cert)], ['policies', cert.validation.policies.join('\n') || t('noPolicies')],
    ['sha256', cert.fingerprint256], ['sha512', cert.fingerprint512], ['sha1', cert.fingerprint], ['pem', cert.pem], ['fullView', cert.text]
  ];
  $('#detail-rows').replaceChildren();
  fields.forEach(([key, value], index) => {
    const row = document.createElement('tr'); const field = document.createElement('td'); const button = document.createElement('button');
    button.textContent = t(key);
    const preview = document.createElement('td'); preview.textContent = value;
    button.addEventListener('click', () => {
      selectedField = index;
      document.querySelectorAll('#detail-rows tr').forEach(other => other.classList.remove('selected'));
      row.classList.add('selected'); $('#detail-value').value = value;
      $('#detail-label').textContent = t(key);
      document.querySelectorAll('#detail-rows button').forEach(other => other.setAttribute('aria-pressed', String(other === button)));
    });
    field.append(button); row.append(field, preview); $('#detail-rows').append(row);
  });
  $('#detail-rows').querySelectorAll('button')[selectedField].click();
}

function render() {
  const cert = result.certificates[0]; const connection = result.connection;
  const good = connection.authorized && connection.hostnameMatches && result.validity.validNow;
  const lifetime = result.validity.daysRemaining < 0
    ? t('daysExpired', { count: Math.abs(result.validity.daysRemaining) })
    : t('daysRemaining', { count: result.validity.daysRemaining });
  const checks = [
    ['hostname', connection.hostnameMatches, connection.hostnameError],
    ['trust', connection.authorized, connection.authorizationError],
    ['temporal', result.validity.validNow, t('expired')]
  ];
  $('#panel-general').innerHTML = `<div class="summary-heading ${good ? '' : 'warning'}"><span class="seal" aria-hidden="true">${good ? '✓' : '!'}</span><div><h2>${text(good ? 'validHeading' : 'invalidHeading')}</h2><p>${escape(result.domain)} · ${escape(connection.protocol)}</p></div></div>
    <div class="overview-grid">
      <article class="info-card"><h3>${text('issuedTo')}</h3><p class="card-value">${escape(commonName(cert.subject))}</p><p class="card-meta">${escape(cert.subject.match(/(?:^|\n)O=(.*)/)?.[1] || result.domain)}</p></article>
      <article class="info-card"><h3>${text('issuedBy')}</h3><p class="card-value">${escape(commonName(cert.issuer))}</p><p class="card-meta">${escape(cert.issuer.match(/(?:^|\n)O=(.*)/)?.[1] || '–')}</p></article>
      <article class="info-card validity-card"><h3>${text('temporal')}</h3><p class="card-value ${result.validity.daysRemaining <= 14 ? 'expiring' : ''}">${escape(lifetime)}</p><dl class="date-range"><div><dt>${text('validFrom')}</dt><dd>${escape(date(cert.validFrom))}</dd></div><div><dt>${text('validTo')}</dt><dd>${escape(date(cert.validTo))}</dd></div></dl></article>
      <article class="info-card"><h3>${text('validation')}</h3><div class="validation-inline"><span class="validation-badge">${escape(validationType(cert))}</span><p>${text(`validation${cert.validation.type}`)}</p></div><p class="card-meta">${cert.validation.evidence ? text('evidence', { oid: cert.validation.evidence }) : text('noEvidence')}</p></article>
    </div><ul class="check-grid">${checks.map(([key, passed, reason]) => `<li class="check-card ${passed ? 'passed' : 'failed'}"><span class="check-symbol" aria-hidden="true">${passed ? '✓' : '!'}</span><div><strong>${text(key)}</strong><span>${passed ? text(key === 'trust' ? 'chainTrusted' : key === 'temporal' ? 'valid' : 'yes') : escape(reason)}</span></div></li>`).join('')}</ul><p class="notice">${text('notice')}</p>`;
  renderDetails();
  $('#panel-chain').innerHTML = `<h2 class="chain-heading">${text('chainHeading')}</h2><ul class="chain-list">${result.certificates.map((item, index) => ({ item, index })).reverse().map(({ item, index }) => `<li><button data-certificate="${index}" class="${index === selectedCertificate ? 'active' : ''}">▤ &nbsp; ${escape(commonName(item.subject))}</button><small>${text(index === 0 ? 'serverCertificate' : item.ca ? 'ca' : 'issuerCertificate')} · ${text('until', { date: date(item.validTo) })}</small></li>`).join('')}</ul><p class="notice">${text('chainNotice')}</p><div id="chain-status">${properties([['chainStatus', connection.authorized ? t('chainTrusted') : connection.authorizationError]])}</div>`;
  $('#panel-chain').querySelectorAll('[data-certificate]').forEach(button => button.addEventListener('click', () => {
    selectCertificate(Number(button.dataset.certificate));
    switchTab('details', true);
  }));
  $('#panel-connection').innerHTML = `<h2 class="connection-heading">${text('connectionHeading')}</h2>${properties([
    ['sni', result.domain], ['address', `${connection.address}:${connection.port}`], ['protocol', connection.protocol],
    ['cipher', connection.cipher.standardName || connection.cipher.name], ['alpn', connection.alpn || t('notNegotiated')],
    ['ephemeral', connection.ephemeralKey ? [connection.ephemeralKey.name || connection.ephemeralKey.type, connection.ephemeralKey.size ? `${connection.ephemeralKey.size} bit` : null].filter(Boolean).join(' · ') : t('none')], ['checkedAt', date(result.checkedAt)]
  ])}`;
  switchTab(currentTab);
}

$('#check-form').addEventListener('submit', async event => {
  event.preventDefault(); request?.abort();
  const controller = new AbortController(); request = controller;
  result = null; errorCode = null; switchTab('general'); renderState();
  try {
    const response = await fetch(`/api/check?domain=${encodeURIComponent($('#domain').value.trim())}`, { signal: controller.signal });
    const data = await response.json();
    if (!response.ok) {
      const code = data.error?.code;
      // Never display untrusted server text or use arbitrary translation keys.
      errorCode = Object.hasOwn(locales[fallbackLocale].messages, `error_${code}`) ? code : 'CHECK_FAILED';
      return;
    }
    result = data; selectedCertificate = 0; selectedField = 0; render();
  } catch (error) { if (error.name !== 'AbortError') errorCode = 'NETWORK'; }
  finally { if (request === controller) { request = null; renderState(); } }
});
function exportCertificate() {
  if (!result) return;
  const url = URL.createObjectURL(new Blob([result.certificates[selectedCertificate].pem], { type: 'application/x-pem-file' }));
  const link = document.createElement('a'); link.href = url; link.download = `${result.domain}-${selectedCertificate + 1}.pem`; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function resetInspection() {
  request?.abort(); request = null; result = null; errorCode = null; selectedCertificate = 0; selectedField = 0;
  $('#domain').value = ''; switchTab('general'); renderState(); $('#domain').focus();
}
$('#download').addEventListener('click', exportCertificate);
$('#reset').addEventListener('click', resetInspection);
applyLocale();
