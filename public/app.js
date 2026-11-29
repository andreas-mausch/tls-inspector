import { locales, fallbackLocale, resolveLocale, translate } from './i18n.js';
import { domainFromPastedUrl } from './input.js';
import { certificateDate } from './dates.js';
import { keyExchangeProperties, keyExchangeDescription } from './key-exchange.js';
import { cipherProperties } from './cipher.js';
import { serverChainPem } from './export.js';
import { outsideValidatedPath } from './validation-path.js';

const $ = selector => document.querySelector(selector);
$('#domain').addEventListener('paste', event => {
  const domain = domainFromPastedUrl(event.clipboardData?.getData('text/plain'));
  if (!domain) return;
  event.preventDefault();
  $('#domain').value = domain;
  $('#domain').dispatchEvent(new Event('input', { bubbles: true }));
});
let storedLocale;
try { storedLocale = localStorage.getItem('tls-inspector.locale'); } catch { /* Storage may be disabled. */ }
let locale = resolveLocale([storedLocale, ...(navigator.languages || [navigator.language])]);
let result = null;
let selectedCertificate = 0;
const defaultSections = () => new Set(window.matchMedia('(min-width: 641px)').matches ? ['identity'] : []);
let expandedSections = defaultSections();
let currentTab = 'general';
let request = null;
let errorCode = null;
let durationMs = null;
let helpTopic = null;
const t = (key, params) => translate(locale, key, params);
const escape = value => String(value ?? '–').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const text = (key, params) => escape(t(key, params));
const date = value => certificateDate(value, locales[locale].format, result ? Date.parse(result.checkedAt) : Date.now(), value !== result?.checkedAt);
const commonName = subject => subject.match(/(?:^|\n)CN=(.*)/)?.[1] || subject;
const validationType = cert => ['DV', 'OV', 'EV'].includes(cert.validation.type) ? cert.validation.type : t(cert.validation.type === 'NA' ? 'notApplicable' : 'unknown');
function validationPresentation(type) {
  const supported = ['DV', 'OV', 'EV', 'UNKNOWN', 'NA'].includes(type) ? type : 'UNKNOWN';
  const label = validationType({ validation: { type: supported } });
  return `<div class="validation-inline"><span class="validation-badge" data-validation="${supported}">${escape(label)}</span><p>${text(`validation${supported}`)}</p></div>`;
}
function properties(items) { return `<dl class="properties">${items.map(([key, value]) => `<div class="property"><dt>${text(key)}</dt><dd>${escape(key === 'validTo' ? value.replace(/ \(/, '\n(') : value)}</dd></div>`).join('')}</dl>`; }

function renderState() {
  $('.window').classList.toggle('has-result', Boolean(result));
  document.querySelectorAll('[data-requires-result]').forEach(button => { button.disabled = !result || button.dataset.action === 'export' && !result.certificates.length || button.dataset.action === 'export-chain' && !result.certificates.some(cert => cert.source === 'server'); });
  $('#check-button').disabled = Boolean(request);
  $('#check-button').textContent = t(request ? 'checking' : 'check');
  $('#message').hidden = !request && !errorCode;
  $('#message').className = errorCode ? 'message error' : 'message';
  $('#message').textContent = errorCode ? t('failed', { reason: t(`error_${errorCode}`) }) : request ? t('loading') : '';
  $('#status').textContent = request ? t('running') : errorCode ? t('noResults') : result ? t('resultStatus', {
    domain: result.domain, certificates: t('certificateCount', { count: result.certificates.length }),
    time: new Intl.DateTimeFormat(locales[locale].format, { timeStyle: 'medium' }).format(new Date(result.checkedAt))
  }) : t('ready');
  if (!request && durationMs !== null) $('#status').textContent += ` · ${t('inspectionDuration', { milliseconds: new Intl.NumberFormat(locales[locale].format, { maximumFractionDigits: 0 }).format(durationMs) })}`;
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
    : `<div class="validation-examples">${['DV', 'OV', 'EV'].map(type => validationPresentation(type)).join('')}</div><p>${text('validationHelpNote')}</p>`;
}
$('#help-dialog').addEventListener('close', () => { helpTopic = null; });
document.querySelectorAll('[data-action]').forEach(button => {
  button.addEventListener('click', () => {
    closeMenus();
    button.closest('.menu').querySelector('summary').focus();
    const action = button.dataset.action;
    if (action === 'export') exportCertificate();
    else if (action === 'export-chain') exportServerChain();
    else if (action === 'reset') resetInspection();
    else if (['general', 'chain', 'connection'].includes(action)) switchTab(action, true);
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
  for (const name of ['general', 'chain', 'connection']) $(`#panel-${name}`).hidden = !result || tab !== name;
  $('#empty').hidden = Boolean(result);
}
document.querySelectorAll('.tab').forEach(button => {
  button.addEventListener('click', () => switchTab(button.dataset.tab));
  button.addEventListener('keydown', event => {
    const names = ['general', 'chain', 'connection'];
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
  renderDetails();
  $('#panel-chain').querySelectorAll('[data-certificate]').forEach(button => {
    const selected = Number(button.dataset.certificate) === index;
    button.classList.toggle('active', selected);
    button.setAttribute('aria-pressed', String(selected));
  });
  const picker = $('#chain-picker');
  if (picker) {
    picker.value = String(index);
    const cert = result.certificates[index];
    $('#chain-picker-note').innerHTML = `${outsideValidatedPath(cert, result) ? `<span class="validation-path-note">${text('outsideValidatedPath')}</span>` : ''}${cert.source ? `<span class="certificate-source">${text(cert.source === 'local' && cert.selfSigned ? 'localTrustAnchor' : cert.source === 'local' ? 'chainSourceLocal' : 'chainSourceTLS')}</span>` : ''}${cert.issues?.length ? `<span class="certificate-issue-label">${cert.issues.map(code => escape(issueText(code))).join(' · ')}</span>` : ''}`;
  }
}

function certificateRole(cert, index) {
  return t(certificateRoleKey(cert, index));
}
function certificateRoleKey(cert, index) {
  return index === 0 ? 'serverCertificate' : cert.ca && cert.selfSigned ? 'rootCertificate' : cert.ca && cert.intermediate ? 'intermediateCertificate' : cert.ca ? 'ca' : 'issuerCertificate';
}
function roleBadge(cert, index) {
  return `<span class="certificate-role-badge" data-role="${certificateRoleKey(cert, index)}">${escape(certificateRole(cert, index))}</span>`;
}
function issueText(code) {
  return Object.hasOwn(locales[fallbackLocale].messages, `issue_${code}`) ? t(`issue_${code}`) : t('issue_CHAIN_TRUST');
}
function trustReason() {
  const authorization = result.diagnostics?.authorization;
  return authorization ? issueText(authorization.code) : result.connection.authorizationError;
}
function certificateProblemPanel(cert, index) {
  const issues = cert.issues || [];
  if (!issues.length) return result.connection.authorized ? '' : `<p class="certificate-neutral-note">${text('noCertificateIssues')}</p>`;
  const technicalCode = result.diagnostics?.authorization?.certificateIndexes.includes(index) ? result.diagnostics.authorization.technicalCode : null;
  return `<section class="certificate-problems"><h3>${text('certificateProblems')}</h3><ul>${issues.map(code => `<li><strong>${escape(issueText(code))}</strong><p>${text(`issueDetail_${code}`)}</p></li>`).join('')}</ul>${technicalCode ? `<p class="technical-note">${text('technicalError')}: <code>${escape(technicalCode)}</code></p>` : ''}</section>`;
}
function affectedCertificateSummary() {
  const affected = result.certificates.flatMap((cert, index) => cert.issues?.length ? [{ cert, index }] : []);
  const unassigned = result.diagnostics?.authorization?.code === 'CHAIN_TRUST';
  if (!affected.length && !unassigned) return '';
  return `<section class="affected-certificates">${affected.length ? `<h3>${text('affectedCertificates')}</h3><ul>${affected.map(({ cert, index }) => `<li><button type="button" data-open-problem="${index}"><strong>${escape(commonName(cert.subject))}</strong><span>${escape(certificateRole(cert, index))} · ${cert.issues.map(code => escape(issueText(code))).join(' · ')}</span></button></li>`).join('')}</ul>` : ''}${unassigned ? `<p>${text('unassignedTrust')}</p>` : ''}</section>`;
}
function dataRows(items) {
  return `<dl class="data-rows">${items.map(([key, value, technical = false]) => `<div><dt>${text(key)}</dt><dd${technical ? ' class="technical"' : ''}>${escape(value)}</dd></div>`).join('')}</dl>`;
}
function detailSection(id, title, hint, content) {
  return `<details class="detail-section" data-section="${id}"${expandedSections.has(id) ? ' open' : ''}><summary><span><strong>${text(title)}</strong><small>${text(hint)}</small></span><span class="disclosure-arrow" aria-hidden="true">+</span></summary><div class="section-content">${content}</div></details>`;
}
function publicKeyLabel(cert) {
  const key = cert.publicKey;
  return [key.type?.toUpperCase(), key.details?.namedCurve, key.details?.modulusLength ? `${key.details.modulusLength} bit` : null].filter(Boolean).join(' · ');
}
function identityAttributes(subject) {
  const labels = { CN: 'commonName', O: 'organization', OU: 'organizationalUnit', C: 'country', ST: 'region', L: 'locality', emailAddress: 'email' };
  return `<dl class="identity-attributes">${subject.split('\n').map(line => {
    const separator = line.indexOf('=');
    const attribute = line.slice(0, separator);
    const value = escape(line.slice(separator + 1));
    return separator < 0 ? `<div><dd>${escape(line)}</dd></div>` : `<div><dt>${Object.hasOwn(labels, attribute) ? text(labels[attribute]) : escape(attribute)}</dt><dd>${attribute === 'CN' ? `<span class="name-chip">${value}</span>` : value}</dd></div>`;
  }).join('')}</dl>`;
}
function identityContent(cert) {
  const names = (cert.subjectAltName || '').split(/, (?=(?:DNS|IP Address|URI|email):)/).filter(Boolean);
  return `<div class="identity-columns"><section><h3>${text('subject')}</h3>${identityAttributes(cert.subject)}<div class="domain-names"><h3>${text('san')}</h3>${names.length ? `<ul>${names.map(name => `<li>${escape(name.replace(/^DNS:/, ''))}</li>`).join('')}</ul>` : `<p>${text('none')}</p>`}</div></section><section><h3>${text('issuer')}</h3>${identityAttributes(cert.issuer)}</section></div>`;
}
function renderDetails() {
  if (!$('#chain-preview')) return;
  const cert = result.certificates[selectedCertificate];
  $('#chain-preview').innerHTML = `<header class="panel-heading"><div><p class="eyebrow">${roleBadge(cert, selectedCertificate)} · ${text('chainPosition', { position: selectedCertificate + 1, total: result.certificates.length })}</p><h2>${escape(commonName(cert.subject))}</h2></div></header>
    ${certificateProblemPanel(cert, selectedCertificate)}
    <div class="certificate-facts">${properties([['issuedBy', commonName(cert.issuer)], ['validTo', date(cert.validTo)], ['publicKey', publicKeyLabel(cert)]])}</div>
    <div class="detail-groups">
      ${detailSection('identity', 'identityGroup', 'identityHint', identityContent(cert))}
      ${detailSection('crypto', 'cryptoGroup', 'cryptoHint', dataRows([['serial', cert.serialNumber, true], ['signature', cert.signatureAlgorithm || t('unknown'), true], ['publicKey', JSON.stringify(cert.publicKey, null, 2), true], ['validFrom', date(cert.validFrom)], ['validTo', date(cert.validTo)], ['ca', t(cert.ca ? 'yes' : 'no')]]))}
      ${detailSection('policies', 'policyGroup', 'policyHint', `<div class="policy-validation">${validationPresentation(cert.validation.type)}</div>${dataRows([['keyUsage', cert.keyUsage.join('\n') || t('none'), true], ['policies', cert.validation.policies.join('\n') || t('noPolicies'), true]])}`)}
      ${detailSection('fingerprints', 'fingerprintGroup', 'fingerprintHint', dataRows([['sha256', cert.fingerprint256, true], ['sha512', cert.fingerprint512, true], ['sha1', cert.fingerprint, true]]))}
      ${detailSection('raw', 'rawGroup', 'rawHint', `<label for="certificate-pem" class="raw-label">${text('pem')}</label><textarea id="certificate-pem" readonly rows="6" spellcheck="false">${escape(cert.pem)}</textarea><details class="raw-openssl"><summary>${text('fullView')}</summary><pre>${escape(cert.text)}</pre></details>`)}
    </div><div class="panel-actions"><button type="button" id="download">${text('export')}</button></div>`;
  if (cert.source) $('#chain-preview .panel-heading').insertAdjacentHTML('afterend', `<p class="certificate-source">${text(cert.source === 'local' && cert.selfSigned ? 'localTrustAnchor' : cert.source === 'local' ? 'chainSourceLocal' : 'chainSourceTLS')}</p>${cert.chainLink === 'rootVariant' ? `<p class="notice">${text('rootVariantNotice')}</p>` : ''}`);
  $('#download').addEventListener('click', exportCertificate);
  $('#chain-preview').querySelectorAll('[data-section]').forEach(section => section.addEventListener('toggle', () => {
    // Ignore delayed toggle events from elements replaced during rendering.
    if (!section.isConnected) return;
    if (section.open) expandedSections.add(section.dataset.section);
    else expandedSections.delete(section.dataset.section);
  }));
}

function render() {
  if (result.connection.handshakeComplete === false) {
    const connection = result.connection;
    const unavailable = t('unavailable');
    const weakDH = connection.errorCode === 'TLS_DH_TOO_SMALL';
    const ipv6 = connection.family === 'IPv6';
    const endpoint = connection.address ? `${ipv6 ? `[${connection.address}]` : connection.address}:${connection.port}` : unavailable;
    for (const panel of ['general', 'chain']) $('#panel-' + panel).innerHTML = `<p class="notice">${text('partialCertificateNotice')}</p>`;
    $('#panel-connection').innerHTML = `<header class="panel-heading"><h2>${text('connectionHeading')}</h2></header><div class="connection-groups"><section class="connection-section"><h3>${text('endpointGroup')}</h3>${dataRows([['sni', result.domain], ['address', endpoint, true], ['addressFamily', connection.family || unavailable], ['checkedAt', date(result.checkedAt)]])}</section><section class="connection-section"><h3>${text('handshakeStatus')}</h3>${dataRows([['handshakeStatus', t('handshakeFailed')], ['technicalError', connection.technicalError || unavailable, true], ['protocol', unavailable], ['cipher', unavailable], ['alpn', unavailable], ['ephemeral', unavailable]])}<p class="notice">${text(`error_${connection.errorCode}`)}</p></section></div>`;
    if (weakDH) {
      const row = $('#panel-connection .connection-section:last-child .data-rows > div:last-child');
      row.querySelector('dd').textContent = 'Diffie-Hellman (DH)';
      row.insertAdjacentHTML('beforeend', `<p class="notice key-exchange-description">${text('exchangeBriefDH')}</p><div class="key-exchange-properties"><span class="exchange-status" data-status="warning">${text('weakDHParameters')}</span></div>`);
    }
    switchTab(currentTab);
    return;
  }
  const cert = result.certificates[0]; const connection = result.connection;
  const good = connection.authorized && connection.hostnameMatches && result.validity.validNow;
  const lifetime = result.validity.daysRemaining < 0
    ? t('daysExpired', { count: Math.abs(result.validity.daysRemaining) })
    : t('daysRemaining', { count: result.validity.daysRemaining });
  const checks = [
    ['hostname', connection.hostnameMatches, connection.hostnameError],
    ['trust', connection.authorized, trustReason()],
    ['temporal', result.validity.validNow, t('expired')]
  ];
   $('#panel-general').innerHTML = `<div class="summary-heading ${good ? '' : 'warning'}"><span class="seal" aria-hidden="true">${good ? '✹' : '×'}</span><div><h2>${text(good ? 'validHeading' : 'invalidHeading')}</h2></div></div>
    <div class="overview-grid">
      <article class="info-card"><h3>${text('issuedTo')}</h3><p class="card-value">${escape(commonName(cert.subject))}</p><p class="card-meta">${escape(cert.subject.match(/(?:^|\n)O=(.*)/)?.[1] || result.domain)}</p></article>
      <article class="info-card"><h3>${text('issuedBy')}</h3><p class="card-value">${escape(commonName(cert.issuer))}</p><p class="card-meta">${escape(cert.issuer.match(/(?:^|\n)O=(.*)/)?.[1] || '–')}</p></article>
      <article class="info-card validity-card"><h3>${text('temporal')}</h3><p class="card-value ${result.validity.daysRemaining <= 14 ? 'expiring' : ''}">${escape(lifetime)}</p><dl class="date-range"><div><dt>${text('validFrom')}</dt><dd>${escape(date(cert.validFrom))}</dd></div><div><dt>${text('validTo')}</dt><dd>${escape(date(cert.validTo))}</dd></div></dl></article>
      <article class="info-card validation-card"><h3>${text('validation')}</h3>${validationPresentation(cert.validation.type)}<p class="card-meta">${cert.validation.evidence ? text('evidence', { oid: cert.validation.evidence }) : text('noEvidence')}</p></article>
    </div><ul class="check-grid">${checks.map(([key, passed, reason]) => `<li class="check-card ${passed ? 'passed' : 'failed'}"><span class="check-symbol" aria-hidden="true">${passed ? '✓' : '!'}</span><div><strong>${text(key)}</strong><span>${passed ? text(key === 'trust' ? 'chainTrusted' : key === 'temporal' ? 'valid' : 'yes') : escape(reason)}</span></div></li>`).join('')}</ul>${affectedCertificateSummary()}<p class="notice">${text('notice')}</p>`;
  $('#panel-general .summary-heading > div').insertAdjacentHTML('beforeend', `<p class="revocation-hint">${text('revocationUncheckedHint')}</p>`);
  $('#panel-general').querySelectorAll('[data-open-problem]').forEach(button => button.addEventListener('click', () => {
    selectCertificate(Number(button.dataset.openProblem)); switchTab('chain', true);
  }));
  $('#panel-general').querySelectorAll('[data-open-problem]').forEach(button => {
    const index = Number(button.dataset.openProblem);
    button.querySelector('span').innerHTML = `${roleBadge(result.certificates[index], index)} · ${result.certificates[index].issues.map(code => escape(issueText(code))).join(' · ')}`;
  });
  $('#panel-chain').innerHTML = `<header class="panel-heading"><div><h2>${text('chain')}</h2><p class="panel-description">${text('chainInstructions')}</p></div></header><div class="trust-strip ${connection.authorized ? 'trusted' : 'untrusted'}"><span aria-hidden="true">${connection.authorized ? '✓' : '!'}</span><div><strong>${text('chainStatus')}</strong><span>${connection.authorized ? text('chainTrusted') : escape(trustReason())}</span>${connection.authorizationError ? `<code>${escape(connection.authorizationError)}</code>` : ''}</div></div>${result.diagnostics?.authorization?.code === 'CHAIN_TRUST' ? `<p class="certificate-neutral-note">${text('unassignedTrust')}</p>` : ''}<div class="chain-workspace"><ol class="chain-list">${result.certificates.map((item, index) => `<li><button type="button" data-certificate="${index}" aria-pressed="${index === selectedCertificate}" class="${index === selectedCertificate ? 'active' : ''}${item.issues?.length ? ' has-issues' : ''}"><span class="chain-number" aria-hidden="true">${index + 1}</span><span class="chain-node"><strong>${escape(commonName(item.subject))}</strong><small>${escape(certificateRole(item, index))}</small>${item.issues?.length ? `<span class="certificate-issue-label">! ${item.issues.map(code => escape(issueText(code))).join(' · ')}</span>` : ''}</span></button></li>`).join('')}</ol><aside id="chain-preview" class="chain-preview" aria-label="${text('selectedCertificate')}" aria-live="polite"></aside></div><p class="notice">${text('chainNotice')}</p>`;
  if (result.serverChain) {
    const captured = result.serverChain.status === 'captured';
    $('#panel-chain').insertAdjacentHTML('beforeend', `<details class="server-chain"><summary>${text('serverChainTitle')}</summary><p class="notice">${text(captured ? 'serverChainNote' : 'serverChainUnavailable')}</p>${captured ? `${result.serverChain.leafMatches === false ? `<p class="notice">${text('serverChainDifferentLeaf')}</p>` : ''}<ol>${result.serverChain.certificates.map(cert => `<li><strong>${escape(commonName(cert.subject))}</strong><br><code>${escape(cert.fingerprint256)}</code></li>`).join('')}</ol><button type="button" id="export-server-chain">${text('exportServerChain')}</button>` : ''}</details>`);
    $('#export-server-chain')?.addEventListener('click', () => downloadPem(result.serverChain.certificates.map(cert => cert.pem).join(''), `${result.domain}-server-chain.pem`));
  }
  if (connection.authorized && result.validatedChain?.length) {
    $('#panel-chain').insertAdjacentHTML('beforeend', `<details class="server-chain validated-chain"><summary>${text('validatedChainTitle')}</summary><p class="notice">${text('validatedChainNote')}</p><ol>${result.validatedChain.map(cert => `<li><strong>${escape(commonName(cert.subject))}</strong><br><code>${escape(cert.fingerprint256)}</code></li>`).join('')}</ol></details>`);
  }
  $('#panel-chain').querySelectorAll('[data-certificate]').forEach(button => button.addEventListener('click', () => {
    selectCertificate(Number(button.dataset.certificate));
  }));
  $('#panel-chain').querySelectorAll('[data-certificate]').forEach(button => {
    const index = Number(button.dataset.certificate);
    button.querySelector('.chain-node small').innerHTML = roleBadge(result.certificates[index], index);
    const item = result.certificates[index];
    if (outsideValidatedPath(item, result)) {
      button.classList.add('outside-validated-path');
      button.querySelector('.chain-node').insertAdjacentHTML('beforeend', `<span class="validation-path-note">${text('outsideValidatedPath')}</span>`);
    }
    if (item.ca && item.selfSigned && item.source !== 'local' && typeof item.inTrustStore === 'boolean') {
      button.querySelector('.chain-node').insertAdjacentHTML('beforeend', `<span class="root-trust-badge" data-present="${item.inTrustStore}">${text(item.inTrustStore ? 'trustStorePresentBadge' : 'trustStoreAbsentBadge')}</span>`);
    }
    if (item.source) {
      button.querySelector('.chain-node').insertAdjacentHTML('beforeend', `<span class="certificate-source">${text(item.source === 'local' && item.selfSigned ? 'localTrustAnchor' : item.source === 'local' ? 'chainSourceLocal' : 'chainSourceTLS')}</span>`);
      if (item.source === 'local') button.closest('li').classList.add('local-certificate');
      if (item.source === 'local' && result.certificates[index - 1]?.source !== 'local') {
        button.closest('li').insertAdjacentHTML('afterbegin', `<p class="chain-source-divider">${text(item.selfSigned ? 'localTrustAnchor' : 'chainSourceLocal')}${item.chainLink === 'rootVariant' ? `<span class="certificate-source">${text('rootVariantTransition')}</span>` : ''}</p>`);
      }
    }
  });
  if (result.certificates.some(cert => cert.source === 'local')) $('#panel-chain').insertAdjacentHTML('beforeend', `<p class="notice">${text('chainCompletionNote')}</p>`);
  $('#panel-chain .chain-workspace').insertAdjacentHTML('afterbegin', `<div class="chain-picker"><label for="chain-picker">${text('selectedCertificate')}</label><select id="chain-picker">${result.certificates.map((cert, index) => `<option value="${index}">${escape(`${index + 1} · ${commonName(cert.subject)} · ${certificateRole(cert, index)}`)}</option>`).join('')}</select><div id="chain-picker-note" aria-live="polite"></div></div>`);
  $('#chain-picker').addEventListener('change', event => selectCertificate(Number(event.target.value)));
  selectCertificate(selectedCertificate);
  const ipv6 = connection.family === 'IPv6' || connection.address.includes(':');
  const endpoint = `${ipv6 ? `[${connection.address}]` : connection.address}:${connection.port}`;
  $('#panel-connection').innerHTML = `<header class="panel-heading"><div><h2>${text('connectionHeading')}</h2><p class="panel-description">${text('connectionHint')}</p></div></header><div class="connection-hero"><div><span class="eyebrow">${text('protocol')}</span><strong>${escape(connection.protocol)}</strong></div><div><span class="eyebrow">${text('alpn')}</span><strong>${escape(connection.alpn || t('notNegotiated'))}</strong></div></div><div class="connection-groups"><section class="connection-section"><h3>${text('endpointGroup')}</h3>${dataRows([['sni', result.domain], ['address', endpoint, true], ['addressFamily', ipv6 ? 'IPv6' : 'IPv4'], ['checkedAt', date(result.checkedAt)]])}</section><section class="connection-section"><h3>${text('cryptoGroup')}</h3>${dataRows([['cipher', connection.cipher.standardName || connection.cipher.name, true], ['ephemeral', connection.ephemeralKey ? [connection.ephemeralKey.name || connection.ephemeralKey.type, connection.ephemeralKey.size ? `${connection.ephemeralKey.size} bit` : null].filter(Boolean).join(' · ') : t('none'), true]])}</section></div>`;
  const cipherFeatures = cipherProperties(connection.cipher);
  $('#panel-connection .connection-section:last-child .data-rows > div:first-child').insertAdjacentHTML('beforeend', `<p class="notice cipher-description">${text(cipherFeatures.description)}</p><div class="key-exchange-properties">${cipherFeatures.aead ? `<span class="exchange-status" data-status="yes">${text('cipherAEAD')}</span>` : ''}${cipherFeatures.bits ? `<span class="exchange-status" data-status="yes">${text('cipherKeyBits', { bits: cipherFeatures.bits })}</span>` : ''}${cipherFeatures.legacy ? `<span class="exchange-status" data-status="warning">${text('cipherLegacy')}</span>` : ''}</div>`);
  if (connection.ephemeralKey) {
    const features = keyExchangeProperties(connection.ephemeralKey);
    $('#panel-connection .connection-section:last-child').insertAdjacentHTML('beforeend', `<p class="notice key-exchange-description">${text(keyExchangeDescription(connection.ephemeralKey))}</p>`);
    $('#panel-connection .connection-section:last-child').insertAdjacentHTML('beforeend', `<div class="key-exchange-properties">${[['postQuantumExchange', features.postQuantum], ['hybridExchange', features.hybrid]].map(([label, status]) => `<span class="exchange-status" data-status="${status}" aria-label="${text(label)}: ${text(status)}">${text(label)}${status === 'yes' ? '' : `: ${text(status)}`}</span>`).join('')}</div><p class="notice">${text('postQuantumScope')}</p>`);
  }
  switchTab(currentTab);
}

$('#check-form').addEventListener('submit', async event => {
  event.preventDefault(); request?.abort();
  const controller = new AbortController(); request = controller;
  result = null; errorCode = null; durationMs = null; switchTab('general'); renderState();
  try {
    const response = await fetch(`/api/check?domain=${encodeURIComponent($('#domain').value.trim())}`, { signal: controller.signal });
    // The reverse proxy's rate limit (429) has an empty body; map it before parsing.
    if (response.status === 429) { if (request !== controller) return; errorCode = 'RATE_LIMITED'; return; }
    const data = await response.json();
    if (request !== controller) return;
    durationMs = typeof data.durationMs === 'number' && Number.isFinite(data.durationMs) && data.durationMs >= 0 ? data.durationMs : null;
    if (!response.ok) {
      const code = data.error?.code;
      // Never display untrusted server text or use arbitrary translation keys.
      errorCode = Object.hasOwn(locales[fallbackLocale].messages, `error_${code}`) ? code : 'CHECK_FAILED';
      if (data.partial?.connection?.handshakeComplete === false) {
        result = data.partial; currentTab = 'connection'; render();
      }
      return;
    }
    result = data; selectedCertificate = 0; expandedSections = defaultSections(); render();
  } catch (error) { if (error.name !== 'AbortError') errorCode = 'NETWORK'; }
  finally { if (request === controller) { request = null; renderState(); } }
});
function exportCertificate() {
  if (!result?.certificates[selectedCertificate]) return;
  downloadPem(result.certificates[selectedCertificate].pem, `${result.domain}-${selectedCertificate + 1}.pem`);
}
function exportServerChain() {
  if (!result) return;
  const pem = serverChainPem(result.certificates);
  if (pem) downloadPem(pem, `${result.domain}-server-chain.pem`);
}
function downloadPem(pem, filename) {
  const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
  const link = document.createElement('a'); link.href = url; link.download = filename; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function resetInspection() {
  durationMs = null;
  request?.abort(); request = null; result = null; errorCode = null; selectedCertificate = 0; expandedSections = defaultSections();
  $('#domain').value = ''; switchTab('general'); renderState(); $('#domain').focus();
}
$('#reset').addEventListener('click', resetInspection);
applyLocale();
