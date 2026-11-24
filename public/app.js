const $ = selector => document.querySelector(selector);
let result = null;
let selectedCertificate = 0;
let currentTab = 'general';
let request = null;
const escape = value => String(value ?? '–').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const date = value => new Date(value).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
const commonName = subject => subject.match(/(?:^|\n)CN=(.*)/)?.[1] || subject;
function properties(items) { return `<dl class="properties">${items.map(([label, value]) => `<div class="property"><dt>${escape(label)}</dt><dd>${escape(value)}</dd></div>`).join('')}</dl>`; }

function switchTab(tab, focus = false) {
  currentTab = tab;
  document.querySelectorAll('.tab').forEach(button => {
    const selected = button.dataset.tab === tab;
    button.classList.toggle('active', selected);
    button.setAttribute('aria-selected', selected);
    button.tabIndex = selected ? 0 : -1;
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

function renderDetails() {
  const cert = result.certificates[selectedCertificate];
  const fields = [
    ['Version / Erweiterungen', 'Siehe vollständige OpenSSL-Ansicht'], ['Seriennummer', cert.serialNumber],
    ['Signaturalgorithmus', cert.signatureAlgorithm], ['Aussteller', cert.issuer], ['Gültig ab', date(cert.validFrom)], ['Gültig bis', date(cert.validTo)],
    ['Antragsteller (Subject)', cert.subject], ['Alternative Namen (SAN)', cert.subjectAltName], ['Öffentlicher Schlüssel', `${cert.publicKey.type}\n${JSON.stringify(cert.publicKey.details, null, 2)}`],
    ['Erweiterte Schlüsselverwendung', cert.keyUsage.join('\n') || 'Keine angegeben'], ['CA-Zertifikat', cert.ca ? 'Ja' : 'Nein'],
    ['Validierungstyp', cert.validation.type], ['Certificate Policies', cert.validation.policies.join('\n') || 'Keine numerischen Policy-OIDs gefunden'],
    ['Fingerabdruck SHA-256', cert.fingerprint256], ['Fingerabdruck SHA-512', cert.fingerprint512], ['Fingerabdruck SHA-1 (nur Identifikation)', cert.fingerprint],
    ['Zertifikat (PEM)', cert.pem], ['Vollständige OpenSSL-Ansicht', cert.text]
  ];
  $('#detail-rows').replaceChildren();
  for (const [label, value] of fields) {
    const row = document.createElement('tr');
    const field = document.createElement('td');
    const button = document.createElement('button');
    button.textContent = label;
    const preview = document.createElement('td'); preview.textContent = value;
    button.addEventListener('click', () => {
      document.querySelectorAll('#detail-rows tr').forEach(other => other.classList.remove('selected'));
      row.classList.add('selected'); $('#detail-value').value = value;
    });
    field.append(button); row.append(field, preview); $('#detail-rows').append(row);
  }
  $('#detail-rows button').click();
}

function render() {
  const cert = result.certificates[0];
  const connection = result.connection;
  const good = connection.authorized && connection.hostnameMatches && result.validity.validNow;
  $('#panel-general').innerHTML = `<div class="summary-heading ${good ? '' : 'warning'}"><span class="seal" aria-hidden="true">${good ? '✹' : '⚠'}</span><div><h2>${good ? 'Dieses Zertifikat ist für die Domain gültig.' : 'Dieses Zertifikat weist Prüfprobleme auf.'}</h2><p>${escape(result.domain)} · ${escape(connection.protocol)}</p></div></div><div class="validation-box"><span class="validation-badge">${escape(cert.validation.type)}</span><div><p>${escape(cert.validation.description)}</p><small>${cert.validation.evidence ? `Nachweis: Policy-OID ${escape(cert.validation.evidence)}` : 'Keine verlässliche Zuordnung möglich.'}</small></div></div>${properties([['Ausgestellt für', cert.subject], ['Ausgestellt von', cert.issuer], ['Gültig ab', date(cert.validFrom)], ['Gültig bis', `${date(cert.validTo)} (${result.validity.daysRemaining} Tage verbleibend)`], ['Domain stimmt überein', connection.hostnameMatches ? 'Ja' : connection.hostnameError], ['Zertifikatsvertrauen', connection.authorized ? 'Vom lokalen Truststore bestätigt' : connection.authorizationError], ['Zeitliche Gültigkeit', result.validity.validNow ? 'Gültig' : 'Abgelaufen oder noch nicht gültig']])}<p class="notice">Das Ergebnis bestätigt keine allgemeine Sicherheit der Website. Sperrstatus und Certificate Transparency werden nicht geprüft.</p>`;
  renderDetails();
  $('#panel-chain').innerHTML = `<h2 class="chain-heading">Zertifizierungspfad (Aussteller → Server)</h2><ul class="chain-list">${result.certificates.map((item, index) => ({ item, index })).reverse().map(({ item, index }) => `<li><button data-certificate="${index}" class="${index === selectedCertificate ? 'active' : ''}">▤ &nbsp; ${escape(commonName(item.subject))}</button><small>${index === 0 ? 'Serverzertifikat' : item.ca ? 'CA-Zertifikat' : 'Ausstellerzertifikat'} · bis ${escape(date(item.validTo))}</small></li>`).join('')}</ul><p class="notice">Die Kette stammt aus dem TLS-Handshake und kann durch den lokalen Truststore ergänzt sein. Ein fehlendes Root-Zertifikat ist normal. Wählen Sie ein Zertifikat für seine Details aus.</p><div id="chain-status">${properties([['Status der Kette', connection.authorized ? 'Vertrauen bestätigt' : connection.authorizationError]])}</div>`;
  $('#panel-chain').querySelectorAll('[data-certificate]').forEach(button => button.addEventListener('click', () => { selectedCertificate = Number(button.dataset.certificate); renderDetails(); $('#panel-chain').querySelectorAll('button').forEach(other => other.classList.toggle('active', other === button)); switchTab('details'); }));
  $('#panel-connection').innerHTML = `<h2 class="connection-heading">Ausgehandelte TLS-Verbindung</h2>${properties([['Domain / SNI', result.domain], ['Zieladresse', `${connection.address}:${connection.port}`], ['TLS-Version', connection.protocol], ['Cipher Suite', connection.cipher.standardName || connection.cipher.name], ['ALPN', connection.alpn], ['Temporärer Schlüssel', JSON.stringify(connection.ephemeralKey)], ['Geprüft am', date(result.checkedAt)]])}<h3 class="connection-heading">Grenzen der Prüfung</h3><ul class="limitations">${result.limitations.map(item => `<li>${escape(item)}</li>`).join('')}</ul>`;
  $('#status').textContent = `${result.domain} · ${result.certificates.length} Zertifikat(e) · ${new Date(result.checkedAt).toLocaleTimeString('de-DE')}`;
  switchTab(currentTab);
}

$('#check-form').addEventListener('submit', async event => {
  event.preventDefault();
  request?.abort();
  const controller = new AbortController(); request = controller;
  $('#check-button').disabled = true; $('#check-button').textContent = 'Prüft…';
  $('#message').hidden = false; $('#message').className = 'message'; $('#message').textContent = 'Domain wird aufgelöst und TLS-Zertifikat abgerufen…';
  result = null; switchTab('general'); $('#status').textContent = 'Prüfung läuft…';
  try {
    const response = await fetch(`/api/check?domain=${encodeURIComponent($('#domain').value.trim())}`, { signal: controller.signal });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Prüfung fehlgeschlagen.');
    result = data; selectedCertificate = 0; $('#message').hidden = true; render();
  } catch (error) {
    if (error.name !== 'AbortError') { $('#message').className = 'message error'; $('#message').textContent = `Prüfung fehlgeschlagen: ${error.message}`; $('#status').textContent = 'Keine Ergebnisse'; }
  } finally {
    if (request === controller) { $('#check-button').disabled = false; $('#check-button').textContent = 'Prüfen'; request = null; }
  }
});
$('#download').addEventListener('click', () => {
  if (!result) return;
  const url = URL.createObjectURL(new Blob([result.certificates[selectedCertificate].pem], { type: 'application/x-pem-file' }));
  const link = document.createElement('a'); link.href = url; link.download = `${result.domain}-${selectedCertificate + 1}.pem`; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$('#reset').addEventListener('click', () => { request?.abort(); request = null; result = null; selectedCertificate = 0; $('#domain').value = ''; $('#message').hidden = true; $('#status').textContent = 'Bereit'; $('#check-button').disabled = false; $('#check-button').textContent = 'Prüfen'; switchTab('general'); $('#domain').focus(); });
