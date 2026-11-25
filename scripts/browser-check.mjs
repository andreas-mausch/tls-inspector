import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, readFile } from 'node:fs/promises';
import { chromium } from 'playwright';

// Deterministic UI fixtures; live TLS and DNS behavior are tested separately.
const certificate = (name, ca = false) => ({
  subject: `C=DE\nO=Example Organization\nCN=${name}`,
  issuer: 'C=US\nO=Example Certificate Authority\nCN=Example Issuing CA',
  serialNumber: '0123456789ABCDEF'.repeat(3), validFrom: 'Jan 1 00:00:00 2026 GMT', validTo: 'Dec 31 23:59:59 2027 GMT',
  fingerprint: 'AB:'.repeat(19) + 'AB', fingerprint256: 'CD:'.repeat(31) + 'CD', fingerprint512: 'EF:'.repeat(63) + 'EF',
  subjectAltName: 'DNS:example.com, DNS:*.example.com, DNS:very-long-subdomain-for-mobile-layout-regression.example.com',
  keyUsage: ['1.3.6.1.5.5.7.3.1'], ca, publicKey: { type: 'rsa', details: { modulusLength: 4096, publicExponent: '65537' } },
   issues: [], selfSigned: false, source: ca && name === 'Example Root CA' ? 'local' : 'server', inTrustStore: ca && name === 'Example Root CA',
  signatureAlgorithm: 'sha256WithRSAEncryption', validation: { type: ca ? 'NA' : 'DV', policies: ['2.23.140.1.2.1'], evidence: ca ? null : '2.23.140.1.2.1' },
  pem: `-----BEGIN CERTIFICATE-----\n${name}\n-----END CERTIFICATE-----\n`, text: 'Certificate:\n' + 'Long technical raw output '.repeat(60)
});
const fixture = {
  domain: 'example.com', checkedAt: '2026-11-24T12:00:00Z',
   certificates: [certificate('example.com'), { ...certificate('Example Issuing CA with a longer name', true), intermediate: true }, { ...certificate('Example Root CA', true), selfSigned: true, chainLink: 'rootVariant' }],
  connection: { address: '1.1.1.1', port: 443, protocol: 'TLSv1.3', cipher: { standardName: 'TLS_AES_256_GCM_SHA384' }, alpn: 'h2', ephemeralKey: { type: 'ECDH', name: 'X25519MLKEM768' }, authorized: true, hostnameMatches: true },
  validity: { validNow: true, daysRemaining: 400 }, limitations: ['limitRevocation', 'limitHandshake', 'limitTrust', 'limitNetwork']
};
const server = spawn(process.execPath, ['server.js'], { cwd: new URL('..', import.meta.url), env: { ...process.env, PORT: '0', HOST: '127.0.0.1' }, stdio: ['ignore', 'pipe', 'inherit'] });
fixture.serverChain = { status: 'captured', leafMatches: true, certificates: fixture.certificates.slice(0, 2) };
fixture.certificates[1].fingerprint256 = '12:'.repeat(31) + '12';
fixture.validatedChain = fixture.certificates.map((cert, index) => index === 1 ? { ...cert, fingerprint256: '34:'.repeat(31) + '34' } : cert);
let browser;
try {
  const [chunk] = await once(server.stdout, 'data');
  const base = chunk.toString().match(/http:\/\/[^\s]+/)[0];
  browser = await chromium.launch();
  if (process.env.UI_SCREENSHOTS) await mkdir(process.env.UI_SCREENSHOTS, { recursive: true });
  for (const width of [320, 390, 768, 1280]) for (const locale of ['de', 'en']) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, locale });
    const page = await context.newPage();
    const selectCertificate = async index => width <= 640
      ? page.locator('#chain-picker').selectOption(String(index))
      : page.locator(`[data-certificate="${index}"]`).click();
    const errors = []; page.on('pageerror', error => errors.push(error.message));
    let checks = 0;
    let response = width === 320 ? { ...fixture, connection: { ...fixture.connection, address: '2606:4700:4700::1111', family: 'IPv6' } } : fixture;
    await page.route('**/api/check?*', route => { checks++; return route.fulfill({ status: response.error ? 400 : 200, json: { ...response, durationMs: 1240 } }); });
    await page.goto(base);
    await page.waitForFunction(() => document.activeElement?.id === 'domain');
    const scaling = await page.evaluate(() => ({
      zoom: getComputedStyle(document.querySelector('.window')).zoom,
      rootSize: parseFloat(getComputedStyle(document.documentElement).fontSize),
      tabBorder: getComputedStyle(document.querySelector('.tab')).borderRightWidth
    }));
    assert.equal(scaling.zoom, '1', 'Use relative layout units, not CSS zoom');
    assert.ok(Math.abs(scaling.rootSize - (width >= 900 ? 18.4 : 16)) < 0.01, 'Responsive base font size');
    assert.equal(scaling.tabBorder, '1px', 'Keep classic tab edges pixel-crisp');
    await page.locator('#language').selectOption(locale);
    await page.locator('#domain').fill('old.example');
    const intercepted = await page.locator('#domain').evaluate(input => {
      const clipboardData = new DataTransfer(); clipboardData.setData('text/plain', 'https://example.com/path?x=1');
      return !input.dispatchEvent(new ClipboardEvent('paste', { clipboardData, bubbles: true, cancelable: true }));
    });
    assert.equal(intercepted, true, 'Intercept URL paste before submission');
    assert.equal(await page.locator('#domain').inputValue(), 'example.com', 'Normalize immediately in frontend');
    assert.equal(checks, 0, 'Pasting must not send a request');
    await page.locator('#check-button').click();
    await page.locator('.summary-heading').waitFor();
    await page.waitForFunction(() => /1[,.]240 ms/.test(document.querySelector('#status').textContent));
    assert.match(await page.locator('.summary-heading h2').innerText(), /Zertifikatsprüfung bestanden|Certificate checks passed/);
    assert.match(await page.locator('.summary-heading .revocation-hint').innerText(), /Sperrstatus nicht geprüft|Revocation status not checked/);
    assert.equal(await page.locator('.summary-heading > div > p').count(), 1, 'Only the revocation hint remains below the heading');
    assert.equal(await page.locator('.check-card.not-checked').count(), 0);
    const resultBadge = await page.locator('#panel-general [data-validation="DV"]').evaluate(element => ({
      color: getComputedStyle(element).backgroundColor,
      fontSize: getComputedStyle(element).fontSize,
      padding: getComputedStyle(element).padding
    }));
    assert.equal(await page.locator('#domain').inputValue(), 'example.com');
    const noOverflow = async label => {
      const dimensions = await page.evaluate(() => ({ width: document.documentElement.clientWidth, content: document.documentElement.scrollWidth }));
      assert.ok(dimensions.content <= dimensions.width, `${width}px ${locale} ${label}: horizontal overflow`);
    };
    assert.equal(await page.locator('[role="tab"]').count(), 3);
    if (width <= 640) {
      const tabs = await page.locator('[role="tab"]').evaluateAll(elements => elements.map(element => ({ height: element.getBoundingClientRect().height, fontSize: parseFloat(getComputedStyle(element).fontSize) })));
      assert.ok(tabs.every(tab => tab.height >= 36 && tab.height <= 38 && tab.fontSize >= 14), 'Compact mobile tabs with readable labels');
    }
    for (const tab of ['general', 'chain', 'connection']) {
      await page.locator(`#tab-${tab}`).click(); await noOverflow(tab);
      if (process.env.UI_SCREENSHOTS) await page.screenshot({ path: `${process.env.UI_SCREENSHOTS}/${width}-${locale}-${tab}.png`, fullPage: true });
    }
    if (width === 320) assert.match(await page.locator('#panel-connection').innerText(), /\[2606:4700:4700::1111\]:443/);
    assert.equal(await page.locator('#panel-connection .exchange-status[data-status="yes"]').count(), 3);
    assert.match(await page.locator('.cipher-description').innerText(), /AES/);
    const positiveColors = await page.locator('#panel-connection .exchange-status[data-status="yes"]').first().evaluate(element => {
      const style = getComputedStyle(element);
      return [style.backgroundColor, style.borderTopColor, style.color];
    });
    const checkColors = await page.locator('.check-card.passed').first().evaluate(element => {
      const style = getComputedStyle(element);
      return [style.backgroundColor, style.borderTopColor, getComputedStyle(element.querySelector('div > span')).color];
    });
    assert.deepEqual(positiveColors, checkColors, 'Use the same green palette for positive checks and exchange badges');
    assert.match(await page.locator('#panel-connection').innerText(), /Schlüsselaushandlung|Key exchange/);
    await page.locator('#tab-chain').click();
    assert.equal(await page.locator('.outside-validated-path').count(), 1);
    assert.match(await page.locator('.validation-path-note').innerText(), /Nicht im validierten Pfad|Not in the validated path/);
    assert.equal(await page.locator('.outside-validated-path').isEnabled(), true, 'Entries outside the path remain selectable');
    assert.equal(await page.locator('.outside-validated-path').evaluate(element => getComputedStyle(element).opacity), '1');
    await page.locator('.server-chain:not(.validated-chain) summary').click();
    await page.locator('.validated-chain summary').click();
    assert.match(await page.locator('.validated-chain').innerText(), /OpenSSL/);
    await noOverflow('server chain');
    const serverDownloadPromise = page.waitForEvent('download');
    await page.locator('#export-server-chain').click();
    const serverDownload = await serverDownloadPromise;
    assert.equal(serverDownload.suggestedFilename(), 'example.com-server-chain.pem');
    assert.equal(await readFile(await serverDownload.path(), 'utf8'), fixture.serverChain.certificates.map(cert => cert.pem).join(''));
    assert.equal(await page.locator('.root-trust-badge[data-present="true"]').count(), 0, 'Local trust anchors do not repeat membership as a badge');
    assert.equal(await page.locator('.chain-source-divider').count(), 1);
    await selectCertificate(2);
    assert.equal(await page.locator('.root-trust-details').count(), 0, 'Do not repeat trust store membership in details');
    assert.match(await page.locator('#chain-preview > .certificate-source').innerText(), /Lokaler Vertrauensanker|Local trust anchor/);
    await selectCertificate(1);
    assert.equal(await page.locator('#tab-chain').getAttribute('aria-selected'), 'true', 'Selection must stay in chain view');
    assert.match(await page.locator('#chain-preview').innerText(), /Example Issuing CA with a longer name/);
    assert.match(await page.locator('#chain-preview h2').innerText(), /Example Issuing CA with a longer name/);
    assert.equal(await page.locator('#certificate-select').count(), 0, 'No duplicate chain selector');
    if (width <= 640) assert.equal(await page.locator('[data-section="identity"]').getAttribute('open'), null, 'Start mobile details compact');
    if (!(await page.locator('[data-section="identity"]').getAttribute('open') === '')) await page.locator('[data-section="identity"] > summary').click();
    await noOverflow('identity');
    const identityLayout = await page.locator('.identity-columns > section').evaluateAll(sections => sections.map(section => {
      const rect = section.getBoundingClientRect();
      return { top: rect.top, left: rect.left, bottom: rect.bottom };
    }));
    if (width >= 900) {
      assert.equal(identityLayout[0].top, identityLayout[1].top, 'Desktop subject and issuer share a row');
      assert.ok(identityLayout[1].left > identityLayout[0].left, 'Use desktop space for two identity columns');
    } else {
      assert.ok(identityLayout[1].top >= identityLayout[0].bottom, 'Keep narrow identity layouts stacked');
    }
    const chipStyle = element => {
      const style = getComputedStyle(element);
      return [style.fontFamily, style.fontSize, style.backgroundColor, style.borderTopColor, style.padding];
    };
    assert.deepEqual(await page.locator('.name-chip').first().evaluate(chipStyle), await page.locator('.domain-names li').first().evaluate(chipStyle), 'CN and SAN use the same chip styling');
    await page.locator('[data-section="crypto"] > summary').click();
    await noOverflow('cryptography');
    if (width <= 640) {
      const rowsDoNotOverlap = await page.locator('[data-section="crypto"] .data-rows > div').evaluateAll(rows => rows.every(row => {
        const label = row.querySelector('dt').getBoundingClientRect();
        const value = row.querySelector('dd').getBoundingClientRect();
        return value.top >= label.bottom;
      }));
      assert.equal(rowsDoNotOverlap, true, 'Mobile labels sit above their values without overlap');
    }
    await page.locator('[data-section="fingerprints"] > summary').click(); await noOverflow('fingerprints');
    await page.locator('[data-section="raw"] > summary').click(); await noOverflow('raw');
    await page.locator('.raw-openssl summary').click(); await noOverflow('OpenSSL');
    await page.locator('#language').selectOption(locale === 'de' ? 'en' : 'de');
    assert.equal(await page.locator('[data-section="fingerprints"]').getAttribute('open'), '', 'Preserve expanded sections');
    assert.equal(checks, 1, 'Language changes must not recheck TLS');
    const downloadPromise = page.waitForEvent('download'); await page.locator('#download').click();
    const download = await downloadPromise; assert.equal(download.suggestedFilename(), 'example.com-2.pem');
    await page.locator('.menu').first().locator('summary').click();
    await noOverflow('export menu');
    const chainDownloadPromise = page.waitForEvent('download');
    await page.locator('[data-action="export-chain"]').click();
    const chainDownload = await chainDownloadPromise;
    assert.equal(chainDownload.suggestedFilename(), 'example.com-server-chain.pem');
    const chainPem = await readFile(await chainDownload.path(), 'utf8');
    assert.equal(chainPem, fixture.certificates.slice(0, 2).map(cert => cert.pem).join(''));
    assert.doesNotMatch(chainPem, /Example Root CA/);
    await page.locator('.menu').nth(2).locator('summary').click();
    await page.locator('[data-action="scope"]').click(); assert.equal(await page.locator('#help-dialog').isVisible(), true);
    await page.keyboard.press('Escape'); assert.equal(await page.locator('#help-dialog').isVisible(), false);
    await page.locator('.menu').nth(2).locator('summary').click();
    await page.locator('[data-action="validation"]').click();
    const helpBadges = await page.locator('#help-dialog .validation-badge').evaluateAll(elements => elements.map(element => ({
      type: element.dataset.validation,
      color: getComputedStyle(element).backgroundColor,
      fontSize: getComputedStyle(element).fontSize,
      padding: getComputedStyle(element).padding
    })));
    assert.deepEqual(helpBadges.map(badge => badge.type), ['DV', 'OV', 'EV']);
    assert.equal(new Set(helpBadges.map(badge => badge.color)).size, 3, 'Distinct validation colors');
    const { type, ...helpBadge } = helpBadges[0];
    assert.deepEqual(helpBadge, resultBadge, 'Use identical badge styling in help and results');
    await page.keyboard.press('Escape');
    await page.locator('#reset').click(); assert.equal(await page.locator('#empty').isVisible(), true);
    response = {
      ...fixture,
      certificates: [{ ...fixture.certificates[0], validTo: 'Jan 2 00:00:00 2000 GMT', issues: ['EXPIRED'] }, ...fixture.certificates.slice(1)],
      connection: { ...fixture.connection, authorized: false, authorizationError: 'CERT_HAS_EXPIRED' },
      diagnostics: { authorization: { code: 'EXPIRED', certificateIndexes: [0], technicalCode: 'CERT_HAS_EXPIRED' } },
      validity: { validNow: false, daysRemaining: -100 }
    };
    await page.locator('#domain').fill('example.com'); await page.locator('#check-button').click();
    await page.locator('.summary-heading.warning').waitFor();
    assert.equal(await page.locator('#message').isVisible(), false, 'Expired certificate is a result, not a request failure');
    assert.equal(await page.locator('[data-open-problem="0"]').count(), 1, 'Identify expired certificate');
    await page.locator('[data-open-problem="0"]').click();
    assert.equal(await page.locator('#tab-chain').getAttribute('aria-selected'), 'true');
    assert.match(await page.locator('#chain-preview .certificate-problems').innerText(), /CERT_HAS_EXPIRED/);
    await noOverflow('expired certificate');
    await page.locator('#reset').click();
    response = {
      ...fixture,
      certificates: [fixture.certificates[0], fixture.certificates[1], { ...fixture.certificates[2], selfSigned: true, source: 'server', inTrustStore: false, chainLink: 'issuer', issues: ['UNTRUSTED_ROOT'] }],
      connection: { ...fixture.connection, authorized: false, authorizationError: 'SELF_SIGNED_CERT_IN_CHAIN' },
      diagnostics: { authorization: { code: 'UNTRUSTED_ROOT', certificateIndexes: [2], technicalCode: 'SELF_SIGNED_CERT_IN_CHAIN' } }
    };
    await page.locator('#domain').fill('example.com'); await page.locator('#check-button').click();
    await page.locator('[data-open-problem="2"]').waitFor();
    assert.equal(await page.locator('[data-open-problem]').count(), 1, 'Only the root is affected');
    assert.equal(await page.locator('.outside-validated-path').count(), 0, 'Do not label unused entries after failed validation');
    await page.locator('[data-open-problem="2"]').click();
    assert.equal(await page.locator('.root-trust-badge[data-present="false"]').count(), 1);
    assert.match(await page.locator('.root-trust-badge[data-present="false"]').innerText(), /Nicht im lokalen Truststore|Not in the local trust store/);
    assert.match(await page.locator('#chain-preview h2').innerText(), /Example Root CA/);
    assert.match(await page.locator('#chain-preview .certificate-problems').innerText(), /SELF_SIGNED_CERT_IN_CHAIN/);
    await noOverflow('untrusted root details');
    assert.equal(await page.locator('.chain-list .has-issues').count(), 1);
    assert.equal(await page.locator('.chain-list .has-issues').getAttribute('data-certificate'), '2');
    await selectCertificate(0);
    await selectCertificate(1);
    assert.match(await page.locator('#chain-preview .eyebrow').innerText(), /Intermediate/);
    const roleColors = await page.locator('.chain-node .certificate-role-badge').evaluateAll(badges => badges.map(badge => getComputedStyle(badge).backgroundColor));
    assert.equal(new Set(roleColors).size, 3, 'Certificate roles have distinct colors');
    assert.equal(await page.locator('#chain-preview .certificate-role-badge').evaluate(badge => getComputedStyle(badge).backgroundColor), roleColors[1]);
    await selectCertificate(0);
    assert.equal(await page.locator('#chain-preview .certificate-problems').count(), 0, 'Do not blame leaf for untrusted root');
    assert.equal(await page.locator('#chain-preview .certificate-neutral-note').count(), 1);
    await noOverflow('untrusted chain');
    await page.locator('#reset').click();
    response = { error: { code: 'TLS_CONNECTION_RESET' } };
    await page.locator('#domain').fill('example.com'); await page.locator('#check-button').click();
    await page.locator('#message.error').waitFor();
    assert.match(await page.locator('#message').innerText(), /abgebrochen|reset/);
    assert.match(await page.locator('#status').innerText(), /1[,.]240 ms/);
    await page.locator('#reset').click();
    response = { error: { code: 'TLS_DH_TOO_SMALL' }, partial: {
      domain: 'example.com', checkedAt: fixture.checkedAt, certificates: [],
      connection: { handshakeComplete: false, address: '1.1.1.1', family: 'IPv4', port: 1011,
        errorCode: 'TLS_DH_TOO_SMALL', technicalError: 'ERR_SSL_DH_KEY_TOO_SMALL' }
    } };
    await page.locator('#domain').fill('example.com'); await page.locator('#check-button').click();
    await page.locator('#panel-connection').getByText('ERR_SSL_DH_KEY_TOO_SMALL', { exact: true }).waitFor();
    assert.equal(await page.locator('#tab-connection').getAttribute('aria-selected'), 'true');
    assert.match(await page.locator('#panel-connection').innerText(), /1\.1\.1\.1:1011/);
    assert.match(await page.locator('#panel-connection').innerText(), /Diffie-Hellman \(DH\)/);
    assert.equal(await page.locator('#panel-connection .exchange-status[data-status="warning"]').count(), 1);
    assert.equal(await page.locator('[data-action="export"]').isDisabled(), true);
    assert.equal(await page.locator('[data-action="export-chain"]').isDisabled(), true);
    await noOverflow('failed handshake connection');
    await page.locator('#language').selectOption(locale);
    assert.match(await page.locator('#panel-connection').innerText(), /ERR_SSL_DH_KEY_TOO_SMALL/);
    await page.locator('#language').selectOption(locale === 'de' ? 'en' : 'de');
    await page.locator('#reset').click();
    await page.locator('#tab-general').focus(); await page.keyboard.press('ArrowRight');
    assert.equal(await page.locator('#tab-chain').getAttribute('aria-selected'), 'true', 'Keyboard tab navigation');
    await page.reload();
    assert.equal(await page.locator('#language').inputValue(), locale === 'de' ? 'en' : 'de', 'Persisted language preference');
    assert.deepEqual(errors, [], 'No browser runtime errors');
    await context.close(); console.log(`PASS ${width}px ${locale}: tabs, chain, details, overflow, locale, export, help, reset`);
  }
} finally { await browser?.close(); server.kill(); }
