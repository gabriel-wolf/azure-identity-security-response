const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const template = fs.readFileSync(path.join(__dirname, '../app/templates/index.html'), 'utf8');
const script = template.match(/<script>([\s\S]*?)<\/script>/)[1];
const storage = new Map();
function page(vip = false) {
    const elements = new Map();
    const requests = [];
    const element = id => {
        if (!elements.has(id)) elements.set(id, {
            checked: true, disabled: false, hidden: true, value: 'Edited explanation',
            textContent: '', listeners: {}, classList: {add() {}, remove() {}},
            addEventListener(event, handler) { this.listeners[event] = handler; },
            setAttribute() {}, setCustomValidity() {}, reportValidity() {},
            checkValidity() { return true; }, replaceChildren() {},
        });
        return elements.get(id);
    };
    const context = vm.createContext({
        document: {getElementById: element, addEventListener() {}, createElement: () => ({})},
        window: {addEventListener() {}, confirm: () => true},
        sessionStorage: {getItem: key => storage.get(key) ?? null,
                         setItem: (key, value) => storage.set(key, value)},
        fetch: async (url, options) => {
            requests.push({url, body: JSON.parse(options.body)});
            return {ok: true, status: 200,
                json: async () => ({ok: true, vip_override_token: 'server-issued-token'}),
                text: async () => JSON.stringify({ok: true, verification: {verified: true, status: 'DISABLED'}})};
        },
    });
    const source = script.replace(/{{[\s\S]*?}}/g, value =>
        value.includes('csrf_token') ? '"csrf"' : value.includes('user.username') ? '"alice"' : JSON.stringify(vip === true));
    vm.runInContext(source, context);
    return {element, requests, run: expression => vm.runInContext(expression, context)};
}
(async () => {
    let p = page();
    assert.equal(p.run('getServiceNowTarget()'), 'production');
    p.element('servicenow-test-mode').checked = false;
    p.element('servicenow-test-mode').listeners.change();
    p = page(); // A new lookup or refresh reconstructs the page.
    assert.equal(p.run('getServiceNowTarget()'), 'test');
    p.element('servicenow-test-mode').checked = true;
    p.element('servicenow-test-mode').listeners.change();
    assert.equal(page().run('getServiceNowTarget()'), 'production');
    p.element('reason-template').value = 'Account disabled due to inactivity.';
    p.element('reason-template').listeners.change();
    assert.equal(p.element('servicenow-description').value, 'Account disabled due to inactivity.');
    p.element('servicenow-description').value += ' Operator details.';
    await p.run("performAction('disable_reset')");
    assert.equal(p.requests[0].body.description, 'Account disabled due to inactivity. Operator details.');
    assert.equal(p.requests[0].body.serviceNowTarget, 'production');
    assert.equal('createServiceNowTicket' in p.requests[0].body, false);
    for (const vip of [true, null, false]) {
        p = page(vip);
        p.run('setActionButtonsDisabled(false)');
        assert.equal(p.element('disable-button').disabled, vip === true);
        assert.equal(p.element('disable-no-reset-button').disabled, vip === true);
        assert.equal(p.element('enable-button').disabled, false);
    }
    p = page(true);
    await p.run("performAction('disable_no_reset')");
    assert.equal(p.requests.length, 0);
    p.run('window.confirm = () => false');
    await p.run('overrideVipProtection()');
    assert.equal(p.requests.length, 0);
    p.run('window.confirm = () => true');
    await p.run('overrideVipProtection()');
    assert.equal(p.element('disable-button').disabled, false);
    assert.equal(p.element('disable-no-reset-button').disabled, false);
    await p.run("performAction('disable_no_reset')");
    assert.equal(p.requests[1].body.vipOverrideToken, 'server-issued-token');
    assert.equal(page(true).run('vipOverrideToken'), null);
    console.log('UI behavior checks passed: persistence, descriptions, action mapping, VIP protection and reset.');
})().catch(error => { console.error(error); process.exitCode = 1; });
